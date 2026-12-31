"""v2.6.6 — Unified Super Timeline Engine (Plaso-Lite, Strictly Read-Only & Ephemeral).

Correlates timestamps across 6 Windows DFIR telemetry sources into a single canonical
UTC (ISO-8601) chronological timeline in memory with zero disk writes:
1. event_log   — Windows Event Logs (Boot/Shutdown, Logon/Logoff/Lock/Unlock, RDP, WinRM, Defender, PS 4104, Services 7045, Tasks, Log Clears)
2. usb         — Correlated USB Plug-In / Unplug Sessions & Removable Media Execution
3. execution   — BAM/DAM, UserAssist, Prefetch, and Recent LNK execution timestamps
4. recycle_bin — $Recycle.Bin ($I) file deletion timestamps
5. ads_file    — Zone.Identifier downloads, Hidden NTFS ADS, and Magic-Byte mismatches
6. rmm         — Dual-use RMM tool config/log/staging trace timestamps
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Constants & Path Masking
# ---------------------------------------------------------------------------

VALID_SOURCES: Tuple[str, ...] = (
    "event_log",
    "usb",
    "execution",
    "recycle_bin",
    "ads_file",
    "rmm",
)

VALID_SEVERITIES: Tuple[str, ...] = ("Critical", "High", "Medium", "Low", "Info")

# Mask both C:\Users\<username>\ and \Device\HarddiskVolume*\Users\<username>\
_USER_PATH_MASK_RE = re.compile(
    r"(?i)((?:[A-Z]:|[\\/]Device[\\/]HarddiskVolume[^\\/]*)[\\/]Users[\\/])"
    r"(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))"
    r"([^\\/\r\n\"'<>|]+)"
)

_MIN_VALID_YEAR = 2000
_MAX_VALID_YEAR = 2100

_DEFAULT_MAX_EVENTS = 1500
_MAX_ALLOWED_EVENTS = 5000


def mask_user_paths(value: Any) -> Any:
    """Recursively mask Windows usernames in both C:\\Users\\... and \\Device\\HarddiskVolume*\\Users\\... paths."""
    if isinstance(value, str):
        return _USER_PATH_MASK_RE.sub(r"\1<REDACTED>", value)
    if isinstance(value, list):
        return [mask_user_paths(item) for item in value]
    if isinstance(value, dict):
        return {k: mask_user_paths(v) for k, v in value.items()}
    return value


def _normalize_severity(raw: Any, default: str = "Info") -> str:
    val = str(raw or "").strip().lower()
    if val == "critical":
        return "Critical"
    if val == "high":
        return "High"
    if val == "medium":
        return "Medium"
    if val == "low":
        return "Low"
    if val in ("info", "informational"):
        return "Info"
    return default


def _format_size_human(size_bytes: Any) -> str:
    try:
        n = int(size_bytes)
    except (TypeError, ValueError):
        return ""
    if n < 0:
        return ""
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MB"
    return f"{n / (1024 * 1024 * 1024):.2f} GB"


def _parse_datetime_utc(value: Any, assume_local: bool = False) -> Optional[datetime]:
    """Parse ISO-8601 strings, datetime objects, or epoch floats into timezone-aware UTC datetime.

    When ``assume_local=True``, naive timestamps (no Z or +/-HH:MM offset) are interpreted in the
    host's local timezone and converted to UTC. Aware timestamps (Z, +HH:MM, -HH:MM) are always
    converted directly via ``.astimezone(timezone.utc)`` without double-shifting.
    """
    if value is None or isinstance(value, bool):
        return None

    dt: Optional[datetime] = None

    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        try:
            ts_num = float(value)
            if ts_num <= 0 or ts_num > 4102444800.0:  # 2100-01-01
                return None
            dt = datetime.fromtimestamp(ts_num, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    elif isinstance(value, str):
        raw = value.strip()
        if not raw or len(raw) < 10:
            return None

        # Normalize trailing Z to +00:00 for Python fromisoformat compatibility
        iso_candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        # Handle fractional seconds longer than 6 digits (e.g., Windows 7-digit ticks .1234567+00:00)
        iso_candidate = re.sub(
            r"(\.\d{6})\d+([+-]\d{2}:\d{2})?$",
            lambda m: m.group(1) + (m.group(2) or ""),
            iso_candidate,
        )
        # Normalize compact timezone offset +0300 -> +03:00
        iso_candidate = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", iso_candidate)

        try:
            dt = datetime.fromisoformat(iso_candidate)
        except ValueError:
            # Fallback for common non-ISO space-separated formats
            for fmt in (
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d %H:%M:%S.%f",
                "%Y-%m-%dT%H:%M:%S",
                "%Y/%m/%d %H:%M:%S",
            ):
                try:
                    dt = datetime.strptime(raw[:26], fmt)
                    break
                except ValueError:
                    continue
            if dt is None:
                return None
    else:
        return None

    if dt.tzinfo is None:
        if assume_local:
            local_tz = datetime.now().astimezone().tzinfo or timezone.utc
            dt = dt.replace(tzinfo=local_tz).astimezone(timezone.utc)
        else:
            dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)

    if dt.year < _MIN_VALID_YEAR or dt.year > _MAX_VALID_YEAR:
        return None

    return dt


def normalize_timestamp_utc(value: Any, assume_local: bool = False) -> str:
    """Normalize a timestamp (ISO-8601 string, datetime, or epoch float) to 'YYYY-MM-DDTHH:MM:SSZ'.

    Returns '' safely for None, empty, malformed, or year < 2000 placeholder timestamps.
    Set ``assume_local=True`` for sources emitting naive local-time strings (e.g. Windows Event Logs).
    """
    dt = _parse_datetime_utc(value, assume_local=assume_local)
    if dt is None:
        return ""
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_file_mtime_utc(file_path: str) -> str:
    """Best-effort read-only mtime lookup for a file path."""
    if not file_path or not isinstance(file_path, str):
        return ""
    try:
        return normalize_timestamp_utc(os.path.getmtime(file_path))
    except OSError:
        return ""


def _make_entry(
    timestamp: Any,
    source: str,
    event_type: str,
    severity: str,
    artifact: str,
    summary: str,
    mitre_id: str = "",
    actor: str = "",
    assume_local: bool = False,
) -> Optional[Dict[str, str]]:
    """Build a canonical Super Timeline entry dict, or None if timestamp is invalid."""
    ts = normalize_timestamp_utc(timestamp, assume_local=assume_local)
    if not ts:
        return None
    return {
        "timestamp": ts,
        "source": source if source in VALID_SOURCES else "event_log",
        "event_type": str(event_type or "").strip() or "Event",
        "severity": _normalize_severity(severity),
        "mitre_id": str(mitre_id or "").strip(),
        "actor": str(actor or "").strip(),
        "artifact": str(artifact or "").strip(),
        "summary": str(summary or "").strip(),
    }


# ---------------------------------------------------------------------------
# Per-Source Extractors
# ---------------------------------------------------------------------------


def _extract_event_log_entries(raw_response: Any, assume_local: bool = True) -> List[Dict[str, str]]:
    entries: List[Dict[str, str]] = []
    if raw_response is None:
        return entries

    if hasattr(raw_response, "model_dump"):
        data = raw_response.model_dump()
    elif isinstance(raw_response, dict):
        data = raw_response
    else:
        return entries

    raw_events = data.get("events") or []
    if not isinstance(raw_events, list):
        return entries

    for ev in raw_events:
        if hasattr(ev, "model_dump"):
            ev = ev.model_dump()
        if not isinstance(ev, dict):
            continue

        ev_id = ev.get("event_id", "")
        log_name = str(ev.get("log_name") or "Windows").strip()
        category = str(ev.get("category") or "Event Log").strip()
        severity = _normalize_severity(ev.get("severity"), default="Info")
        username = str(ev.get("username") or "").strip()
        source_ip = str(ev.get("source_ip") or "").strip()
        access_mode = str(ev.get("access_mode") or "").strip()
        summary_text = str(ev.get("summary") or "").strip()
        details_text = str(ev.get("details") or "").strip()

        mitre_list = ev.get("mitre_techniques") or []
        if isinstance(mitre_list, list):
            mitre_id = ", ".join(str(m).strip() for m in mitre_list if str(m).strip())
        else:
            mitre_id = str(mitre_list or "").strip()

        actor_parts: List[str] = []
        if username:
            actor_parts.append(username)
        if source_ip:
            actor_parts.append(source_ip)
        actor = " / ".join(actor_parts)

        mode_tag = ""
        if access_mode == "physical_local":
            mode_tag = "[Physical/Local]"
        elif access_mode == "remote":
            mode_tag = "[Remote]"
        elif access_mode == "automated_background":
            mode_tag = "[Background]"

        if mode_tag and mode_tag.lower() not in summary_text.lower():
            full_summary = f"{mode_tag} {summary_text}".strip()
        else:
            full_summary = summary_text or details_text or f"Event ID {ev_id}"

        artifact = f"{log_name} / EventID {ev_id}" if ev_id != "" else log_name

        item = _make_entry(
            timestamp=ev.get("timestamp"),
            source="event_log",
            event_type=category,
            severity=severity,
            mitre_id=mitre_id,
            actor=actor,
            artifact=artifact,
            summary=full_summary,
            assume_local=assume_local,
        )
        if item is not None:
            entries.append(item)

    return entries


def _extract_usb_entries(raw_audit: Any) -> List[Dict[str, str]]:
    entries: List[Dict[str, str]] = []
    if not isinstance(raw_audit, dict):
        return entries

    sessions = raw_audit.get("usb_sessions") or raw_audit.get("device_timeline") or []
    if isinstance(sessions, list):
        for sess in sessions:
            if not isinstance(sess, dict):
                continue
            label = str(
                sess.get("device_label")
                or sess.get("friendly_name")
                or f"{sess.get('brand', '')} {sess.get('model', '')}".strip()
                or "USB Device"
            ).strip()
            serial = str(sess.get("serial_id") or "").strip()
            status = str(sess.get("status") or "").strip()
            drives = sess.get("drive_letters") or []
            drive_str = ", ".join(str(d) for d in drives if str(d).strip()) if isinstance(drives, list) else ""

            artifact_parts = [label]
            if serial:
                artifact_parts.append(f"S/N:{serial}")
            if drive_str:
                artifact_parts.append(f"({drive_str})")
            artifact = " ".join(artifact_parts)

            plugged_in = sess.get("plugged_in_at")
            if plugged_in:
                sev = "Medium" if status == "still_attached" else "Info"
                summary = f"USB connected: {label}"
                if serial:
                    summary += f" (Serial: {serial})"
                if status:
                    summary += f" [{status}]"
                item = _make_entry(
                    timestamp=plugged_in,
                    source="usb",
                    event_type="USB Plugged In",
                    severity=sev,
                    mitre_id="T1200",
                    actor="",
                    artifact=artifact,
                    summary=summary,
                )
                if item is not None:
                    entries.append(item)

            unplugged = sess.get("unplugged_at")
            if unplugged:
                summary = f"USB disconnected: {label}"
                if serial:
                    summary += f" (Serial: {serial})"
                dur = sess.get("duration_seconds")
                if isinstance(dur, (int, float)) and dur >= 0:
                    summary += f" (duration: {int(dur)}s)"
                item = _make_entry(
                    timestamp=unplugged,
                    source="usb",
                    event_type="USB Unplugged",
                    severity="Info",
                    mitre_id="T1200",
                    actor="",
                    artifact=artifact,
                    summary=summary,
                )
                if item is not None:
                    entries.append(item)

    exec_hits = raw_audit.get("removable_execution_hits") or []
    if isinstance(exec_hits, list):
        for hit in exec_hits:
            if not isinstance(hit, dict):
                continue
            hit_path = str(hit.get("path") or "").strip()
            hit_reason = str(hit.get("reason") or "Execution from removable media").strip()
            mitre_list = hit.get("mitre_techniques") or ["T1091"]
            mitre_id = ", ".join(str(m) for m in mitre_list if str(m).strip()) if isinstance(mitre_list, list) else str(mitre_list)
            item = _make_entry(
                timestamp=hit.get("timestamp"),
                source="usb",
                event_type="Removable Media Execution",
                severity=_normalize_severity(hit.get("severity"), default="High"),
                mitre_id=mitre_id or "T1091",
                actor=str(hit.get("process_name") or ""),
                artifact=hit_path,
                summary=hit_reason,
            )
            if item is not None:
                entries.append(item)

    return entries


def _extract_swiss_entries(raw_swiss: Any) -> List[Dict[str, str]]:
    """Extract execution (BAM/UserAssist), recycle_bin, ads_file, and rmm timeline events from swiss_artifacts."""
    entries: List[Dict[str, str]] = []
    if not isinstance(raw_swiss, dict):
        return entries

    # Accept either run_swiss_artifacts_audit()["structured"] or inspect_swiss_artifacts() flat dict
    structured = raw_swiss.get("structured") if isinstance(raw_swiss.get("structured"), dict) else raw_swiss

    # 1. Execution: BAM/DAM & UserAssist
    bam_ua = structured.get("bam_userassist") or {}
    if isinstance(bam_ua, dict):
        for bam in bam_ua.get("bam_dam") or []:
            if not isinstance(bam, dict):
                continue
            path = str(bam.get("path") or "").strip()
            src_label = str(bam.get("source") or "BAM/DAM").strip()
            is_susp = bool(bam.get("is_suspicious"))
            sid = str(bam.get("sid") or "").strip()
            base = os.path.basename(path) or path
            summary = f"{src_label} execution: {base}" + (" [Staging Path]" if is_susp else "")
            item = _make_entry(
                timestamp=bam.get("last_executed_utc") or bam.get("timestamp"),
                source="execution",
                event_type=f"{src_label} Execution",
                severity="Medium" if is_susp else "Info",
                mitre_id="T1204",
                actor=sid,
                artifact=path,
                summary=summary,
            )
            if item is not None:
                entries.append(item)

        for ua in bam_ua.get("userassist") or []:
            if not isinstance(ua, dict):
                continue
            path = str(ua.get("decoded_path") or ua.get("path") or "").strip()
            run_cnt = ua.get("run_count")
            is_susp = bool(ua.get("is_suspicious"))
            base = os.path.basename(path) or path
            cnt_suffix = f" (run_count={run_cnt})" if run_cnt is not None else ""
            summary = f"UserAssist execution: {base}{cnt_suffix}" + (" [Staging Path]" if is_susp else "")
            item = _make_entry(
                timestamp=ua.get("last_executed_utc") or ua.get("timestamp"),
                source="execution",
                event_type="UserAssist Execution",
                severity="Medium" if is_susp else "Info",
                mitre_id="T1204",
                actor="",
                artifact=path,
                summary=summary,
            )
            if item is not None:
                entries.append(item)

    # 2. Recycle Bin ($I deletions)
    rb = structured.get("recycle_bin") or {}
    if isinstance(rb, dict):
        for rec in rb.get("entries") or []:
            if not isinstance(rec, dict):
                continue
            orig_path = str(rec.get("original_path") or "").strip()
            size_str = _format_size_human(rec.get("original_size"))
            is_susp = bool(rec.get("is_suspicious"))
            risk_reason = str(rec.get("risk_reason") or "").strip()
            sid = str(rec.get("sid") or "").strip()
            base = os.path.basename(orig_path) or orig_path
            summary = f"Deleted from disk: {base}"
            if size_str:
                summary += f" ({size_str})"
            if risk_reason:
                summary += f" — {risk_reason}"
            item = _make_entry(
                timestamp=rec.get("deleted_utc") or rec.get("deleted_at") or rec.get("timestamp"),
                source="recycle_bin",
                event_type="Recycle Bin Deletion",
                severity="High" if is_susp else "Info",
                mitre_id="T1070.004",
                actor=sid,
                artifact=orig_path,
                summary=summary,
            )
            if item is not None:
                entries.append(item)

    # 3. ADS / MOTW / Magic-Byte Mismatch
    ads = structured.get("ads_and_magic") or {}
    if isinstance(ads, dict):
        for motw in ads.get("motw_entries") or []:
            if not isinstance(motw, dict):
                continue
            fpath = str(motw.get("file_path") or "").strip()
            ts = motw.get("timestamp") or motw.get("modified_utc") or _safe_file_mtime_utc(fpath)
            host_url = str(motw.get("host_url") or "").strip()
            zone_id = str(motw.get("zone_id") or "").strip()
            evasion = bool(motw.get("evasion_detected"))
            summary = f"MOTW Zone.Identifier (Zone {zone_id or '?'})"
            if host_url:
                summary += f" from {host_url}"
            if evasion:
                summary += " [Anti-Evasion Anomaly]"
            item = _make_entry(
                timestamp=ts,
                source="ads_file",
                event_type="MOTW Download",
                severity="High" if evasion else "Low",
                mitre_id="T1564.004" if evasion else "T1105",
                actor="",
                artifact=fpath,
                summary=summary,
            )
            if item is not None:
                entries.append(item)

        for hads in ads.get("hidden_ads") or []:
            if not isinstance(hads, dict):
                continue
            fpath = str(hads.get("file_path") or "").strip()
            sname = str(hads.get("stream_name") or "").strip()
            ssize = _format_size_human(hads.get("stream_size"))
            ts = hads.get("timestamp") or hads.get("modified_utc") or _safe_file_mtime_utc(fpath)
            summary = f"Hidden NTFS ADS stream '{sname}'" + (f" ({ssize})" if ssize else "")
            item = _make_entry(
                timestamp=ts,
                source="ads_file",
                event_type="Hidden NTFS ADS",
                severity="High",
                mitre_id="T1564.004",
                actor="",
                artifact=f"{fpath}{sname}",
                summary=summary,
            )
            if item is not None:
                entries.append(item)

        for mm in ads.get("magic_mismatches") or []:
            if not isinstance(mm, dict):
                continue
            fpath = str(mm.get("file_path") or "").strip()
            ext = str(mm.get("extension") or "").strip()
            bin_type = str(mm.get("detected_binary_type") or "PE/ELF").strip()
            ts = mm.get("timestamp") or mm.get("modified_utc") or _safe_file_mtime_utc(fpath)
            summary = f"Magic-byte mismatch: {bin_type} executable masquerading as '{ext}'"
            item = _make_entry(
                timestamp=ts,
                source="ads_file",
                event_type="Magic-Byte Mismatch",
                severity="High",
                mitre_id="T1036.007",
                actor="",
                artifact=fpath,
                summary=summary,
            )
            if item is not None:
                entries.append(item)

    # 4. RMM Traces
    rmm = structured.get("rmm_traces") or {}
    if isinstance(rmm, dict):
        for tr in rmm.get("traces") or []:
            if not isinstance(tr, dict):
                continue
            tool = str(tr.get("tool") or "RMM Tool").strip()
            kind = str(tr.get("kind") or "trace").strip()
            path = str(tr.get("path") or "").strip()
            status = str(tr.get("status") or "").strip()
            sev = _normalize_severity(tr.get("severity"), default="Low")
            ts = tr.get("modified_utc") or tr.get("last_modified") or tr.get("timestamp")
            summary = f"{tool} ({kind})" + (f" — {status}" if status else "")
            item = _make_entry(
                timestamp=ts,
                source="rmm",
                event_type="RMM Trace",
                severity=sev,
                mitre_id="T1219",
                actor="",
                artifact=path,
                summary=summary,
            )
            if item is not None:
                entries.append(item)

    return entries


def _extract_prefetch_entries(raw_prefetch: Any) -> List[Dict[str, str]]:
    entries: List[Dict[str, str]] = []
    if not isinstance(raw_prefetch, dict):
        return entries
    for pf in raw_prefetch.get("items") or []:
        if not isinstance(pf, dict):
            continue
        exe = str(pf.get("executable_name") or "").strip()
        fpath = str(pf.get("file_path") or exe).strip()
        run_cnt = pf.get("run_count")
        is_susp = bool(pf.get("is_suspicious"))
        risk = str(pf.get("risk_reason") or "").strip()
        summary = f"Prefetch execution: {exe}"
        if isinstance(run_cnt, int) and run_cnt > 0:
            summary += f" (runs: {run_cnt})"
        if risk:
            summary += f" — {risk}"
        item = _make_entry(
            timestamp=pf.get("last_run_time") or pf.get("timestamp"),
            source="execution",
            event_type="Prefetch Execution",
            severity="High" if is_susp else "Info",
            mitre_id="T1059" if is_susp else "",
            actor="",
            artifact=fpath,
            summary=summary,
        )
        if item is not None:
            entries.append(item)
    return entries


def _extract_recent_lnk_entries(raw_lnk: Any) -> List[Dict[str, str]]:
    entries: List[Dict[str, str]] = []
    if not isinstance(raw_lnk, dict):
        return entries
    for lnk in raw_lnk.get("items") or []:
        if not isinstance(lnk, dict):
            continue
        target = str(lnk.get("target") or lnk.get("lnk_name") or "").strip()
        lnk_name = str(lnk.get("lnk_name") or "").strip()
        is_susp = bool(lnk.get("is_suspicious"))
        risk = str(lnk.get("risk_reason") or "").strip()
        summary = f"Recent LNK: {lnk_name or target}"
        if risk:
            summary += f" — {risk}"
        item = _make_entry(
            timestamp=lnk.get("timestamp"),
            source="execution",
            event_type="Recent LNK",
            severity="Medium" if is_susp else "Info",
            mitre_id="T1074.001" if is_susp else "",
            actor="",
            artifact=target,
            summary=summary,
        )
        if item is not None:
            entries.append(item)
    return entries


# ---------------------------------------------------------------------------
# Default Source Collectors (Lazy-Imported to Avoid Circular Dependencies)
# ---------------------------------------------------------------------------


def _default_collect_event_logs(hours: int) -> Any:
    from backend.modules.event_logs import collect_event_logs

    return collect_event_logs(hours=hours)


def _default_collect_usb_audit(hours: int) -> Any:
    from backend.modules.usb_device_audit import run_usb_device_audit

    return run_usb_device_audit(hours=hours)


def _default_collect_swiss_audit() -> Any:
    from backend.modules.swiss_artifacts import run_swiss_artifacts_audit

    return run_swiss_artifacts_audit()


def _default_collect_prefetch() -> Any:
    from backend.modules.deep_artifacts import parse_prefetch_artifacts

    return parse_prefetch_artifacts(max_files=80)


def _default_collect_recent_lnk() -> Any:
    from backend.modules.deep_artifacts import parse_recent_lnk_artifacts

    return parse_recent_lnk_artifacts(max_files=60)


# ---------------------------------------------------------------------------
# Unified Super Timeline Builder
# ---------------------------------------------------------------------------


def build_super_timeline(
    hours: int = 72,
    max_events: int = _DEFAULT_MAX_EVENTS,
    sort_order: str = "desc",
    event_logs_fn: Optional[Callable[[int], Any]] = None,
    usb_audit_fn: Optional[Callable[[int], Any]] = None,
    swiss_audit_fn: Optional[Callable[[], Any]] = None,
    prefetch_fn: Optional[Callable[[], Any]] = None,
    recent_lnk_fn: Optional[Callable[[], Any]] = None,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Correlate multi-source DFIR timestamps into a deduplicated, sorted UTC timeline.

    Parameters
    ----------
    hours : int
        Lookback window in hours (24, 72, 168, or 0 for all available).
    max_events : int
        Upper bound on returned timeline events (1..5000).
    sort_order : str
        'desc' (newest first, default for triage UI) or 'asc' (oldest first).
    """
    try:
        window_hours = int(hours)
        if window_hours < 0:
            window_hours = 72
    except (TypeError, ValueError):
        window_hours = 72

    try:
        bounded_limit = max(1, min(_MAX_ALLOWED_EVENTS, int(max_events)))
    except (TypeError, ValueError):
        bounded_limit = _DEFAULT_MAX_EVENTS

    # Event log and USB PnP queries accept 1..168 hours; use 168h when window_hours == 0 (All)
    query_hours = 168 if window_hours == 0 else max(1, min(168, window_hours))
    order = "asc" if str(sort_order or "").strip().lower() == "asc" else "desc"

    ev_collector = event_logs_fn if event_logs_fn is not None else _default_collect_event_logs
    usb_collector = usb_audit_fn if usb_audit_fn is not None else _default_collect_usb_audit
    swiss_collector = swiss_audit_fn if swiss_audit_fn is not None else _default_collect_swiss_audit
    pf_collector = prefetch_fn if prefetch_fn is not None else _default_collect_prefetch
    lnk_collector = recent_lnk_fn if recent_lnk_fn is not None else _default_collect_recent_lnk

    raw_entries: List[Dict[str, str]] = []
    sources_failed: List[str] = []

    # 1. Event Logs (event_logs.py emits local-time naive strings YYYY-MM-DD HH:MM:SS)
    try:
        raw_entries.extend(_extract_event_log_entries(ev_collector(query_hours), assume_local=True))
    except Exception:
        sources_failed.append("event_log")

    # 2. USB Sessions & Removable Media
    try:
        raw_entries.extend(_extract_usb_entries(usb_collector(query_hours)))
    except Exception:
        sources_failed.append("usb")

    # 3. Swiss-Army Artifacts (BAM/UserAssist, Recycle Bin, ADS/MOTW/Magic, RMM)
    try:
        raw_entries.extend(_extract_swiss_entries(swiss_collector()))
    except Exception:
        sources_failed.append("swiss_artifacts")

    # 4. Prefetch (lightweight execution provenance)
    try:
        raw_entries.extend(_extract_prefetch_entries(pf_collector()))
    except Exception:
        sources_failed.append("prefetch")

    # 5. Recent LNK (lightweight execution/access provenance)
    try:
        raw_entries.extend(_extract_recent_lnk_entries(lnk_collector()))
    except Exception:
        sources_failed.append("recent_lnk")

    # Time-window filter
    ref_now = (
        now_utc.astimezone(timezone.utc)
        if isinstance(now_utc, datetime) and now_utc.tzinfo is not None
        else (
            now_utc.replace(tzinfo=timezone.utc)
            if isinstance(now_utc, datetime)
            else datetime.now(timezone.utc)
        )
    )
    cutoff_dt: Optional[datetime] = (
        ref_now - timedelta(hours=window_hours) if window_hours > 0 else None
    )

    filtered: List[Dict[str, str]] = []
    seen_keys: Set[Tuple[str, str, str, str, str]] = set()

    for entry in raw_entries:
        ts = entry["timestamp"]
        if cutoff_dt is not None:
            dt = _parse_datetime_utc(ts)
            if dt is None or dt < cutoff_dt:
                continue

        dedup_key = (
            ts,
            entry["source"],
            entry["event_type"],
            entry["artifact"],
            entry["summary"],
        )
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        filtered.append(entry)

    # Sort strictly chronologically (descending by default)
    if order == "asc":
        filtered.sort(key=lambda e: (e["timestamp"], e["source"], e["event_type"], e["artifact"]))
    else:
        filtered.sort(
            key=lambda e: (e["timestamp"], e["source"], e["event_type"], e["artifact"]),
            reverse=True,
        )

    bounded_events = filtered[:bounded_limit]

    # Build summary statistics
    by_source: Dict[str, int] = {src: 0 for src in VALID_SOURCES}
    by_severity: Dict[str, int] = {sev: 0 for sev in VALID_SEVERITIES}
    for ev in bounded_events:
        if ev["source"] in by_source:
            by_source[ev["source"]] += 1
        if ev["severity"] in by_severity:
            by_severity[ev["severity"]] += 1

    if bounded_events:
        if order == "asc":
            time_range_start = bounded_events[0]["timestamp"]
            time_range_end = bounded_events[-1]["timestamp"]
        else:
            time_range_start = bounded_events[-1]["timestamp"]
            time_range_end = bounded_events[0]["timestamp"]
    else:
        time_range_start = ""
        time_range_end = ""

    return {
        "summary": {
            "total_events": len(bounded_events),
            "by_source": by_source,
            "by_severity": by_severity,
            "time_range_start": time_range_start,
            "time_range_end": time_range_end,
            "window_hours": window_hours,
            "sources_failed": sources_failed,
        },
        "events": bounded_events,
    }


def inspect_super_timeline(hours: int = 72, limit: int = 120) -> Dict[str, Any]:
    """Read-only AI Agent Tool entrypoint returning path-masked chronological Super Timeline JSON."""
    try:
        safe_limit = max(1, min(500, int(limit)))
    except (TypeError, ValueError):
        safe_limit = 120

    result = build_super_timeline(hours=hours, max_events=safe_limit, sort_order="desc")
    return mask_user_paths(result)
