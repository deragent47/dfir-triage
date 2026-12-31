"""v2.7 — Enhanced Forensic Evidence Package (.zip) & Standalone HTML Report Builder.

Design Invariants:
- Purely ephemeral in RAM (io.BytesIO / in-memory strings, zero disk writes).
- Strips sensitive API keys / auth tokens recursively before serialization.
- Optional smart path masking (mask_paths=False by default) masking user profile
  directories in both [A-Za-z]:\\Users\\<user> (incl. 8.3 short names) and
  \\Device\\HarddiskVolume\\d+\\Users\\<user> while NEVER masking built-in
  profiles (Public, Default, Default User, All Users).
- Chain of Custody with zero circular self-hash:
  * 00_manifest.json contains file_hashes for all artifacts EXCEPT 00_manifest.json & hashes_sha256.txt.
  * hashes_sha256.txt contains SHA-256 lines for EVERY file in the ZIP including 00_manifest.json
    (excluding only hashes_sha256.txt itself).
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import re
import socket
from typing import Any, Dict, List, Optional, Tuple
import zipfile

from backend.modules.html_report import render_html_executive_report
from backend.schemas import EvidenceExportRequest

TOOL_VERSION = "2.7.0"

# Keys stripped recursively (case-insensitive) before any export serialization
_SECRET_KEYS = frozenset(
    {
        "api_key",
        "vt_api_key",
        "abuseipdb_api_key",
        "authorization",
        "x-apikey",
        "token",
    }
)

# Mask user profile folder in BOTH:
#   - [A-Za-z]:\Users\<user>  (including 8.3 short names like HKARAK~1)
#   - \Device\HarddiskVolume\d+\Users\<user>
# CRITICAL DFIR Exception: NEVER mask Public, Default, Default User, All Users, or <REDACTED>.
_USER_PATH_MASK_RE = re.compile(
    r"(?i)((?:[A-Za-z]:|[\\/]+Device[\\/]+HarddiskVolume\d+)[\\/]+Users[\\/]+)"
    r"(?!(?:Public|Default User|Default|All Users|<REDACTED>)(?:[\\/]|$))"
    r"([^\\/\r\n\"'<>|]+)"
)

_TIMELINE_CSV_HEADERS = [
    "timestamp_utc",
    "source",
    "event_type",
    "severity",
    "mitre_id",
    "actor",
    "artifact",
    "summary",
]


class EvidenceExportV2Request(EvidenceExportRequest):
    """Backward-compatible v2.7 evidence export request with optional v2.6.4-v2.7 and Phase 1-4 fields."""

    mask_paths: bool = False
    usb_devices: Optional[Any] = None
    super_timeline: Optional[Any] = None
    ai_report: Optional[Any] = None
    posture_audit: Optional[Any] = None
    process_tree: Optional[Any] = None
    ioc_sweep: Optional[Any] = None
    rmm_remnants: Optional[Any] = None
    sigma_detections: Optional[Any] = None


def _strip_secrets(obj: Any) -> Any:
    """Recursively remove sensitive keys (api_key, vt_api_key, abuseipdb_api_key, authorization, x-apikey, token)."""
    if isinstance(obj, dict):
        return {
            key: _strip_secrets(value)
            for key, value in obj.items()
            if str(key).strip().lower() not in _SECRET_KEYS
        }
    if isinstance(obj, list):
        return [_strip_secrets(item) for item in obj]
    return obj


# Keep legacy internal name alias for backward compatibility
_strip_api_keys = _strip_secrets


def mask_user_profile_paths(obj: Any) -> Any:
    """Recursively mask user profile directories while preserving Public/Default/All Users."""
    if isinstance(obj, str):
        return _USER_PATH_MASK_RE.sub(r"\1<REDACTED>", obj)
    if isinstance(obj, dict):
        return {k: mask_user_profile_paths(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_user_profile_paths(item) for item in obj]
    return obj


def _has_payload(val: Any) -> bool:
    """Return True if a module payload is non-empty (not None, {}, [], or blank string)."""
    if val is None:
        return False
    if isinstance(val, (dict, list)):
        return len(val) > 0
    if isinstance(val, str):
        return bool(val.strip())
    return True


def _extract_hostname(system_info: dict[str, Any] | None) -> str:
    if isinstance(system_info, dict):
        os_info = system_info.get("os_info")
        if isinstance(os_info, dict):
            raw = os_info.get("hostname")
            if isinstance(raw, str) and raw.strip():
                return raw.strip()
        raw_top = system_info.get("hostname")
        if isinstance(raw_top, str) and raw_top.strip():
            return raw_top.strip()
    try:
        host = socket.gethostname()
        if host and host.strip():
            return host.strip()
    except Exception:
        pass
    return "unknown-host"


def _extract_os_version(system_info: dict[str, Any] | None) -> str:
    if isinstance(system_info, dict):
        os_info = system_info.get("os_info")
        if isinstance(os_info, dict):
            name = str(os_info.get("name") or "").strip()
            version = str(os_info.get("version") or "").strip()
            build = str(os_info.get("build") or "").strip()
            parts = [p for p in (name, version) if p]
            base = " ".join(parts)
            if build and build not in base:
                return f"{base} (Build {build})".strip()
            if base:
                return base
    return "Unknown"


def _sanitize_hostname_for_filename(hostname: str) -> str:
    sanitized = re.sub(r"[^A-Za-z0-9._-]+", "_", hostname).strip("._-")
    return sanitized or "unknown-host"


def _encode_pretty_json(data: Any) -> bytes:
    return (json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n").encode("utf-8")


def _encode_super_timeline_csv(super_timeline: Any) -> bytes:
    """Encode Super Timeline events to RFC-4180 CSV with UTF-8 BOM without mutating forensic values."""
    events: List[Dict[str, Any]] = []
    if isinstance(super_timeline, dict):
        raw_ev = super_timeline.get("events")
        if isinstance(raw_ev, list):
            events = [e for e in raw_ev if isinstance(e, dict)]
    elif isinstance(super_timeline, list):
        events = [e for e in super_timeline if isinstance(e, dict)]

    buf = io.StringIO(newline="")
    writer = csv.writer(buf, dialect="excel", lineterminator="\r\n")
    writer.writerow(_TIMELINE_CSV_HEADERS)
    for ev in events:
        writer.writerow(
            [
                "" if ev.get("timestamp") is None else str(ev.get("timestamp")),
                "" if ev.get("source") is None else str(ev.get("source")),
                "" if ev.get("event_type") is None else str(ev.get("event_type")),
                "" if ev.get("severity") is None else str(ev.get("severity")),
                "" if ev.get("mitre_id") is None else str(ev.get("mitre_id")),
                "" if ev.get("actor") is None else str(ev.get("actor")),
                "" if ev.get("artifact") is None else str(ev.get("artifact")),
                "" if ev.get("summary") is None else str(ev.get("summary")),
            ]
        )
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def _collect_usb_devices_fallback() -> Optional[Dict[str, Any]]:
    """Safely invoke usb_device_audit when no client-cached USB payload was provided."""
    try:
        from backend.modules.usb_device_audit import run_usb_device_audit

        audit = run_usb_device_audit(hours=72)
        if not isinstance(audit, dict):
            return None
        return {
            "attached_devices": audit.get("attached_devices", []),
            "usb_storage_history": audit.get("usb_storage_history", []),
            "pnp_events": audit.get("pnp_events", []),
            "usb_sessions": audit.get("usb_sessions", []),
            "device_timeline": audit.get("device_timeline", []),
            "removable_execution_hits": audit.get("removable_execution_hits", []),
            "summary": audit.get("summary", {}),
        }
    except Exception:
        return None


def _collect_super_timeline_fallback() -> Optional[Dict[str, Any]]:
    """Safely invoke build_super_timeline() when no client-cached Super Timeline was provided."""
    try:
        from backend.modules.super_timeline import build_super_timeline

        result = build_super_timeline(hours=72, max_events=1500, sort_order="desc")
        return result if isinstance(result, dict) else None
    except Exception:
        return None


def _render_ai_v275_markdown_sections(ai_report: Any, existing_md: str = "") -> str:
    """Render v2.7.5 Vulnerability & Exposure Posture and Autonomous Threat Intel sections."""
    if not isinstance(ai_report, dict):
        return ""

    extra_blocks: List[str] = []
    existing_low = (existing_md or "").lower()

    vuln_items = ai_report.get("vulnerability_exposure")
    kev_audit = ai_report.get("kev_audit") if isinstance(ai_report.get("kev_audit"), dict) else None
    has_vuln_items = isinstance(vuln_items, list) and len(vuln_items) > 0
    if (
        (kev_audit is not None or has_vuln_items)
        and "## vulnerability & exposure posture" not in existing_low
    ):
        v_lines = ["## Vulnerability & Exposure Posture (CISA KEV & Exploit Hunt)", ""]
        if kev_audit is not None:
            k_status = str(kev_audit.get("status") or "offline").strip().lower()
            k_ver = str(kev_audit.get("kev_catalog_version") or "").strip() or "N/A"
            k_src = str(kev_audit.get("source") or "").strip()
            k_matched = int(
                kev_audit.get("total_matched_products")
                if kev_audit.get("total_matched_products") is not None
                else len(kev_audit.get("matches") or [])
            )
            k_exploited = int(kev_audit.get("exploited_count") or 0)
            k_err = str(kev_audit.get("fetch_error") or "").strip()
            if k_status in ("online", "ok"):
                src_part = f" | Source: `{k_src}`" if k_src else ""
                v_lines.append(
                    f"**CISA KEV Status:** Online | KEV `v{k_ver}`{src_part} | "
                    f"Matched Products: **{k_matched}** | Exploitation Traces: **{k_exploited}**"
                )
            else:
                err_part = f" ({k_err})" if k_err else ""
                v_lines.append(f"**CISA KEV Status:** Offline / Unreachable{err_part}")
            v_lines.append("")

        rendered_rows = 0
        if has_vuln_items:
            for item in vuln_items:
                if not isinstance(item, dict):
                    continue
                comp = str(item.get("component") or "Unknown").strip()
                cves = item.get("cve_ids") or []
                cve_str = ", ".join(str(c) for c in cves) if isinstance(cves, list) and cves else "N/A"
                exp_type = str(item.get("exposure_type") or "Installed Software").strip()
                exploited = bool(item.get("exploitation_detected", False))
                status_lbl = "Exploitation Detected" if exploited else "Unexploited / Patch Recommended"
                detail = str(item.get("evidence_detail") or "-").strip()
                remed = str(item.get("remediation") or "-").strip()
                v_lines.append(
                    f"- **[{status_lbl}] {comp}** ({exp_type}) — CVEs: `{cve_str}`\n"
                    f"  - Evidence: {detail}\n"
                    f"  - Remediation: {remed}"
                )
                rendered_rows += 1
        elif kev_audit is not None and isinstance(kev_audit.get("matches"), list) and kev_audit["matches"]:
            for m in kev_audit["matches"]:
                if not isinstance(m, dict):
                    continue
                prod = str(m.get("product") or "Unknown").strip()
                ver = str(m.get("installed_version") or "").strip()
                comp = f"{prod} {ver}".strip()
                cves = m.get("cve_ids") or []
                cve_str = ", ".join(str(c) for c in cves) if isinstance(cves, list) and cves else "N/A"
                exp_type = (
                    f"Exposed Listening Service (Port {m['exposed_port']})"
                    if m.get("exposed_port") is not None
                    else "Installed Software"
                )
                exploited = bool(m.get("exploitation_evidence_found", False))
                status_lbl = "Exploitation Detected" if exploited else "Unexploited / Patch Recommended"
                inds = m.get("exploitation_indicators") or []
                detail = "; ".join(str(x) for x in inds) if isinstance(inds, list) and inds else "0 exploitation traces observed."
                v_lines.append(
                    f"- **[{status_lbl}] {comp}** ({exp_type}) — CVEs: `{cve_str}`\n"
                    f"  - Evidence: {detail}"
                )
                rendered_rows += 1

        if rendered_rows == 0 and kev_audit is not None:
            k_status = str(kev_audit.get("status") or "offline").strip().lower()
            if k_status in ("online", "ok"):
                v_lines.append("- No matched CISA KEV vulnerabilities detected (0 exploitation traces).")
            else:
                v_lines.append("- CISA KEV catalog unreachable; local DFIR triage unaffected.")

        if len(v_lines) > 2:
            extra_blocks.append("\n".join(v_lines).rstrip())

    ti_items = ai_report.get("threat_intel_checks")
    if (
        isinstance(ti_items, list)
        and ti_items
        and "## autonomous threat intelligence lookups" not in existing_low
    ):
        t_lines = ["## Autonomous Threat Intelligence Lookups", ""]
        for item in ti_items:
            if not isinstance(item, dict):
                continue
            itype = str(item.get("indicator_type") or "hash").upper()
            indicator = str(item.get("indicator") or "").strip()
            provider = str(item.get("provider") or "ThreatIntel").strip()
            verdict = str(item.get("verdict") or "Unknown").strip()
            detail = str(item.get("detail") or "-").strip()
            t_lines.append(
                f"- **[{itype}] `{indicator}`** via {provider} — Verdict: **{verdict}** ({detail})"
            )
        if len(t_lines) > 2:
            extra_blocks.append("\n".join(t_lines))

    return "\n\n".join(extra_blocks)


def _format_ai_report_markdown(ai_report_markdown: Optional[str], ai_report: Any) -> Optional[str]:
    if isinstance(ai_report_markdown, str) and ai_report_markdown.strip():
        base_md = ai_report_markdown.rstrip()
        extra = _render_ai_v275_markdown_sections(ai_report, existing_md=base_md)
        return f"{base_md}\n\n{extra}\n" if extra else ai_report_markdown
    if isinstance(ai_report, str) and ai_report.strip():
        return ai_report
    if isinstance(ai_report, dict) and ai_report:
        lines: List[str] = ["# AI Forensic Triage Report"]
        if ai_report.get("risk_level") or ai_report.get("risk_score") is not None:
            lines.append(
                f"\nRisk Level: {ai_report.get('risk_level', 'Unknown')} "
                f"(Score: {ai_report.get('risk_score', 'N/A')}/100)"
            )
        if ai_report.get("executive_summary"):
            lines.append(f"\n## Executive Summary\n\n{ai_report['executive_summary']}")
        findings = ai_report.get("key_findings")
        if isinstance(findings, list) and findings:
            lines.append("\n## Key Findings\n")
            for item in findings:
                if isinstance(item, dict):
                    lines.append(
                        f"- [{item.get('severity', 'Info')}] {item.get('title', '')}: "
                        f"{item.get('explanation', '')}"
                    )
        steps = ai_report.get("remediation_steps")
        if isinstance(steps, list) and steps:
            lines.append("\n## Remediation Steps\n")
            for step in steps:
                if isinstance(step, dict):
                    lines.append(f"- {step.get('action', '')}")
        extra = _render_ai_v275_markdown_sections(ai_report)
        if extra:
            lines.append(f"\n{extra}")
        return "\n".join(lines).strip()
    return None


def _prepare_export_context(
    payload: EvidenceExportRequest | EvidenceExportV2Request | Dict[str, Any],
) -> Dict[str, Any]:
    """Normalize, strip secrets, optionally mask user paths, and resolve fallbacks in memory."""
    if isinstance(payload, dict):
        data = dict(payload)
    else:
        data = payload.model_dump()

    now_utc = datetime.now(timezone.utc)
    collected_at_utc = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    timestamp_slug = now_utc.strftime("%Y%m%d-%H%M%S")

    language = "tr" if str(data.get("language") or "").lower() == "tr" else "en"
    mask_paths = bool(data.get("mask_paths", False))

    def _clean(val: Any) -> Any:
        if val is None:
            return None
        cleaned = _strip_secrets(val)
        if mask_paths:
            cleaned = mask_user_profile_paths(cleaned)
        return cleaned

    system_info = _clean(data.get("system_info")) if _has_payload(data.get("system_info")) else None
    signature_check = (
        _clean(data.get("signature_check")) if _has_payload(data.get("signature_check")) else None
    )
    anomaly_scan = (
        _clean(data.get("anomaly_scan")) if _has_payload(data.get("anomaly_scan")) else None
    )
    network_monitor = (
        _clean(data.get("network_monitor")) if _has_payload(data.get("network_monitor")) else None
    )
    event_logs = _clean(data.get("event_logs")) if _has_payload(data.get("event_logs")) else None

    # USB Devices: prefer client-cached payload if provided; if None, safely invoke fallback
    raw_usb = data.get("usb_devices")
    if raw_usb is None:
        raw_usb = _collect_usb_devices_fallback()
    usb_devices = _clean(raw_usb) if _has_payload(raw_usb) else None

    # Super Timeline: prefer client-cached payload if provided; if None, safely invoke fallback
    raw_st = data.get("super_timeline")
    if raw_st is None:
        raw_st = _collect_super_timeline_fallback()
    super_timeline = _clean(raw_st) if _has_payload(raw_st) else None

    # AI Triage Report
    ai_report_clean = (
        _clean(data.get("ai_report")) if isinstance(data.get("ai_report"), dict) else None
    )
    raw_ai_md = _format_ai_report_markdown(
        data.get("ai_report_markdown"),
        _strip_secrets(data.get("ai_report")) if data.get("ai_report") is not None else None,
    )
    if raw_ai_md is not None and mask_paths:
        raw_ai_md = mask_user_profile_paths(raw_ai_md)
    ai_md = raw_ai_md if (raw_ai_md and raw_ai_md.strip()) else None

    # Phase 1-4 Extended DFIR Modules (optional, camelCase + snake_case compatible)
    def _first_payload(*keys: str) -> Any:
        for k in keys:
            v = data.get(k)
            if _has_payload(v):
                return _clean(v)
        return None

    posture_audit = _first_payload("posture_audit", "postureAudit", "posture")
    process_tree = _first_payload("process_tree", "processTree")
    ioc_sweep = _first_payload("ioc_sweep", "iocSweep")
    rmm_remnants = _first_payload("rmm_remnants", "rmmRemnants")
    sigma_detections = _first_payload("sigma_detections", "sigmaDetections", "sigma")

    hostname = _extract_hostname(system_info)
    os_version = _extract_os_version(system_info)

    module_status: Dict[str, str] = {
        "system_info": "included" if system_info is not None else "not_run",
        "signature_check": "included" if signature_check is not None else "not_run",
        "anomaly_scan": "included" if anomaly_scan is not None else "not_run",
        "network_monitor": "included" if network_monitor is not None else "not_run",
        "event_logs": "included" if event_logs is not None else "not_run",
        "usb_devices": "included" if usb_devices is not None else "not_run",
        "super_timeline": "included" if super_timeline is not None else "not_run",
        "ai_report": "included" if ai_md is not None else "not_run",
    }
    for ext_key, ext_val in (
        ("posture_audit", posture_audit),
        ("process_tree", process_tree),
        ("ioc_sweep", ioc_sweep),
        ("rmm_remnants", rmm_remnants),
        ("sigma_detections", sigma_detections),
    ):
        if ext_val is not None:
            module_status[ext_key] = "included"

    html_str = render_html_executive_report(
        hostname=hostname,
        os_version=os_version,
        collected_at_utc=collected_at_utc,
        language=language,
        paths_redacted=mask_paths,
        module_status=module_status,
        system_info=system_info,
        signature_check=signature_check,
        anomaly_scan=anomaly_scan,
        network_monitor=network_monitor,
        event_logs=event_logs,
        usb_devices=usb_devices,
        super_timeline=super_timeline,
        ai_report_markdown=ai_md,
        ai_report=ai_report_clean,
        posture_audit=posture_audit,
        process_tree=process_tree,
        ioc_sweep=ioc_sweep,
        rmm_remnants=rmm_remnants,
        sigma_detections=sigma_detections,
    )
    if mask_paths:
        html_str = mask_user_profile_paths(html_str)

    return {
        "collected_at_utc": collected_at_utc,
        "timestamp_slug": timestamp_slug,
        "hostname": hostname,
        "os_version": os_version,
        "language": language,
        "paths_redacted": mask_paths,
        "module_status": module_status,
        "system_info": system_info,
        "signature_check": signature_check,
        "anomaly_scan": anomaly_scan,
        "network_monitor": network_monitor,
        "event_logs": event_logs,
        "usb_devices": usb_devices,
        "super_timeline": super_timeline,
        "ai_md": ai_md,
        "posture_audit": posture_audit,
        "process_tree": process_tree,
        "ioc_sweep": ioc_sweep,
        "rmm_remnants": rmm_remnants,
        "sigma_detections": sigma_detections,
        "html_str": html_str,
    }


def build_html_report(
    payload: EvidenceExportRequest | EvidenceExportV2Request | Dict[str, Any],
) -> Tuple[bytes, str]:
    """Build standalone 100% offline DFIR_Executive_Report.html in RAM."""
    ctx = _prepare_export_context(payload)
    return ctx["html_str"].encode("utf-8"), "DFIR_Executive_Report.html"


def build_evidence_zip(
    payload: EvidenceExportRequest | EvidenceExportV2Request | Dict[str, Any],
) -> Tuple[bytes, str]:
    """Build an in-memory SHA-256 verified v2.7 forensic evidence ZIP archive."""
    ctx = _prepare_export_context(payload)
    safe_hostname = _sanitize_hostname_for_filename(ctx["hostname"])

    evidence_entries: List[Tuple[str, bytes]] = []

    if ctx["system_info"] is not None:
        evidence_entries.append(
            ("01_system_hardware_users.json", _encode_pretty_json(ctx["system_info"]))
        )
    if ctx["signature_check"] is not None:
        evidence_entries.append(
            ("02_signatures_hashes_drivers.json", _encode_pretty_json(ctx["signature_check"]))
        )
    if ctx["anomaly_scan"] is not None:
        evidence_entries.append(
            ("03_anomalies_persistence.json", _encode_pretty_json(ctx["anomaly_scan"]))
        )
    if ctx["network_monitor"] is not None:
        evidence_entries.append(
            ("04_network_monitor.json", _encode_pretty_json(ctx["network_monitor"]))
        )
    if ctx["event_logs"] is not None:
        evidence_entries.append(
            ("05_event_logs.json", _encode_pretty_json(ctx["event_logs"]))
        )
    if ctx["usb_devices"] is not None:
        evidence_entries.append(
            ("06_usb_devices.json", _encode_pretty_json(ctx["usb_devices"]))
        )
    if ctx["super_timeline"] is not None:
        evidence_entries.append(
            ("07_super_timeline.json", _encode_pretty_json(ctx["super_timeline"]))
        )
        evidence_entries.append(
            ("07_super_timeline.csv", _encode_super_timeline_csv(ctx["super_timeline"]))
        )
    if ctx["ai_md"] is not None:
        md_text = ctx["ai_md"]
        if not md_text.endswith("\n"):
            md_text += "\n"
        evidence_entries.append(("08_ai_triage_report.md", md_text.encode("utf-8")))
    if ctx.get("posture_audit") is not None:
        evidence_entries.append(
            ("09_posture_audit.json", _encode_pretty_json(ctx["posture_audit"]))
        )
    if ctx.get("process_tree") is not None:
        evidence_entries.append(
            ("10_process_tree.json", _encode_pretty_json(ctx["process_tree"]))
        )
    if ctx.get("ioc_sweep") is not None:
        evidence_entries.append(
            ("11_ioc_sweep.json", _encode_pretty_json(ctx["ioc_sweep"]))
        )
    if ctx.get("rmm_remnants") is not None:
        evidence_entries.append(
            ("12_rmm_remnants.json", _encode_pretty_json(ctx["rmm_remnants"]))
        )
    if ctx.get("sigma_detections") is not None:
        evidence_entries.append(
            ("13_sigma_detections.json", _encode_pretty_json(ctx["sigma_detections"]))
        )

    # Always include the 100% offline Executive HTML report
    evidence_entries.append(("DFIR_Executive_Report.html", ctx["html_str"].encode("utf-8")))

    # Compute SHA-256 of every exported artifact file EXCLUDING 00_manifest.json & hashes_sha256.txt
    file_hashes: Dict[str, str] = {
        name: hashlib.sha256(content).hexdigest() for name, content in evidence_entries
    }
    included_files = ["00_manifest.json"] + [name for name, _ in evidence_entries]

    chain_of_custody_note = (
        "SHA-256 digests for every exported artifact (excluding 00_manifest.json itself) are recorded "
        "in 00_manifest.json['file_hashes']. Complete package digests including 00_manifest.json are "
        "recorded in hashes_sha256.txt (verifiable via 'sha256sum -c hashes_sha256.txt' or PowerShell Get-FileHash). "
        "No ephemeral API keys or credentials are included in this archive."
    )

    manifest = {
        "collected_at_utc": ctx["collected_at_utc"],
        "hostname": ctx["hostname"],
        "os_version": ctx["os_version"],
        "tool_version": TOOL_VERSION,
        "language": ctx["language"],
        "paths_redacted": ctx["paths_redacted"],
        "module_status": ctx["module_status"],
        "included_files": included_files,
        "file_hashes": file_hashes,
        "chain_of_custody_note": chain_of_custody_note,
    }
    manifest_bytes = _encode_pretty_json(manifest)

    all_entries: List[Tuple[str, bytes]] = [("00_manifest.json", manifest_bytes)] + evidence_entries

    hash_lines: List[str] = []
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for entry_name, entry_bytes in all_entries:
            zf.writestr(entry_name, entry_bytes)
            digest = hashlib.sha256(entry_bytes).hexdigest()
            hash_lines.append(f"{digest}  {entry_name}\n")

        hashes_bytes = "".join(hash_lines).encode("utf-8")
        zf.writestr("hashes_sha256.txt", hashes_bytes)

    filename = f"dfir-evidence-{safe_hostname}-{ctx['timestamp_slug']}.zip"
    return buffer.getvalue(), filename
