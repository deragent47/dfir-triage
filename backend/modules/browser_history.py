"""Engine-Agnostic Browser History, Downloads & OS-Level DNS History Collector.

Supports:
- Chromium-based browsers (`History` SQLite DB): Chrome, Edge, Opera, Brave, Vivaldi, Helium, Arc, etc.
- Gecko-based browsers (`places.sqlite` SQLite DB): Firefox, Zen Browser, LibreWolf, Waterfox, etc.
- OS-Level Historical DNS Logs: Sysmon Event ID 22 (`Microsoft-Windows-Sysmon/Operational`) and
  DNS-Client Operational (`3006`/`3008` in `Microsoft-Windows-DNS-Client/Operational`).

Forensic safety invariants:
- Original browser SQLite databases are NEVER opened in-place or modified.
- Each discovered DB (+ optional `-wal` and `-shm` sidecar files) is copied to a temporary directory
  and opened read-only via SQLite URI `mode=ro&immutable=1`. Temp directories are cleaned up in `finally`.
- All PowerShell calls use `shell=False` with strict timeouts (`8s`).
"""

from __future__ import annotations

import datetime
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from backend.schemas import (
    BrowserHistoryEntry,
    OsDnsLogEntry,
    WebDnsHistoryResponse,
)

SQLITE_MAGIC_HEADER = b"SQLite format 3\x00"
WEBKIT_EPOCH_OFFSET_SECONDS = 11644473600  # 1601-01-01 to 1970-01-01
DEFAULT_DAYS = 7
DEFAULT_LIMIT = 10000
MAX_LIMIT = 10000
DEFAULT_MAX_DEPTH = 4

SKIP_DIR_NAMES = {
    "temp",
    "tmp",
    "cache",
    "code cache",
    "gpucache",
    "shadercache",
    "grshadercache",
    "dawncache",
    "cachestorage",
    "node_modules",
    "packages",
    "crashpad",
}

_KNOWN_BROWSER_PATTERNS: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("google", "chrome"), "Chrome"),
    (("microsoft", "edge"), "Edge"),
    (("bravesoftware", "brave-browser"), "Brave"),
    (("brave-browser",), "Brave"),
    (("opera software", "opera gx"), "Opera GX"),
    (("opera software",), "Opera"),
    (("vivaldi",), "Vivaldi"),
    (("helium",), "Helium"),
    (("arc",), "Arc"),
    (("mozilla", "firefox"), "Firefox"),
    (("zen",), "Zen Browser"),
    (("librewolf",), "LibreWolf"),
    (("waterfox",), "Waterfox"),
    (("floorp",), "Floorp"),
    (("thorium",), "Thorium"),
    (("chromium",), "Chromium"),
)


def webkit_to_iso(webkit_us: Any) -> str:
    """Convert Chromium WebKit timestamp (microseconds since 1601-01-01 UTC) to 'YYYY-MM-DD HH:MM:SS'."""
    try:
        val = int(webkit_us)
    except (TypeError, ValueError):
        return ""
    if val <= 0:
        return ""
    unix_ts = (val / 1_000_000.0) - WEBKIT_EPOCH_OFFSET_SECONDS
    if unix_ts <= 0 or unix_ts > 4102444800:  # Year 2100 sanity cap
        return ""
    try:
        dt = datetime.datetime.fromtimestamp(unix_ts, tz=datetime.timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return ""


def prtime_to_iso(prtime_us: Any) -> str:
    """Convert Gecko PRTime timestamp (microseconds since 1970-01-01 UTC) to 'YYYY-MM-DD HH:MM:SS'."""
    try:
        val = int(prtime_us)
    except (TypeError, ValueError):
        return ""
    if val <= 0:
        return ""
    unix_ts = val / 1_000_000.0
    if unix_ts <= 0 or unix_ts > 4102444800:
        return ""
    try:
        dt = datetime.datetime.fromtimestamp(unix_ts, tz=datetime.timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return ""


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(tz=datetime.timezone.utc)


def _cutoff_webkit_us(days: int) -> int:
    cutoff_dt = _utc_now() - datetime.timedelta(days=days)
    unix_ts = cutoff_dt.timestamp()
    return int((unix_ts + WEBKIT_EPOCH_OFFSET_SECONDS) * 1_000_000)


def _cutoff_prtime_us(days: int) -> int:
    cutoff_dt = _utc_now() - datetime.timedelta(days=days)
    return int(cutoff_dt.timestamp() * 1_000_000)


def _extract_domain(url: str) -> str:
    if not url:
        return ""
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower()
    except Exception:
        return ""


def is_sqlite_file(file_path: str) -> bool:
    """Verify the 16-byte SQLite 3 magic header safely without locking."""
    try:
        with open(file_path, "rb") as fh:
            header = fh.read(16)
        return header == SQLITE_MAGIC_HEADER
    except OSError:
        return False


def _infer_browser_and_profile(db_path: str, root_path: str) -> Tuple[str, str]:
    """Derive human-friendly (browser_name, profile_name) from the discovered DB path."""
    p = Path(db_path)
    profile_name = p.parent.name or "Default"

    try:
        rel_parts = p.relative_to(Path(root_path)).parts
    except ValueError:
        rel_parts = p.parts

    lower_parts = tuple(seg.lower() for seg in rel_parts[:-1])

    for tokens, label in _KNOWN_BROWSER_PATTERNS:
        if all(any(tok in seg for seg in lower_parts) for tok in tokens):
            return label, profile_name

    # Generic fallback: use folder right before 'User Data' or 'Profiles', else first folder
    dir_parts = rel_parts[:-1]
    for idx, seg in enumerate(dir_parts):
        if seg.lower() in ("user data", "profiles") and idx > 0:
            return dir_parts[idx - 1], profile_name
    if dir_parts:
        return dir_parts[0], profile_name
    return "Unknown Browser", profile_name


def get_default_appdata_roots() -> List[str]:
    """Return existing AppData\\Local and AppData\\Roaming roots for the current user."""
    roots: List[str] = []
    local_app = os.environ.get("LOCALAPPDATA") or os.path.join(
        os.path.expanduser("~"), "AppData", "Local"
    )
    roaming_app = os.environ.get("APPDATA") or os.path.join(
        os.path.expanduser("~"), "AppData", "Roaming"
    )
    for candidate in (local_app, roaming_app):
        if candidate and os.path.isdir(candidate):
            norm = os.path.normpath(candidate)
            if norm not in roots:
                roots.append(norm)
    return roots


def discover_browser_databases(
    roots: Optional[Sequence[str]] = None,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> List[Dict[str, str]]:
    """Shallow-walk AppData roots to find Chromium (`History`) and Gecko (`places.sqlite`) DBs."""
    search_roots = list(roots) if roots is not None else get_default_appdata_roots()
    discovered: List[Dict[str, str]] = []
    seen_paths = set()

    for root in search_roots:
        if not root or not os.path.isdir(root):
            continue
        root_norm = os.path.normpath(root)
        root_depth = root_norm.count(os.sep)

        for current_dir, dirnames, filenames in os.walk(root_norm, topdown=True):
            cur_norm = os.path.normpath(current_dir)
            depth = cur_norm.count(os.sep) - root_depth

            # Prune noisy/irrelevant directories in-place
            if depth >= max_depth:
                dirnames[:] = []
            else:
                dirnames[:] = [
                    d for d in dirnames if d.lower() not in SKIP_DIR_NAMES
                ]

            for fname in filenames:
                low = fname.lower()
                if low == "history":
                    engine = "chromium"
                elif low == "places.sqlite":
                    engine = "gecko"
                else:
                    continue

                full_path = os.path.join(cur_norm, fname)
                norm_key = os.path.normcase(full_path)
                if norm_key in seen_paths:
                    continue

                if not is_sqlite_file(full_path):
                    continue

                seen_paths.add(norm_key)
                browser_name, profile_name = _infer_browser_and_profile(full_path, root_norm)
                discovered.append(
                    {
                        "engine": engine,
                        "db_path": full_path,
                        "browser_name": browser_name,
                        "profile_name": profile_name,
                    }
                )

    return discovered


def _copy_db_with_sidecars(db_path: str, tmp_dir: str) -> str:
    """Copy SQLite DB and optional -wal/-shm sidecars to tmp_dir. Raises OSError on lock/permission."""
    base_name = os.path.basename(db_path)
    dst_db = os.path.join(tmp_dir, base_name)
    shutil.copy2(db_path, dst_db)

    for suffix in ("-wal", "-shm"):
        sidecar_src = db_path + suffix
        if os.path.isfile(sidecar_src):
            try:
                shutil.copy2(sidecar_src, dst_db + suffix)
            except OSError:
                pass
    return dst_db


def _open_readonly_sqlite(db_path: str) -> sqlite3.Connection:
    """Open a copied SQLite DB strictly read-only with mode=ro&immutable=1."""
    uri = f"{Path(db_path).resolve().as_uri()}?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True, timeout=3.0)


def _extract_chromium_entries(
    conn: sqlite3.Connection,
    browser_name: str,
    profile_name: str,
    days: int,
    per_profile_limit: int,
) -> List[BrowserHistoryEntry]:
    entries: List[BrowserHistoryEntry] = []
    cutoff_us = _cutoff_webkit_us(days) if days > 0 else 0
    cur = conn.cursor()

    # 1. Visits from `urls`
    try:
        if cutoff_us > 0:
            cur.execute(
                """
                SELECT url, title, visit_count, last_visit_time
                FROM urls
                WHERE last_visit_time >= ?
                ORDER BY last_visit_time DESC
                LIMIT ?
                """,
                (cutoff_us, per_profile_limit),
            )
        else:
            cur.execute(
                """
                SELECT url, title, visit_count, last_visit_time
                FROM urls
                WHERE last_visit_time > 0
                ORDER BY last_visit_time DESC
                LIMIT ?
                """,
                (per_profile_limit,),
            )
        for row in cur.fetchall():
            url = str(row[0] or "").strip()
            if not url:
                continue
            title = str(row[1] or "").strip()
            visit_count = int(row[2] or 1)
            ts = webkit_to_iso(row[3])
            if not ts:
                continue
            entries.append(
                BrowserHistoryEntry(
                    title=title,
                    url=url,
                    domain=_extract_domain(url),
                    visit_count=max(1, visit_count),
                    timestamp=ts,
                    browser_name=browser_name,
                    profile_name=profile_name,
                    entry_type="visit",
                )
            )
    except sqlite3.Error:
        pass

    # 2. Downloads from `downloads` (+ optional `downloads_url_chains`)
    try:
        cur.execute("PRAGMA table_info(downloads)")
        dl_cols = {str(r[1]).lower() for r in cur.fetchall()}
        if dl_cols and "start_time" in dl_cols:
            has_chains = False
            try:
                cur.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='downloads_url_chains'"
                )
                has_chains = cur.fetchone() is not None
            except sqlite3.Error:
                has_chains = False

            target_col = "target_path" if "target_path" in dl_cols else ("current_path" if "current_path" in dl_cols else "''")
            tab_url_col = "tab_url" if "tab_url" in dl_cols else "''"
            ref_col = "referrer" if "referrer" in dl_cols else "''"
            where_clause = "WHERE d.start_time >= ?" if cutoff_us > 0 else "WHERE d.start_time > 0"
            params: Tuple[Any, ...] = (cutoff_us, per_profile_limit) if cutoff_us > 0 else (per_profile_limit,)

            if has_chains:
                query = f"""
                    SELECT d.id, d.{target_col}, d.{tab_url_col}, d.{ref_col}, d.start_time,
                           (SELECT c.url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1)
                    FROM downloads d
                    {where_clause}
                    ORDER BY d.start_time DESC
                    LIMIT ?
                """
            else:
                query = f"""
                    SELECT d.id, d.{target_col}, d.{tab_url_col}, d.{ref_col}, d.start_time, ''
                    FROM downloads d
                    {where_clause}
                    ORDER BY d.start_time DESC
                    LIMIT ?
                """

            cur.execute(query, params)
            for row in cur.fetchall():
                target_path = str(row[1] or "").strip()
                tab_url = str(row[2] or "").strip()
                referrer = str(row[3] or "").strip()
                start_time = row[4]
                chain_url = str(row[5] or "").strip()

                dl_url = chain_url or tab_url or referrer or target_path
                if not dl_url:
                    continue
                ts = webkit_to_iso(start_time)
                if not ts:
                    continue

                filename = os.path.basename(target_path.replace("\\", "/")) if target_path else ""
                if not filename and dl_url:
                    filename = os.path.basename(urlparse(dl_url).path) or dl_url

                entries.append(
                    BrowserHistoryEntry(
                        title=filename,
                        url=dl_url,
                        domain=_extract_domain(dl_url),
                        visit_count=1,
                        timestamp=ts,
                        browser_name=browser_name,
                        profile_name=profile_name,
                        entry_type="download",
                    )
                )
    except sqlite3.Error:
        pass

    return entries


def _extract_gecko_entries(
    conn: sqlite3.Connection,
    browser_name: str,
    profile_name: str,
    days: int,
    per_profile_limit: int,
) -> List[BrowserHistoryEntry]:
    entries: List[BrowserHistoryEntry] = []
    cutoff_us = _cutoff_prtime_us(days) if days > 0 else 0
    cur = conn.cursor()

    # 1. Visits from `moz_places` + `moz_historyvisits`
    try:
        if cutoff_us > 0:
            cur.execute(
                """
                SELECT p.url, p.title, p.visit_count, MAX(v.visit_date) AS last_visit
                FROM moz_places p
                JOIN moz_historyvisits v ON v.place_id = p.id
                WHERE v.visit_date >= ?
                GROUP BY p.id
                ORDER BY last_visit DESC
                LIMIT ?
                """,
                (cutoff_us, per_profile_limit),
            )
        else:
            cur.execute(
                """
                SELECT p.url, p.title, p.visit_count, MAX(v.visit_date) AS last_visit
                FROM moz_places p
                JOIN moz_historyvisits v ON v.place_id = p.id
                WHERE v.visit_date > 0
                GROUP BY p.id
                ORDER BY last_visit DESC
                LIMIT ?
                """,
                (per_profile_limit,),
            )
        for row in cur.fetchall():
            url = str(row[0] or "").strip()
            if not url:
                continue
            title = str(row[1] or "").strip()
            visit_count = int(row[2] or 1)
            ts = prtime_to_iso(row[3])
            if not ts:
                continue
            entries.append(
                BrowserHistoryEntry(
                    title=title,
                    url=url,
                    domain=_extract_domain(url),
                    visit_count=max(1, visit_count),
                    timestamp=ts,
                    browser_name=browser_name,
                    profile_name=profile_name,
                    entry_type="visit",
                )
            )
    except sqlite3.Error:
        pass

    # 2. Optional downloads from `moz_annos` + `moz_anno_attributes`
    try:
        if cutoff_us > 0:
            cur.execute(
                """
                SELECT p.url, a.content, a.dateAdded
                FROM moz_annos a
                JOIN moz_anno_attributes attr ON a.anno_attribute_id = attr.id
                JOIN moz_places p ON a.place_id = p.id
                WHERE attr.name = 'downloads/destinationFileURI'
                  AND a.dateAdded >= ?
                ORDER BY a.dateAdded DESC
                LIMIT ?
                """,
                (cutoff_us, per_profile_limit),
            )
        else:
            cur.execute(
                """
                SELECT p.url, a.content, a.dateAdded
                FROM moz_annos a
                JOIN moz_anno_attributes attr ON a.anno_attribute_id = attr.id
                JOIN moz_places p ON a.place_id = p.id
                WHERE attr.name = 'downloads/destinationFileURI'
                  AND a.dateAdded > 0
                ORDER BY a.dateAdded DESC
                LIMIT ?
                """,
                (per_profile_limit,),
            )
        for row in cur.fetchall():
            dl_url = str(row[0] or "").strip()
            dest_uri = str(row[1] or "").strip()
            ts = prtime_to_iso(row[2])
            if not dl_url or not ts:
                continue
            filename = os.path.basename(urlparse(dest_uri).path) if dest_uri else ""
            if not filename:
                filename = os.path.basename(urlparse(dl_url).path) or dl_url
            entries.append(
                BrowserHistoryEntry(
                    title=filename,
                    url=dl_url,
                    domain=_extract_domain(dl_url),
                    visit_count=1,
                    timestamp=ts,
                    browser_name=browser_name,
                    profile_name=profile_name,
                    entry_type="download",
                )
            )
    except sqlite3.Error:
        pass

    return entries


def collect_browser_history(
    days: int = DEFAULT_DAYS,
    limit: int = DEFAULT_LIMIT,
    roots: Optional[Sequence[str]] = None,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> Dict[str, Any]:
    """Discover and extract browser visits and downloads across Chromium & Gecko profiles.

    days=7 (default): last 7 days; days=30: last 30 days; days=0: All Time (no date cutoff).
    """
    safe_days = DEFAULT_DAYS if days is None else max(0, min(3650, int(days)))
    safe_limit = DEFAULT_LIMIT if limit is None else max(1, min(MAX_LIMIT, int(limit)))

    discovered = discover_browser_databases(roots=roots, max_depth=max_depth)
    all_entries: List[BrowserHistoryEntry] = []
    detected_browsers: List[str] = []
    skipped_profiles: List[str] = []

    for db_info in discovered:
        engine = db_info["engine"]
        db_path = db_info["db_path"]
        browser_name = db_info["browser_name"]
        profile_name = db_info["profile_name"]

        if browser_name not in detected_browsers:
            detected_browsers.append(browser_name)

        tmp_dir = tempfile.mkdtemp(prefix="dfir_bh_")
        conn: Optional[sqlite3.Connection] = None
        try:
            copied_db = _copy_db_with_sidecars(db_path, tmp_dir)
            conn = _open_readonly_sqlite(copied_db)
            if engine == "chromium":
                extracted = _extract_chromium_entries(
                    conn, browser_name, profile_name, safe_days, safe_limit
                )
            else:
                extracted = _extract_gecko_entries(
                    conn, browser_name, profile_name, safe_days, safe_limit
                )
            all_entries.extend(extracted)
        except (PermissionError, OSError, sqlite3.Error) as exc:
            skipped_profiles.append(f"{browser_name} ({profile_name}): {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            shutil.rmtree(tmp_dir, ignore_errors=True)

    all_entries.sort(key=lambda e: e.timestamp, reverse=True)
    capped = all_entries[:safe_limit]
    detected_browsers.sort()

    return {
        "entries": capped,
        "detected_browsers": detected_browsers,
        "skipped_profiles": skipped_profiles,
        "days_scanned": safe_days,
    }


def collect_os_dns_logs(days: int = DEFAULT_DAYS, limit: int = 200) -> Tuple[bool, List[OsDnsLogEntry]]:
    """Query Sysmon Event ID 22 and DNS-Client Operational (3006/3008) logs via safe PowerShell."""
    safe_days = DEFAULT_DAYS if days is None else max(0, min(3650, int(days)))
    safe_limit = max(1, min(500, int(limit or 200)))

    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$days = [int]$env:DFIR_DNS_DAYS; "
        "$lim = [int]$env:DFIR_DNS_LIMIT; "
        "$enabled = $false; "
        "$items = @(); "
        "$sysmonLog = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue; "
        "if ($sysmonLog -and $sysmonLog.IsEnabled) { "
        "  $enabled = $true; "
        "  try { "
        "    $flt = @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=22}; "
        "    if ($days -gt 0) { $flt['StartTime'] = (Get-Date).AddDays(-$days) }; "
        "    $evts = Get-WinEvent -FilterHashtable $flt -MaxEvents $lim -ErrorAction SilentlyContinue; "
        "    foreach ($e in $evts) { "
        "      $x = [xml]$e.ToXml(); "
        "      $dataMap = @{}; "
        "      foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $dataMap[$d.Name] = [string]$d.'#text' } }; "
        "      $img = [string]$dataMap['Image']; "
        "      $proc = if ($img) { [System.IO.Path]::GetFileName($img) } else { '' }; "
        "      $qname = [string]$dataMap['QueryName']; "
        "      $qres = [string]$dataMap['QueryResults']; "
        "      if ($qname) { "
        "        $items += @{ timestamp=$e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'); process_name=$proc; query_name=$qname; query_results=$qres; source='Sysmon EID 22' } "
        "      } "
        "    } "
        "  } catch {} "
        "}; "
        "$dnsLog = Get-WinEvent -ListLog 'Microsoft-Windows-DNS-Client/Operational' -ErrorAction SilentlyContinue; "
        "if ($dnsLog -and $dnsLog.IsEnabled) { "
        "  $enabled = $true; "
        "  try { "
        "    $flt2 = @{LogName='Microsoft-Windows-DNS-Client/Operational'; Id=@(3006,3008)}; "
        "    if ($days -gt 0) { $flt2['StartTime'] = (Get-Date).AddDays(-$days) }; "
        "    $evts2 = Get-WinEvent -FilterHashtable $flt2 -MaxEvents $lim -ErrorAction SilentlyContinue; "
        "    foreach ($e in $evts2) { "
        "      $x = [xml]$e.ToXml(); "
        "      $dataMap = @{}; "
        "      foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $dataMap[$d.Name] = [string]$d.'#text' } }; "
        "      $qname = [string]$dataMap['QueryName']; "
        "      $qres = [string]$dataMap['QueryResults']; "
        "      $proc = if ($e.ProcessId) { 'PID ' + [string]$e.ProcessId } else { '' }; "
        "      if ($qname) { "
        "        $items += @{ timestamp=$e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'); process_name=$proc; query_name=$qname; query_results=$qres; source=('DNS-Client ' + [string]$e.Id) } "
        "      } "
        "    } "
        "  } catch {} "
        "}; "
        "@{ os_dns_logging_enabled=$enabled; dns_logs=$items } | ConvertTo-Json -Depth 4 -Compress"
    )

    env = os.environ.copy()
    env["DFIR_DNS_DAYS"] = str(safe_days)
    env["DFIR_DNS_LIMIT"] = str(safe_limit)

    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
            env=env,
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            return False, []
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return False, []

        enabled = bool(parsed.get("os_dns_logging_enabled", False))
        raw_logs = parsed.get("dns_logs")
        if isinstance(raw_logs, dict):
            raw_logs = [raw_logs]
        elif not isinstance(raw_logs, list):
            raw_logs = []

        dns_entries: List[OsDnsLogEntry] = []
        for item in raw_logs:
            if not isinstance(item, dict):
                continue
            qname = str(item.get("query_name") or "").strip()
            if not qname:
                continue
            dns_entries.append(
                OsDnsLogEntry(
                    timestamp=str(item.get("timestamp") or "").strip(),
                    process_name=str(item.get("process_name") or "").strip(),
                    query_name=qname,
                    query_results=str(item.get("query_results") or "").strip(),
                    source=str(item.get("source") or "OS DNS").strip(),
                )
            )
        dns_entries.sort(key=lambda e: e.timestamp, reverse=True)
        return enabled, dns_entries[:safe_limit]
    except (subprocess.TimeoutExpired, OSError, ValueError, json.JSONDecodeError):
        return False, []


def collect_web_dns_history(
    days: int = DEFAULT_DAYS,
    limit: int = DEFAULT_LIMIT,
    roots: Optional[Sequence[str]] = None,
) -> WebDnsHistoryResponse:
    """Unified collector returning browser history/downloads plus OS-level historical DNS logs."""
    bh_result = collect_browser_history(days=days, limit=limit, roots=roots)
    os_dns_enabled, dns_logs = collect_os_dns_logs(days=days, limit=200)

    entries: List[BrowserHistoryEntry] = bh_result["entries"]
    return WebDnsHistoryResponse(
        days_scanned=bh_result["days_scanned"],
        total_entries=len(entries),
        detected_browsers=bh_result["detected_browsers"],
        skipped_profiles=bh_result["skipped_profiles"],
        entries=entries,
        os_dns_logging_enabled=os_dns_enabled,
        dns_logs=dns_logs,
    )
