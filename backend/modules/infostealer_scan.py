"""Read-Only Infostealer & Browser Credential Theft Detection Engine (v2.2).

Strict Privacy & Zero-Decryption Invariants:
- NEVER queries password or cookie rows from Login Data, Cookies, logins.json, or key4.db.
- NEVER calls CryptUnprotectData or exposes raw encryption key values from Local State.
- For Local State, checks ONLY the boolean presence of "app_bound_encrypted_key" inside "os_crypt".
- All process and filesystem checks are strictly read-only, shallow-bounded, and exception-safe.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

import psutil

from backend.schemas import AnomalyFinding

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TARGET_BROWSER_EXECUTABLES: Set[str] = {
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "helium.exe",
    "firefox.exe",
    "zen.exe",
}

ALLOWED_CRED_STORE_PROCESSES: Set[str] = {
    # Legitimate browsers
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "helium.exe",
    "firefox.exe",
    "zen.exe",
    "waterfox.exe",
    "librewolf.exe",
    "floorp.exe",
    "chromium.exe",
    "thorium.exe",
    "arc.exe",
    "comet.exe",
    "browser.exe",
    # Browser crashpad / updaters / elevation services
    "chrome_crashpad_handler.exe",
    "crashpad_handler.exe",
    "elevation_service.exe",
    "googleupdate.exe",
    "microsoftedgeupdate.exe",
    "braveupdate.exe",
    "opera_crashreporter.exe",
    "updater.exe",
    "maintenanceservice.exe",
    "default-browser-agent.exe",
    # Windows OS / AV / EDR
    "system",
    "system idle process",
    "memory compression",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "sihost.exe",
    "ctfmon.exe",
    "taskhostw.exe",
    "conhost.exe",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "csfalconservice.exe",
    "csfalconcontainer.exe",
    "sentinelagent.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "tiworker.exe",
}

_HIGH_PRIORITY_HANDLE_PROCS: Set[str] = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "python.exe",
    "pythonw.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "curl.exe",
    "certutil.exe",
}

_REMOTE_DEBUG_RE = re.compile(r"(?i)--remote-debugging-port(?:=|\s+\d+)?\b")
_HEADLESS_RE = re.compile(r"(?i)(?:^|\s)--headless(?:=[^\s]+)?(?:\s|$)")
_USER_DATA_DIR_RE = re.compile(r"(?i)(?:^|\s)--user-data-dir(?:=|\s+)")
_LOAD_EXTENSION_RE = re.compile(
    r'(?i)--load-extension(?:=|\s+)"?([^"\r\n]+?)(?:"|\s--|$)'
)
_SUSPICIOUS_EXT_PATH_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "/temp/",
    "\\appdata\\local\\temp",
    "/appdata/local/temp",
    "\\programdata\\",
    "/programdata/",
)

_CRED_STORE_SUFFIXES: Tuple[str, ...] = (
    "\\login data",
    "\\local state",
    "\\network\\cookies",
    "\\logins.json",
    "\\key4.db",
)

ELECTRON_APP_PROFILE_STEMS: Dict[str, Tuple[str, ...]] = {
    "antigravity.exe": ("antigravity",),
    "code.exe": ("code",),
    "discord.exe": ("discord",),
    "slack.exe": ("slack",),
    "teams.exe": ("teams", "microsoft\\teams"),
    "ollama app.exe": ("ollama", "ollama app"),
    "notion.exe": ("notion",),
    "postman.exe": ("postman",),
}

_BROWSER_PROFILE_MARKERS: Tuple[str, ...] = (
    "\\google\\chrome\\",
    "\\microsoft\\edge\\",
    "\\bravesoftware\\brave-browser\\",
    "\\opera software\\",
    "\\vivaldi\\",
    "\\mozilla\\firefox\\",
    "\\zen\\",
    "\\helium\\",
)

_HIGH_STAGING_FILENAMES: Set[str] = {
    "passwords.txt",
    "all passwords.txt",
    "cookies.txt",
}

_MEDIUM_STAGING_FILENAMES: Set[str] = {
    "autofills.txt",
    "userinformation.txt",
    "installedbrowsers.txt",
}

_STAGING_ARCHIVE_RE = re.compile(
    r"(?i)(?:stealer|passwords|cookies_log|grabber).*\.(?:zip|rar|7z)$"
)

_SKIP_POSTURE_DIRS: Set[str] = {
    "cache",
    "code cache",
    "gpucache",
    "temp",
    "node_modules",
    "packages",
    "crashpad",
    "extensions",
    "indexeddb",
    "service worker",
    "shadercache",
    "grshadercache",
    "blob_storage",
    "session storage",
    "local storage",
    "windows",
    "nuget",
    "npm-cache",
    "pip",
    "squirreltemp",
    "elevateddiagnostics",
    "d3dscache",
    "fontcache",
    "connecteddevicesplatform",
    "comms",
    "diagnostics",
    "publishers",
    "speech",
    "jetbrains",
    "programs",
    "python",
    "virtualenv",
    ".git",
    "__pycache__",
}

_STEALER_PS_KEYWORDS: Tuple[str, ...] = (
    "Login Data",
    "Local State",
    "CryptUnprotectData",
    "key4.db",
    "api.telegram.org/bot",
    "discord.com/api/webhooks",
)

_STEALER_4663_KEYWORDS: Tuple[str, ...] = (
    "Login Data",
    "Local State",
    "key4.db",
)

MAX_STAGING_FINDINGS = 40
MAX_EVENT_LOG_HITS = 15


# ---------------------------------------------------------------------------
# 1. Browser Debug / Headless / Extension Abuse Detection (ABE Bypass)
# ---------------------------------------------------------------------------


def _normalize_process_records(
    processes: Optional[Union[Dict[int, Dict[str, Any]], List[Dict[str, Any]]]] = None,
) -> List[Dict[str, Any]]:
    """Normalize process map/list or safely snapshot running processes via psutil."""
    records: List[Dict[str, Any]] = []
    if isinstance(processes, dict):
        for pid, info in processes.items():
            if isinstance(info, dict):
                rec = dict(info)
                rec.setdefault("pid", pid)
                records.append(rec)
        return records
    if isinstance(processes, list):
        for item in processes:
            if isinstance(item, dict):
                records.append(item)
        return records

    for proc in psutil.process_iter():
        try:
            pid = proc.pid
            name = proc.name() or ""
            raw_cmd = proc.cmdline()
            cmdline = " ".join(str(p) for p in raw_cmd if p).strip() if isinstance(raw_cmd, list) else ""
            records.append({"pid": pid, "name": name, "cmdline": cmdline})
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue
    return records


def detect_browser_debug_abuse(
    processes: Optional[Union[Dict[int, Dict[str, Any]], List[Dict[str, Any]]]] = None,
) -> List[AnomalyFinding]:
    """Detect browser binaries launched with remote debugging, headless profile theft, or temp extension flags."""
    findings: List[AnomalyFinding] = []
    records = _normalize_process_records(processes)

    for info in records:
        name = str(info.get("name") or "").strip()
        name_lower = name.lower()
        if name_lower not in TARGET_BROWSER_EXECUTABLES:
            continue

        cmdline = str(info.get("cmdline") or "").strip()
        if not cmdline:
            continue

        pid_val = info.get("pid")
        pid = int(pid_val) if isinstance(pid_val, int) else None

        reasons: List[str] = []

        if _REMOTE_DEBUG_RE.search(cmdline):
            reasons.append("--remote-debugging-port (App-Bound Encryption / DevTools session hijack indicator)")

        if _HEADLESS_RE.search(cmdline) and _USER_DATA_DIR_RE.search(cmdline):
            reasons.append("--headless combined with --user-data-dir (covert browser profile credential extraction)")

        for ext_match in _LOAD_EXTENSION_RE.finditer(cmdline):
            ext_path = (ext_match.group(1) or "").strip().lower()
            if any(marker in ext_path for marker in _SUSPICIOUS_EXT_PATH_MARKERS):
                reasons.append("--load-extension from Temp/ProgramData staging directory")
                break

        if reasons:
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Credential Theft",
                    process_name=name,
                    pid=pid,
                    reason=(
                        f"Suspicious browser credential-theft launch flags detected on '{name}': "
                        f"{'; '.join(reasons)}."
                    ),
                    evidence=cmdline,
                    mitre_techniques=["T1555.003", "T1539"],
                )
            )

    return findings


# ---------------------------------------------------------------------------
# 2. Unauthorized Live File Handle Access to Browser Credential Stores
# ---------------------------------------------------------------------------


def _is_browser_credential_store_path(path: str) -> bool:
    """Return True if path points to a sensitive Chromium/Gecko credential store file."""
    if not path:
        return False
    norm = path.replace("/", "\\").strip().lower()
    return any(norm.endswith(suffix) for suffix in _CRED_STORE_SUFFIXES)


def _is_electron_self_profile_access(process_name: str, file_path: str) -> bool:
    """Return True if a known Electron/Chromium app is accessing its own AppData profile store."""
    proc_low = (process_name or "").strip().lower()
    stems = ELECTRON_APP_PROFILE_STEMS.get(proc_low)
    if not stems or not file_path:
        return False
    norm = file_path.replace("/", "\\").strip().lower()
    if any(marker in norm for marker in _BROWSER_PROFILE_MARKERS):
        return False
    return any(
        f"\\appdata\\roaming\\{stem}\\" in norm or f"\\appdata\\local\\{stem}\\" in norm
        for stem in stems
    )


def detect_unauthorized_cred_store_handles(
    processes: Optional[Iterable[Any]] = None,
    time_budget_seconds: float = 0.8,
) -> List[AnomalyFinding]:
    """Flag non-browser processes holding open file handles to browser credential stores."""
    findings: List[AnomalyFinding] = []
    seen: Set[Tuple[Optional[int], str]] = set()

    is_live_scan = processes is None
    if is_live_scan:
        # Prioritize scripting engines and user-profile/Temp/ProgramData executables first
        # so infostealers are always inspected within the tight latency budget.
        high_prio: List[Tuple[int, str, Any]] = []
        normal_prio: List[Tuple[int, str, Any]] = []
        for proc in psutil.process_iter():
            try:
                pid = proc.pid
                name = (proc.name() or "").strip()
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                continue
            if not name or name.lower() in ALLOWED_CRED_STORE_PROCESSES:
                continue
            name_low = name.lower()
            exe_low = ""
            try:
                exe_low = (proc.exe() or "").lower()
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                pass
            if (
                name_low in _HIGH_PRIORITY_HANDLE_PROCS
                or "\\temp\\" in exe_low
                or "\\appdata\\" in exe_low
                or "\\programdata\\" in exe_low
                or "\\users\\public\\" in exe_low
            ):
                high_prio.append((pid, name, proc))
            else:
                normal_prio.append((pid, name, proc))
        candidates = high_prio + normal_prio
    else:
        candidates = []
        for proc in processes:
            try:
                pid = proc.pid
                name = (proc.name() or "").strip()
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                continue
            if not name or name.lower() in ALLOWED_CRED_STORE_PROCESSES:
                continue
            candidates.append((pid, name, proc))

    deadline = time.perf_counter() + time_budget_seconds if is_live_scan else None

    for pid, name, proc in candidates:
        if deadline is not None and time.perf_counter() > deadline:
            break

        try:
            open_files = proc.open_files() or []
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue

        for fh in open_files:
            file_path = str(getattr(fh, "path", "") or "").strip()
            if not _is_browser_credential_store_path(file_path):
                continue
            if _is_electron_self_profile_access(name, file_path):
                continue

            dedup_key = (pid, file_path.lower())
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Credential Theft",
                    process_name=name,
                    pid=pid,
                    reason=(
                        f"Non-browser process '{name}' holds an active file handle to browser "
                        f"credential store '{os.path.basename(file_path)}'."
                    ),
                    evidence=file_path,
                    mitre_techniques=["T1555.003"],
                )
            )

    return findings


# ---------------------------------------------------------------------------
# 3. Infostealer Staging Artifacts in Temp / ProgramData
# ---------------------------------------------------------------------------


def _get_default_staging_roots() -> List[str]:
    """Return deduplicated default staging directories (%TEMP%, %LOCALAPPDATA%\\Temp, C:\\ProgramData)."""
    candidates: List[str] = []
    env_temp = os.environ.get("TEMP") or os.environ.get("TMP")
    if env_temp:
        candidates.append(env_temp)

    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        candidates.append(os.path.join(local_appdata, "Temp"))

    candidates.append(r"C:\ProgramData")

    roots: List[str] = []
    seen: Set[str] = set()
    for path in candidates:
        if not path:
            continue
        norm = os.path.normcase(os.path.normpath(path))
        if norm not in seen and os.path.isdir(path):
            seen.add(norm)
            roots.append(path)
    return roots


def detect_infostealer_staging_artifacts(
    roots: Optional[List[str]] = None,
    max_depth: int = 2,
) -> List[AnomalyFinding]:
    """Shallow scan (max_depth=2) of Temp/ProgramData for classic infostealer staging files & archives."""
    scan_roots = roots if roots is not None else _get_default_staging_roots()
    findings: List[AnomalyFinding] = []
    seen_evidence: Set[str] = set()

    def _add_finding(severity: str, reason: str, evidence: str) -> None:
        if len(findings) >= MAX_STAGING_FINDINGS:
            return
        key = evidence.lower()
        if key in seen_evidence:
            return
        seen_evidence.add(key)
        findings.append(
            AnomalyFinding(
                severity=severity,
                category="Credential Theft",
                process_name="Filesystem Staging",
                pid=None,
                reason=reason,
                evidence=evidence,
                mitre_techniques=["T1555.003", "T1074.001"],
            )
        )

    def _walk(current_dir: str, depth: int) -> None:
        if len(findings) >= MAX_STAGING_FINDINGS or depth > max_depth:
            return
        try:
            entries = list(os.scandir(current_dir))
        except (PermissionError, FileNotFoundError, OSError):
            return

        dir_names_lower: Set[str] = set()
        file_names_lower: Set[str] = set()
        subdirs: List[str] = []

        for entry in entries:
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                continue

            name_lower = entry.name.lower()
            if is_dir:
                dir_names_lower.add(name_lower)
                if depth < max_depth:
                    subdirs.append(entry.path)
            elif is_file:
                file_names_lower.add(name_lower)
                if name_lower in _HIGH_STAGING_FILENAMES:
                    _add_finding(
                        severity="High",
                        reason=f"Classic infostealer credential staging file '{entry.name}' found in staging directory.",
                        evidence=entry.path,
                    )
                elif name_lower in _MEDIUM_STAGING_FILENAMES:
                    _add_finding(
                        severity="Medium",
                        reason=f"Suspected infostealer metadata staging file '{entry.name}' found in staging directory.",
                        evidence=entry.path,
                    )
                elif _STAGING_ARCHIVE_RE.search(entry.name):
                    _add_finding(
                        severity="Medium",
                        reason=f"Suspicious infostealer staging archive '{entry.name}' detected.",
                        evidence=entry.path,
                    )

        # Co-located stealer staging folder pattern (e.g., Browsers/ alongside Passwords.txt or System.txt)
        if depth > 0 and "browsers" in dir_names_lower and (
            "passwords.txt" in file_names_lower or "system.txt" in file_names_lower
        ):
            _add_finding(
                severity="High",
                reason="Co-located infostealer staging folder structure detected ('Browsers' directory alongside credential/system dump).",
                evidence=current_dir,
            )

        for sub in subdirs:
            if len(findings) >= MAX_STAGING_FINDINGS:
                break
            _walk(sub, depth + 1)

    for root in scan_roots:
        if os.path.isdir(root):
            _walk(root, 0)

    return findings


# ---------------------------------------------------------------------------
# 4. Browser Credential Posture & App-Bound Encryption (ABE) Audit
# ---------------------------------------------------------------------------


def _infer_browser_name(profile_or_user_data_dir: str, engine: str) -> str:
    """Derive a human-readable browser label from an AppData path."""
    parts = [p for p in os.path.normpath(profile_or_user_data_dir).split(os.sep) if p]
    lower_parts = [p.lower() for p in parts]

    known = [
        ("chrome", "Google Chrome"),
        ("edge", "Microsoft Edge"),
        ("brave-browser", "Brave"),
        ("opera stable", "Opera"),
        ("opera gx stable", "Opera GX"),
        ("vivaldi", "Vivaldi"),
        ("helium", "Helium"),
        ("firefox", "Mozilla Firefox"),
        ("zen", "Zen Browser"),
        ("waterfox", "Waterfox"),
        ("librewolf", "LibreWolf"),
        ("floorp", "Floorp"),
        ("chromium", "Chromium"),
    ]
    for token, label in known:
        if any(token in p for p in lower_parts):
            return label

    # Fallback: use parent folder name before User Data / Profiles
    for idx, p in enumerate(lower_parts):
        if p in ("user data", "profiles") and idx > 0:
            return parts[idx - 1]
    return parts[-1] if parts else f"{engine} Browser"


def _check_local_state_abe(local_state_path: str) -> Optional[bool]:
    """Strictly check boolean presence of os_crypt.app_bound_encrypted_key without reading/exposing key values."""
    try:
        with open(local_state_path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            return None
        os_crypt = data.get("os_crypt", {})
        if not isinstance(os_crypt, dict):
            return False
        return "app_bound_encrypted_key" in os_crypt
    except Exception:
        return None


def inspect_browser_credential_posture(
    local_appdata: Optional[str] = None,
    roaming_appdata: Optional[str] = None,
    max_depth: int = 4,
) -> List[Dict[str, Any]]:
    """Shallow read-only discovery of Chromium/Gecko credential stores and App-Bound Encryption status."""
    local_root = local_appdata if local_appdata is not None else (
        os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
    )
    roaming_root = roaming_appdata if roaming_appdata is not None else (
        os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Roaming")
    )

    posture: List[Dict[str, Any]] = []
    seen_dirs: Set[str] = set()

    def _scan_chromium(root_dir: str) -> None:
        if not root_dir or not os.path.isdir(root_dir):
            return

        def _walk(current: str, depth: int) -> None:
            if depth > max_depth:
                return
            try:
                entries = list(os.scandir(current))
            except (PermissionError, FileNotFoundError, OSError):
                return

            has_local_state = False
            local_state_path = ""
            direct_login_data = ""
            child_dirs: List[os.DirEntry[str]] = []

            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=False):
                        low = entry.name.lower()
                        if low == "local state":
                            has_local_state = True
                            local_state_path = entry.path
                        elif low == "login data":
                            direct_login_data = entry.path
                    elif entry.is_dir(follow_symlinks=False):
                        if entry.name.lower() not in _SKIP_POSTURE_DIRS:
                            child_dirs.append(entry)
                except OSError:
                    continue

            if has_local_state:
                norm_key = os.path.normcase(os.path.normpath(current))
                if norm_key not in seen_dirs:
                    seen_dirs.add(norm_key)
                    abe_status = _check_local_state_abe(local_state_path)
                    login_store_path = direct_login_data

                    # Check immediate profile subdirs (Default, Profile 1, etc.) for Login Data
                    if not login_store_path:
                        for sub in child_dirs:
                            candidate = os.path.join(sub.path, "Login Data")
                            if os.path.isfile(candidate):
                                login_store_path = candidate
                                break

                    size_kb = 0.0
                    has_login_store = False
                    if login_store_path and os.path.isfile(login_store_path):
                        has_login_store = True
                        try:
                            size_kb = round(os.path.getsize(login_store_path) / 1024.0, 2)
                        except OSError:
                            size_kb = 0.0

                    posture.append(
                        {
                            "browser_name": _infer_browser_name(current, "Chromium"),
                            "engine": "Chromium",
                            "profile_path": current,
                            "has_login_store": has_login_store,
                            "login_store_size_kb": size_kb,
                            "app_bound_encryption": abe_status,
                        }
                    )
                return  # Do not recurse deeper inside a User Data root

            if depth < max_depth:
                for sub in child_dirs:
                    _walk(sub.path, depth + 1)

        _walk(root_dir, 0)

    def _scan_gecko(root_dir: str) -> None:
        if not root_dir or not os.path.isdir(root_dir):
            return

        def _walk(current: str, depth: int) -> None:
            if depth > max_depth:
                return
            try:
                entries = list(os.scandir(current))
            except (PermissionError, FileNotFoundError, OSError):
                return

            logins_path = ""
            key4_path = ""
            child_dirs: List[os.DirEntry[str]] = []

            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=False):
                        low = entry.name.lower()
                        if low == "logins.json":
                            logins_path = entry.path
                        elif low == "key4.db":
                            key4_path = entry.path
                    elif entry.is_dir(follow_symlinks=False):
                        if entry.name.lower() not in _SKIP_POSTURE_DIRS:
                            child_dirs.append(entry)
                except OSError:
                    continue

            if logins_path or key4_path:
                norm_key = os.path.normcase(os.path.normpath(current))
                if norm_key not in seen_dirs:
                    seen_dirs.add(norm_key)
                    total_bytes = 0
                    for p in (logins_path, key4_path):
                        if p:
                            try:
                                total_bytes += os.path.getsize(p)
                            except OSError:
                                pass
                    posture.append(
                        {
                            "browser_name": _infer_browser_name(current, "Gecko"),
                            "engine": "Gecko",
                            "profile_path": current,
                            "has_login_store": bool(logins_path or key4_path),
                            "login_store_size_kb": round(total_bytes / 1024.0, 2),
                            "app_bound_encryption": None,
                        }
                    )
                return

            if depth < max_depth:
                for sub in child_dirs:
                    _walk(sub.path, depth + 1)

        _walk(root_dir, 0)

    _scan_chromium(local_root)
    # Opera / Opera GX store Local State under AppData\Roaming
    _scan_chromium(roaming_root)
    _scan_gecko(roaming_root)

    return posture


# ---------------------------------------------------------------------------
# 5. Read-Only Event Log Check (PowerShell 4104 & Security 4663)
# ---------------------------------------------------------------------------


def check_credential_theft_event_logs(hours: int = 24) -> List[Dict[str, Any]]:
    """Quick read-only PowerShell 4104 & Security 4663 check for browser credential theft indicators."""
    try:
        safe_hours = max(1, min(168, int(hours)))
    except (TypeError, ValueError):
        safe_hours = 24

    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$hrs = [int]$env:DFIR_HOURS; "
        "$start = (Get-Date).AddHours(-$hrs); "
        "$psKws = @('Login Data','Local State','CryptUnprotectData','key4.db','api.telegram.org/bot','discord.com/api/webhooks'); "
        "$secKws = @('Login Data','Local State','key4.db'); "
        "$hits = @(); "
        "try { "
        "  $evts = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=$start} -MaxEvents 40 -ErrorAction Stop; "
        "  foreach ($e in $evts) { "
        "    $msg = [string]$e.Message; "
        "    foreach ($kw in $psKws) { "
        "      if ($msg.IndexOf($kw, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { "
        "        $snip = if ($msg.Length -gt 300) { $msg.Substring(0, 300) + '...' } else { $msg }; "
        "        $hits += @{ timestamp=$e.TimeCreated.ToString('o'); event_id=4104; log_name='PowerShell/Operational'; matched_keyword=$kw; snippet=$snip }; "
        "        break "
        "      } "
        "    } "
        "    if ($hits.Count -ge 15) { break } "
        "  } "
        "} catch {}; "
        "if ($hits.Count -lt 15) { "
        "  try { "
        "    $secEvts = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663; StartTime=$start} -MaxEvents 40 -ErrorAction Stop; "
        "    foreach ($e in $secEvts) { "
        "      $msg = [string]$e.Message; "
        "      foreach ($kw in $secKws) { "
        "        if ($msg.IndexOf($kw, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { "
        "          $snip = if ($msg.Length -gt 300) { $msg.Substring(0, 300) + '...' } else { $msg }; "
        "          $hits += @{ timestamp=$e.TimeCreated.ToString('o'); event_id=4663; log_name='Security'; matched_keyword=$kw; snippet=$snip }; "
        "          break "
        "        } "
        "      } "
        "      if ($hits.Count -ge 15) { break } "
        "    } "
        "  } catch {} "
        "}; "
        "$hits | ConvertTo-Json -Depth 3 -Compress"
    )

    env = os.environ.copy()
    env["DFIR_HOURS"] = str(safe_hours)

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
        if not raw or raw.lower() == "null":
            return []
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return [parsed][:MAX_EVENT_LOG_HITS]
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)][:MAX_EVENT_LOG_HITS]
    except (subprocess.TimeoutExpired, Exception):
        return []

    return []


# ---------------------------------------------------------------------------
# Integration Entry Points
# ---------------------------------------------------------------------------


def run_infostealer_anomaly_checks(
    proc_map: Optional[Dict[int, Dict[str, Any]]] = None,
) -> List[AnomalyFinding]:
    """Fast live & staging infostealer checks fed directly into Module 3 Anomalies & Hosts."""
    findings: List[AnomalyFinding] = []

    try:
        findings.extend(detect_browser_debug_abuse(proc_map))
    except Exception:
        pass

    try:
        findings.extend(detect_unauthorized_cred_store_handles())
    except Exception:
        pass

    try:
        findings.extend(detect_infostealer_staging_artifacts())
    except Exception:
        pass

    try:
        posture = inspect_browser_credential_posture()
        for entry in posture:
            if (
                entry.get("engine") == "Chromium"
                and entry.get("has_login_store") is True
                and entry.get("app_bound_encryption") is False
            ):
                bname = str(entry.get("browser_name") or "Chromium Browser")
                findings.append(
                    AnomalyFinding(
                        severity="Low",
                        category="Credential Theft",
                        process_name=bname,
                        pid=None,
                        reason=(
                            f"Chromium browser '{bname}' has a Login Data store without "
                            "App-Bound Encryption (ABE) enabled in Local State."
                        ),
                        evidence=str(entry.get("profile_path") or bname),
                        mitre_techniques=["T1555.003"],
                    )
                )
    except Exception:
        pass

    return findings


def run_infostealer_full_inspection(hours: int = 24) -> Dict[str, Any]:
    """Comprehensive read-only infostealer audit for Autonomous Agent Tool #11."""
    try:
        posture = inspect_browser_credential_posture()
    except Exception:
        posture = []

    try:
        debug_abuse = [f.model_dump() for f in detect_browser_debug_abuse()]
    except Exception:
        debug_abuse = []

    try:
        unauthorized_handles = [f.model_dump() for f in detect_unauthorized_cred_store_handles()]
    except Exception:
        unauthorized_handles = []

    try:
        staging_artifacts = [f.model_dump() for f in detect_infostealer_staging_artifacts()]
    except Exception:
        staging_artifacts = []

    try:
        event_log_hits = check_credential_theft_event_logs(hours=hours)
    except Exception:
        event_log_hits = []

    return {
        "browser_credential_posture": posture,
        "debug_abuse_processes": debug_abuse,
        "unauthorized_handle_access": unauthorized_handles,
        "staging_artifacts": staging_artifacts,
        "event_log_hits": event_log_hits,
    }
