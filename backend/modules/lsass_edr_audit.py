"""LSASS & EDR Integrity Audit (v2.4).

Closes credential-theft and EDR-evasion blind spots WITHOUT ever calling
`OpenProcess` on `lsass.exe` or EDR processes.

All 4 detectors are strictly read-only:
1. `check_lsa_ssp_persistence()` — HKLM LSA Security/Authentication/Notification Packages (`T1547.005`, `T1003.001`).
2. `detect_mdmp_dump_remnants()` — Shallow 4-byte `MDMP` magic header scan of temp/public dirs (`T1003.001`).
3. `detect_byovd_vulnerable_drivers()` — Loaded kernel driver audit against LOLDrivers/BYOVD blocklist (`T1562.001`, `T1068`).
4. `query_lsass_and_edr_event_logs()` — Read-only `wevtutil` queries for Sysmon 10, CodeIntegrity 3033, and System 7036/7040.
"""

from __future__ import annotations

import csv
import ctypes
from ctypes import wintypes
import io
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from backend.schemas import AnomalyFinding

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Constants & Allowlists / Blocklists
# ---------------------------------------------------------------------------

_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]Users[\\/])(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))([^\\/\r\n\"'<>|]+)"
)

LSA_REGISTRY_TARGETS: Tuple[Tuple[str, str], ...] = (
    (r"SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages"),
    (r"SYSTEM\CurrentControlSet\Control\Lsa", "Authentication Packages"),
    (r"SYSTEM\CurrentControlSet\Control\Lsa", "Notification Packages"),
    (r"SYSTEM\CurrentControlSet\Control\Lsa\OSConfig", "Security Packages"),
)

# Explicit allowlist of standard Windows built-in LSA packages (lowercase, without .dll)
LSA_BUILTIN_ALLOWLIST: Set[str] = {
    "",
    '""',
    "kerberos",
    "msv1_0",
    "schannel",
    "wdigest",
    "tspkg",
    "pku2u",
    "cloudap",
    "negoexts",
    "livessp",
    "rassfm",
    "scecli",
    "sfapm",
}

MDMP_MAGIC = b"MDMP"
MDMP_SIZE_THRESHOLD_BYTES = 1 * 1024 * 1024  # 1 MB
MDMP_SUSPICIOUS_EXTENSIONS: Set[str] = {".dmp", ".bin", ".tmp", ".txt"}
MDMP_SUSPICIOUS_NAME_TOKENS: Tuple[str, ...] = ("lsass", "dump", "proc", "minidump")
MDMP_MAX_DEPTH = 2
MDMP_MAX_FILES_INSPECTED = 1500

BYOVD_VULNERABLE_DRIVERS: Dict[str, str] = {
    "rtcore64.sys": "MSI Afterburner RTCore64 (Arbitrary kernel R/W, EDR killer)",
    "rtcore32.sys": "MSI Afterburner RTCore32 (Arbitrary kernel R/W)",
    "dbutil_2_3.sys": "Dell BIOS Utility (CVE-2021-21551 arbitrary kernel R/W)",
    "dbutildrv2.sys": "Dell BIOS Utility v2 (Kernel privilege escalation)",
    "truesight.sys": "RogueKiller TrueSight (Abused by Terminator/EDR killers)",
    "procexp152.sys": "Sysinternals Process Explorer v152 (Abused by Backstab/EDR killers)",
    "gdrv.sys": "GIGABYTE Driver (CVE-2018-19320 arbitrary kernel R/W)",
    "iqvw64e.sys": "Intel Network Adapter Diagnostic (Arbitrary kernel R/W)",
    "zam64.sys": "Zemana AntiMalware (Abused by Terminator/EDR killers)",
    "zamguard64.sys": "Zemana AntiMalware Guard (Abused by EDR killers)",
    "viragt64.sys": "Vir.IT eXplorer (Kernel process termination abuse)",
    "aswarpot.sys": "Avast Anti-Rootkit (Abused by EDR killers)",
    "mhyprot2.sys": "miHoYo Anti-Cheat (Kernel process termination & R/W abuse)",
    "ksapi64.sys": "K7 Computing Driver (Kernel process termination abuse)",
    "ene.sys": "ENE Technology IoDriver (Arbitrary physical memory R/W)",
    "wnbios64.sys": "WinRing0 / WNBios (Arbitrary physical memory R/W)",
    "kprocesshacker.sys": "Process Hacker Kernel Driver (Kernel process termination)",
    "processhacker.sys": "Process Hacker Driver (Kernel process termination)",
    "echo_driver.sys": "Echo Anti-Cheat Driver (Arbitrary handle/process termination)",
    "throttlestop.sys": "ThrottleStop Driver (Arbitrary physical memory R/W)",
}

SYSMON_SUSPICIOUS_LSASS_ACCESS_MASKS: Set[str] = {
    "0x1010",
    "0x1410",
    "0x1438",
    "0x143a",
    "0x1fffff",
    "0x1f0fff",
}

SYSMON_EXCLUDED_CALLERS: Set[str] = {
    "csfalconservice.exe",
    "msmpeng.exe",
    "svchost.exe",
    "wininit.exe",
    "csrss.exe",
}

EDR_SECURITY_SERVICES: Set[str] = {
    "csfalconservice",
    "windefend",
    "wdnissvc",
    "sense",
    "sentinelagent",
    "cbdefense",
    "sysmon",
    "sysmon64",
    "eventlog",
}

# Display-name fragments mapped to canonical service names for System Event 7036/7040
EDR_SERVICE_DISPLAY_TOKENS: Dict[str, str] = {
    "crowdstrike falcon": "CSFalconService",
    "windows defender antivirus": "WinDefend",
    "microsoft defender antivirus": "WinDefend",
    "windows defender network inspection": "WdNisSvc",
    "microsoft defender antivirus network inspection": "WdNisSvc",
    "windows defender advanced threat protection": "Sense",
    "sentinel agent": "SentinelAgent",
    "sentinelone": "SentinelAgent",
    "carbon black": "CbDefense",
    "sysmon64": "Sysmon64",
    "sysmon": "Sysmon",
    "windows event log": "EventLog",
}

DRIVERQUERY_TIMEOUT_SECONDS = 6
EVENTLOG_QUERY_TIMEOUT_SECONDS = 8


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def mask_windows_usernames(value: Any) -> Any:
    """Recursively mask Windows usernames (C:\\Users\\<user>\\ -> C:\\Users\\<REDACTED>\\)."""
    if isinstance(value, str):
        return _WINDOWS_USER_PATH_RE.sub(r"\1<REDACTED>", value)
    if isinstance(value, list):
        return [mask_windows_usernames(item) for item in value]
    if isinstance(value, dict):
        return {k: mask_windows_usernames(v) for k, v in value.items()}
    return value


def _normalize_lsa_package_name(raw_pkg: str) -> str:
    """Normalize an LSA package entry for allowlist matching."""
    cleaned = (raw_pkg or "").strip().strip('"').strip("'").strip().lower()
    if cleaned.endswith(".dll"):
        cleaned = cleaned[:-4]
    return cleaned


def _parse_lsa_value_entries(raw_val: Any) -> List[str]:
    """Normalize REG_MULTI_SZ (list) or REG_SZ (str) registry values into individual package names."""
    if raw_val is None:
        return []
    if isinstance(raw_val, (list, tuple)):
        entries: List[str] = []
        for item in raw_val:
            text = str(item or "").strip()
            if text:
                entries.append(text)
        return entries
    text = str(raw_val).strip()
    if not text:
        return []
    # Handle comma/whitespace/newline separated strings
    return [tok.strip() for tok in re.split(r"[\r\n,;]+", text) if tok.strip()]


def _read_hklm_lsa_values() -> Dict[Tuple[str, str], List[str]]:
    """Read target LSA registry values from HKLM in strict read-only mode."""
    collected: Dict[Tuple[str, str], List[str]] = {}
    if winreg is None:
        return collected

    for subkey, value_name in LSA_REGISTRY_TARGETS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
                raw_val, _ = winreg.QueryValueEx(key, value_name)
                collected[(subkey, value_name)] = _parse_lsa_value_entries(raw_val)
        except (FileNotFoundError, PermissionError, OSError):
            continue
    return collected


# ---------------------------------------------------------------------------
# 1. LSA SSP / Authentication / Notification Package Persistence (T1547.005)
# ---------------------------------------------------------------------------


def check_lsa_ssp_persistence(
    lsa_values: Optional[Dict[Tuple[str, str], Sequence[str]]] = None,
) -> List[AnomalyFinding]:
    """Detect non-standard / custom DLLs registered in HKLM LSA package values (T1547.005)."""
    values_map = lsa_values if lsa_values is not None else _read_hklm_lsa_values()
    findings: List[AnomalyFinding] = []
    seen_keys: Set[Tuple[str, str, str]] = set()

    for (subkey, value_name), raw_entries in values_map.items():
        entries = _parse_lsa_value_entries(list(raw_entries) if isinstance(raw_entries, (list, tuple)) else raw_entries)
        for entry in entries:
            norm = _normalize_lsa_package_name(entry)
            if norm in LSA_BUILTIN_ALLOWLIST:
                continue
            dedup = (subkey.lower(), value_name.lower(), norm)
            if dedup in seen_keys:
                continue
            seen_keys.add(dedup)

            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="LSASS Tampering",
                    process_name=entry,
                    pid=None,
                    reason=(
                        f"Non-standard LSA package '{entry}' registered in '{value_name}' "
                        f"(potential LSASS SSP/AP credential-interception persistence)."
                    ),
                    evidence=f"HKLM\\{subkey}\\{value_name} = {entry}",
                    mitre_techniques=["T1547.005", "T1003.001"],
                )
            )

    return findings


# ---------------------------------------------------------------------------
# 2. Hidden / Renamed MiniDump (MDMP) Remnants (T1003.001)
# ---------------------------------------------------------------------------


def _get_default_mdmp_scan_dirs() -> List[str]:
    """Return deduplicated list of standard temp and public directories to shallow-scan."""
    candidates: List[str] = []
    temp_env = os.environ.get("TEMP") or ""
    if temp_env:
        candidates.append(temp_env)
    local_app = os.environ.get("LOCALAPPDATA") or ""
    if local_app:
        candidates.append(os.path.join(local_app, "Temp"))
    candidates.append(r"C:\Windows\Temp")
    candidates.append(r"C:\Users\Public")

    deduped: List[str] = []
    seen: Set[str] = set()
    for folder in candidates:
        if not folder:
            continue
        norm = os.path.normcase(os.path.abspath(folder))
        if norm not in seen and os.path.isdir(folder):
            seen.add(norm)
            deduped.append(folder)
    return deduped


def _get_own_dumps_dir() -> str:
    """Return normalized path to this tool's own dumps\\ directory so it is always skipped."""
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    return os.path.normcase(os.path.join(repo_root, "dumps"))


def _should_inspect_for_mdmp(filename: str, size_bytes: int) -> bool:
    """Decide whether a file warrants a 4-byte MDMP magic header check."""
    if size_bytes < len(MDMP_MAGIC):
        return False
    if size_bytes > MDMP_SIZE_THRESHOLD_BYTES:
        return True
    low = filename.lower()
    _, ext = os.path.splitext(low)
    if ext in MDMP_SUSPICIOUS_EXTENSIONS:
        return True
    if any(tok in low for tok in MDMP_SUSPICIOUS_NAME_TOKENS):
        return True
    return False


def detect_mdmp_dump_remnants(
    scan_dirs: Optional[Sequence[str]] = None,
    skip_dirs: Optional[Sequence[str]] = None,
    max_depth: int = MDMP_MAX_DEPTH,
) -> List[AnomalyFinding]:
    """Shallow-scan temp/public folders for files starting with the 4-byte `MDMP` MiniDump header."""
    targets = list(scan_dirs) if scan_dirs is not None else _get_default_mdmp_scan_dirs()
    skip_norm: Set[str] = {_get_own_dumps_dir()}
    if skip_dirs:
        for sd in skip_dirs:
            if sd:
                skip_norm.add(os.path.normcase(os.path.abspath(sd)))

    findings: List[AnomalyFinding] = []
    seen_files: Set[str] = set()
    inspected_count = 0

    for root_dir in targets:
        if not root_dir or not os.path.isdir(root_dir):
            continue
        root_abs = os.path.abspath(root_dir)
        root_depth = root_abs.rstrip("\\/").count(os.sep)

        for current_dir, dirnames, filenames in os.walk(root_abs):
            cur_norm = os.path.normcase(os.path.abspath(current_dir))
            if cur_norm in skip_norm:
                dirnames[:] = []
                continue

            cur_depth = current_dir.rstrip("\\/").count(os.sep) - root_depth
            if cur_depth >= max_depth:
                dirnames[:] = []
            else:
                # Prune skipped subdirectories (including our own dumps\ folder)
                dirnames[:] = [
                    d
                    for d in dirnames
                    if os.path.normcase(os.path.join(current_dir, d)) not in skip_norm
                ]

            for fname in filenames:
                if inspected_count >= MDMP_MAX_FILES_INSPECTED:
                    return findings

                full_path = os.path.join(current_dir, fname)
                norm_path = os.path.normcase(full_path)
                if norm_path in seen_files:
                    continue

                try:
                    size_bytes = os.path.getsize(full_path)
                except OSError:
                    continue

                if not _should_inspect_for_mdmp(fname, size_bytes):
                    continue

                inspected_count += 1
                try:
                    with open(full_path, "rb") as fh:
                        magic = fh.read(4)
                except OSError:
                    continue

                if magic != MDMP_MAGIC:
                    continue

                seen_files.add(norm_path)
                low_name = fname.lower()
                _, ext = os.path.splitext(low_name)
                is_lsass_named = "lsass" in low_name
                is_disguised = ext != ".dmp"
                size_mb = round(size_bytes / (1024 * 1024), 2)

                if is_lsass_named and is_disguised:
                    detail = "LSASS-named MiniDump (MDMP) disguised with non-.dmp extension"
                elif is_lsass_named:
                    detail = "LSASS-named MiniDump (MDMP) file remnant"
                elif is_disguised:
                    detail = f"Hidden/renamed MiniDump (MDMP) disguised with '{ext or 'no'}' extension"
                else:
                    detail = "Windows MiniDump (MDMP) file remnant in user/temp directory"

                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Credential Theft",
                        process_name=fname,
                        pid=None,
                        reason=f"{detail} detected ({size_mb} MB) — potential LSASS credential dump artifact.",
                        evidence=full_path,
                        mitre_techniques=["T1003.001"],
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# 3. BYOVD / Vulnerable EDR-Killer Kernel Drivers (T1562.001, T1068)
# ---------------------------------------------------------------------------


def _enum_loaded_drivers_win32() -> List[str]:
    """Enumerate loaded kernel driver base names via Win32 psapi.dll EnumDeviceDrivers."""
    if os.name != "nt":
        return []
    try:
        psapi = ctypes.WinDLL("psapi.dll")
        psapi.EnumDeviceDrivers.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        psapi.EnumDeviceDrivers.restype = wintypes.BOOL
        psapi.GetDeviceDriverBaseNameW.argtypes = [
            ctypes.c_void_p,
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        psapi.GetDeviceDriverBaseNameW.restype = wintypes.DWORD

        needed = wintypes.DWORD(0)
        if not psapi.EnumDeviceDrivers(None, 0, ctypes.byref(needed)) or needed.value == 0:
            return []

        ptr_size = ctypes.sizeof(ctypes.c_void_p)
        count = max(1, (needed.value // ptr_size) + 64)
        arr_type = ctypes.c_void_p * count
        drivers_arr = arr_type()
        needed2 = wintypes.DWORD(0)
        if not psapi.EnumDeviceDrivers(drivers_arr, ctypes.sizeof(drivers_arr), ctypes.byref(needed2)):
            return []

        actual_count = min(count, needed2.value // ptr_size)
        buf = ctypes.create_unicode_buffer(260)
        names: List[str] = []
        for idx in range(actual_count):
            addr = drivers_arr[idx]
            if not addr:
                continue
            length = psapi.GetDeviceDriverBaseNameW(ctypes.c_void_p(addr), buf, len(buf))
            if length > 0:
                names.append(buf.value)
        return names
    except Exception:
        return []


def _enum_loaded_drivers_driverquery() -> List[str]:
    """Fallback enumeration of loaded drivers via `driverquery /fo csv /nh` (shell=False, timeout 6s)."""
    try:
        proc = subprocess.run(
            ["driverquery", "/fo", "csv", "/nh"],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=DRIVERQUERY_TIMEOUT_SECONDS,
        )
        if proc.returncode != 0 or not proc.stdout:
            return []
        names: List[str] = []
        reader = csv.reader(io.StringIO(proc.stdout))
        for row in reader:
            if not row:
                continue
            mod_name = (row[0] or "").strip()
            if mod_name:
                names.append(mod_name if mod_name.lower().endswith(".sys") else f"{mod_name}.sys")
        return names
    except (subprocess.TimeoutExpired, OSError, Exception):
        return []


def enumerate_loaded_kernel_drivers() -> List[str]:
    """Return list of currently loaded kernel driver filenames (Win32 psapi with driverquery fallback)."""
    drivers = _enum_loaded_drivers_win32()
    if drivers:
        return drivers
    return _enum_loaded_drivers_driverquery()


def detect_byovd_vulnerable_drivers(
    loaded_drivers: Optional[Sequence[str]] = None,
) -> List[AnomalyFinding]:
    """Detect known vulnerable BYOVD / EDR-killer drivers currently loaded in kernel memory."""
    drivers = list(loaded_drivers) if loaded_drivers is not None else enumerate_loaded_kernel_drivers()
    findings: List[AnomalyFinding] = []
    seen: Set[str] = set()

    for raw_drv in drivers:
        base = os.path.basename(str(raw_drv or "").strip())
        if not base:
            continue
        low = base.lower()
        lookup_key = low if low.endswith(".sys") else f"{low}.sys"
        if lookup_key in BYOVD_VULNERABLE_DRIVERS and lookup_key not in seen:
            seen.add(lookup_key)
            desc = BYOVD_VULNERABLE_DRIVERS[lookup_key]
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="EDR Evasion / BYOVD",
                    process_name=base,
                    pid=None,
                    reason=(
                        f"Known vulnerable BYOVD / EDR-killer kernel driver '{base}' is currently loaded: {desc}."
                    ),
                    evidence=f"Loaded kernel driver: {raw_drv}",
                    mitre_techniques=["T1562.001", "T1068"],
                )
            )

    return findings


# ---------------------------------------------------------------------------
# 4. Read-Only Event Log Telemetry (Sysmon 10, CodeIntegrity 3033, System 7036/7040)
# ---------------------------------------------------------------------------


def _run_wevtutil_xml(
    log_name: str,
    xpath_query: str,
    max_events: int = 40,
    timeout: int = EVENTLOG_QUERY_TIMEOUT_SECONDS,
) -> Tuple[bool, str, str]:
    """Run read-only `wevtutil qe` returning `(available, stdout_xml, error_msg)`."""
    try:
        proc = subprocess.run(
            [
                "wevtutil",
                "qe",
                log_name,
                f"/q:{xpath_query}",
                f"/c:{max(1, min(200, int(max_events)))}",
                "/rd:true",
                "/f:xml",
            ],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            return False, "", err
        return True, (proc.stdout or "").strip(), ""
    except subprocess.TimeoutExpired:
        return False, "", f"wevtutil query timed out for {log_name}"
    except OSError as exc:
        return False, "", str(exc)


def _iter_xml_events(raw_xml: str) -> List[ET.Element]:
    """Parse concatenated `<Event>...</Event>` XML blocks returned by `wevtutil`."""
    text = (raw_xml or "").strip()
    if not text:
        return []
    # Strip XML declaration if present
    text = re.sub(r"<\?xml[^>]*\?>", "", text).strip()
    wrapped = f"<Events>{text}</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError:
        return []
    return list(root)


def _extract_event_fields(event_elem: ET.Element) -> Tuple[int, str, Dict[str, str], List[str]]:
    """Extract `(event_id, timestamp, named_data_dict, positional_data_list)` from an Event XML element."""
    event_id = 0
    timestamp = ""
    named: Dict[str, str] = {}
    positional: List[str] = []

    for elem in event_elem.iter():
        tag = elem.tag.split("}", 1)[-1]
        if tag == "EventID" and elem.text and elem.text.strip().isdigit():
            event_id = int(elem.text.strip())
        elif tag == "TimeCreated":
            timestamp = elem.attrib.get("SystemTime", "")
        elif tag == "Data":
            val = (elem.text or "").strip()
            name = elem.attrib.get("Name")
            if name:
                named[name] = val
            else:
                positional.append(val)

    return event_id, timestamp, named, positional


def parse_sysmon_10_xml(raw_xml: str, limit: int = 20) -> List[Dict[str, Any]]:
    """Parse Sysmon Event ID 10 XML and extract suspicious non-standard handles to lsass.exe."""
    hits: List[Dict[str, Any]] = []
    for ev in _iter_xml_events(raw_xml):
        ev_id, ts, named, _ = _extract_event_fields(ev)
        if ev_id != 10:
            continue
        target_image = named.get("TargetImage", "")
        if not target_image.lower().endswith("\\lsass.exe"):
            continue
        granted_access = named.get("GrantedAccess", "").strip()
        if granted_access.lower() not in SYSMON_SUSPICIOUS_LSASS_ACCESS_MASKS:
            continue
        source_image = named.get("SourceImage", "")
        caller_base = os.path.basename(source_image).lower()
        if caller_base in SYSMON_EXCLUDED_CALLERS:
            continue

        hits.append(
            {
                "timestamp": ts,
                "event_id": 10,
                "log_name": "Microsoft-Windows-Sysmon/Operational",
                "source_image": source_image,
                "source_pid": named.get("SourceProcessId", ""),
                "target_image": target_image,
                "granted_access": granted_access,
                "call_trace": named.get("CallTrace", "")[:240],
                "mitre_techniques": ["T1003.001"],
            }
        )
        if len(hits) >= limit:
            break

    return mask_windows_usernames(hits)


def parse_code_integrity_3033_xml(raw_xml: str, limit: int = 20) -> List[Dict[str, Any]]:
    """Parse CodeIntegrity Event ID 3033 XML for unsigned DLL load blocks targeting lsass.exe."""
    hits: List[Dict[str, Any]] = []
    for ev in _iter_xml_events(raw_xml):
        ev_id, ts, named, positional = _extract_event_fields(ev)
        if ev_id != 3033:
            continue
        process_name = named.get("ProcessNameBuffer") or named.get("ProcessName") or ""
        file_name = named.get("FileNameBuffer") or named.get("FileName") or ""
        combined = " ".join([process_name, file_name] + list(named.values()) + positional).lower()
        if "lsass.exe" not in combined:
            continue

        hits.append(
            {
                "timestamp": ts,
                "event_id": 3033,
                "log_name": "Microsoft-Windows-CodeIntegrity/Operational",
                "process_name": process_name or "lsass.exe",
                "blocked_file": file_name,
                "requested_signing_level": named.get("RequestedSigningLevel", ""),
                "validated_signing_level": named.get("ValidatedSigningLevel", ""),
                "mitre_techniques": ["T1003.001", "T1547.005"],
            }
        )
        if len(hits) >= limit:
            break

    return mask_windows_usernames(hits)


def _match_edr_service_name(raw_service: str) -> Optional[str]:
    """Match a service short name or display name against known security/EDR services."""
    low = (raw_service or "").strip().lower()
    if not low:
        return None
    if low in EDR_SECURITY_SERVICES:
        return raw_service.strip()
    for svc in EDR_SECURITY_SERVICES:
        if svc in low:
            return raw_service.strip()
    for token, canonical in EDR_SERVICE_DISPLAY_TOKENS.items():
        if token in low:
            return f"{raw_service.strip()} ({canonical})"
    return None


def parse_edr_service_tampering_xml(raw_xml: str, limit: int = 20) -> List[Dict[str, Any]]:
    """Parse System Event ID 7036 / 7040 XML for stop/disable transitions of security/EDR services."""
    hits: List[Dict[str, Any]] = []
    for ev in _iter_xml_events(raw_xml):
        ev_id, ts, named, positional = _extract_event_fields(ev)
        if ev_id not in (7036, 7040):
            continue

        service_name = named.get("param1") or (positional[0] if len(positional) >= 1 else "")
        matched_service = _match_edr_service_name(service_name)
        if not matched_service:
            continue

        if ev_id == 7036:
            state = named.get("param2") or (positional[1] if len(positional) >= 2 else "")
            state_low = state.lower()
            if "stopped" not in state_low and "durdu" not in state_low:
                continue
            transition = f"Service entered '{state}' state"
        else:
            old_type = named.get("param2") or (positional[1] if len(positional) >= 2 else "")
            new_type = named.get("param3") or (positional[2] if len(positional) >= 3 else "")
            new_low = new_type.lower()
            if "disabled" not in new_low and "devre" not in new_low:
                continue
            transition = f"Start type changed from '{old_type}' to '{new_type}'"

        hits.append(
            {
                "timestamp": ts,
                "event_id": ev_id,
                "log_name": "System",
                "service_name": matched_service,
                "transition": transition,
                "mitre_techniques": ["T1562.001"],
            }
        )
        if len(hits) >= limit:
            break

    return mask_windows_usernames(hits)


def query_lsass_and_edr_event_logs(
    hours: int = 24,
    max_events: int = 50,
    query_fn: Optional[Callable[[str, str, int], Tuple[bool, str, str]]] = None,
) -> Dict[str, Any]:
    """Run read-only event log correlation for Sysmon 10, CodeIntegrity 3033, and EDR 7036/7040."""
    try:
        hrs = max(1, min(168, int(hours)))
    except (TypeError, ValueError):
        hrs = 24
    ms_window = hrs * 3600 * 1000
    runner = query_fn if query_fn is not None else _run_wevtutil_xml

    # 1. Sysmon Event ID 10 (ProcessAccess targeting lsass.exe)
    sysmon_xpath = f"*[System[(EventID=10) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"
    sysmon_ok, sysmon_xml, _ = runner("Microsoft-Windows-Sysmon/Operational", sysmon_xpath, max_events)
    sysmon_hits = parse_sysmon_10_xml(sysmon_xml) if sysmon_ok else []

    # 2. CodeIntegrity Event ID 3033 (LSASS PPL unsigned DLL load blocks)
    ci_xpath = f"*[System[(EventID=3033) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"
    ci_ok, ci_xml, _ = runner("Microsoft-Windows-CodeIntegrity/Operational", ci_xpath, max_events)
    ci_hits = parse_code_integrity_3033_xml(ci_xml) if ci_ok else []

    # 3. System Event ID 7036 / 7040 (EDR / Security service stop or disable)
    sys_xpath = f"*[System[(EventID=7036 or EventID=7040) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"
    sys_ok, sys_xml, _ = runner("System", sys_xpath, max_events * 2)
    edr_hits = parse_edr_service_tampering_xml(sys_xml) if sys_ok else []

    return mask_windows_usernames(
        {
            "hours_scanned": hrs,
            "sysmon_available": bool(sysmon_ok),
            "sysmon_lsass_access_hits": sysmon_hits,
            "code_integrity_3033_hits": ci_hits,
            "edr_service_tampering_hits": edr_hits,
        }
    )


# ---------------------------------------------------------------------------
# Combined Entrypoints (Module 3 Fast Checks & Agent Tool #13 Full Audit)
# ---------------------------------------------------------------------------


def run_lsass_edr_fast_checks() -> List[AnomalyFinding]:
    """Run the 3 fast (< 1.5s) read-only LSASS & EDR checks for Module 3 anomaly_scan."""
    findings: List[AnomalyFinding] = []
    for detector in (
        check_lsa_ssp_persistence,
        detect_mdmp_dump_remnants,
        detect_byovd_vulnerable_drivers,
    ):
        try:
            findings.extend(detector())
        except Exception:
            continue
    return findings


def run_lsass_and_edr_integrity_audit(hours: int = 24) -> Dict[str, Any]:
    """Full read-only LSASS & EDR Integrity Audit combining all 4 checks for Agent Tool #13."""
    lsa_findings = check_lsa_ssp_persistence()
    mdmp_findings = detect_mdmp_dump_remnants()
    byovd_findings = detect_byovd_vulnerable_drivers()
    event_logs = query_lsass_and_edr_event_logs(hours=hours)

    def _serialize(items: List[AnomalyFinding]) -> List[Dict[str, Any]]:
        return [item.model_dump() for item in items]

    result = {
        "lsa_ssp_findings": _serialize(lsa_findings),
        "mdmp_dump_remnants": _serialize(mdmp_findings),
        "byovd_loaded_drivers": _serialize(byovd_findings),
        "event_log_telemetry": event_logs,
        "summary": {
            "lsa_ssp_alert_count": len(lsa_findings),
            "mdmp_remnant_count": len(mdmp_findings),
            "byovd_driver_count": len(byovd_findings),
            "sysmon_available": bool(event_logs.get("sysmon_available", False)),
            "sysmon_lsass_access_count": len(event_logs.get("sysmon_lsass_access_hits") or []),
            "code_integrity_3033_count": len(event_logs.get("code_integrity_3033_hits") or []),
            "edr_service_tampering_count": len(event_logs.get("edr_service_tampering_hits") or []),
        },
    }
    return mask_windows_usernames(result)
