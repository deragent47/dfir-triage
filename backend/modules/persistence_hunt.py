"""Comprehensive Advanced Persistence Hunt (v2.5 — 10 Stealth Persistence Vectors).

Strictly read-only, low-noise detectors with explicit Windows 10/11 allowlists:
 1. IFEO & SilentProcessExit (T1546.012)
 2. Winlogon Hijacking (T1547.004)
 3. AppInit_DLLs & AppCertDlls (T1546.010)
 4. Suspicious Scheduled Tasks via Fast XML Parse (T1053.005)
 5. HKCU COM Hijacking (T1546.015)
 6. PowerShell Profile Backdoors (T1546.013)
 7. UserInitMprLogonScript & Active Setup (T1037.001, T1547.014)
 8. Netsh Helper DLLs, Print Monitors & Time Providers (T1546.007, T1547.010, T1547.003)
 9. WMI Permanent Event Subscriptions (T1546.003)
10. Suspicious BITS Jobs (T1197)

Vectors 1-8 run fast (< 1.5s) in Module 3 (`run_fast_persistence_hunt()`).
All 10 vectors run in Agent Tool #14 (`inspect_advanced_persistence()`) with
`C:\\Users\\<REDACTED>\\` path masking.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from backend.schemas import AnomalyFinding, PersistenceEntry

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Constants, Allowlists & Patterns
# ---------------------------------------------------------------------------

_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]Users[\\/])(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))([^\\/\r\n\"'<>|]+)"
)

IFEO_PRIORITY_TARGETS: Set[str] = {
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "narrator.exe",
    "magnify.exe",
    "displayswitch.exe",
    "atbroker.exe",
    "taskmgr.exe",
    "cmd.exe",
    "msmpeng.exe",
    "csfalconservice.exe",
    "sentinelagent.exe",
    "securityhealthservice.exe",
    "cbdefense.exe",
}

WINLOGON_EXPECTED_SHELL = "explorer.exe"
WINLOGON_EXPECTED_USERINIT_SET: Set[str] = {
    r"c:\windows\system32\userinit.exe",
    r"%systemroot%\system32\userinit.exe",
    "userinit.exe",
}

STAGING_PATH_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\programdata\\",
)

HIGH_RISK_STAGING_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
)

SCRIPT_EXTENSIONS: Tuple[str, ...] = (
    ".sct",
    ".js",
    ".jse",
    ".vbs",
    ".vbe",
    ".bat",
    ".cmd",
    ".ps1",
    ".hta",
)

TASK_XML_ROOT = r"C:\Windows\System32\Tasks"
TASK_XML_MAX_FILES = 500
TASK_XML_MAX_BYTES = 256 * 1024

_TASK_ENCODED_PS_RE = re.compile(
    r"(?i)(?:(?:^|\s)-enc(?:odedcommand)?(?:\s|$)|(?:^|\s)-w(?:indowstyle)?\s+hidden\b|"
    r"downloadstring|invoke-expression|\biex\b|frombase64string)"
)

_TASK_LOLBIN_RE = re.compile(
    r"(?i)\b(?:mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?\b"
)
_TASK_CMD_C_RE = re.compile(r"(?i)\bcmd(?:\.exe)?\s+/[ck]\b")
_TASK_PAYLOAD_TARGET_RE = re.compile(
    r"(?i)(?:https?://|\\temp\\|\\users\\public\\|\\downloads\\|\\appdata\\|\\programdata\\|"
    r"\.(?:ps1|vbs|vbe|js|jse|hta|sct|bat|cmd)\b|powershell|pwsh|javascript:|vbscript:|scrobj\.dll)"
)

_COM_LOLBIN_RE = re.compile(
    r"(?i)(?:scrobj\.dll|\b(?:mshta|powershell|pwsh|wscript|cscript|cmd)(?:\.exe)?\b)"
)

PS_PROFILE_MAX_BYTES = 32 * 1024  # 32 KB cap

PS_PROFILE_SUSPICIOUS_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("Invoke-Expression", re.compile(r"(?i)invoke-expression")),
    ("IEX", re.compile(r"(?i)\biex\b")),
    ("EncodedCommand", re.compile(r"(?i)(?:encodedcommand|(?:^|\s)-enc(?:\s|$))")),
    ("FromBase64String", re.compile(r"(?i)frombase64string")),
    ("DownloadString", re.compile(r"(?i)downloadstring")),
    ("Net.WebClient", re.compile(r"(?i)net\.webclient")),
    ("Start-Process Hidden", re.compile(r"(?i)start-process[^\r\n]*hidden")),
    ("Add-MpPreference", re.compile(r"(?i)add-mppreference")),
)

_ACTIVE_SETUP_LOLBIN_RE = re.compile(
    r"(?i)(?:\b(?:powershell|pwsh|mshta|wscript|cscript)(?:\.exe)?\b|\bcmd(?:\.exe)?\s+/c\b)"
)

# Explicit allowlist of built-in Windows Netsh Helper DLLs
NETSH_BUILTIN_ALLOWLIST: Set[str] = {
    "ifmon.dll",
    "rasmontr.dll",
    "authfwcfg.dll",
    "dhcpcmonitor.dll",
    "dhcpmon.dll",
    "dot3cfg.dll",
    "fwcfg.dll",
    "hnetmon.dll",
    "ipmontr.dll",
    "ippromon.dll",
    "nshdnsclient.dll",
    "nshhttp.dll",
    "nshipsec.dll",
    "nshwfp.dll",
    "p2pnetsh.dll",
    "rpcnsh.dll",
    "wcnnetsh.dll",
    "whhelper.dll",
    "wlancfg.dll",
    "wshelper.dll",
    "wwancfg.dll",
    "peerdistsh.dll",
    "nettrace.dll",
    "netiohlp.dll",
    "napmontr.dll",
    "dashell.dll",
    "netprofm.dll",
    "wcncsvc.dll",
}

TIME_PROVIDER_BUILTIN_ALLOWLIST: Set[str] = {
    "w32time.dll",
    "vmictimeprovider.dll",
}

WMI_TIMEOUT_SECONDS = 6
BITS_TIMEOUT_SECONDS = 6

_RAW_IP_URL_RE = re.compile(r"(?i)https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|$)")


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


def _contains_any(text: str, markers: Sequence[str]) -> Optional[str]:
    low = (text or "").replace("/", "\\").lower()
    for m in markers:
        if m in low:
            return m
    return None


def _enum_registry_subkeys(hive: int, subkey: str) -> List[str]:
    if winreg is None:
        return []
    names: List[str] = []
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    names.append(winreg.EnumKey(key, idx))
                    idx += 1
                except OSError:
                    break
    except (FileNotFoundError, PermissionError, OSError):
        pass
    return names


def _read_registry_values(hive: int, subkey: str) -> Dict[str, Any]:
    if winreg is None:
        return {}
    values: Dict[str, Any] = {}
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    values[name] = val
                    idx += 1
                except OSError:
                    break
    except (FileNotFoundError, PermissionError, OSError):
        pass
    return values


def _query_registry_value(hive: int, subkey: str, value_name: str) -> Optional[Any]:
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return val
    except (FileNotFoundError, PermissionError, OSError):
        return None


# ---------------------------------------------------------------------------
# 1. IFEO & SilentProcessExit (T1546.012)
# ---------------------------------------------------------------------------


def _collect_ifeo_snapshot() -> Tuple[Dict[str, Dict[str, Any]], Dict[str, str]]:
    """Read IFEO Debugger/GlobalFlag values and SilentProcessExit MonitorProcess entries."""
    ifeo_entries: Dict[str, Dict[str, Any]] = {}
    silent_exit_entries: Dict[str, str] = {}
    if winreg is None:
        return ifeo_entries, silent_exit_entries

    ifeo_roots = [
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    ]
    for root in ifeo_roots:
        for target in _enum_registry_subkeys(winreg.HKEY_LOCAL_MACHINE, root):
            sub_path = f"{root}\\{target}"
            vals = _read_registry_values(winreg.HKEY_LOCAL_MACHINE, sub_path)
            if not vals:
                continue
            debugger = str(vals.get("Debugger") or "").strip()
            global_flag = vals.get("GlobalFlag")
            if debugger or global_flag is not None:
                existing = ifeo_entries.get(target, {})
                if debugger and not existing.get("Debugger"):
                    existing["Debugger"] = debugger
                if global_flag is not None and "GlobalFlag" not in existing:
                    existing["GlobalFlag"] = global_flag
                existing["registry_path"] = f"HKLM\\{sub_path}"
                ifeo_entries[target] = existing

    spe_root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
    for target in _enum_registry_subkeys(winreg.HKEY_LOCAL_MACHINE, spe_root):
        sub_path = f"{spe_root}\\{target}"
        mon = _query_registry_value(winreg.HKEY_LOCAL_MACHINE, sub_path, "MonitorProcess")
        mon_str = str(mon or "").strip()
        if mon_str:
            silent_exit_entries[target] = mon_str

    return ifeo_entries, silent_exit_entries


def check_ifeo_and_silent_process_exit(
    ifeo_data: Optional[Dict[str, Dict[str, Any]]] = None,
    silent_exit_data: Optional[Dict[str, str]] = None,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry]]:
    """Detect IFEO Debugger hijacks, GlobalFlag 0x200 monitoring, and SilentProcessExit MonitorProcess."""
    if ifeo_data is None and silent_exit_data is None:
        ifeo_map, spe_map = _collect_ifeo_snapshot()
    else:
        ifeo_map = ifeo_data or {}
        spe_map = silent_exit_data or {}

    findings: List[AnomalyFinding] = []
    entries: List[PersistenceEntry] = []

    for target, info in ifeo_map.items():
        if not isinstance(info, dict):
            continue
        reg_path = str(
            info.get("registry_path")
            or rf"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{target}"
        )
        debugger = str(info.get("Debugger") or "").strip()
        if debugger:
            is_priority = target.lower() in IFEO_PRIORITY_TARGETS
            target_desc = (
                "accessibility/security binary" if is_priority else "executable"
            )
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Persistence (IFEO)",
                    process_name=target,
                    pid=None,
                    reason=(
                        f"IFEO Debugger hijack configured on {target_desc} '{target}' -> '{debugger}'."
                    ),
                    evidence=f"{reg_path}\\Debugger = {debugger}",
                    mitre_techniques=["T1546.012"],
                )
            )
            entries.append(
                PersistenceEntry(
                    name=target,
                    location="IFEO Debugger",
                    command=debugger,
                    is_suspicious=True,
                )
            )

        raw_flag = info.get("GlobalFlag")
        if raw_flag is not None:
            try:
                flag_int = int(raw_flag, 0) if isinstance(raw_flag, str) else int(raw_flag)
            except (TypeError, ValueError):
                flag_int = 0
            if (flag_int & 0x200) != 0:
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Persistence (IFEO)",
                        process_name=target,
                        pid=None,
                        reason=(
                            f"IFEO GlobalFlag 0x200 (FLG_MONITOR_SILENT_PROCESS_EXIT) enabled for '{target}'."
                        ),
                        evidence=f"{reg_path}\\GlobalFlag = {hex(flag_int)}",
                        mitre_techniques=["T1546.012"],
                    )
                )
                entries.append(
                    PersistenceEntry(
                        name=f"{target} (GlobalFlag)",
                        location="IFEO SilentProcessExit",
                        command=f"GlobalFlag={hex(flag_int)}",
                        is_suspicious=True,
                    )
                )

    for target, monitor_proc in spe_map.items():
        mon = str(monitor_proc or "").strip()
        if not mon:
            continue
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (IFEO)",
                process_name=target,
                pid=None,
                reason=(
                    f"SilentProcessExit MonitorProcess configured for '{target}' -> '{mon}'."
                ),
                evidence=(
                    rf"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\{target}"
                    f"\\MonitorProcess = {mon}"
                ),
                mitre_techniques=["T1546.012"],
            )
        )
        entries.append(
            PersistenceEntry(
                name=target,
                location="IFEO SilentProcessExit",
                command=f"MonitorProcess={mon}",
                is_suspicious=True,
            )
        )

    return findings, entries


# ---------------------------------------------------------------------------
# 2. Winlogon Hijacking (T1547.004)
# ---------------------------------------------------------------------------


def _collect_winlogon_snapshot() -> Dict[str, Any]:
    """Read HKLM/HKCU Winlogon Shell, Userinit, and HKLM Notify values."""
    snap: Dict[str, Any] = {
        "hklm_shell": None,
        "hklm_userinit": None,
        "hklm_notify": {},
        "hkcu_shell": None,
        "hkcu_userinit": None,
    }
    if winreg is None:
        return snap

    subkey = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    hklm_vals = _read_registry_values(winreg.HKEY_LOCAL_MACHINE, subkey)
    if "Shell" in hklm_vals:
        snap["hklm_shell"] = str(hklm_vals["Shell"] or "").strip()
    if "Userinit" in hklm_vals:
        snap["hklm_userinit"] = str(hklm_vals["Userinit"] or "").strip()

    notify_subkey = f"{subkey}\\Notify"
    notify_map: Dict[str, str] = {}
    for n_sub in _enum_registry_subkeys(winreg.HKEY_LOCAL_MACHINE, notify_subkey):
        dll = _query_registry_value(winreg.HKEY_LOCAL_MACHINE, f"{notify_subkey}\\{n_sub}", "DllName")
        dll_str = str(dll or "").strip()
        if dll_str:
            notify_map[n_sub] = dll_str
    snap["hklm_notify"] = notify_map

    hkcu_vals = _read_registry_values(winreg.HKEY_CURRENT_USER, subkey)
    if "Shell" in hkcu_vals:
        snap["hkcu_shell"] = str(hkcu_vals["Shell"] or "").strip()
    if "Userinit" in hkcu_vals:
        snap["hkcu_userinit"] = str(hkcu_vals["Userinit"] or "").strip()

    return snap


def _is_clean_winlogon_shell(val: str) -> bool:
    cleaned = (val or "").strip().lower()
    if not cleaned:
        return False
    if "," in cleaned:
        return False
    return cleaned in {WINLOGON_EXPECTED_SHELL, r"c:\windows\explorer.exe"}


def _is_clean_winlogon_userinit(val: str) -> bool:
    parts = [p.strip().lower() for p in (val or "").split(",") if p.strip()]
    if len(parts) != 1:
        return False
    return parts[0] in WINLOGON_EXPECTED_USERINIT_SET


def check_winlogon_hijacking(
    winlogon_data: Optional[Dict[str, Any]] = None,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry]]:
    """Detect tampered HKLM/HKCU Winlogon Shell, Userinit, or Notify DLL entries."""
    snap = winlogon_data if winlogon_data is not None else _collect_winlogon_snapshot()
    findings: List[AnomalyFinding] = []
    entries: List[PersistenceEntry] = []
    subkey = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"

    hklm_shell = snap.get("hklm_shell")
    if hklm_shell is not None and not _is_clean_winlogon_shell(str(hklm_shell)):
        shell_str = str(hklm_shell).strip()
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (Winlogon)",
                process_name="Winlogon\\Shell",
                pid=None,
                reason=f"HKLM Winlogon Shell deviates from standard 'explorer.exe': '{shell_str}'.",
                evidence=f"HKLM\\{subkey}\\Shell = {shell_str}",
                mitre_techniques=["T1547.004"],
            )
        )
        entries.append(
            PersistenceEntry(
                name="HKLM\\Winlogon\\Shell",
                location="Winlogon",
                command=shell_str or "(Empty)",
                is_suspicious=True,
            )
        )

    hklm_userinit = snap.get("hklm_userinit")
    if hklm_userinit is not None and not _is_clean_winlogon_userinit(str(hklm_userinit)):
        ui_str = str(hklm_userinit).strip()
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (Winlogon)",
                process_name="Winlogon\\Userinit",
                pid=None,
                reason=(
                    f"HKLM Winlogon Userinit contains non-standard or chained binary: '{ui_str}'."
                ),
                evidence=f"HKLM\\{subkey}\\Userinit = {ui_str}",
                mitre_techniques=["T1547.004"],
            )
        )
        entries.append(
            PersistenceEntry(
                name="HKLM\\Winlogon\\Userinit",
                location="Winlogon",
                command=ui_str or "(Empty)",
                is_suspicious=True,
            )
        )

    hkcu_shell = snap.get("hkcu_shell")
    if hkcu_shell is not None and str(hkcu_shell).strip() and not _is_clean_winlogon_shell(str(hkcu_shell)):
        shell_str = str(hkcu_shell).strip()
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (Winlogon)",
                process_name="HKCU\\Winlogon\\Shell",
                pid=None,
                reason=f"HKCU Winlogon Shell override detected: '{shell_str}'.",
                evidence=f"HKCU\\{subkey}\\Shell = {shell_str}",
                mitre_techniques=["T1547.004"],
            )
        )
        entries.append(
            PersistenceEntry(
                name="HKCU\\Winlogon\\Shell",
                location="Winlogon (HKCU)",
                command=shell_str,
                is_suspicious=True,
            )
        )

    hkcu_userinit = snap.get("hkcu_userinit")
    if hkcu_userinit is not None and str(hkcu_userinit).strip() and not _is_clean_winlogon_userinit(str(hkcu_userinit)):
        ui_str = str(hkcu_userinit).strip()
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (Winlogon)",
                process_name="HKCU\\Winlogon\\Userinit",
                pid=None,
                reason=f"HKCU Winlogon Userinit override detected: '{ui_str}'.",
                evidence=f"HKCU\\{subkey}\\Userinit = {ui_str}",
                mitre_techniques=["T1547.004"],
            )
        )
        entries.append(
            PersistenceEntry(
                name="HKCU\\Winlogon\\Userinit",
                location="Winlogon (HKCU)",
                command=ui_str,
                is_suspicious=True,
            )
        )

    notify_map = snap.get("hklm_notify") or {}
    if isinstance(notify_map, dict):
        for notify_name, dll_name in notify_map.items():
            dll_str = str(dll_name or "").strip()
            if not dll_str:
                continue
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Persistence (Winlogon)",
                    process_name=f"Winlogon\\Notify\\{notify_name}",
                    pid=None,
                    reason=f"Winlogon Notify DLL package '{notify_name}' registered: '{dll_str}'.",
                    evidence=f"HKLM\\{subkey}\\Notify\\{notify_name}\\DllName = {dll_str}",
                    mitre_techniques=["T1547.004"],
                )
            )
            entries.append(
                PersistenceEntry(
                    name=f"Notify\\{notify_name}",
                    location="Winlogon Notify",
                    command=dll_str,
                    is_suspicious=True,
                )
            )

    return findings, entries


# ---------------------------------------------------------------------------
# 3. AppInit_DLLs & AppCertDlls (T1546.010)
# ---------------------------------------------------------------------------


def _collect_appinit_appcert_snapshot() -> Dict[str, Any]:
    """Read native & WOW6432Node AppInit_DLLs and Session Manager AppCertDlls."""
    snap: Dict[str, Any] = {
        "appinit_entries": [],
        "appcert_dlls": {},
    }
    if winreg is None:
        return snap

    appinit_roots = [
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    ]
    for subkey in appinit_roots:
        vals = _read_registry_values(winreg.HKEY_LOCAL_MACHINE, subkey)
        dlls = str(vals.get("AppInit_DLLs") or "").strip()
        load_flag = vals.get("LoadAppInit_DLLs", 0)
        if dlls:
            snap["appinit_entries"].append(
                {
                    "registry_path": f"HKLM\\{subkey}",
                    "appinit_dlls": dlls,
                    "load_appinit_dlls": load_flag,
                }
            )

    appcert_subkey = r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls"
    appcert_vals = _read_registry_values(winreg.HKEY_LOCAL_MACHINE, appcert_subkey)
    for k, v in appcert_vals.items():
        val_str = str(v or "").strip()
        if val_str:
            snap["appcert_dlls"][k or "(Default)"] = val_str

    return snap


def check_appinit_and_appcert_dlls(
    dll_data: Optional[Dict[str, Any]] = None,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry]]:
    """Detect AppInit_DLLs (native + WOW6432Node) and AppCertDlls DLL injection persistence."""
    snap = dll_data if dll_data is not None else _collect_appinit_appcert_snapshot()
    findings: List[AnomalyFinding] = []
    entries: List[PersistenceEntry] = []

    for item in snap.get("appinit_entries") or []:
        if not isinstance(item, dict):
            continue
        dlls = str(item.get("appinit_dlls") or "").strip()
        if not dlls:
            continue
        reg_path = str(
            item.get("registry_path")
            or r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
        )
        try:
            load_flag = int(item.get("load_appinit_dlls") or 0)
        except (TypeError, ValueError):
            load_flag = 0
        load_note = "LoadAppInit_DLLs=1 (ACTIVE)" if load_flag == 1 else f"LoadAppInit_DLLs={load_flag}"
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (DLL Injection)",
                process_name="AppInit_DLLs",
                pid=None,
                reason=f"Non-empty AppInit_DLLs detected ({load_note}): '{dlls}'.",
                evidence=f"{reg_path}\\AppInit_DLLs = {dlls} ({load_note})",
                mitre_techniques=["T1546.010"],
            )
        )
        entries.append(
            PersistenceEntry(
                name="AppInit_DLLs",
                location=reg_path,
                command=f"{dlls} ({load_note})",
                is_suspicious=True,
            )
        )

    appcert_map = snap.get("appcert_dlls") or {}
    if isinstance(appcert_map, dict):
        for name, dll_path in appcert_map.items():
            dll_str = str(dll_path or "").strip()
            if not dll_str:
                continue
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Persistence (DLL Injection)",
                    process_name=f"AppCertDlls\\{name}",
                    pid=None,
                    reason=f"AppCertDlls entry '{name}' configured to inject '{dll_str}' into new processes.",
                    evidence=(
                        rf"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls\{name} = {dll_str}"
                    ),
                    mitre_techniques=["T1546.010"],
                )
            )
            entries.append(
                PersistenceEntry(
                    name=str(name),
                    location="AppCertDlls",
                    command=dll_str,
                    is_suspicious=True,
                )
            )

    return findings, entries


# ---------------------------------------------------------------------------
# 4. Suspicious Scheduled Tasks via Fast XML Parse (T1053.005)
# ---------------------------------------------------------------------------


def _read_xml_text_safely(file_path: str, max_bytes: int = TASK_XML_MAX_BYTES) -> str:
    try:
        with open(file_path, "rb") as fh:
            raw = fh.read(max_bytes)
    except OSError:
        return ""
    if not raw:
        return ""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff") or b"\x00<\x00" in raw[:64]:
        try:
            return raw.decode("utf-16", errors="ignore")
        except Exception:
            pass
    try:
        return raw.decode("utf-8-sig", errors="replace")
    except Exception:
        return raw.decode("latin-1", errors="replace")


def parse_scheduled_task_xml(xml_text: str) -> Dict[str, Any]:
    """Parse Windows Scheduled Task XML extracting Exec Command/Arguments and ComHandler ClassId."""
    result: Dict[str, Any] = {"exec_actions": [], "com_handlers": [], "enabled": True}
    text = (xml_text or "").strip()
    if not text:
        return result
    # Remove XML encoding declaration mismatches that can confuse ElementTree
    text = re.sub(r"<\?xml[^>]*\?>", "", text, count=1).strip()
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return result

    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1]
        if tag == "Enabled" and elem.text is not None:
            if elem.text.strip().lower() == "false":
                result["enabled"] = False
        elif tag == "Exec":
            cmd = ""
            args = ""
            for child in elem:
                ctag = child.tag.split("}", 1)[-1]
                if ctag == "Command" and child.text:
                    cmd = child.text.strip()
                elif ctag == "Arguments" and child.text:
                    args = child.text.strip()
            if cmd or args:
                result["exec_actions"].append({"command": cmd, "arguments": args})
        elif tag == "ComHandler":
            cid = ""
            for child in elem:
                ctag = child.tag.split("}", 1)[-1]
                if ctag == "ClassId" and child.text:
                    cid = child.text.strip()
            if cid:
                result["com_handlers"].append(cid)

    return result


def _evaluate_task_exec(task_rel_path: str, command: str, arguments: str) -> Optional[Tuple[str, str]]:
    """Return `(severity, reason)` if a scheduled task action is suspicious, else None."""
    full_cmd = f"{command} {arguments}".strip()
    if not full_cmd:
        return None

    low_cmd = full_cmd.lower().replace("/", "\\")
    is_ms_task = task_rel_path.lower().startswith("\\microsoft\\")

    # 1. Encoded / hidden PowerShell or download cradle
    if _TASK_ENCODED_PS_RE.search(full_cmd):
        return (
            "High",
            f"Scheduled task '{task_rel_path}' executes encoded/hidden PowerShell or download cradle.",
        )

    # 2. LOLBin targeting scripts, URLs, or staging directories
    if (_TASK_LOLBIN_RE.search(full_cmd) or _TASK_CMD_C_RE.search(full_cmd)) and _TASK_PAYLOAD_TARGET_RE.search(
        full_cmd
    ):
        return (
            "High",
            f"Scheduled task '{task_rel_path}' invokes LOLBin targeting script, URL, or staging path.",
        )

    # 3. Direct execution from high-risk staging directories (\Temp\, \Users\Public\, \Downloads\)
    high_marker = _contains_any(command, HIGH_RISK_STAGING_MARKERS) or _contains_any(
        arguments, HIGH_RISK_STAGING_MARKERS
    )
    if high_marker:
        return (
            "High",
            f"Scheduled task '{task_rel_path}' executes payload from staging path ({high_marker.strip(chr(92))}).",
        )

    # 4. Non-Microsoft tasks executing scripts from \ProgramData\
    if not is_ms_task and "\\programdata\\" in low_cmd:
        if any(ext in low_cmd for ext in SCRIPT_EXTENSIONS):
            return (
                "Medium",
                f"Scheduled task '{task_rel_path}' executes script located in ProgramData.",
            )

    return None


def check_scheduled_tasks_xml(
    tasks_root: str = TASK_XML_ROOT,
    max_files: int = TASK_XML_MAX_FILES,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry]]:
    """Walk C:\\Windows\\System32\\Tasks read-only and flag suspicious Scheduled Task XML definitions."""
    findings: List[AnomalyFinding] = []
    entries: List[PersistenceEntry] = []

    if not tasks_root or not os.path.isdir(tasks_root):
        return findings, entries

    inspected = 0
    root_abs = os.path.abspath(tasks_root)

    for current_dir, _dirnames, filenames in os.walk(root_abs):
        for fname in filenames:
            if inspected >= max_files:
                return findings, entries
            full_path = os.path.join(current_dir, fname)
            inspected += 1

            xml_text = _read_xml_text_safely(full_path)
            if not xml_text:
                continue

            parsed = parse_scheduled_task_xml(xml_text)
            rel_path = "\\" + os.path.relpath(full_path, root_abs).replace("/", "\\")

            for act in parsed["exec_actions"]:
                cmd = act["command"]
                args = act["arguments"]
                verdict = _evaluate_task_exec(rel_path, cmd, args)
                if not verdict:
                    continue
                severity, reason = verdict
                full_cmd = f"{cmd} {args}".strip()
                findings.append(
                    AnomalyFinding(
                        severity=severity,
                        category="Persistence (Scheduled Task)",
                        process_name=fname,
                        pid=None,
                        reason=reason,
                        evidence=f"Task={rel_path} | Action={full_cmd}",
                        mitre_techniques=["T1053.005"],
                    )
                )
                entries.append(
                    PersistenceEntry(
                        name=fname,
                        location=f"Scheduled Task XML ({rel_path})",
                        command=full_cmd,
                        is_suspicious=True,
                    )
                )

    return findings, entries


# ---------------------------------------------------------------------------
# 5. HKCU COM Hijacking (T1546.015)
# ---------------------------------------------------------------------------


def _collect_hkcu_com_entries() -> List[Dict[str, str]]:
    """Enumerate HKCU\\Software\\Classes\\CLSID\\{*}\\(InprocServer32|LocalServer32) default values."""
    collected: List[Dict[str, str]] = []
    if winreg is None:
        return collected

    clsid_root = r"Software\Classes\CLSID"
    for clsid in _enum_registry_subkeys(winreg.HKEY_CURRENT_USER, clsid_root):
        if not (clsid.startswith("{") and clsid.endswith("}")):
            continue
        for server_type in ("InprocServer32", "LocalServer32"):
            sub_path = f"{clsid_root}\\{clsid}\\{server_type}"
            val = _query_registry_value(winreg.HKEY_CURRENT_USER, sub_path, "")
            target = str(val or "").strip()
            if target:
                collected.append(
                    {
                        "clsid": clsid,
                        "server_type": server_type,
                        "target": target,
                    }
                )
    return collected


def _assess_hkcu_com_target(target: str) -> Optional[str]:
    """Strict low-noise check for HKCU COM hijack targets."""
    cleaned = (target or "").strip().strip('"').strip("'")
    if not cleaned:
        return None
    low = cleaned.replace("/", "\\").lower()

    # 1. Scriptlets / LOLBins (scrobj.dll, mshta, powershell, wscript, cscript, cmd.exe)
    if _COM_LOLBIN_RE.search(cleaned):
        return "COM server points to scriptlet/LOLBin execution"

    # 2. High-risk staging locations (\Temp\, \Users\Public\, \Downloads\, \ProgramData\)
    staging_hit = _contains_any(low, STAGING_PATH_MARKERS)
    if staging_hit:
        return f"COM server points to staging directory ({staging_hit.strip(chr(92))})"

    # 3. AppData path with script extension (.sct, .js, .vbs, .bat, .ps1, .hta, .cmd)
    if "\\appdata\\" in low:
        # Check token before arguments or full string for script extensions
        first_tok = low.split()[0].strip('"').strip("'") if low.split() else low
        if any(first_tok.endswith(ext) or f"{ext} " in low for ext in SCRIPT_EXTENSIONS):
            return "COM server points to script payload inside AppData"

    return None


def check_hkcu_com_hijacking(
    com_entries: Optional[Sequence[Dict[str, str]]] = None,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry]]:
    """Detect high-risk HKCU COM Hijacking entries with strict low-noise filtering."""
    items = list(com_entries) if com_entries is not None else _collect_hkcu_com_entries()
    findings: List[AnomalyFinding] = []
    entries: List[PersistenceEntry] = []

    for item in items:
        clsid = str(item.get("clsid") or "").strip()
        server_type = str(item.get("server_type") or "InprocServer32").strip()
        target = str(item.get("target") or "").strip()
        if not clsid or not target:
            continue

        reason_detail = _assess_hkcu_com_target(target)
        if not reason_detail:
            continue

        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (COM Hijack)",
                process_name=clsid,
                pid=None,
                reason=f"HKCU COM hijack detected for {clsid} ({server_type}): {reason_detail}.",
                evidence=rf"HKCU\Software\Classes\CLSID\{clsid}\{server_type} = {target}",
                mitre_techniques=["T1546.015"],
            )
        )
        entries.append(
            PersistenceEntry(
                name=f"{clsid} ({server_type})",
                location="HKCU COM Hijack",
                command=target,
                is_suspicious=True,
            )
        )

    return findings, entries


# ---------------------------------------------------------------------------
# 6. PowerShell Profile Backdoors (T1546.013)
# ---------------------------------------------------------------------------


def _get_default_powershell_profile_paths() -> List[str]:
    """Return standard WindowsPowerShell and PowerShell 7 profile paths (AllUsers + CurrentUser)."""
    candidates: List[str] = [
        r"C:\Windows\System32\WindowsPowerShell\v1.0\profile.ps1",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
        r"C:\Program Files\PowerShell\7\profile.ps1",
        r"C:\Program Files\PowerShell\7\Microsoft.PowerShell_profile.ps1",
    ]
    user_profile = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    if user_profile:
        for docs_rel in ("Documents", os.path.join("OneDrive", "Documents")):
            for ps_dir in ("WindowsPowerShell", "PowerShell"):
                for fname in ("profile.ps1", "Microsoft.PowerShell_profile.ps1"):
                    candidates.append(os.path.join(user_profile, docs_rel, ps_dir, fname))

    deduped: List[str] = []
    seen: Set[str] = set()
    for p in candidates:
        norm = os.path.normcase(os.path.normpath(p))
        if norm not in seen:
            seen.add(norm)
            deduped.append(p)
    return deduped


def check_powershell_profiles(
    profile_paths: Optional[Sequence[str]] = None,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry]]:
    """Inspect standard PowerShell profile files (first 32 KB) for backdoor/obfuscation indicators."""
    paths = list(profile_paths) if profile_paths is not None else _get_default_powershell_profile_paths()
    findings: List[AnomalyFinding] = []
    entries: List[PersistenceEntry] = []

    for prof_path in paths:
        if not prof_path or not os.path.isfile(prof_path):
            continue
        try:
            with open(prof_path, "rb") as fh:
                raw = fh.read(PS_PROFILE_MAX_BYTES)
        except OSError:
            continue

        text = raw.decode("utf-8-sig", errors="replace")
        matched = [
            label
            for label, pattern in PS_PROFILE_SUSPICIOUS_PATTERNS
            if pattern.search(text)
        ]
        if not matched:
            continue

        indicator_str = ", ".join(matched)
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (PS Profile)",
                process_name=os.path.basename(prof_path),
                pid=None,
                reason=(
                    f"PowerShell profile backdoor indicators detected ({indicator_str}) in '{os.path.basename(prof_path)}'."
                ),
                evidence=f"{prof_path} | Indicators: {indicator_str}",
                mitre_techniques=["T1546.013"],
            )
        )
        entries.append(
            PersistenceEntry(
                name=os.path.basename(prof_path),
                location="PowerShell Profile",
                command=f"{prof_path} [{indicator_str}]",
                is_suspicious=True,
            )
        )

    return findings, entries


# ---------------------------------------------------------------------------
# 7. UserInitMprLogonScript & Active Setup (T1037.001, T1547.014)
# ---------------------------------------------------------------------------


def _collect_logon_and_active_setup_snapshot() -> Dict[str, Any]:
    """Read HKCU\\Environment\\UserInitMprLogonScript and HKLM/HKCU Active Setup StubPath entries."""
    snap: Dict[str, Any] = {
        "userinit_mpr_logon_script": "",
        "active_setup_entries": [],
    }
    if winreg is None:
        return snap

    logon_val = _query_registry_value(winreg.HKEY_CURRENT_USER, "Environment", "UserInitMprLogonScript")
    if logon_val:
        snap["userinit_mpr_logon_script"] = str(logon_val).strip()

    as_subkey = r"Software\Microsoft\Active Setup\Installed Components"
    for hive, hive_name in (
        (winreg.HKEY_LOCAL_MACHINE, "HKLM"),
        (winreg.HKEY_CURRENT_USER, "HKCU"),
    ):
        for comp_id in _enum_registry_subkeys(hive, as_subkey):
            stub = _query_registry_value(hive, f"{as_subkey}\\{comp_id}", "StubPath")
            stub_str = str(stub or "").strip()
            if stub_str:
                snap["active_setup_entries"].append(
                    {
                        "hive": hive_name,
                        "component": comp_id,
                        "stub_path": stub_str,
                    }
                )

    return snap


def check_logon_script_and_active_setup(
    logon_data: Optional[Dict[str, Any]] = None,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry]]:
    """Detect UserInitMprLogonScript persistence and suspicious Active Setup StubPath entries."""
    snap = logon_data if logon_data is not None else _collect_logon_and_active_setup_snapshot()
    findings: List[AnomalyFinding] = []
    entries: List[PersistenceEntry] = []

    logon_script = str(snap.get("userinit_mpr_logon_script") or "").strip()
    if logon_script:
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (Logon / Active Setup)",
                process_name="UserInitMprLogonScript",
                pid=None,
                reason=f"HKCU UserInitMprLogonScript logon persistence configured: '{logon_script}'.",
                evidence=rf"HKCU\Environment\UserInitMprLogonScript = {logon_script}",
                mitre_techniques=["T1037.001"],
            )
        )
        entries.append(
            PersistenceEntry(
                name="UserInitMprLogonScript",
                location=r"HKCU\Environment",
                command=logon_script,
                is_suspicious=True,
            )
        )

    for item in snap.get("active_setup_entries") or []:
        if not isinstance(item, dict):
            continue
        hive_name = str(item.get("hive") or "HKLM").strip()
        comp_id = str(item.get("component") or "").strip()
        stub_path = str(item.get("stub_path") or "").strip()
        if not comp_id or not stub_path:
            continue

        is_lolbin = bool(_ACTIVE_SETUP_LOLBIN_RE.search(stub_path))
        high_stage = _contains_any(stub_path, HIGH_RISK_STAGING_MARKERS)
        appdata_stage = "\\appdata\\" in stub_path.replace("/", "\\").lower()

        if not (is_lolbin or high_stage or appdata_stage):
            continue

        severity = "High" if (is_lolbin or high_stage) else "Medium"
        reason_bits: List[str] = []
        if is_lolbin:
            reason_bits.append("LOLBin execution")
        if high_stage:
            reason_bits.append(f"staging path ({high_stage.strip(chr(92))})")
        elif appdata_stage:
            reason_bits.append("AppData path")

        findings.append(
            AnomalyFinding(
                severity=severity,
                category="Persistence (Logon / Active Setup)",
                process_name=f"ActiveSetup\\{comp_id}",
                pid=None,
                reason=(
                    f"Suspicious Active Setup StubPath ({', '.join(reason_bits)}) in {hive_name} component '{comp_id}'."
                ),
                evidence=rf"{hive_name}\Software\Microsoft\Active Setup\Installed Components\{comp_id}\StubPath = {stub_path}",
                mitre_techniques=["T1547.014"],
            )
        )
        entries.append(
            PersistenceEntry(
                name=comp_id,
                location=f"Active Setup ({hive_name})",
                command=stub_path,
                is_suspicious=True,
            )
        )

    return findings, entries


# ---------------------------------------------------------------------------
# 8. Netsh Helper DLLs, Print Monitors & Time Providers (T1546.007, T1547.010, T1547.003)
# ---------------------------------------------------------------------------


def _collect_system_dll_persistence_snapshot() -> Dict[str, Any]:
    """Read HKLM Netsh helpers, Print Monitors, and W32Time TimeProviders."""
    snap: Dict[str, Any] = {
        "netsh_helpers": {},
        "print_monitors": {},
        "time_providers": {},
    }
    if winreg is None:
        return snap

    netsh_vals = _read_registry_values(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\NetSh")
    for name, dll in netsh_vals.items():
        dll_str = str(dll or "").strip()
        if dll_str:
            snap["netsh_helpers"][name or dll_str] = dll_str

    pm_root = r"SYSTEM\CurrentControlSet\Control\Print\Monitors"
    for mon_name in _enum_registry_subkeys(winreg.HKEY_LOCAL_MACHINE, pm_root):
        drv = _query_registry_value(winreg.HKEY_LOCAL_MACHINE, f"{pm_root}\\{mon_name}", "Driver")
        drv_str = str(drv or "").strip()
        if drv_str:
            snap["print_monitors"][mon_name] = drv_str

    tp_root = r"SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders"
    for prov_name in _enum_registry_subkeys(winreg.HKEY_LOCAL_MACHINE, tp_root):
        dll = _query_registry_value(winreg.HKEY_LOCAL_MACHINE, f"{tp_root}\\{prov_name}", "DllName")
        dll_str = str(dll or "").strip()
        if dll_str:
            snap["time_providers"][prov_name] = dll_str

    return snap


def check_system_dll_persistence(
    sys_dll_data: Optional[Dict[str, Any]] = None,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry]]:
    """Detect non-standard Netsh Helper DLLs, suspicious Print Monitors, and custom Time Providers."""
    snap = sys_dll_data if sys_dll_data is not None else _collect_system_dll_persistence_snapshot()
    findings: List[AnomalyFinding] = []
    entries: List[PersistenceEntry] = []

    # 8a. Netsh Helper DLLs (T1546.007)
    for name, dll_val in (snap.get("netsh_helpers") or {}).items():
        dll_str = str(dll_val or "").strip()
        if not dll_str:
            continue
        norm_base = os.path.basename(dll_str.replace("/", "\\")).lower()
        has_non_sys_path = ("\\" in dll_str or "/" in dll_str) and (
            "\\windows\\system32\\" not in dll_str.replace("/", "\\").lower()
        )
        if norm_base in NETSH_BUILTIN_ALLOWLIST and not has_non_sys_path:
            continue
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (System DLL)",
                process_name=f"NetSh\\{name}",
                pid=None,
                reason=f"Non-standard Netsh Helper DLL '{dll_str}' registered under HKLM\\SOFTWARE\\Microsoft\\NetSh.",
                evidence=rf"HKLM\SOFTWARE\Microsoft\NetSh\{name} = {dll_str}",
                mitre_techniques=["T1546.007"],
            )
        )
        entries.append(
            PersistenceEntry(
                name=str(name),
                location="Netsh Helper DLL",
                command=dll_str,
                is_suspicious=True,
            )
        )

    # 8b. Print Monitors (T1547.010)
    for mon_name, drv_val in (snap.get("print_monitors") or {}).items():
        drv_str = str(drv_val or "").strip()
        if not drv_str:
            continue
        norm = drv_str.replace("/", "\\").lower()
        has_path_sep = "\\" in norm
        in_system32 = "\\windows\\system32\\" in norm or norm.startswith("%systemroot%\\system32\\")
        in_staging = _contains_any(norm, STAGING_PATH_MARKERS) or "\\appdata\\" in norm
        if not (in_staging or (has_path_sep and not in_system32)):
            continue
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (System DLL)",
                process_name=f"PrintMonitor\\{mon_name}",
                pid=None,
                reason=(
                    f"Print Monitor '{mon_name}' loads Driver DLL from outside System32: '{drv_str}'."
                ),
                evidence=rf"HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\{mon_name}\Driver = {drv_str}",
                mitre_techniques=["T1547.010"],
            )
        )
        entries.append(
            PersistenceEntry(
                name=str(mon_name),
                location="Print Monitor",
                command=drv_str,
                is_suspicious=True,
            )
        )

    # 8c. W32Time Time Providers (T1547.003)
    for prov_name, dll_val in (snap.get("time_providers") or {}).items():
        dll_str = str(dll_val or "").strip()
        if not dll_str:
            continue
        norm = dll_str.replace("/", "\\").lower()
        base = os.path.basename(norm)
        if base in TIME_PROVIDER_BUILTIN_ALLOWLIST and (
            "\\" not in norm
            or "\\windows\\system32\\" in norm
            or norm.startswith("%systemroot%\\system32\\")
        ):
            continue
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (System DLL)",
                process_name=f"TimeProvider\\{prov_name}",
                pid=None,
                reason=f"Non-standard W32Time TimeProvider DLL '{dll_str}' registered for '{prov_name}'.",
                evidence=(
                    rf"HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\{prov_name}\DllName = {dll_str}"
                ),
                mitre_techniques=["T1547.003"],
            )
        )
        entries.append(
            PersistenceEntry(
                name=str(prov_name),
                location="W32Time TimeProvider",
                command=dll_str,
                is_suspicious=True,
            )
        )

    return findings, entries


# ---------------------------------------------------------------------------
# 9. WMI Permanent Event Subscriptions (T1546.003)
# ---------------------------------------------------------------------------


def _query_wmi_subscriptions_raw(timeout: int = WMI_TIMEOUT_SECONDS) -> Dict[str, Any]:
    """Read-only PowerShell CIM query of root\\subscription (shell=False, timeout 6s)."""
    if os.name != "nt":
        return {}
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$ErrorActionPreference = 'SilentlyContinue'; "
        "$filters = @(Get-CimInstance -Namespace root\\subscription -ClassName __EventFilter | "
        "Select-Object Name, Query); "
        "$cmdConsumers = @(Get-CimInstance -Namespace root\\subscription -ClassName CommandLineEventConsumer | "
        "Select-Object Name, ExecutablePath, CommandLineTemplate); "
        "$scriptConsumers = @(Get-CimInstance -Namespace root\\subscription -ClassName ActiveScriptEventConsumer | "
        "Select-Object Name, ScriptingEngine, ScriptFileName, ScriptText); "
        "$bindings = @(Get-CimInstance -Namespace root\\subscription -ClassName __FilterToConsumerBinding | "
        "ForEach-Object { [PSCustomObject]@{ Filter = [string]$_.Filter; Consumer = [string]$_.Consumer } }); "
        "[PSCustomObject]@{ "
        "Filters = $filters; "
        "CommandLineConsumers = $cmdConsumers; "
        "ActiveScriptConsumers = $scriptConsumers; "
        "Bindings = $bindings "
        "} | ConvertTo-Json -Depth 4 -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        stdout = (proc.stdout or "").strip()
        if proc.returncode != 0 or not stdout or stdout.lower() == "null":
            return {}
        parsed = json.loads(stdout)
        return parsed if isinstance(parsed, dict) else {}
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError, Exception):
        return {}


def _as_dict_list(val: Any) -> List[Dict[str, Any]]:
    if isinstance(val, dict):
        return [val]
    if isinstance(val, list):
        return [x for x in val if isinstance(x, dict)]
    return []


def check_wmi_event_subscriptions(
    wmi_data: Optional[Dict[str, Any]] = None,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry]]:
    """Detect custom WMI Permanent Event Subscriptions in root\\subscription (T1546.003)."""
    parsed = wmi_data if wmi_data is not None else _query_wmi_subscriptions_raw()
    findings: List[AnomalyFinding] = []
    entries: List[PersistenceEntry] = []

    if not isinstance(parsed, dict):
        return findings, entries

    seen_consumers: Set[str] = set()

    for item in _as_dict_list(parsed.get("CommandLineConsumers")):
        name = str(item.get("Name") or "CommandLineEventConsumer").strip()
        cmd_tpl = str(item.get("CommandLineTemplate") or "").strip()
        exe_path = str(item.get("ExecutablePath") or "").strip()
        command = cmd_tpl or exe_path or "(CommandLineEventConsumer)"
        seen_consumers.add(name.lower())
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (WMI)",
                process_name=name,
                pid=None,
                reason="WMI CommandLineEventConsumer permanent subscription detected in root\\subscription.",
                evidence=f"[CommandLineEventConsumer] {name}: {command}",
                mitre_techniques=["T1546.003"],
            )
        )
        entries.append(
            PersistenceEntry(
                name=name,
                location="WMI Event Subscription",
                command=f"[CommandLineEventConsumer] {command}",
                is_suspicious=True,
            )
        )

    for item in _as_dict_list(parsed.get("ActiveScriptConsumers")):
        name = str(item.get("Name") or "ActiveScriptEventConsumer").strip()
        engine = str(item.get("ScriptingEngine") or "Script").strip()
        script_file = str(item.get("ScriptFileName") or "").strip()
        script_text = str(item.get("ScriptText") or "").strip()
        detail = (
            script_file
            or (script_text[:240] + ("..." if len(script_text) > 240 else ""))
            or "(ActiveScriptEventConsumer)"
        )
        seen_consumers.add(name.lower())
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (WMI)",
                process_name=name,
                pid=None,
                reason="WMI ActiveScriptEventConsumer permanent subscription detected in root\\subscription.",
                evidence=f"[ActiveScriptEventConsumer:{engine}] {name}: {detail}",
                mitre_techniques=["T1546.003"],
            )
        )
        entries.append(
            PersistenceEntry(
                name=name,
                location="WMI Event Subscription",
                command=f"[ActiveScriptEventConsumer:{engine}] {detail}",
                is_suspicious=True,
            )
        )

    for item in _as_dict_list(parsed.get("Bindings")):
        flt = str(item.get("Filter") or "").strip()
        cons = str(item.get("Consumer") or "").strip()
        if not flt and not cons:
            continue
        low_flt = flt.lower()
        low_cons = cons.lower()
        # Filter out built-in default Windows SCM Event Log Consumer / BVTFilter
        if ("scm event log consumer" in low_cons or "nteventlogeventconsumer" in low_cons) and (
            "scm event log filter" in low_flt or "bvtfilter" in low_flt
        ):
            continue
        if any(seen and seen in low_cons for seen in seen_consumers):
            continue
        bname = f"WMI Binding: {cons or flt}"[:80]
        evidence = f"Filter={flt} -> Consumer={cons}"
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence (WMI)",
                process_name=bname,
                pid=None,
                reason="Custom WMI __FilterToConsumerBinding permanent subscription detected in root\\subscription.",
                evidence=evidence,
                mitre_techniques=["T1546.003"],
            )
        )
        entries.append(
            PersistenceEntry(
                name=bname,
                location="WMI Event Subscription",
                command=evidence,
                is_suspicious=True,
            )
        )

    return findings, entries


# ---------------------------------------------------------------------------
# 10. Suspicious BITS Jobs (T1197)
# ---------------------------------------------------------------------------


def _parse_bitsadmin_verbose(stdout: str) -> List[Dict[str, Any]]:
    """Parse `bitsadmin /list /allusers /verbose` output into structured job dicts."""
    jobs: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None

    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_guid = re.match(r"^GUID:\s*(\{[^}]+\})\s+DISPLAY:\s*(.+)$", line, re.IGNORECASE)
        if m_guid:
            if current:
                jobs.append(current)
            current = {
                "JobId": m_guid.group(1),
                "DisplayName": m_guid.group(2).strip().strip("'"),
                "JobState": "",
                "NotifyCmdLine": "",
                "FileList": [],
            }
            continue
        if current is None:
            continue
        if line.upper().startswith("TYPE:") and "STATE:" in line.upper():
            m_st = re.search(r"STATE:\s*([A-Z_]+)", line, re.IGNORECASE)
            if m_st:
                current["JobState"] = m_st.group(1)
        elif line.upper().startswith("NOTIFICATION COMMAND LINE:"):
            val = line.split(":", 1)[1].strip()
            if val.lower() not in {"none", "(none)", ""}:
                current["NotifyCmdLine"] = val
        elif "->" in line and ("http://" in line.lower() or "https://" in line.lower()):
            parts = line.split("->", 1)
            remote = parts[0].strip().split()[-1] if parts[0].strip() else ""
            local = parts[1].strip()
            current["FileList"].append({"RemoteName": remote, "LocalName": local})

    if current:
        jobs.append(current)
    return jobs


def _query_bits_jobs_raw(timeout: int = BITS_TIMEOUT_SECONDS) -> List[Dict[str, Any]]:
    """Read-only query of BITS jobs via PowerShell Get-BitsTransfer with bitsadmin fallback."""
    if os.name != "nt":
        return []

    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$ErrorActionPreference = 'SilentlyContinue'; "
        "$jobs = @(Get-BitsTransfer -AllUsers | ForEach-Object { "
        "  $files = @($_.FileList | ForEach-Object { @{ RemoteName=[string]$_.RemoteName; LocalName=[string]$_.LocalName } }); "
        "  [PSCustomObject]@{ "
        "    JobId=[string]$_.JobId; DisplayName=[string]$_.DisplayName; JobState=[string]$_.JobState; "
        "    NotifyCmdLine=[string]$_.NotifyCmdLine; FileList=$files "
        "  } "
        "}); "
        "$jobs | ConvertTo-Json -Depth 4 -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        stdout = (proc.stdout or "").strip()
        if proc.returncode == 0 and stdout and stdout.lower() != "null":
            parsed = json.loads(stdout)
            return _as_dict_list(parsed)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError, Exception):
        pass

    # Fallback: bitsadmin /list /allusers /verbose
    try:
        proc_fb = subprocess.run(
            ["bitsadmin", "/list", "/allusers", "/verbose"],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc_fb.returncode == 0 and proc_fb.stdout:
            return _parse_bitsadmin_verbose(proc_fb.stdout)
    except (subprocess.TimeoutExpired, OSError, Exception):
        pass

    return []


def check_bits_jobs(
    bits_jobs: Optional[Sequence[Dict[str, Any]]] = None,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry]]:
    """Detect suspicious BITS jobs with NotifyCmdLine persistence or raw-IP/staging downloads (T1197)."""
    jobs = list(bits_jobs) if bits_jobs is not None else _query_bits_jobs_raw()
    findings: List[AnomalyFinding] = []
    entries: List[PersistenceEntry] = []

    for job in jobs:
        if not isinstance(job, dict):
            continue
        display_name = str(job.get("DisplayName") or job.get("JobId") or "BITSJob").strip()
        notify_cmd = str(job.get("NotifyCmdLine") or job.get("SetNotifyCmdLine") or "").strip()
        if notify_cmd.lower() in {"none", "(none)"}:
            notify_cmd = ""

        file_list = _as_dict_list(job.get("FileList"))
        remote_urls = [str(f.get("RemoteName") or "").strip() for f in file_list if f.get("RemoteName")]
        local_paths = [str(f.get("LocalName") or "").strip() for f in file_list if f.get("LocalName")]

        has_raw_ip = any(bool(_RAW_IP_URL_RE.search(u)) for u in remote_urls)
        has_staging = any(
            bool(_contains_any(p, STAGING_PATH_MARKERS) or "\\appdata\\" in p.replace("/", "\\").lower())
            for p in local_paths
        )

        if not (notify_cmd or has_raw_ip or has_staging):
            continue

        reasons: List[str] = []
        if notify_cmd:
            reasons.append(f"NotifyCmdLine configured ('{notify_cmd}')")
        if has_raw_ip:
            reasons.append("download from raw IP URL")
        if has_staging:
            reasons.append("target file in staging directory")

        severity = "High" if (notify_cmd or (has_raw_ip and has_staging)) else "Medium"
        ev_parts: List[str] = [f"Job={display_name}"]
        if notify_cmd:
            ev_parts.append(f"NotifyCmdLine={notify_cmd}")
        if remote_urls:
            ev_parts.append(f"Remote={remote_urls[0]}")
        if local_paths:
            ev_parts.append(f"Local={local_paths[0]}")
        evidence = " | ".join(ev_parts)

        findings.append(
            AnomalyFinding(
                severity=severity,
                category="Persistence (BITS Job)",
                process_name=display_name,
                pid=None,
                reason=f"Suspicious BITS job '{display_name}': {'; '.join(reasons)}.",
                evidence=evidence,
                mitre_techniques=["T1197"],
            )
        )
        entries.append(
            PersistenceEntry(
                name=display_name,
                location="BITS Job",
                command=notify_cmd or evidence,
                is_suspicious=True,
            )
        )

    return findings, entries


# ---------------------------------------------------------------------------
# Combined Entrypoints (Module 3 Fast Checks & Agent Tool #14 Full Audit)
# ---------------------------------------------------------------------------


def run_fast_persistence_hunt() -> Tuple[List[AnomalyFinding], List[PersistenceEntry]]:
    """Run fast (< 1.5s) Registry & filesystem persistence detectors (Vectors 1-8) for Module 3."""
    all_findings: List[AnomalyFinding] = []
    all_entries: List[PersistenceEntry] = []

    fast_detectors: Tuple[Callable[[], Tuple[List[AnomalyFinding], List[PersistenceEntry]]], ...] = (
        check_ifeo_and_silent_process_exit,
        check_winlogon_hijacking,
        check_appinit_and_appcert_dlls,
        check_scheduled_tasks_xml,
        check_hkcu_com_hijacking,
        check_powershell_profiles,
        check_logon_script_and_active_setup,
        check_system_dll_persistence,
    )

    for detector in fast_detectors:
        try:
            f_list, e_list = detector()
            all_findings.extend(f_list)
            all_entries.extend(e_list)
        except Exception:
            continue

    return all_findings, all_entries


def inspect_advanced_persistence() -> Dict[str, Any]:
    """Full 10-vector read-only Advanced Persistence Hunt for Agent Tool #14 with username redaction."""
    vector_runners: Tuple[
        Tuple[str, Callable[[], Tuple[List[AnomalyFinding], List[PersistenceEntry]]]],
        ...,
    ] = (
        ("ifeo_silent_exit", check_ifeo_and_silent_process_exit),
        ("winlogon_hijacking", check_winlogon_hijacking),
        ("appinit_appcert_dlls", check_appinit_and_appcert_dlls),
        ("scheduled_tasks_xml", check_scheduled_tasks_xml),
        ("hkcu_com_hijacking", check_hkcu_com_hijacking),
        ("powershell_profiles", check_powershell_profiles),
        ("logon_active_setup", check_logon_script_and_active_setup),
        ("system_dll_persistence", check_system_dll_persistence),
        ("wmi_subscriptions", check_wmi_event_subscriptions),
        ("bits_jobs", check_bits_jobs),
    )

    vectors: Dict[str, List[Dict[str, Any]]] = {}
    counts: Dict[str, int] = {}
    total_findings = 0
    high_risk_count = 0

    for key, runner in vector_runners:
        try:
            f_list, _ = runner()
        except Exception:
            f_list = []
        serialized = [f.model_dump() for f in f_list]
        vectors[key] = serialized
        counts[key] = len(serialized)
        total_findings += len(serialized)
        high_risk_count += sum(1 for f in f_list if f.severity in ("Critical", "High"))

    payload: Dict[str, Any] = {
        "vectors": vectors,
        "summary": {
            "total_findings": total_findings,
            "high_risk_count": high_risk_count,
            "vectors_checked": len(vector_runners),
            "counts_by_vector": counts,
        },
    }
    return mask_windows_usernames(payload)
