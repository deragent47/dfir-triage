import ctypes
from datetime import datetime, timezone
import glob
import ipaddress
import json
import os
import re
import struct
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

import psutil

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore

from backend.schemas import (
    AnomalyFinding,
    AnomalyScanResponse,
    ExecutionArtifactEntry,
    PersistenceEntry,
)

OFFICE_APPS: Set[str] = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrord32.exe",
}

LOLBIN_CHILDREN: Set[str] = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
}

BROWSER_APPS: Set[str] = {
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
}

BROWSER_SUSPICIOUS_CHILDREN: Set[str] = {
    "cmd.exe",
    "powershell.exe",
    "mshta.exe",
}

NETWORK_LOLBINS: Set[str] = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "certutil.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "bitsadmin.exe",
}

SYSTEM32_CRITICAL_PROCESSES: Set[str] = {
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "wininit.exe",
    "winlogon.exe",
    "smss.exe",
}

EXPECTED_SYSTEM32_DIR = os.path.normcase(os.path.normpath(r"C:\Windows\System32"))
EXPECTED_WINDOWS_DIR = os.path.normcase(os.path.normpath(r"C:\Windows"))

STAGING_PATH_MARKERS: Tuple[str, ...] = (
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\$recycle.bin\\",
    "\\downloads\\",
)

PERSISTENCE_SUSPICIOUS_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\users\\public\\",
    "powershell",
    "cmd.exe",
    "wscript",
    "mshta",
)

SCHEDULED_TASK_SUSPICIOUS_MARKERS: Tuple[str, ...] = (
    "powershell",
    "pwsh",
    "cmd.exe",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "\\temp\\",
    "\\appdata\\",
    "\\users\\public\\",
)

ENCODED_PS_PATTERN = re.compile(
    r"(?i)(?:(?:^|\s)-enc(?:odedcommand)?(?:\s|$)|frombase64string)"
)

HIGH_RISK_CMDLINE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("vssadmin delete shadows", re.compile(r"(?i)\bvssadmin(?:\.exe)?\s+delete\s+shadows\b")),
    ("wmic shadowcopy delete", re.compile(r"(?i)\bwmic(?:\.exe)?\b.*\bshadowcopy\s+delete\b")),
    ("wbadmin delete catalog", re.compile(r"(?i)\bwbadmin(?:\.exe)?\s+delete\s+catalog\b")),
    ("wevtutil cl", re.compile(r"(?i)\bwevtutil(?:\.exe)?\s+cl\b")),
    (
        "bcdedit /set recovery/boot tampering",
        re.compile(
            r"(?i)\bbcdedit(?:\.exe)?\b.*\s/set\b.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)"
        ),
    ),
    ("mimikatz", re.compile(r"(?i)mimikatz")),
    ("sekurlsa", re.compile(r"(?i)sekurlsa")),
)

MEDIUM_RISK_CMDLINE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("certutil -urlcache/-decode", re.compile(r"(?i)\bcertutil(?:\.exe)?\b.*(?:\s[-/](?:urlcache|decode)\b)")),
    ("bitsadmin /transfer", re.compile(r"(?i)\bbitsadmin(?:\.exe)?\b.*\s/transfer\b")),
    ("mshta remote URL", re.compile(r"(?i)\bmshta(?:\.exe)?\b.*https?://")),
    (
        "powershell download/IEX",
        re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b.*(?:downloadstring|iex\s*\(|invoke-expression)"),
    ),
)

HOSTS_FILE_PATH = r"C:\Windows\System32\drivers\etc\hosts"

WMI_SUBSCRIPTION_TIMEOUT_SECONDS = 8

IFEO_CRITICAL_TARGETS: Set[str] = {
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "narrator.exe",
    "magnify.exe",
    "taskmgr.exe",
    "cmd.exe",
}

WINLOGON_EXPECTED_SHELL = "explorer.exe"
WINLOGON_EXPECTED_USERINIT = r"c:\windows\system32\userinit.exe"

SEVERITY_ORDER: Dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
}


def map_mitre_techniques(
    category: str,
    reason: str = "",
    evidence: str = "",
    process_name: str = "",
) -> List[str]:
    """Deterministically map a Module 3 anomaly finding to MITRE ATT&CK technique IDs."""
    cat = (category or "").lower()
    rsn = (reason or "").lower()
    evd = (evidence or "").lower()
    proc = (process_name or "").lower()
    combined = f"{rsn} {evd} {proc}"

    techniques: List[str] = []

    def _add(*ids: str) -> None:
        for tid in ids:
            if tid not in techniques:
                techniques.append(tid)

    # Office / PDF spawning shell or script
    if "office/pdf" in rsn or "office/document" in rsn:
        _add("T1566.001", "T1059")

    # Masquerading or svchost non-services.exe parent
    if cat == "process masquerading" or (
        "svchost.exe" in rsn and "services.exe" in rsn
    ):
        _add("T1036.005")

    # Credential dumping: rundll32 comsvcs MiniDump / Mimikatz / sekurlsa / lsass child
    if "comsvcs" in combined and "minidump" in combined:
        _add("T1003.001")
    elif "mimikatz" in combined or "sekurlsa" in combined or "lsass.exe" in rsn:
        _add("T1003.001")

    # Registry credential hive dumping: reg save SAM/SYSTEM/SECURITY
    if "reg.exe saving sensitive credential registry hive" in rsn or (
        "save" in evd and any(h in evd for h in ("hklm\\sam", "hklm\\system", "hklm\\security"))
    ):
        _add("T1003.002")

    # Ransomware precursors: vssadmin / wbadmin / bcdedit / wmic shadowcopy
    if any(
        tok in combined
        for tok in (
            "vssadmin",
            "shadowcopy delete",
            "wbadmin",
            "bcdedit",
            "volume shadow copies",
            "backup catalog",
        )
    ):
        _add("T1490")

    # Event log clearing via wevtutil
    if "wevtutil" in combined:
        _add("T1070.001")

    # PowerShell obfuscation / download / execution
    if (
        "powershell" in rsn
        or "encoded powershell" in rsn
        or (proc in ("powershell.exe", "pwsh.exe") and cat in ("lolbin abuse", "suspicious command line"))
    ):
        _add("T1059.001")

    # Ingress Tool Transfer: certutil / bitsadmin
    if "certutil" in combined or "bitsadmin" in combined:
        _add("T1105")

    # Signed Binary Proxy Execution: mshta
    if "mshta" in combined:
        _add("T1218.005")

    # Signed Binary Proxy Execution: rundll32 non-standard DLL (when not comsvcs MiniDump)
    if "rundll32" in combined and "comsvcs" not in combined:
        _add("T1218.011")

    # Persistence mappings
    if cat == "persistence":
        if "wmi" in rsn or "root\\subscription" in rsn:
            _add("T1546.003")
        elif "ifeo" in rsn or "debugger" in rsn:
            _add("T1546.012")
        elif "winlogon" in rsn or "winlogon\\" in proc:
            _add("T1547.004")
        elif "scheduled task" in rsn:
            _add("T1053.005")
        elif "autorun registry" in rsn or "startup" in rsn:
            _add("T1547.001")

    # Hosts file hijacking
    if cat == "hosts file anomaly" or "hosts file" in rsn:
        _add("T1565.001")

    # Removable media & USB hardware audit
    if "removable media" in cat or "usb" in cat:
        _add("T1091")
        if "exfil" in rsn or "staging" in rsn or "usbstor" in combined:
            _add("T1052.001")
        if "pnp" in combined or "hardware" in combined:
            _add("T1200")

    return techniques


KNOWN_APP_EDGE_WEBVIEW2_TOKENS: Tuple[str, ...] = (
    "msedgewebview2.exe",
    "ebwebview",
    "olk.exe",
    "onedrive.exe",
)

KNOWN_APP_ELECTRON_TOKENS: Tuple[str, ...] = (
    "antigravity.exe",
    "code.exe",
    "discord.exe",
    "slack.exe",
    "teams.exe",
    "ollama app.exe",
)

KNOWN_APP_REMOTE_ADMIN_TOKENS: Tuple[str, ...] = (
    "anydesk.exe",
    "teamviewer.exe",
    "rustdesk.exe",
    "screenconnect",
)

_KNOWN_APP_WEB_BROWSER_RE = re.compile(
    r"(?i)(?:^|[^a-z0-9])(?:helium|chrome|msedge|edge|brave|opera|vivaldi|zen|firefox)(?:\.exe)?(?:$|[^a-z0-9])"
)


def detect_known_app_key(
    process_name: str = "",
    evidence: str = "",
    reason: str = "",
) -> Optional[str]:
    """Tag findings involving well-known legitimate/dual-use apps with a clean known_app_key."""
    proc = (process_name or "").strip().lower()
    evd = (evidence or "").strip().lower()
    rsn = (reason or "").strip().lower()

    # 1. Check process_name first (most specific signal)
    if proc:
        if any(tok in proc for tok in KNOWN_APP_EDGE_WEBVIEW2_TOKENS):
            return "edge_webview2"
        if any(tok in proc for tok in KNOWN_APP_ELECTRON_TOKENS):
            return "electron_app"
        if any(tok in proc for tok in KNOWN_APP_REMOTE_ADMIN_TOKENS):
            return "remote_admin"
        if _KNOWN_APP_WEB_BROWSER_RE.search(proc):
            return "web_browser"

    # 2. Fallback to evidence / reason for non-process or path-based findings
    combined = f"{evd} {rsn}".strip()
    if combined:
        if any(tok in combined for tok in KNOWN_APP_EDGE_WEBVIEW2_TOKENS):
            return "edge_webview2"
        if any(tok in combined for tok in KNOWN_APP_ELECTRON_TOKENS):
            return "electron_app"
        if any(tok in combined for tok in KNOWN_APP_REMOTE_ADMIN_TOKENS):
            return "remote_admin"
        # Only tag web_browser from evidence if process_name is empty or non-executable label
        if (not proc or not proc.endswith(".exe")) and _KNOWN_APP_WEB_BROWSER_RE.search(evd):
            return "web_browser"

    return None


def _apply_known_app_tags(findings: List[AnomalyFinding]) -> List[AnomalyFinding]:
    """Populate known_app_key on any AnomalyFinding matching a well-known legitimate/dual-use app."""
    for finding in findings:
        if not finding.known_app_key:
            finding.known_app_key = detect_known_app_key(
                process_name=finding.process_name,
                evidence=finding.evidence,
                reason=finding.reason,
            )
    return findings


def _apply_mitre_tags(findings: List[AnomalyFinding]) -> List[AnomalyFinding]:
    """Ensure every AnomalyFinding has deterministic MITRE ATT&CK and known-app tags populated."""
    for finding in findings:
        if not finding.mitre_techniques:
            finding.mitre_techniques = map_mitre_techniques(
                category=finding.category,
                reason=finding.reason,
                evidence=finding.evidence,
                process_name=finding.process_name,
            )
    return _apply_known_app_tags(findings)


def _collect_processes() -> Dict[int, Dict[str, object]]:
    """Collect a snapshot of running processes without failing on restricted processes."""
    proc_map: Dict[int, Dict[str, object]] = {}

    for proc in psutil.process_iter():
        try:
            pid = proc.pid
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue

        name = ""
        ppid: Optional[int] = None
        exe = ""
        cmdline_list: List[str] = []

        try:
            name = proc.name() or ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            pass

        try:
            ppid = proc.ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            pass

        try:
            exe = proc.exe() or ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            pass

        try:
            raw_cmd = proc.cmdline()
            if isinstance(raw_cmd, list):
                cmdline_list = [str(part) for part in raw_cmd if part]
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            pass

        proc_map[pid] = {
            "pid": pid,
            "ppid": ppid,
            "name": name or f"PID-{pid}",
            "exe": exe,
            "cmdline": " ".join(cmdline_list).strip(),
        }

    return proc_map


def _check_process_anomalies(proc_map: Dict[int, Dict[str, object]]) -> List[AnomalyFinding]:
    """Detect suspicious parent-child relationships, masquerading, dangerous cmdlines, and staging paths."""
    findings: List[AnomalyFinding] = []

    for pid, info in proc_map.items():
        name = str(info["name"])
        name_lower = name.lower()
        ppid = info["ppid"]
        exe = str(info["exe"])
        cmdline = str(info["cmdline"])

        parent_info = proc_map.get(ppid) if isinstance(ppid, int) else None
        parent_name = str(parent_info["name"]) if parent_info else ""
        parent_lower = parent_name.lower()

        # 1. Parent-Child Anomaly checks
        if parent_info and parent_lower:
            if parent_lower in OFFICE_APPS and name_lower in LOLBIN_CHILDREN:
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Parent-Child Anomaly",
                        process_name=name,
                        pid=pid,
                        reason=(
                            f"Office/document process '{parent_name}' (PID {ppid}) "
                            f"spawned suspicious LOLBin/shell '{name}'."
                        ),
                        evidence=cmdline or exe or f"{parent_name} (PID {ppid}) -> {name} (PID {pid})",
                    )
                )

            if name_lower == "svchost.exe" and parent_lower != "services.exe":
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Parent-Child Anomaly",
                        process_name=name,
                        pid=pid,
                        reason=(
                            f"svchost.exe spawned by unexpected parent '{parent_name}' "
                            f"(PID {ppid}) instead of services.exe."
                        ),
                        evidence=cmdline or exe or f"{parent_name} (PID {ppid}) -> {name} (PID {pid})",
                    )
                )

            if name_lower in {"lsass.exe", "services.exe"} and parent_lower != "wininit.exe":
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Parent-Child Anomaly",
                        process_name=name,
                        pid=pid,
                        reason=(
                            f"Critical system process '{name}' spawned by unexpected parent "
                            f"'{parent_name}' (PID {ppid}) instead of wininit.exe."
                        ),
                        evidence=cmdline or exe or f"{parent_name} (PID {ppid}) -> {name} (PID {pid})",
                    )
                )

            if parent_lower in BROWSER_APPS and name_lower in BROWSER_SUSPICIOUS_CHILDREN:
                findings.append(
                    AnomalyFinding(
                        severity="Medium",
                        category="Parent-Child Anomaly",
                        process_name=name,
                        pid=pid,
                        reason=(
                            f"Web browser '{parent_name}' (PID {ppid}) spawned "
                            f"command/script interpreter '{name}'."
                        ),
                        evidence=cmdline or exe or f"{parent_name} (PID {ppid}) -> {name} (PID {pid})",
                    )
                )

        # Encoded PowerShell command line check
        if cmdline and ENCODED_PS_PATTERN.search(cmdline):
            findings.append(
                AnomalyFinding(
                    severity="Medium",
                    category="Parent-Child Anomaly",
                    process_name=name,
                    pid=pid,
                    reason="Encoded PowerShell argument or Base64 decoding detected in process command line.",
                    evidence=cmdline,
                )
            )

        # 2. Process Masquerading check
        if exe:
            norm_exe = os.path.normcase(os.path.normpath(exe))
            exe_dir = os.path.dirname(norm_exe)

            if name_lower in SYSTEM32_CRITICAL_PROCESSES and exe_dir != EXPECTED_SYSTEM32_DIR:
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Process Masquerading",
                        process_name=name,
                        pid=pid,
                        reason=(
                            f"Critical system process '{name}' is executing outside "
                            f"C:\\Windows\\System32\\."
                        ),
                        evidence=exe,
                    )
                )
            elif name_lower == "explorer.exe" and exe_dir != EXPECTED_WINDOWS_DIR:
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Process Masquerading",
                        process_name=name,
                        pid=pid,
                        reason="explorer.exe is executing outside C:\\Windows\\.",
                        evidence=exe,
                    )
                )

        # 3. Dangerous LOLBin & Attack Command Line check
        if cmdline:
            normalized_cmd = " ".join(cmdline.split())

            high_matches = [
                label for label, pattern in HIGH_RISK_CMDLINE_PATTERNS if pattern.search(normalized_cmd)
            ]
            if high_matches:
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Suspicious Command Line",
                        process_name=name,
                        pid=pid,
                        reason=f"High-risk attack command pattern detected: {', '.join(high_matches)}.",
                        evidence=cmdline,
                    )
                )

            medium_matches = [
                label for label, pattern in MEDIUM_RISK_CMDLINE_PATTERNS if pattern.search(normalized_cmd)
            ]
            if medium_matches:
                findings.append(
                    AnomalyFinding(
                        severity="Medium",
                        category="Suspicious Command Line",
                        process_name=name,
                        pid=pid,
                        reason=f"Suspicious LOLBin command pattern detected: {', '.join(medium_matches)}.",
                        evidence=cmdline,
                    )
                )

        # 4. Suspicious Execution Path check
        if exe:
            norm_exe_lower = os.path.normpath(exe).lower()
            for marker in STAGING_PATH_MARKERS:
                if marker in norm_exe_lower:
                    findings.append(
                        AnomalyFinding(
                            severity="Medium",
                            category="Suspicious Path",
                            process_name=name,
                            pid=pid,
                            reason=f"Process executing from high-risk staging directory ({marker.strip(chr(92))}).",
                            evidence=exe,
                        )
                    )
                    break

    return _apply_mitre_tags(findings)


# ---------------------------------------------------------------------------
# v2.0 Phase 1: IOA Behavioral Process Hunting (Parent-Child & LOLBin Abuse)
# ---------------------------------------------------------------------------

IOA_OFFICE_PDF_PARENTS: Set[str] = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "msaccess.exe",
    "acrord32.exe",
}

IOA_OFFICE_SUSPICIOUS_CHILDREN: Set[str] = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "certutil.exe",
    "rundll32.exe",
    "regsvr32.exe",
}

IOA_WMI_WEB_PARENTS: Set[str] = {
    "wmiprvse.exe",
    "w3wp.exe",
}

IOA_WMI_WEB_CHILDREN: Set[str] = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "mshta.exe",
}

_LOLBIN_CERTUTIL_RE = re.compile(r"(?i)(?:^|\s)[-/](?:urlcache|split|decode|encode)(?:\s|$)")
_LOLBIN_MSHTA_RE = re.compile(r"(?i)(?:https?://|javascript:|vbscript:)")
_LOLBIN_RUNDLL32_COMSVCS_RE = re.compile(r"(?i)comsvcs(?:\.dll)?.*minidump|minidump.*comsvcs(?:\.dll)?")
_LOLBIN_RUNDLL32_STAGING_RE = re.compile(r"(?i)(?:\\temp\\|\\appdata\\|\\users\\public\\)")
_LOLBIN_VSSADMIN_RE = re.compile(r"(?i)\bdelete\s+shadows\b")
_LOLBIN_WBADMIN_RE = re.compile(r"(?i)\bdelete\s+catalog\b")
_LOLBIN_BCDEDIT_RE = re.compile(r"(?i)(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)")
_LOLBIN_BITSADMIN_RE = re.compile(r"(?i)(?:^|\s)/transfer(?:\s|$)")
_LOLBIN_REG_SAVE_HIVE_RE = re.compile(r"(?i)\bsave\b.*\bhklm\\(?:sam|system|security)\b")
_LOLBIN_POWERSHELL_RE = re.compile(
    r"(?i)(?:(?:^|\s)-enc(?:odedcommand)?(?:\s|$)|frombase64string|downloadstring|invoke-expression|\biex\b|add-mppreference)"
)


def _hunt_behavioral_process_anomalies(
    processes: Union[Dict[int, Dict[str, object]], List[Dict[str, object]]],
) -> List[AnomalyFinding]:
    """IOA-style behavioral hunting for Parent-Child process anomalies and LOLBin command-line abuse."""
    if isinstance(processes, list):
        proc_map: Dict[int, Dict[str, object]] = {}
        for item in processes:
            if not isinstance(item, dict):
                continue
            pid_val = item.get("pid")
            if isinstance(pid_val, int):
                proc_map[pid_val] = item
    else:
        proc_map = processes or {}

    findings: List[AnomalyFinding] = []

    for pid, info in proc_map.items():
        name = str(info.get("name") or "")
        name_lower = name.lower()
        ppid = info.get("ppid")
        exe = str(info.get("exe") or "")
        cmdline = str(info.get("cmdline") or "")
        normalized_cmd = " ".join(cmdline.split())

        parent_info = proc_map.get(ppid) if isinstance(ppid, int) else None
        parent_name = str(parent_info.get("name") or "") if parent_info else ""
        parent_lower = parent_name.lower()

        # --- 1. Parent-Child Process Tree Rules ---
        if parent_info and parent_lower:
            if parent_lower in IOA_OFFICE_PDF_PARENTS and name_lower in IOA_OFFICE_SUSPICIOUS_CHILDREN:
                findings.append(
                    AnomalyFinding(
                        severity="Critical",
                        category="Parent-Child Anomaly",
                        process_name=name,
                        pid=pid,
                        reason=(
                            f"Office/PDF application '{parent_name}' (PID {ppid}) spawned "
                            f"shell/script engine '{name}'."
                        ),
                        evidence=cmdline or exe or f"{parent_name} (PID {ppid}) -> {name} (PID {pid})",
                    )
                )

            if name_lower == "svchost.exe" and parent_lower != "services.exe":
                findings.append(
                    AnomalyFinding(
                        severity="Critical",
                        category="Parent-Child Anomaly",
                        process_name=name,
                        pid=pid,
                        reason=(
                            f"svchost.exe parent is '{parent_name}' (PID {ppid}) instead of services.exe."
                        ),
                        evidence=cmdline or exe or f"{parent_name} (PID {ppid}) -> {name} (PID {pid})",
                    )
                )

            if parent_lower == "lsass.exe":
                findings.append(
                    AnomalyFinding(
                        severity="Critical",
                        category="Parent-Child Anomaly",
                        process_name=name,
                        pid=pid,
                        reason=f"lsass.exe (PID {ppid}) unexpectedly spawned child process '{name}'.",
                        evidence=cmdline or exe or f"lsass.exe (PID {ppid}) -> {name} (PID {pid})",
                    )
                )

            if parent_lower in IOA_WMI_WEB_PARENTS and name_lower in IOA_WMI_WEB_CHILDREN:
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Parent-Child Anomaly",
                        process_name=name,
                        pid=pid,
                        reason=(
                            f"WMI/Web worker '{parent_name}' (PID {ppid}) spawned '{name}' "
                            "(potential lateral movement or webshell)."
                        ),
                        evidence=cmdline or exe or f"{parent_name} (PID {ppid}) -> {name} (PID {pid})",
                    )
                )

        # --- 2. LOLBin Command-Line Abuse Rules ---
        if not normalized_cmd:
            continue

        if (name_lower == "certutil.exe" or re.search(r"(?i)\bcertutil(?:\.exe)?\b", normalized_cmd)) and _LOLBIN_CERTUTIL_RE.search(normalized_cmd):
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="LOLBin Abuse",
                    process_name=name,
                    pid=pid,
                    reason="certutil.exe invoked with suspicious download/encoding flag (-urlcache/-split/-decode/-encode).",
                    evidence=cmdline,
                )
            )

        if (name_lower == "mshta.exe" or re.search(r"(?i)\bmshta(?:\.exe)?\b", normalized_cmd)) and _LOLBIN_MSHTA_RE.search(normalized_cmd):
            findings.append(
                AnomalyFinding(
                    severity="Critical",
                    category="LOLBin Abuse",
                    process_name=name,
                    pid=pid,
                    reason="mshta.exe executing remote URL or inline script payload (http/https/javascript/vbscript).",
                    evidence=cmdline,
                )
            )

        if name_lower == "rundll32.exe" or re.search(r"(?i)\brundll32(?:\.exe)?\b", normalized_cmd):
            if _LOLBIN_RUNDLL32_COMSVCS_RE.search(normalized_cmd):
                findings.append(
                    AnomalyFinding(
                        severity="Critical",
                        category="LOLBin Abuse",
                        process_name=name,
                        pid=pid,
                        reason="rundll32.exe invoking comsvcs.dll MiniDump (LSASS credential dumping attempt).",
                        evidence=cmdline,
                    )
                )
            elif _LOLBIN_RUNDLL32_STAGING_RE.search(normalized_cmd):
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="LOLBin Abuse",
                        process_name=name,
                        pid=pid,
                        reason="rundll32.exe loading DLL from user-writable staging directory (\\Temp\\, \\AppData\\, or \\Users\\Public\\).",
                        evidence=cmdline,
                    )
                )

        if (name_lower == "vssadmin.exe" or re.search(r"(?i)\bvssadmin(?:\.exe)?\b", normalized_cmd)) and _LOLBIN_VSSADMIN_RE.search(normalized_cmd):
            findings.append(
                AnomalyFinding(
                    severity="Critical",
                    category="LOLBin Abuse",
                    process_name=name,
                    pid=pid,
                    reason="Ransomware precursor: vssadmin.exe deleting Volume Shadow Copies.",
                    evidence=cmdline,
                )
            )
        if (name_lower == "wbadmin.exe" or re.search(r"(?i)\bwbadmin(?:\.exe)?\b", normalized_cmd)) and _LOLBIN_WBADMIN_RE.search(normalized_cmd):
            findings.append(
                AnomalyFinding(
                    severity="Critical",
                    category="LOLBin Abuse",
                    process_name=name,
                    pid=pid,
                    reason="Ransomware precursor: wbadmin.exe deleting backup catalog.",
                    evidence=cmdline,
                )
            )
        if (name_lower == "bcdedit.exe" or re.search(r"(?i)\bbcdedit(?:\.exe)?\b", normalized_cmd)) and _LOLBIN_BCDEDIT_RE.search(normalized_cmd):
            findings.append(
                AnomalyFinding(
                    severity="Critical",
                    category="LOLBin Abuse",
                    process_name=name,
                    pid=pid,
                    reason="Ransomware precursor: bcdedit.exe disabling Windows recovery or boot error handling.",
                    evidence=cmdline,
                )
            )

        if (name_lower == "bitsadmin.exe" or re.search(r"(?i)\bbitsadmin(?:\.exe)?\b", normalized_cmd)) and _LOLBIN_BITSADMIN_RE.search(normalized_cmd):
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="LOLBin Abuse",
                    process_name=name,
                    pid=pid,
                    reason="bitsadmin.exe invoked with /transfer for background file download/staging.",
                    evidence=cmdline,
                )
            )

        if (name_lower == "reg.exe" or re.search(r"(?i)\breg(?:\.exe)?\b", normalized_cmd)) and _LOLBIN_REG_SAVE_HIVE_RE.search(normalized_cmd):
            findings.append(
                AnomalyFinding(
                    severity="Critical",
                    category="LOLBin Abuse",
                    process_name=name,
                    pid=pid,
                    reason="reg.exe saving sensitive credential registry hive (SAM/SYSTEM/SECURITY).",
                    evidence=cmdline,
                )
            )

        if (name_lower in {"powershell.exe", "pwsh.exe"} or re.search(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b", normalized_cmd)) and _LOLBIN_POWERSHELL_RE.search(normalized_cmd):
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="LOLBin Abuse",
                    process_name=name,
                    pid=pid,
                    reason="PowerShell invoked with obfuscated, download, execution, or Defender evasion flags.",
                    evidence=cmdline,
                )
            )

    return _apply_mitre_tags(findings)


def _is_suspicious_persistence_command(command: str) -> bool:
    lower_cmd = (command or "").lower()
    return any(marker in lower_cmd for marker in PERSISTENCE_SUSPICIOUS_MARKERS)


def _is_suspicious_scheduled_task_command(command: str) -> bool:
    lower_cmd = (command or "").lower()
    return any(marker in lower_cmd for marker in SCHEDULED_TASK_SUSPICIOUS_MARKERS)


COM_HANDLER_SUSPICIOUS_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\appdata\\",
    "\\users\\public\\",
)


def _normalize_clsid(class_id: str) -> str:
    cid = (class_id or "").strip()
    if cid and not (cid.startswith("{") and cid.endswith("}")):
        cid = f"{{{cid.strip('{}')}}}"
    return cid


def _resolve_com_handler(class_id: str) -> Tuple[Optional[str], bool]:
    """Resolve a COM ClassId to its backing server path via winreg.

    Returns (resolved_path, is_hkcu_override).
    """
    if winreg is None:
        return None, False

    cid = _normalize_clsid(class_id)
    if not cid:
        return None, False

    lookup_targets = [
        (winreg.HKEY_CURRENT_USER, rf"SOFTWARE\Classes\CLSID\{cid}\InprocServer32", True),
        (winreg.HKEY_CURRENT_USER, rf"SOFTWARE\Classes\CLSID\{cid}\LocalServer32", True),
        (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Classes\CLSID\{cid}\InprocServer32", False),
        (winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Classes\CLSID\{cid}\LocalServer32", False),
    ]

    for hive, subkey, is_hkcu in lookup_targets:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, "")
                resolved = str(val).strip()
                if resolved:
                    return resolved, is_hkcu
        except (FileNotFoundError, PermissionError, OSError):
            continue

    return None, False


def _format_com_handler_command(class_id: str, resolved_path: Optional[str]) -> str:
    cid = _normalize_clsid(class_id)
    if resolved_path:
        return f"COM Handler: {cid} -> {resolved_path}"
    return f"COM Handler: {cid}"


def _is_suspicious_com_handler(resolved_path: Optional[str], is_hkcu_override: bool) -> bool:
    if is_hkcu_override:
        return True
    if not resolved_path:
        return False
    lower_path = os.path.normpath(resolved_path).lower()
    return any(marker in lower_path for marker in COM_HANDLER_SUSPICIOUS_MARKERS)


def _check_scheduled_tasks() -> Tuple[List[PersistenceEntry], List[AnomalyFinding]]:
    """Query active non-Microsoft Windows Scheduled Tasks via a single timeout-protected PowerShell call."""
    entries: List[PersistenceEntry] = []
    findings: List[AnomalyFinding] = []

    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | "
        "Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\\Microsoft\\*' } | "
        "ForEach-Object { "
        "$act = $_.Actions | Select-Object -First 1; "
        "$exec = if ($act -and $act.PSObject.Properties['Execute'] -and $act.Execute) { [string]$act.Execute } else { '' }; "
        "$args = if ($act -and $act.PSObject.Properties['Arguments'] -and $act.Arguments) { [string]$act.Arguments } else { '' }; "
        "$cid = if (-not $exec -and $act -and $act.PSObject.Properties['ClassId'] -and $act.ClassId) { [string]$act.ClassId } else { '' }; "
        "$data = if (-not $exec -and $act -and $act.PSObject.Properties['Data'] -and $act.Data) { [string]$act.Data } else { '' }; "
        "[PSCustomObject]@{ "
        "TaskName = [string]$_.TaskName; "
        "TaskPath = [string]$_.TaskPath; "
        "Execute = $exec; "
        "Arguments = $args; "
        "ClassId = $cid; "
        "Data = $data "
        "} }); "
        "$tasks | ConvertTo-Json -Compress"
    )

    try:
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_script,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError, OSError):
        return entries, findings

    stdout = (completed.stdout or "").strip()
    if completed.returncode != 0 or not stdout or stdout.lower() == "null":
        return entries, findings

    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        return entries, findings

    raw_tasks = [parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])

    for item in raw_tasks:
        if not isinstance(item, dict):
            continue
        task_name = str(item.get("TaskName") or "").strip()
        task_path = str(item.get("TaskPath") or "\\").strip()
        execute = str(item.get("Execute") or "").strip()
        arguments = str(item.get("Arguments") or "").strip()
        class_id = str(item.get("ClassId") or "").strip()

        if not task_name:
            continue

        location = f"Scheduled Task ({task_path})"

        if execute:
            command = f"{execute} {arguments}".strip()
            suspicious = _is_suspicious_scheduled_task_command(command)
            reason = f"Suspicious active scheduled task found in {location}."
        elif class_id:
            resolved_path, is_hkcu_override = _resolve_com_handler(class_id)
            command = _format_com_handler_command(class_id, resolved_path)
            suspicious = _is_suspicious_com_handler(resolved_path, is_hkcu_override)
            if is_hkcu_override:
                reason = (
                    f"Scheduled task COM Handler {_normalize_clsid(class_id)} is overridden "
                    f"in HKCU (potential COM hijacking) in {location}."
                )
            else:
                reason = (
                    f"Scheduled task COM Handler {_normalize_clsid(class_id)} points to "
                    f"a suspicious directory in {location}."
                )
        else:
            command = "(No action command)"
            suspicious = False
            reason = ""

        entries.append(
            PersistenceEntry(
                name=task_name,
                location=location,
                command=command,
                is_suspicious=suspicious,
            )
        )

        if suspicious:
            findings.append(
                AnomalyFinding(
                    severity="Medium",
                    category="Persistence",
                    process_name=task_name,
                    pid=None,
                    reason=reason,
                    evidence=command,
                )
            )

    return entries, _apply_mitre_tags(findings)


def _check_persistence() -> Tuple[List[PersistenceEntry], List[AnomalyFinding]]:
    """Inspect Windows Registry Run/RunOnce keys, Startup folders, and active non-Microsoft Scheduled Tasks."""
    entries: List[PersistenceEntry] = []
    findings: List[AnomalyFinding] = []

    if winreg is not None:
        reg_targets = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ]

        for hive, subkey, display_location in reg_targets:
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                    index = 0
                    while True:
                        try:
                            val_name, val_data, _ = winreg.EnumValue(key, index)
                            index += 1
                            cmd_str = str(val_data).strip()
                            suspicious = _is_suspicious_persistence_command(cmd_str)
                            entry = PersistenceEntry(
                                name=str(val_name) or "(Default)",
                                location=display_location,
                                command=cmd_str,
                                is_suspicious=suspicious,
                            )
                            entries.append(entry)

                            if suspicious:
                                findings.append(
                                    AnomalyFinding(
                                        severity="Medium",
                                        category="Persistence",
                                        process_name=entry.name,
                                        pid=None,
                                        reason=f"Suspicious autorun registry entry found in {display_location}.",
                                        evidence=cmd_str,
                                    )
                                )
                        except OSError:
                            break
            except (FileNotFoundError, PermissionError, OSError):
                continue

    # Startup folders (User and Common)
    startup_folders: List[Tuple[str, str]] = []
    appdata = os.environ.get("APPDATA", "")
    if appdata:
        startup_folders.append(
            ("User Startup Folder", os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
        )
    programdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    if programdata:
        startup_folders.append(
            ("Common Startup Folder", os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
        )

    for label, folder_path in startup_folders:
        if not os.path.isdir(folder_path):
            continue
        try:
            for item_name in os.listdir(folder_path):
                if item_name.lower() == "desktop.ini":
                    continue
                full_path = os.path.join(folder_path, item_name)
                if not os.path.isfile(full_path):
                    continue
                suspicious = _is_suspicious_persistence_command(full_path) or item_name.lower().endswith(
                    (".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta")
                )
                entry = PersistenceEntry(
                    name=item_name,
                    location=label,
                    command=full_path,
                    is_suspicious=suspicious,
                )
                entries.append(entry)

                if suspicious:
                    findings.append(
                        AnomalyFinding(
                            severity="Medium",
                            category="Persistence",
                            process_name=item_name,
                            pid=None,
                            reason=f"Suspicious startup item found in {label}.",
                            evidence=full_path,
                        )
                    )
        except (PermissionError, OSError):
            continue

    # Active non-Microsoft Scheduled Tasks
    task_entries, task_findings = _check_scheduled_tasks()
    entries.extend(task_entries)
    findings.extend(task_findings)

    # Stealth Persistence: WMI Event Subscriptions, IFEO Debuggers, Winlogon Shell/Userinit
    wmi_entries, wmi_findings = _check_wmi_subscriptions()
    entries.extend(wmi_entries)
    findings.extend(wmi_findings)

    ifeo_entries, ifeo_findings = _check_ifeo_debuggers()
    entries.extend(ifeo_entries)
    findings.extend(ifeo_findings)

    winlogon_entries, winlogon_findings = _check_winlogon_persistence()
    entries.extend(winlogon_entries)
    findings.extend(winlogon_findings)

    return entries, _apply_mitre_tags(findings)


def _check_wmi_subscriptions() -> Tuple[List[PersistenceEntry], List[AnomalyFinding]]:
    """Query root\\subscription for permanent WMI Event Subscriptions (consumers & bindings)."""
    entries: List[PersistenceEntry] = []
    findings: List[AnomalyFinding] = []

    if os.name != "nt":
        return entries, findings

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
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_script,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=WMI_SUBSCRIPTION_TIMEOUT_SECONDS,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError, OSError):
        return entries, findings

    stdout = (completed.stdout or "").strip()
    if completed.returncode != 0 or not stdout or stdout.lower() == "null":
        return entries, findings

    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        return entries, findings

    if not isinstance(parsed, dict):
        return entries, findings

    def _as_list(val: object) -> List[Dict[str, object]]:
        if isinstance(val, dict):
            return [val]
        if isinstance(val, list):
            return [x for x in val if isinstance(x, dict)]
        return []

    cmd_consumers = _as_list(parsed.get("CommandLineConsumers"))
    script_consumers = _as_list(parsed.get("ActiveScriptConsumers"))
    bindings = _as_list(parsed.get("Bindings"))

    seen_names: Set[str] = set()

    for item in cmd_consumers:
        name = str(item.get("Name") or "CommandLineEventConsumer").strip()
        cmd_tpl = str(item.get("CommandLineTemplate") or "").strip()
        exe_path = str(item.get("ExecutablePath") or "").strip()
        command = cmd_tpl or exe_path or "(CommandLineEventConsumer)"
        seen_names.add(name.lower())
        entries.append(
            PersistenceEntry(
                name=name,
                location="WMI Event Subscription",
                command=f"[CommandLineEventConsumer] {command}",
                is_suspicious=True,
            )
        )
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence",
                process_name=name,
                pid=None,
                reason="Active WMI CommandLineEventConsumer permanent event subscription detected in root\\subscription.",
                evidence=command,
            )
        )

    for item in script_consumers:
        name = str(item.get("Name") or "ActiveScriptEventConsumer").strip()
        engine = str(item.get("ScriptingEngine") or "Script").strip()
        script_file = str(item.get("ScriptFileName") or "").strip()
        script_text = str(item.get("ScriptText") or "").strip()
        detail = script_file or (script_text[:240] + ("..." if len(script_text) > 240 else "")) or "(ActiveScriptEventConsumer)"
        seen_names.add(name.lower())
        entries.append(
            PersistenceEntry(
                name=name,
                location="WMI Event Subscription",
                command=f"[ActiveScriptEventConsumer:{engine}] {detail}",
                is_suspicious=True,
            )
        )
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence",
                process_name=name,
                pid=None,
                reason="Active WMI ActiveScriptEventConsumer permanent event subscription detected in root\\subscription.",
                evidence=detail,
            )
        )

    for item in bindings:
        flt = str(item.get("Filter") or "").strip()
        cons = str(item.get("Consumer") or "").strip()
        if not flt and not cons:
            continue
        # Skip built-in Windows SCM Event Log Consumer binding to avoid false positives
        if "nteventlogeventconsumer" in cons.lower() and "scm event log filter" in flt.lower():
            continue
        # If consumer already recorded above, still record binding only if it's not a duplicate name
        binding_name = f"Binding: {cons or flt}"[:80]
        if any(seen and seen in cons.lower() for seen in seen_names):
            continue
        evidence = f"Filter={flt} -> Consumer={cons}"
        entries.append(
            PersistenceEntry(
                name=binding_name,
                location="WMI Event Subscription",
                command=evidence,
                is_suspicious=True,
            )
        )
        findings.append(
            AnomalyFinding(
                severity="High",
                category="Persistence",
                process_name=binding_name,
                pid=None,
                reason="Active WMI __FilterToConsumerBinding permanent event subscription detected in root\\subscription.",
                evidence=evidence,
            )
        )

    return entries, _apply_mitre_tags(findings)


def _check_ifeo_debuggers() -> Tuple[List[PersistenceEntry], List[AnomalyFinding]]:
    """Inspect Image File Execution Options (native & WOW6432Node) for Debugger hijack values."""
    entries: List[PersistenceEntry] = []
    findings: List[AnomalyFinding] = []

    if winreg is None:
        return entries, findings

    ifeo_roots = [
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    ]
    seen_pairs: Set[Tuple[str, str]] = set()

    for root_path in ifeo_roots:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root_path, 0, winreg.KEY_READ) as root_key:
                sub_index = 0
                while True:
                    try:
                        subkey_name = winreg.EnumKey(root_key, sub_index)
                        sub_index += 1
                    except OSError:
                        break

                    try:
                        with winreg.OpenKey(root_key, subkey_name, 0, winreg.KEY_READ) as sub_key:
                            debugger_val, _ = winreg.QueryValueEx(sub_key, "Debugger")
                    except (FileNotFoundError, PermissionError, OSError):
                        continue

                    debugger_str = str(debugger_val or "").strip()
                    if not debugger_str:
                        continue

                    dedup_key = (subkey_name.lower(), debugger_str.lower())
                    if dedup_key in seen_pairs:
                        continue
                    seen_pairs.add(dedup_key)

                    entries.append(
                        PersistenceEntry(
                            name=subkey_name,
                            location="IFEO Debugger",
                            command=debugger_str,
                            is_suspicious=True,
                        )
                    )

                    is_critical = subkey_name.lower() in IFEO_CRITICAL_TARGETS
                    severity = "Critical" if is_critical else "High"
                    reason = (
                        f"IFEO Debugger hijack configured on critical system/accessibility binary '{subkey_name}'."
                        if is_critical
                        else f"IFEO Debugger value configured for '{subkey_name}' (potential persistence/defense evasion)."
                    )
                    findings.append(
                        AnomalyFinding(
                            severity=severity,
                            category="Persistence",
                            process_name=subkey_name,
                            pid=None,
                            reason=reason,
                            evidence=f"HKLM\\{root_path}\\{subkey_name} -> Debugger={debugger_str}",
                        )
                    )
        except (FileNotFoundError, PermissionError, OSError):
            continue

    return entries, _apply_mitre_tags(findings)


def _check_winlogon_persistence() -> Tuple[List[PersistenceEntry], List[AnomalyFinding]]:
    """Inspect HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon Shell & Userinit baselines."""
    entries: List[PersistenceEntry] = []
    findings: List[AnomalyFinding] = []

    if winreg is None:
        return entries, findings

    winlogon_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, winlogon_path, 0, winreg.KEY_READ) as key:
            # 1. Shell
            try:
                raw_shell, _ = winreg.QueryValueEx(key, "Shell")
                shell_str = str(raw_shell or "").strip()
                norm_shell = shell_str.lower()
                shell_suspicious = norm_shell != WINLOGON_EXPECTED_SHELL
                entries.append(
                    PersistenceEntry(
                        name="Shell",
                        location="Winlogon",
                        command=shell_str or "(Empty)",
                        is_suspicious=shell_suspicious,
                    )
                )
                if shell_suspicious:
                    findings.append(
                        AnomalyFinding(
                            severity="Critical",
                            category="Persistence",
                            process_name="Winlogon\\Shell",
                            pid=None,
                            reason=(
                                f"Winlogon Shell deviates from expected baseline ('explorer.exe'): '{shell_str}'."
                            ),
                            evidence=f"HKLM\\{winlogon_path}\\Shell = {shell_str}",
                        )
                    )
            except (FileNotFoundError, PermissionError, OSError):
                pass

            # 2. Userinit
            try:
                raw_userinit, _ = winreg.QueryValueEx(key, "Userinit")
                userinit_str = str(raw_userinit or "").strip()
                norm_userinit = userinit_str.rstrip(", ").strip().lower()
                userinit_suspicious = norm_userinit != WINLOGON_EXPECTED_USERINIT
                entries.append(
                    PersistenceEntry(
                        name="Userinit",
                        location="Winlogon",
                        command=userinit_str or "(Empty)",
                        is_suspicious=userinit_suspicious,
                    )
                )
                if userinit_suspicious:
                    findings.append(
                        AnomalyFinding(
                            severity="Critical",
                            category="Persistence",
                            process_name="Winlogon\\Userinit",
                            pid=None,
                            reason=(
                                "Winlogon Userinit deviates from expected baseline "
                                f"('C:\\Windows\\system32\\userinit.exe,'): '{userinit_str}'."
                            ),
                            evidence=f"HKLM\\{winlogon_path}\\Userinit = {userinit_str}",
                        )
                    )
            except (FileNotFoundError, PermissionError, OSError):
                pass
    except (FileNotFoundError, PermissionError, OSError):
        pass

    return entries, _apply_mitre_tags(findings)


def _parse_custom_hosts_entries(content: str) -> List[str]:
    """Parse hosts file content and return non-comment, non-default localhost redirection mappings."""
    custom_entries: List[str] = []

    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue

        parts = line.split()
        if len(parts) < 2:
            continue

        ip_addr = parts[0]
        hostnames = parts[1:]

        if ip_addr in {"127.0.0.1", "::1"} and all(h.lower() == "localhost" for h in hostnames):
            continue

        custom_entries.append(f"{ip_addr} {' '.join(hostnames)}")

    return custom_entries


def _check_hosts_file(hosts_path: str = HOSTS_FILE_PATH) -> List[AnomalyFinding]:
    """Inspect the Windows hosts file for custom DNS redirection entries."""
    try:
        with open(hosts_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except (FileNotFoundError, PermissionError, OSError):
        return []

    custom_entries = _parse_custom_hosts_entries(content)
    if not custom_entries:
        return []

    return _apply_mitre_tags(
        [
            AnomalyFinding(
                severity="Medium",
                category="Hosts File Anomaly",
                process_name="System",
                pid=0,
                reason=f"Detected {len(custom_entries)} custom redirection entry(s) in the Windows hosts file.",
                evidence="\n".join(custom_entries),
            )
        ]
    )


def _is_external_ip(ip_str: str) -> bool:
    """Return True if ip_str is a globally routable (non-private, non-loopback) IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return False

    return True


def _check_external_connections(proc_map: Dict[int, Dict[str, object]]) -> List[AnomalyFinding]:
    """Snapshot active ESTABLISHED connections to external (non-private/non-loopback) IPs."""
    findings: List[AnomalyFinding] = []
    seen: Set[Tuple[Optional[int], str, int]] = set()

    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError, OSError, RuntimeError):
        return findings

    for conn in connections:
        if conn.status != psutil.CONN_ESTABLISHED or not conn.raddr:
            continue

        remote_ip = getattr(conn.raddr, "ip", None)
        remote_port = getattr(conn.raddr, "port", None)
        if not remote_ip or remote_port is None:
            continue

        if not _is_external_ip(remote_ip):
            continue

        pid = conn.pid
        dedup_key = (pid, remote_ip, int(remote_port))
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        proc_info = proc_map.get(pid) if isinstance(pid, int) else None
        proc_name = str(proc_info["name"]) if proc_info else "Unknown"
        is_lolbin = proc_name.lower() in NETWORK_LOLBINS

        severity = "Medium" if is_lolbin else "Low"
        reason = (
            f"LOLBin '{proc_name}' has an active external connection."
            if is_lolbin
            else f"Active external ESTABLISHED connection from '{proc_name}'."
        )

        findings.append(
            AnomalyFinding(
                severity=severity,
                category="External Connection",
                process_name=proc_name,
                pid=pid if isinstance(pid, int) else None,
                reason=reason,
                evidence=f"{remote_ip}:{remote_port}",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# v2.0 Phase 1: Execution Artifacts (BAM/DAM, PowerShell History, Mark of the Web)
# ---------------------------------------------------------------------------

BAM_STAGING_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\recycle.bin\\",
    "\\$recycle.bin\\",
)

PS_HISTORY_SUSPICIOUS_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("-enc/-encodedcommand", re.compile(r"(?i)(?:^|\s)-enc(?:odedcommand)?(?:\s|$)")),
    ("FromBase64String", re.compile(r"(?i)frombase64string")),
    ("IEX / Invoke-Expression", re.compile(r"(?i)(?:\biex\b|invoke-expression)")),
    ("DownloadString", re.compile(r"(?i)downloadstring")),
    ("Invoke-WebRequest", re.compile(r"(?i)invoke-webrequest")),
    ("Defender Exclusion Tampering", re.compile(r"(?i)(?:add-mppreference|set-mppreference)")),
    ("Mimikatz", re.compile(r"(?i)mimikatz")),
    ("ProcDump", re.compile(r"(?i)procdump")),
    ("comsvcs", re.compile(r"(?i)comsvcs")),
    ("vssadmin", re.compile(r"(?i)\bvssadmin\b")),
    ("net user/localgroup", re.compile(r"(?i)\bnet(?:\.exe)?\s+(?:user|localgroup)\b")),
)

MOTW_TARGET_EXTENSIONS: Set[str] = {
    ".exe",
    ".msi",
    ".ps1",
    ".bat",
    ".vbs",
    ".js",
    ".dll",
    ".zip",
    ".iso",
    ".lnk",
}

MOTW_HIGH_RISK_EXTENSIONS: Set[str] = {
    ".exe",
    ".msi",
    ".ps1",
    ".bat",
    ".vbs",
    ".js",
    ".dll",
    ".iso",
    ".lnk",
}

_DEVICE_VOLUME_RE = re.compile(r"(?i)^(\\Device\\HarddiskVolume\d+)(\\.*)?$")
_DRIVE_LETTER_PATH_RE = re.compile(r"^[A-Za-z]:\\")


def _parse_filetime_bytes(data: bytes) -> str:
    """Parse first 8 bytes of a Windows REG_BINARY little-endian 64-bit FILETIME into YYYY-MM-DD HH:MM:SS UTC."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 8:
        return ""
    try:
        filetime = struct.unpack("<Q", data[:8])[0]
    except struct.error:
        return ""
    if filetime <= 0:
        return ""
    unix_ts = (filetime / 10_000_000.0) - 11644473600.0
    if unix_ts <= 0 or unix_ts > 4102444800.0:
        return ""
    try:
        return datetime.fromtimestamp(unix_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def _build_device_to_drive_map() -> Dict[str, str]:
    """Map Windows \\Device\\HarddiskVolumeX prefixes to drive letters (e.g. C:) via QueryDosDeviceW."""
    mapping: Dict[str, str] = {}
    if os.name != "nt":
        return mapping
    try:
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_unicode_buffer(512)
        for code in range(ord("A"), ord("Z") + 1):
            drive = f"{chr(code)}:"
            res = kernel32.QueryDosDeviceW(drive, buf, len(buf))
            if res > 0:
                target = buf.value.strip()
                if target:
                    mapping[target.lower()] = drive
    except Exception:
        pass
    return mapping


def _normalize_device_path(raw_path: str, device_map: Optional[Dict[str, str]] = None) -> str:
    """Normalize \\Device\\HarddiskVolumeX\\... paths to Windows drive-letter paths when resolvable."""
    text = (raw_path or "").strip()
    if not text:
        return ""
    match = _DEVICE_VOLUME_RE.match(text)
    if match:
        dev_prefix = match.group(1)
        rest = match.group(2) or ""
        if device_map:
            drive = device_map.get(dev_prefix.lower())
            if drive:
                return f"{drive}{rest}"
    return text


def _collect_bam_dam_artifacts(
    device_map: Optional[Dict[str, str]] = None,
    path_exists_fn: Callable[[str], bool] = os.path.exists,
) -> List[ExecutionArtifactEntry]:
    """Read BAM/DAM execution history from HKLM\\SYSTEM\\CurrentControlSet\\Services\\(bam|dam)\\State\\UserSettings."""
    if winreg is None:
        return []

    resolved_map = device_map if device_map is not None else _build_device_to_drive_map()
    reg_roots = [
        r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
        r"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings",
    ]
    reg_binary_type = getattr(winreg, "REG_BINARY", 3)
    collected: List[ExecutionArtifactEntry] = []
    seen_targets: Set[Tuple[str, str]] = set()

    for root_path in reg_roots:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root_path, 0, winreg.KEY_READ) as root_key:
                sid_idx = 0
                while True:
                    try:
                        sid_name = winreg.EnumKey(root_key, sid_idx)
                        sid_idx += 1
                    except OSError:
                        break

                    try:
                        with winreg.OpenKey(root_key, sid_name, 0, winreg.KEY_READ) as sid_key:
                            val_idx = 0
                            while True:
                                try:
                                    val_name, val_data, val_type = winreg.EnumValue(sid_key, val_idx)
                                    val_idx += 1
                                except OSError:
                                    break

                                if val_type != reg_binary_type or not isinstance(val_data, (bytes, bytearray)):
                                    continue
                                if len(val_data) < 8:
                                    continue
                                raw_name = str(val_name or "").strip()
                                if not raw_name or raw_name.lower() in {"sequencenumber", "version"}:
                                    continue

                                timestamp = _parse_filetime_bytes(bytes(val_data))
                                normalized_path = _normalize_device_path(raw_name, resolved_map)
                                dedup_key = (normalized_path.lower(), timestamp)
                                if dedup_key in seen_targets:
                                    continue
                                seen_targets.add(dedup_key)

                                deleted_from_disk = False
                                is_suspicious = False
                                reasons: List[str] = []

                                if _DRIVE_LETTER_PATH_RE.match(normalized_path):
                                    try:
                                        if not path_exists_fn(normalized_path):
                                            deleted_from_disk = True
                                            is_suspicious = True
                                            reasons.append("Executed binary no longer exists on disk")
                                    except OSError:
                                        pass

                                lower_path = normalized_path.lower()
                                if any(marker in lower_path for marker in BAM_STAGING_MARKERS):
                                    is_suspicious = True
                                    reasons.append("Executed from high-risk user/staging directory")

                                risk_reason = "; ".join(reasons)
                                collected.append(
                                    ExecutionArtifactEntry(
                                        source="BAM",
                                        timestamp=timestamp,
                                        target=normalized_path,
                                        details=risk_reason if risk_reason else f"SID: {sid_name}",
                                        deleted_from_disk=deleted_from_disk,
                                        is_suspicious=is_suspicious,
                                        risk_reason=risk_reason,
                                    )
                                )
                    except (FileNotFoundError, PermissionError, OSError):
                        continue
        except (FileNotFoundError, PermissionError, OSError):
            continue

    # Prioritize suspicious/deleted entries first, then newest timestamp descending; cap to 60
    collected.sort(
        key=lambda e: (
            0 if e.deleted_from_disk else (1 if e.is_suspicious else 2),
            "" if not e.timestamp else e.timestamp,
        ),
    )
    # Sort within priority buckets by timestamp descending
    suspicious_deleted = sorted(
        [e for e in collected if e.deleted_from_disk],
        key=lambda e: e.timestamp,
        reverse=True,
    )
    suspicious_other = sorted(
        [e for e in collected if e.is_suspicious and not e.deleted_from_disk],
        key=lambda e: e.timestamp,
        reverse=True,
    )
    normal_entries = sorted(
        [e for e in collected if not e.is_suspicious],
        key=lambda e: e.timestamp,
        reverse=True,
    )
    return (suspicious_deleted + suspicious_other + normal_entries)[:60]


def _collect_powershell_history_artifacts(
    history_paths: Optional[List[str]] = None,
) -> List[ExecutionArtifactEntry]:
    """Audit PSReadLine ConsoleHost_history.txt files for suspicious commands + recent context."""
    paths_to_scan: List[str] = []
    seen_paths: Set[str] = set()

    if history_paths is not None:
        candidate_paths = history_paths
    else:
        candidate_paths = []
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            candidate_paths.append(
                os.path.join(
                    appdata,
                    r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
                )
            )
        if os.name == "nt":
            candidate_paths.extend(
                glob.glob(
                    r"C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
                )
            )

    for p in candidate_paths:
        norm = os.path.normcase(os.path.normpath(p))
        if norm not in seen_paths and os.path.isfile(p):
            seen_paths.add(norm)
            paths_to_scan.append(p)

    flagged_entries: List[ExecutionArtifactEntry] = []
    recent_normal: List[ExecutionArtifactEntry] = []

    for hist_path in paths_to_scan:
        try:
            mtime = os.path.getmtime(hist_path)
            ts = datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        except OSError:
            ts = ""

        try:
            with open(hist_path, "r", encoding="utf-8", errors="replace") as f:
                raw_lines = [line.strip() for line in f.readlines() if line.strip()]
        except (PermissionError, OSError):
            continue

        tail_lines = raw_lines[-200:]
        for cmd_line in tail_lines:
            matched_labels = [
                label
                for label, pattern in PS_HISTORY_SUSPICIOUS_PATTERNS
                if pattern.search(cmd_line)
            ]
            if matched_labels:
                reason = f"Suspicious PowerShell indicator: {', '.join(matched_labels)}"
                flagged_entries.append(
                    ExecutionArtifactEntry(
                        source="PowerShell History",
                        timestamp=ts,
                        target=cmd_line[:400],
                        details=reason,
                        deleted_from_disk=False,
                        is_suspicious=True,
                        risk_reason=reason,
                    )
                )
            else:
                recent_normal.append(
                    ExecutionArtifactEntry(
                        source="PowerShell History",
                        timestamp=ts,
                        target=cmd_line[:400],
                        details=hist_path,
                        deleted_from_disk=False,
                        is_suspicious=False,
                        risk_reason="",
                    )
                )

    return flagged_entries + recent_normal[-15:]


def _parse_zone_identifier_content(content: str) -> Dict[str, str]:
    """Parse Zone.Identifier ADS INI key/value pairs (ZoneId, HostUrl, ReferrerUrl)."""
    result: Dict[str, str] = {}
    for raw_line in (content or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("[") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        result[key.strip()] = val.strip()
    return result


def _collect_motw_artifacts(
    scan_dirs: Optional[List[str]] = None,
    read_ads_fn: Optional[Callable[[str], Optional[str]]] = None,
) -> List[ExecutionArtifactEntry]:
    """Inspect Mark of the Web (Zone.Identifier ADS) on recent Downloads/Desktop executables, scripts, and archives."""
    if scan_dirs is None:
        home = os.path.expanduser("~")
        scan_dirs = [
            os.path.join(home, "Downloads"),
            os.path.join(home, "Desktop"),
        ]

    candidate_files: List[Tuple[float, str, str]] = []
    for folder in scan_dirs:
        if not folder or not os.path.isdir(folder):
            continue
        try:
            for entry_name in os.listdir(folder):
                ext = os.path.splitext(entry_name)[1].lower()
                if ext not in MOTW_TARGET_EXTENSIONS:
                    continue
                full_path = os.path.join(folder, entry_name)
                if not os.path.isfile(full_path):
                    continue
                try:
                    mtime = os.path.getmtime(full_path)
                except OSError:
                    mtime = 0.0
                candidate_files.append((mtime, full_path, ext))
        except (PermissionError, OSError):
            continue

    candidate_files.sort(key=lambda item: item[0], reverse=True)
    recent_files = candidate_files[:30]

    entries: List[ExecutionArtifactEntry] = []
    for mtime, full_path, ext in recent_files:
        ads_content: Optional[str] = None
        if read_ads_fn is not None:
            try:
                ads_content = read_ads_fn(full_path)
            except Exception:
                ads_content = None
        elif os.name == "nt":
            ads_path = f"{full_path}:Zone.Identifier"
            try:
                with open(ads_path, "r", encoding="utf-8", errors="replace") as f:
                    ads_content = f.read()
            except (FileNotFoundError, PermissionError, OSError):
                ads_content = None

        if not ads_content:
            continue

        parsed = _parse_zone_identifier_content(ads_content)
        zone_id = parsed.get("ZoneId", "")
        host_url = parsed.get("HostUrl", "")
        referrer_url = parsed.get("ReferrerUrl", "")

        if not host_url and zone_id != "3":
            continue

        ts = (
            datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            if mtime > 0
            else ""
        )
        is_internet_exec = (zone_id == "3" or bool(host_url)) and ext in MOTW_HIGH_RISK_EXTENSIONS
        risk_reason = (
            f"Executable/script downloaded from Internet (ZoneId={zone_id or '3'})"
            if is_internet_exec
            else ""
        )
        detail_parts: List[str] = []
        if host_url:
            detail_parts.append(host_url)
        if referrer_url and referrer_url != host_url:
            detail_parts.append(f"Referrer: {referrer_url}")
        if not detail_parts:
            detail_parts.append(f"ZoneId={zone_id} (Internet)")

        entries.append(
            ExecutionArtifactEntry(
                source="Mark of the Web",
                timestamp=ts,
                target=full_path,
                details=" | ".join(detail_parts),
                deleted_from_disk=False,
                is_suspicious=is_internet_exec,
                risk_reason=risk_reason,
            )
        )

    return entries


def _collect_execution_artifacts() -> List[ExecutionArtifactEntry]:
    """Collect BAM/DAM registry execution history, PowerShell console history, and Mark of the Web ADS entries."""
    artifacts: List[ExecutionArtifactEntry] = []
    try:
        artifacts.extend(_collect_bam_dam_artifacts())
    except Exception:
        pass
    try:
        artifacts.extend(_collect_powershell_history_artifacts())
    except Exception:
        pass
    try:
        artifacts.extend(_collect_motw_artifacts())
    except Exception:
        pass
    return artifacts


def _emit_scan_progress(
    progress_callback: Optional[Callable[[int, str, str], None]],
    percent: int,
    stage_key: str,
    detail: str,
) -> None:
    if progress_callback is None:
        return
    try:
        progress_callback(percent, stage_key, detail)
    except Exception:
        pass


def run_anomaly_scan(
    include_memory_scan: bool = False,
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
) -> AnomalyScanResponse:
    """Execute read-only DFIR process, path, masquerading, cmdline, behavioral IOA, persistence, hosts, network, execution artifact, 20-source deep artifacts, and opt-in live RAM checks."""
    start_time = time.perf_counter()

    _emit_scan_progress(progress_callback, 5, "processes", "Processes, Parent-Child & LOLBins")
    proc_map = _collect_processes()
    findings: List[AnomalyFinding] = []

    behavioral_findings = _hunt_behavioral_process_anomalies(proc_map)
    legacy_process_findings = _check_process_anomalies(proc_map)

    # Merge behavioral IOA findings with legacy process anomalies without duplicate alerts on the same PID
    behavioral_pc_pids = {f.pid for f in behavioral_findings if f.category == "Parent-Child Anomaly" and f.pid is not None}
    behavioral_lolbin_pids = {f.pid for f in behavioral_findings if f.category == "LOLBin Abuse" and f.pid is not None}

    findings.extend(behavioral_findings)
    for f in legacy_process_findings:
        if f.pid in behavioral_pc_pids and f.category == "Parent-Child Anomaly":
            continue
        if f.pid in behavioral_lolbin_pids and f.category in ("Suspicious Command Line", "Parent-Child Anomaly"):
            continue
        findings.append(f)

    _emit_scan_progress(progress_callback, 15, "persistence", "Startup & 10-Vector Stealth Persistence")
    persistence_entries, persistence_findings = _check_persistence()
    findings.extend(persistence_findings)
    findings.extend(_check_hosts_file())
    findings.extend(_check_external_connections(proc_map))
    try:
        from backend.modules.persistence_hunt import run_fast_persistence_hunt

        adv_findings, adv_entries = run_fast_persistence_hunt()
        existing_finding_keys = {
            (f.process_name.lower(), f.evidence.lower()) for f in findings
        }
        for af in adv_findings:
            fkey = (af.process_name.lower(), af.evidence.lower())
            if fkey not in existing_finding_keys:
                existing_finding_keys.add(fkey)
                findings.append(af)
        existing_persist_keys = {
            (e.name.lower(), e.location.lower(), e.command.lower()) for e in persistence_entries
        }
        for ae in adv_entries:
            pkey = (ae.name.lower(), ae.location.lower(), ae.command.lower())
            if pkey not in existing_persist_keys:
                existing_persist_keys.add(pkey)
                persistence_entries.append(ae)
    except Exception:
        pass

    _emit_scan_progress(progress_callback, 25, "infostealer_lsass", "Infostealer & LSASS/EDR Integrity")
    try:
        from backend.modules.infostealer_scan import run_infostealer_anomaly_checks

        findings.extend(run_infostealer_anomaly_checks(proc_map))
    except Exception:
        pass
    try:
        from backend.modules.lsass_edr_audit import (
            check_lsa_ssp_persistence,
            detect_byovd_vulnerable_drivers,
            detect_mdmp_dump_remnants,
        )

        for lsass_edr_detector in (
            check_lsa_ssp_persistence,
            detect_mdmp_dump_remnants,
            detect_byovd_vulnerable_drivers,
        ):
            try:
                findings.extend(lsass_edr_detector())
            except Exception:
                pass
    except Exception:
        pass

    _emit_scan_progress(progress_callback, 32, "execution_baseline", "BAM/DAM, PowerShell History & MOTW")
    execution_artifacts = _collect_execution_artifacts()

    # 20-Source Deep Forensic Artifacts (35%..90%)
    try:
        from backend.modules.deep_artifacts import collect_deep_forensic_artifacts

        deep_artifacts, deep_findings, _ = collect_deep_forensic_artifacts(
            progress_callback=progress_callback
        )
        existing_exec_keys = {
            (e.source.lower(), e.target.lower()) for e in execution_artifacts
        }
        for da in deep_artifacts:
            ekey = (da.source.lower(), da.target.lower())
            if ekey not in existing_exec_keys:
                existing_exec_keys.add(ekey)
                execution_artifacts.append(da)

        existing_finding_keys = {
            (f.category.lower(), f.process_name.lower(), f.evidence.lower()) for f in findings
        }
        for df in deep_findings:
            fkey = (df.category.lower(), df.process_name.lower(), df.evidence.lower())
            if fkey not in existing_finding_keys:
                existing_finding_keys.add(fkey)
                findings.append(df)
    except Exception:
        pass

    # Binalyze-Grade Surface, Account, Extension, ServiceDll & Staging Signature Audit (91%..94%)
    try:
        from backend.modules.surface_hunt import run_surface_and_signature_hunt

        surface_findings, surface_persistence, _ = run_surface_and_signature_hunt(
            progress_callback=progress_callback
        )
        existing_finding_keys = {
            (f.category.lower(), f.process_name.lower(), f.evidence.lower()) for f in findings
        }
        for sf in surface_findings:
            fkey = (sf.category.lower(), sf.process_name.lower(), sf.evidence.lower())
            if fkey not in existing_finding_keys:
                existing_finding_keys.add(fkey)
                findings.append(sf)

        existing_persist_keys = {
            (e.name.lower(), e.location.lower(), e.command.lower()) for e in persistence_entries
        }
        for sp in surface_persistence:
            pkey = (sp.name.lower(), sp.location.lower(), sp.command.lower())
            if pkey not in existing_persist_keys:
                existing_persist_keys.add(pkey)
                persistence_entries.append(sp)
    except Exception:
        pass

    # Removable Media, USB/Device Connection History & Hardware Audit (94%)
    try:
        from backend.modules.usb_device_audit import run_usb_device_audit

        usb_audit = run_usb_device_audit(
            execution_artifacts=execution_artifacts,
            proc_map=proc_map,
            progress_callback=progress_callback,
        )
        existing_finding_keys = {
            (f.category.lower(), f.process_name.lower(), f.evidence.lower()) for f in findings
        }
        for uf in usb_audit.get("findings") or []:
            fkey = (uf.category.lower(), uf.process_name.lower(), uf.evidence.lower())
            if fkey not in existing_finding_keys:
                existing_finding_keys.add(fkey)
                findings.append(uf)

        existing_exec_keys = {
            (e.source.lower(), e.target.lower()) for e in execution_artifacts
        }
        for ue in usb_audit.get("execution_artifacts") or []:
            ekey = (ue.source.lower(), ue.target.lower())
            if ekey not in existing_exec_keys:
                existing_exec_keys.add(ekey)
                execution_artifacts.append(ue)
    except Exception:
        pass

    # Hardened Swiss-Army Forensic Artifact Suite (Recycle Bin, PSReadLine, BAM/UA, ADS/Magic, Dual-Use RMM)
    swiss_artifacts_data: Dict[str, Any] = {}
    try:
        from backend.modules.swiss_artifacts import run_swiss_artifacts_audit

        swiss_audit = run_swiss_artifacts_audit(progress_callback=progress_callback)
        swiss_artifacts_data = swiss_audit.get("structured") or {}
        existing_finding_keys = {
            (f.category.lower(), f.process_name.lower(), f.evidence.lower()) for f in findings
        }
        for sf in swiss_audit.get("findings") or []:
            fkey = (sf.category.lower(), sf.process_name.lower(), sf.evidence.lower())
            if fkey not in existing_finding_keys:
                existing_finding_keys.add(fkey)
                findings.append(sf)
    except Exception:
        swiss_artifacts_data = {}

    if include_memory_scan:
        _emit_scan_progress(progress_callback, 95, "memory_scan", "Opt-in Live Process RAM Scan")
        try:
            from backend.modules.memory_scan import scan_candidate_processes_memory

            findings.extend(scan_candidate_processes_memory(proc_map, findings))
        except Exception:
            pass
    else:
        _emit_scan_progress(progress_callback, 95, "finalizing", "Correlating Findings & MITRE Tags")

    _apply_known_app_tags(findings)

    # Sort Critical -> High -> Medium -> Low, then by category and process name
    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            f.category,
            f.process_name.lower(),
            f.pid or 0,
        )
    )

    high_count = sum(1 for f in findings if f.severity in ("Critical", "High"))
    medium_count = sum(1 for f in findings if f.severity == "Medium")
    low_count = sum(1 for f in findings if f.severity == "Low")
    duration = round(time.perf_counter() - start_time, 3)

    _emit_scan_progress(progress_callback, 100, "complete", f"Completed in {duration}s")

    return AnomalyScanResponse(
        scan_duration_seconds=duration,
        total_processes_inspected=len(proc_map),
        high_risk_count=high_count,
        medium_risk_count=medium_count,
        low_risk_count=low_count,
        findings=findings,
        persistence_entries=persistence_entries,
        execution_artifacts=execution_artifacts,
        swiss_artifacts=swiss_artifacts_data,
    )
