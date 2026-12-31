"""Safe 2-Tier DFIR Agent Toolset (Tier 1 Read-Only Investigation & Tier 2 Allowlisted Remediation).

Security invariants:
- Zero arbitrary PowerShell/CMD execution tools exposed to the AI.
- Every external command uses subprocess.run([...], shell=False) with strict input validation.
- All read-only tool outputs mask Windows usernames (C:\\Users\\<REDACTED>\\) before returning to the LLM.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import subprocess
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx
import psutil

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Constants & Safety Guardrails
# ---------------------------------------------------------------------------

_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)((?:[A-Z]:|[\\/]Device[\\/]HarddiskVolume[^\\/]*)[\\/]Users[\\/])(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))([^\\/\r\n\"'<>|]+)"
)

PROTECTED_PROCESSES = {
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
}

PROTECTED_SERVICES = {
    "winlogon",
    "lsass",
    "rpcss",
    "dcomlaunch",
    "bfe",
    "mpssvc",
    "windefend",
    "eventlog",
    "dhcp",
    "dnscache",
}

ALLOWED_REMEDIATION_ACTIONS = {
    "kill_process",
    "terminate_process",
    "dump_process_memory",
    "block_ip_firewall",
    "disable_scheduled_task",
    "stop_service",
}

HOSTS_FILE_PATH = r"C:\Windows\System32\drivers\etc\hosts"
MAX_HOSTS_FILE_BYTES = 256 * 1024
_HOSTS_LOOPBACK_NAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
}
_HOSTS_SECURITY_DOMAIN_KEYWORDS = (
    "microsoft",
    "windowsupdate",
    "defender",
    "virustotal",
    "malwarebytes",
    "kaspersky",
    "crowdstrike",
    "sentinelone",
    "symantec",
    "bitdefender",
    "mcafee",
    "eset",
    "avast",
    "sophos",
)

HITL_APPROVED_ACTIONS = {
    "block_ip_firewall",
    "terminate_process",
    "disable_scheduled_task",
}

HITL_PROTECTED_PROCESSES = {
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
}

_HITL_TASK_UNSAFE_RE = re.compile(r'[;&|`$<>"\'\r\n\x00]')

_SHELL_META_RE = re.compile(r'[&|;<>^`$\r\n\x00"\']')
_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9_.\- ]{1,256}$")

_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|me|tk|pw|onion|local|gov|edu|mil|co|uk|de|fr|tr)\b",
    re.IGNORECASE,
)
_PS_KEYWORDS = (
    "Invoke-Expression",
    "DownloadString",
    "DownloadFile",
    "FromBase64String",
    "EncodedCommand",
    "Net.WebClient",
    "Invoke-WebRequest",
    "Invoke-RestMethod",
    "Start-Process",
    "New-Object",
    "ExecutionPolicy",
    "Bypass",
    "WindowStyle",
    "Add-MpPreference",
    "ExclusionPath",
    "certutil",
    "bitsadmin",
    "mshta",
    "regsvr32",
    "rundll32",
    "schtasks",
    "vssadmin",
    "wmic",
)

MAX_FILE_READ_FOR_STRINGS = 4 * 1024 * 1024  # 4 MB cap for string extraction
MAX_INDICATORS = 25
MAX_DLLS = 30
MAX_REGISTRY_VALUES = 30
MAX_EVENTS = 15
MAX_DNS_CACHE_ENTRIES = 40
MAX_PIPES_RETURNED = 30
MAX_EXTENSIONS_RETURNED = 40
MAX_BROWSER_HISTORY_RETURNED = 50

_SUSPICIOUS_TLDS = (
    ".top",
    ".xyz",
    ".tk",
    ".onion",
    ".pw",
    ".cc",
    ".su",
    ".gq",
    ".ml",
    ".cf",
    ".ga",
    ".buzz",
    ".click",
)

_DYNAMIC_DNS_SUFFIXES = (
    ".duckdns.org",
    ".no-ip.org",
    ".no-ip.biz",
    ".ddns.net",
    ".hopto.org",
    ".zapto.org",
    ".sytes.net",
    ".ngrok.io",
    ".ngrok-free.app",
    ".trycloudflare.com",
    ".serveo.net",
)

_SUSPICIOUS_PIPE_RE = re.compile(
    r"(?i)(psexec|paexec|csexec|remcom|msagent_|msse-\d+-server|postex_|status_\w+|mojo\.5688\.8052|winsock2\\catalog)"
)

_DEFAULT_ADMIN_SHARE_RE = re.compile(r"(?i)^(?:admin\$|ipc\$|print\$|[a-z]\$)$")

HIGH_RISK_BROWSER_PERMISSIONS = {
    "<all_urls>",
    "*://*/*",
    "http://*/*",
    "https://*/*",
    "webrequest",
    "webrequestblocking",
    "cookies",
    "nativemessaging",
    "debugger",
    "proxy",
    "clipboardread",
}


def mask_windows_usernames(value: Any) -> Any:
    """Recursively mask Windows usernames in strings, lists, and dicts."""
    if isinstance(value, str):
        return _WINDOWS_USER_PATH_RE.sub(r"\1<REDACTED>", value)
    if isinstance(value, list):
        return [mask_windows_usernames(item) for item in value]
    if isinstance(value, dict):
        return {k: mask_windows_usernames(v) for k, v in value.items()}
    return value


def _compute_sha256(file_path: str) -> str:
    """Compute SHA-256 hex digest of a file safely."""
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _get_authenticode_signature(file_path: str) -> Dict[str, str]:
    """Check Authenticode signature for a single file via PowerShell (shell=False, env-passed path)."""
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$p = $env:DFIR_TARGET_PATH; "
        "if (-not (Test-Path -LiteralPath $p)) { Write-Output '{\"status\":\"FileNotFound\",\"signer\":\"\"}'; exit 0 }; "
        "$sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue; "
        "if ($null -eq $sig) { Write-Output '{\"status\":\"Unknown\",\"signer\":\"\"}'; exit 0 }; "
        "$subj = ''; if ($sig.SignerCertificate) { $subj = [string]$sig.SignerCertificate.Subject }; "
        "@{ status = [string]$sig.Status; signer = $subj } | ConvertTo-Json -Compress"
    )
    env = os.environ.copy()
    env["DFIR_TARGET_PATH"] = file_path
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
        if raw:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return {
                    "signature_status": str(parsed.get("status") or "Unknown"),
                    "signer": str(parsed.get("signer") or ""),
                }
    except Exception:
        pass
    return {"signature_status": "Unknown", "signer": ""}


def _extract_suspicious_indicators(file_path: str) -> List[str]:
    """Extract suspicious ASCII and UTF-16LE indicator strings (URLs, IPv4s, domains, PS keywords)."""
    try:
        with open(file_path, "rb") as fh:
            data = fh.read(MAX_FILE_READ_FOR_STRINGS)
    except OSError:
        return []

    ascii_text = data.decode("latin-1", errors="ignore")
    # Extract UTF-16LE printable ASCII sequences (e.g., h\x00t\x00t\x00p\x00)
    utf16_chunks = re.findall(rb"(?:[\x20-\x7e]\x00){4,}", data)
    utf16_text = "\n".join(c.decode("utf-16le", errors="ignore") for c in utf16_chunks)
    combined = f"{ascii_text}\n{utf16_text}"

    indicators: List[str] = []
    seen = set()

    def _add(item: str) -> None:
        cleaned = item.strip()
        if not cleaned:
            return
        key = cleaned.lower()
        if key not in seen and len(indicators) < MAX_INDICATORS:
            seen.add(key)
            indicators.append(cleaned)

    for m in _URL_RE.finditer(combined):
        _add(f"URL: {m.group(0)}")
        if len(indicators) >= MAX_INDICATORS:
            return indicators

    for m in _IPV4_RE.finditer(combined):
        ip_str = m.group(0)
        if ip_str in ("0.0.0.0", "127.0.0.1", "255.255.255.255"):
            continue
        _add(f"IPv4: {ip_str}")
        if len(indicators) >= MAX_INDICATORS:
            return indicators

    for m in _DOMAIN_RE.finditer(combined):
        _add(f"Domain: {m.group(0)}")
        if len(indicators) >= MAX_INDICATORS:
            return indicators

    lower_combined = combined.lower()
    for kw in _PS_KEYWORDS:
        if kw.lower() in lower_combined:
            _add(f"Keyword: {kw}")
            if len(indicators) >= MAX_INDICATORS:
                return indicators

    return indicators


# ---------------------------------------------------------------------------
# Tier 1: Read-Only Investigation Tools (Auto-Executable, Zero Side Effects)
# ---------------------------------------------------------------------------


def inspect_process(pid: int) -> Dict[str, Any]:
    """Read-only deep inspection of a running process by PID."""
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return {"error": f"Invalid PID: {pid!r}"}

    if pid_int <= 0:
        return {"error": f"PID must be a positive integer (got {pid_int})."}

    try:
        proc = psutil.Process(pid_int)
    except psutil.NoSuchProcess:
        return {"error": f"Process with PID {pid_int} does not exist."}
    except psutil.AccessDenied:
        return {"error": f"Access denied inspecting PID {pid_int}."}

    result: Dict[str, Any] = {"pid": pid_int}
    try:
        result["name"] = proc.name()
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        result["name"] = "Unknown"

    try:
        result["status"] = proc.status()
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        result["status"] = "Unknown"

    try:
        cmdline = proc.cmdline()
        result["cmdline"] = " ".join(cmdline)[:1000] if cmdline else ""
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        result["cmdline"] = "<AccessDenied>"

    exe_path = ""
    try:
        exe_path = proc.exe() or ""
        result["exe_path"] = exe_path
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        result["exe_path"] = "<AccessDenied>"

    # Parent info
    try:
        parent = proc.parent()
        if parent is not None:
            result["parent_pid"] = parent.pid
            try:
                result["parent_name"] = parent.name()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                result["parent_name"] = "Unknown"
        else:
            result["parent_pid"] = None
            result["parent_name"] = ""
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        result["parent_pid"] = None
        result["parent_name"] = ""

    # Child processes
    children_info: List[Dict[str, Any]] = []
    try:
        for child in proc.children()[:20]:
            try:
                children_info.append({"pid": child.pid, "name": child.name()})
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                children_info.append({"pid": child.pid, "name": "Unknown"})
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        pass
    result["children"] = children_info

    # Active network connections
    conns_info: List[Dict[str, Any]] = []
    try:
        net_conns = proc.net_connections(kind="inet")
        for c in net_conns[:25]:
            laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
            raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
            conns_info.append(
                {
                    "local": laddr,
                    "remote": raddr,
                    "status": str(c.status or ""),
                }
            )
    except (psutil.AccessDenied, psutil.NoSuchProcess, AttributeError):
        pass
    result["network_connections"] = conns_info

    # Loaded DLLs (capped at 30, prioritizing non-System32 DLLs first)
    non_sys32: List[str] = []
    sys32: List[str] = []
    seen_dlls = set()
    try:
        for mmap in proc.memory_maps():
            p = getattr(mmap, "path", "") or ""
            if not p.lower().endswith(".dll"):
                continue
            low = p.lower()
            if low in seen_dlls:
                continue
            seen_dlls.add(low)
            if "\\windows\\system32\\" in low or "\\windows\\syswow64\\" in low:
                sys32.append(p)
            else:
                non_sys32.append(p)
    except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
        pass
    result["loaded_dlls"] = (non_sys32 + sys32)[:MAX_DLLS]

    # SHA-256 of executable
    if exe_path and os.path.isfile(exe_path):
        try:
            result["sha256"] = _compute_sha256(exe_path)
        except OSError:
            result["sha256"] = "<Unreadable>"
    else:
        result["sha256"] = ""

    return mask_windows_usernames(result)


def inspect_file(path: str) -> Dict[str, Any]:
    """Read-only forensic inspection of a file on disk."""
    if not isinstance(path, str) or not path.strip():
        return {"error": "File path is required."}

    target = path.strip()
    if not os.path.isfile(target):
        return mask_windows_usernames({"path": target, "exists": False, "error": "File not found."})

    try:
        st = os.stat(target)
        size_bytes = st.st_size
        created_utc = datetime.datetime.fromtimestamp(st.st_ctime, tz=datetime.timezone.utc).isoformat()
        modified_utc = datetime.datetime.fromtimestamp(st.st_mtime, tz=datetime.timezone.utc).isoformat()
    except OSError as exc:
        return mask_windows_usernames({"path": target, "exists": True, "error": f"Failed to stat file: {exc}"})

    try:
        sha256 = _compute_sha256(target)
    except OSError as exc:
        sha256 = f"<Error: {exc}>"

    sig_info = _get_authenticode_signature(target)
    indicators = _extract_suspicious_indicators(target)

    result = {
        "path": target,
        "exists": True,
        "size_bytes": size_bytes,
        "created_utc": created_utc,
        "modified_utc": modified_utc,
        "sha256": sha256,
        "signature_status": sig_info["signature_status"],
        "signer": sig_info["signer"],
        "suspicious_indicators": indicators,
    }
    return mask_windows_usernames(result)


def inspect_registry_key(hive: str, subkey: str) -> Dict[str, Any]:
    """Read-only Windows Registry lookup restricted strictly to HKLM and HKCU."""
    if winreg is None:
        return {"error": "Registry inspection is only supported on Windows."}

    hive_norm = (hive or "").strip().upper()
    hive_map = {
        "HKLM": winreg.HKEY_LOCAL_MACHINE,
        "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
        "HKCU": winreg.HKEY_CURRENT_USER,
        "HKEY_CURRENT_USER": winreg.HKEY_CURRENT_USER,
    }
    if hive_norm not in hive_map:
        return {"error": f"Unsupported or disallowed registry hive '{hive}'. Only HKLM and HKCU are permitted."}

    clean_subkey = (subkey or "").strip().lstrip("\\")
    if not clean_subkey:
        return {"error": "Registry subkey path is required."}

    canonical_hive = "HKLM" if hive_map[hive_norm] == winreg.HKEY_LOCAL_MACHINE else "HKCU"

    try:
        with winreg.OpenKey(hive_map[hive_norm], clean_subkey, 0, winreg.KEY_READ) as key:
            num_subkeys, num_values, _ = winreg.QueryInfoKey(key)
            values: List[Dict[str, str]] = []
            for idx in range(min(num_values, MAX_REGISTRY_VALUES)):
                name, val, reg_type = winreg.EnumValue(key, idx)
                val_str = str(val)
                if len(val_str) > 400:
                    val_str = val_str[:400] + "...[truncated]"
                values.append(
                    {
                        "name": name or "(Default)",
                        "type": str(reg_type),
                        "value": val_str,
                    }
                )
            subkeys: List[str] = []
            for idx in range(min(num_subkeys, 20)):
                subkeys.append(winreg.EnumKey(key, idx))
    except FileNotFoundError:
        return mask_windows_usernames(
            {"hive": canonical_hive, "subkey": clean_subkey, "exists": False, "error": "Registry key not found."}
        )
    except PermissionError:
        return mask_windows_usernames(
            {"hive": canonical_hive, "subkey": clean_subkey, "error": "Access denied reading registry key."}
        )
    except OSError as exc:
        return mask_windows_usernames(
            {"hive": canonical_hive, "subkey": clean_subkey, "error": f"Registry read error: {exc}"}
        )

    return mask_windows_usernames(
        {
            "hive": canonical_hive,
            "subkey": clean_subkey,
            "exists": True,
            "value_count": num_values,
            "values": values,
            "subkeys": subkeys,
        }
    )


def inspect_scheduled_task(task_name: str) -> Dict[str, Any]:
    """Read-only lookup of a Windows Scheduled Task via PowerShell CIM (shell=False)."""
    if not isinstance(task_name, str) or not task_name.strip():
        return {"error": "task_name is required."}

    clean_name = task_name.strip()
    if _SHELL_META_RE.search(clean_name):
        return {"error": "Invalid characters in task_name."}

    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$tn = $env:DFIR_TASK_NAME; "
        "$t = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue | Select-Object -First 1; "
        "if ($null -eq $t) { "
        "  $t = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { ($_.TaskPath + $_.TaskName) -ieq $tn -or $_.TaskName -ieq $tn } | Select-Object -First 1 "
        "}; "
        "if ($null -eq $t) { Write-Output '{\"found\":false}'; exit 0 }; "
        "$acts = @(); foreach ($a in $t.Actions) { $acts += [string]($a.Execute + ' ' + $a.Arguments + ' ' + $a.ClassId).Trim() }; "
        "$trigs = @(); foreach ($tr in $t.Triggers) { $trigs += [string]($tr.CimClass.CimClassName) }; "
        "@{ found=$true; task_name=[string]$t.TaskName; task_path=[string]$t.TaskPath; state=[string]$t.State; "
        "author=[string]$t.Author; description=[string]$t.Description; actions=$acts; triggers=$trigs } | ConvertTo-Json -Compress"
    )
    env = os.environ.copy()
    env["DFIR_TASK_NAME"] = clean_name
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            env=env,
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            return mask_windows_usernames({"task_name": clean_name, "found": False, "error": "No output from task query."})
        parsed = json.loads(raw)
        if not isinstance(parsed, dict) or not parsed.get("found"):
            return mask_windows_usernames({"task_name": clean_name, "found": False, "error": "Scheduled task not found."})
        return mask_windows_usernames(parsed)
    except subprocess.TimeoutExpired:
        return mask_windows_usernames({"task_name": clean_name, "error": "Scheduled task lookup timed out."})
    except Exception as exc:
        return mask_windows_usernames({"task_name": clean_name, "error": f"Scheduled task lookup failed: {exc}"})


def query_event_logs(event_id: int, hours: int = 24, keyword: str = "") -> Dict[str, Any]:
    """Targeted read-only Get-WinEvent lookup across Security/System/RDP/Defender/TaskScheduler/WinRM/PowerShell logs (capped at 15)."""
    try:
        ev_id = int(event_id)
    except (TypeError, ValueError):
        return {"error": f"Invalid event_id: {event_id!r}"}

    if ev_id <= 0:
        return {"error": "event_id must be a positive integer."}

    try:
        hrs = max(1, min(168, int(hours)))
    except (TypeError, ValueError):
        hrs = 24

    kw = (keyword or "").strip()[:120]

    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$id = [int]$env:DFIR_EVENT_ID; "
        "$hrs = [int]$env:DFIR_HOURS; "
        "$kw = $env:DFIR_KEYWORD; "
        "$start = (Get-Date).AddHours(-$hrs); "
        "$logs = @("
        "'Security',"
        "'System',"
        "'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',"
        "'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',"
        "'Microsoft-Windows-Windows Defender/Operational',"
        "'Microsoft-Windows-TaskScheduler/Operational',"
        "'Microsoft-Windows-WinRM/Operational',"
        "'Microsoft-Windows-PowerShell/Operational'"
        "); "
        "$results = @(); "
        "foreach ($ln in $logs) { "
        "  try { "
        "    $evts = Get-WinEvent -FilterHashtable @{LogName=$ln; Id=$id; StartTime=$start} -MaxEvents 30 -ErrorAction Stop; "
        "    foreach ($e in $evts) { "
        "      $msg = [string]$e.Message; "
        "      $xmlStr = ''; try { $xmlStr = [string]$e.ToXml() } catch {}; "
        "      if ($kw -and ($msg.IndexOf($kw, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) -and ($xmlStr.IndexOf($kw, [System.StringComparison]::OrdinalIgnoreCase) -lt 0)) { continue }; "
        "      if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) + '...' }; "
        "      $results += @{ timestamp=$e.TimeCreated.ToString('o'); event_id=$e.Id; log_name=$ln; level=[string]$e.LevelDisplayName; message=$msg }; "
        "      if ($results.Count -ge 15) { break } "
        "    } "
        "  } catch {} "
        "  if ($results.Count -ge 15) { break } "
        "}; "
        "@{ event_id=$id; hours=$hrs; count=$results.Count; events=$results } | ConvertTo-Json -Depth 4 -Compress"
    )
    env = os.environ.copy()
    env["DFIR_EVENT_ID"] = str(ev_id)
    env["DFIR_HOURS"] = str(hrs)
    env["DFIR_KEYWORD"] = kw

    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            env=env,
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            return {"event_id": ev_id, "hours": hrs, "count": 0, "events": []}
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            evts = parsed.get("events")
            if isinstance(evts, dict):
                evts = [evts]
            elif not isinstance(evts, list):
                evts = []
            parsed["events"] = evts[:MAX_EVENTS]
            parsed["count"] = len(parsed["events"])
            return mask_windows_usernames(parsed)
    except subprocess.TimeoutExpired:
        return {"event_id": ev_id, "hours": hrs, "error": "Event log query timed out.", "events": []}
    except Exception as exc:
        return {"event_id": ev_id, "hours": hrs, "error": f"Event log query failed: {exc}", "events": []}

    return {"event_id": ev_id, "hours": hrs, "count": 0, "events": []}


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in freq.values())


def _assess_dns_entry(entry: str) -> List[str]:
    """Flag suspicious TLDs, dynamic DNS providers, or high-entropy/long DGA-like labels."""
    reasons: List[str] = []
    host = (entry or "").strip().rstrip(".").lower()
    if not host:
        return reasons

    for tld in _SUSPICIOUS_TLDS:
        if host.endswith(tld):
            reasons.append(f"Suspicious TLD ({tld})")
            break

    for ddns in _DYNAMIC_DNS_SUFFIXES:
        if host.endswith(ddns) or host == ddns.lstrip("."):
            reasons.append(f"Dynamic DNS / tunnel domain ({ddns.lstrip('.')})")
            break

    labels = [lbl for lbl in host.split(".") if lbl]
    for lbl in labels:
        if len(lbl) >= 40:
            reasons.append("Unusually long DNS label (possible tunneling/DGA)")
            break
        if len(lbl) >= 24 and _shannon_entropy(lbl) >= 3.8:
            reasons.append("High-entropy DNS label (possible DGA/tunneling)")
            break

    return reasons


def _parse_ipconfig_displaydns(stdout: str) -> List[Dict[str, Any]]:
    """Fallback parser for `ipconfig /displaydns` output."""
    entries: List[Dict[str, Any]] = []
    current_entry = ""
    current_ttl = ""
    current_data: List[str] = []

    def _flush() -> None:
        if current_entry:
            entries.append(
                {
                    "Entry": current_entry,
                    "Data": ", ".join(current_data) if current_data else "",
                    "Status": 0,
                    "TimeToLive": current_ttl,
                }
            )

    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("Record Name") and ":" in line:
            _flush()
            current_entry = line.split(":", 1)[1].strip()
            current_ttl = ""
            current_data = []
        elif line.startswith("Time To Live") and ":" in line:
            current_ttl = line.split(":", 1)[1].strip()
        elif ("Record" in line or "A (Host)" in line or "AAAA" in line or "CNAME" in line) and ":" in line:
            val = line.split(":", 1)[1].strip()
            if val and not val.isdigit() and val not in current_data:
                current_data.append(val)
    _flush()
    return entries


def inspect_dns_cache(keyword: str = "") -> Dict[str, Any]:
    """Read-only inspection of the local Windows DNS client cache (capped at 40 entries)."""
    kw = (keyword or "").strip().lower()[:120]
    raw_items: List[Dict[str, Any]] = []
    source = "Get-DnsClientCache"

    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; Get-DnsClientCache | Select-Object Entry,Data,Status,TimeToLive | ConvertTo-Json -Compress",
            ],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        stdout = (proc.stdout or "").strip()
        if proc.returncode == 0 and stdout and stdout.lower() != "null":
            parsed = json.loads(stdout)
            if isinstance(parsed, dict):
                raw_items = [parsed]
            elif isinstance(parsed, list):
                raw_items = [x for x in parsed if isinstance(x, dict)]
    except subprocess.TimeoutExpired:
        return {"error": "DNS cache lookup timed out.", "entries": [], "suspicious_count": 0}
    except Exception:
        raw_items = []

    # Fallback to ipconfig /displaydns if PowerShell returned nothing
    if not raw_items:
        source = "ipconfig /displaydns"
        try:
            proc_fb = subprocess.run(
                ["ipconfig", "/displaydns"],
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            if proc_fb.returncode == 0 and proc_fb.stdout:
                raw_items = _parse_ipconfig_displaydns(proc_fb.stdout)
        except subprocess.TimeoutExpired:
            return {"error": "DNS cache lookup timed out.", "entries": [], "suspicious_count": 0}
        except Exception as exc:
            return {"error": f"DNS cache lookup failed: {exc}", "entries": [], "suspicious_count": 0}

    seen_keys = set()
    normalized: List[Dict[str, Any]] = []

    for item in raw_items:
        entry = str(item.get("Entry") or "").strip()
        data = str(item.get("Data") or "").strip()
        status = item.get("Status")
        ttl = item.get("TimeToLive")
        if not entry:
            continue

        if kw and kw not in entry.lower() and kw not in data.lower():
            continue

        dedup_key = (entry.lower(), data.lower())
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        reasons = _assess_dns_entry(entry)
        normalized.append(
            {
                "entry": entry,
                "data": data,
                "status": status,
                "ttl": ttl,
                "is_suspicious": bool(reasons),
                "suspicious_reasons": reasons,
            }
        )

    # Prioritize suspicious entries first, then alphabetical
    normalized.sort(key=lambda x: (0 if x["is_suspicious"] else 1, x["entry"].lower()))
    total_matched = len(normalized)
    capped = normalized[:MAX_DNS_CACHE_ENTRIES]
    suspicious_count = sum(1 for x in normalized if x["is_suspicious"])

    return mask_windows_usernames(
        {
            "source": source,
            "keyword": kw,
            "total_matched": total_matched,
            "returned_count": len(capped),
            "suspicious_count": suspicious_count,
            "entries": capped,
        }
    )


def _parse_net_share_output(stdout: str) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """Parse `net share` output into (custom_shares, default_admin_shares)."""
    custom_shares: List[Dict[str, str]] = []
    default_shares: List[Dict[str, str]] = []

    in_table = False
    for raw_line in (stdout or "").splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("---"):
            in_table = True
            continue
        if not in_table:
            continue
        if stripped.lower().startswith("the command completed") or stripped.lower().startswith("komut ba"):
            break

        # Columns in `net share` are usually 2+ spaces apart, but 12-char share names
        # can have only 1 space before the drive path (e.g., `ExfilStaging C:\Path`).
        parts = re.split(r"\s{2,}", stripped)
        if not parts:
            continue
        first_col = parts[0].strip()
        m_tight = re.match(r"^(.+?)\s+([A-Za-z]:\\.*)$", first_col)
        if m_tight:
            share_name = m_tight.group(1).strip()
            resource = m_tight.group(2).strip()
            remark = parts[1].strip() if len(parts) > 1 else ""
        else:
            share_name = first_col
            resource = parts[1].strip() if len(parts) > 1 else ""
            remark = parts[2].strip() if len(parts) > 2 else ""
        if not share_name:
            continue

        entry = {"name": share_name, "resource": resource, "remark": remark}
        if _DEFAULT_ADMIN_SHARE_RE.match(share_name):
            default_shares.append(entry)
        else:
            custom_shares.append(entry)

    return custom_shares, default_shares


def inspect_shares_and_pipes(keyword: str = "") -> Dict[str, Any]:
    """Read-only inspection of active local SMB shares and Windows Named Pipes."""
    kw = (keyword or "").strip().lower()[:120]

    custom_shares: List[Dict[str, str]] = []
    default_shares: List[Dict[str, str]] = []
    share_error = ""

    try:
        proc = subprocess.run(
            ["net", "share"],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
        )
        if proc.returncode == 0 and proc.stdout:
            custom_shares, default_shares = _parse_net_share_output(proc.stdout)
        else:
            share_error = (proc.stderr or proc.stdout or f"net share exit code {proc.returncode}").strip()[:200]
    except subprocess.TimeoutExpired:
        share_error = "net share command timed out."
    except Exception as exc:
        share_error = f"net share failed: {exc}"

    if kw:
        custom_shares = [
            s
            for s in custom_shares
            if kw in s["name"].lower() or kw in s["resource"].lower() or kw in s["remark"].lower()
        ]
        default_shares = [
            s
            for s in default_shares
            if kw in s["name"].lower() or kw in s["resource"].lower() or kw in s["remark"].lower()
        ]

    # Enumerate Named Pipes safely
    total_pipe_count = 0
    suspicious_pipes: List[Dict[str, str]] = []
    matched_pipes: List[str] = []
    pipe_error = ""

    try:
        all_pipes = os.listdir(r"\\.\pipe\\")
        total_pipe_count = len(all_pipes)
        for pipe_name in all_pipes:
            m = _SUSPICIOUS_PIPE_RE.search(pipe_name)
            if m:
                if not kw or kw in pipe_name.lower():
                    suspicious_pipes.append(
                        {
                            "name": pipe_name,
                            "matched_pattern": m.group(0),
                        }
                    )
            elif kw and kw in pipe_name.lower() and len(matched_pipes) < MAX_PIPES_RETURNED:
                matched_pipes.append(pipe_name)
    except Exception as exc:
        pipe_error = f"Named pipe enumeration unavailable: {exc}"

    result: Dict[str, Any] = {
        "keyword": kw,
        "custom_shares": custom_shares[:30],
        "default_admin_shares": [s["name"] for s in default_shares[:20]],
        "total_pipe_count": total_pipe_count,
        "suspicious_pipe_count": len(suspicious_pipes),
        "suspicious_pipes": suspicious_pipes[:MAX_PIPES_RETURNED],
    }
    if matched_pipes:
        result["keyword_matched_pipes"] = matched_pipes[:MAX_PIPES_RETURNED]
    if share_error:
        result["share_error"] = share_error
    if pipe_error:
        result["pipe_error"] = pipe_error

    return mask_windows_usernames(result)


def _resolve_extension_name(raw_name: str, version_dir: str) -> str:
    """Resolve Chrome/Edge __MSG_key__ localized extension names from _locales when available."""
    name = (raw_name or "").strip()
    if not name.startswith("__MSG_") or not name.endswith("__"):
        return name or "(Unnamed Extension)"

    msg_key = name[len("__MSG_") : -2]
    locales_dir = os.path.join(version_dir, "_locales")
    if not os.path.isdir(locales_dir):
        return f"{name} (localized)"

    preferred = ["en", "en_US", "en_GB"]
    try:
        available = os.listdir(locales_dir)
    except OSError:
        return f"{name} (localized)"

    candidates = [loc for loc in preferred if loc in available] + [
        loc for loc in available if loc not in preferred
    ]
    for loc in candidates[:5]:
        msg_file = os.path.join(locales_dir, loc, "messages.json")
        if not os.path.isfile(msg_file):
            continue
        try:
            with open(msg_file, "r", encoding="utf-8-sig", errors="replace") as fh:
                messages = json.load(fh)
            if not isinstance(messages, dict):
                continue
            # Case-insensitive lookup for msg_key
            for k, v in messages.items():
                if k.lower() == msg_key.lower() and isinstance(v, dict):
                    resolved = str(v.get("message") or "").strip()
                    if resolved:
                        return resolved
        except Exception:
            continue

    return f"{name} (localized)"


def _get_browser_extension_roots(browser: str) -> List[Tuple[str, str]]:
    """Return list of (browser_label, extensions_root_path) for Chrome and/or Edge."""
    local_app_data = os.environ.get("LOCALAPPDATA") or os.path.join(
        os.path.expanduser("~"), "AppData", "Local"
    )
    roots: List[Tuple[str, str]] = []
    if browser in ("all", "chrome"):
        roots.append(
            ("Chrome", os.path.join(local_app_data, "Google", "Chrome", "User Data", "Default", "Extensions"))
        )
    if browser in ("all", "edge"):
        roots.append(
            ("Edge", os.path.join(local_app_data, "Microsoft", "Edge", "User Data", "Default", "Extensions"))
        )
    return roots


def inspect_browser_extensions(browser: str = "all") -> Dict[str, Any]:
    """Read-only inspection of Chrome and/or Edge browser extensions and high-risk permissions."""
    norm_browser = (browser or "all").strip().lower()
    if norm_browser not in ("all", "chrome", "edge"):
        return {"error": f"Unsupported browser '{browser}'. Use 'all', 'chrome', or 'edge'."}

    extensions: List[Dict[str, Any]] = []
    scanned_paths: List[str] = []

    for browser_label, ext_root in _get_browser_extension_roots(norm_browser):
        scanned_paths.append(ext_root)
        if not os.path.isdir(ext_root):
            continue

        try:
            ext_ids = sorted(os.listdir(ext_root))
        except OSError:
            continue

        for ext_id in ext_ids:
            ext_dir = os.path.join(ext_root, ext_id)
            if not os.path.isdir(ext_dir) or ext_id.lower() == "temp":
                continue

            try:
                versions = sorted(
                    [d for d in os.listdir(ext_dir) if os.path.isdir(os.path.join(ext_dir, d))],
                    reverse=True,
                )
            except OSError:
                continue

            if not versions:
                continue

            latest_ver_dir = os.path.join(ext_dir, versions[0])
            manifest_path = os.path.join(latest_ver_dir, "manifest.json")
            if not os.path.isfile(manifest_path):
                continue

            try:
                with open(manifest_path, "r", encoding="utf-8-sig", errors="replace") as fh:
                    manifest = json.load(fh)
                if not isinstance(manifest, dict):
                    continue
            except Exception:
                continue

            name = _resolve_extension_name(str(manifest.get("name") or ""), latest_ver_dir)
            version = str(manifest.get("version") or versions[0]).strip()

            raw_perms = manifest.get("permissions") or []
            raw_host_perms = manifest.get("host_permissions") or []
            all_perms: List[str] = []
            for p in list(raw_perms) + list(raw_host_perms):
                if isinstance(p, str) and p.strip():
                    all_perms.append(p.strip())
                elif isinstance(p, dict):
                    all_perms.extend(str(k).strip() for k in p.keys() if str(k).strip())

            # Deduplicate preserving order
            dedup_perms = list(dict.fromkeys(all_perms))
            high_risk_perms = [
                p for p in dedup_perms if p.lower() in HIGH_RISK_BROWSER_PERMISSIONS
            ]

            extensions.append(
                {
                    "browser": browser_label,
                    "extension_id": ext_id,
                    "name": name,
                    "version": version,
                    "manifest_path": manifest_path,
                    "permissions": dedup_perms[:25],
                    "high_risk_permissions": high_risk_perms,
                    "is_high_risk": bool(high_risk_perms),
                }
            )

    # Sort high-risk extensions first
    extensions.sort(key=lambda e: (0 if e["is_high_risk"] else 1, e["browser"], e["name"].lower()))
    high_risk_count = sum(1 for e in extensions if e["is_high_risk"])

    return mask_windows_usernames(
        {
            "browser": norm_browser,
            "scanned_paths": scanned_paths,
            "total_extensions": len(extensions),
            "high_risk_count": high_risk_count,
            "extensions": extensions[:MAX_EXTENSIONS_RETURNED],
        }
    )


def enrich_ioc_tool(
    ioc_type: str,
    value: str,
    ti_context: Optional[Dict[str, Optional[str]]] = None,
) -> Dict[str, Any]:
    """Read-only Threat Intelligence enrichment tool (SHA-256 hash or public IP)."""
    from backend.modules.ioc_enrichment import enrich_ioc

    ctx = ti_context if isinstance(ti_context, dict) else {}
    vt_key = ctx.get("vt_api_key")
    abuse_key = ctx.get("abuseipdb_api_key")
    try:
        result = enrich_ioc(
            ioc_type=str(ioc_type or ""),
            value=str(value or ""),
            vt_api_key=vt_key,
            abuseipdb_api_key=abuse_key,
        )
        return result.model_dump()
    except ValueError as exc:
        return {"error": str(exc)}


def inspect_browser_history(
    keyword: str = "",
    entry_type: str = "all",
    days: int = 7,
) -> Dict[str, Any]:
    """Read-only inspection of recent Chromium & Gecko browser visits and downloads."""
    from backend.modules.browser_history import collect_browser_history

    norm_type = (entry_type or "all").strip().lower()
    if norm_type in ("visits", "visit"):
        norm_type = "visit"
    elif norm_type in ("downloads", "download"):
        norm_type = "download"
    elif norm_type != "all":
        return {"error": f"Unsupported entry_type '{entry_type}'. Use 'all', 'visit', or 'download'."}

    try:
        safe_days = max(1, min(90, int(days)))
    except (TypeError, ValueError):
        safe_days = 7

    kw = (keyword or "").strip().lower()[:120]

    collected = collect_browser_history(days=safe_days, limit=200)
    raw_entries = collected.get("entries") or []

    matched: List[Dict[str, Any]] = []
    for item in raw_entries:
        d = item.model_dump() if hasattr(item, "model_dump") else dict(item)
        item_type = str(d.get("entry_type") or "visit").lower()
        if norm_type != "all" and item_type != norm_type:
            continue
        if kw:
            haystack = " ".join(
                [
                    str(d.get("title") or ""),
                    str(d.get("url") or ""),
                    str(d.get("domain") or ""),
                    str(d.get("browser_name") or ""),
                    str(d.get("profile_name") or ""),
                ]
            ).lower()
            if kw not in haystack:
                continue
        matched.append(
            {
                "title": str(d.get("title") or ""),
                "url": str(d.get("url") or ""),
                "domain": str(d.get("domain") or ""),
                "visit_count": int(d.get("visit_count") or 1),
                "browser_name": str(d.get("browser_name") or ""),
                "profile_name": str(d.get("profile_name") or ""),
                "timestamp": str(d.get("timestamp") or ""),
                "entry_type": item_type,
            }
        )

    capped = matched[:MAX_BROWSER_HISTORY_RETURNED]
    return mask_windows_usernames(
        {
            "keyword": kw,
            "entry_type": norm_type,
            "days": safe_days,
            "detected_browsers": list(collected.get("detected_browsers") or []),
            "skipped_profiles": list(collected.get("skipped_profiles") or []),
            "total_matched": len(matched),
            "returned_count": len(capped),
            "entries": capped,
        }
    )


def inspect_infostealer_indicators(hours: int = 24) -> Dict[str, Any]:
    """Read-only infostealer & browser credential theft audit (zero decryption, masked paths)."""
    from backend.modules.infostealer_scan import run_infostealer_full_inspection

    try:
        safe_hours = max(1, min(168, int(hours)))
    except (TypeError, ValueError):
        safe_hours = 24

    result = run_infostealer_full_inspection(hours=safe_hours)
    return mask_windows_usernames(result)


def inspect_process_memory(pid: int) -> Dict[str, Any]:
    """Read-only live process memory inspection for unbacked RWX/PE headers & ransomware/C2 strings."""
    from backend.modules.memory_scan import inspect_single_process_memory

    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return {"error": f"Invalid PID: {pid!r}"}

    if pid_int <= 0:
        return {"error": f"PID must be a positive integer (got {pid_int})."}

    result = inspect_single_process_memory(pid=pid_int)
    return mask_windows_usernames(result)


def inspect_lsass_and_edr_integrity(hours: int = 24) -> Dict[str, Any]:
    """Read-only LSASS & EDR integrity audit (LSA SSP, MDMP remnants, BYOVD drivers, Sysmon 10 / CI 3033 / EDR 7036-7040)."""
    from backend.modules.lsass_edr_audit import run_lsass_and_edr_integrity_audit

    try:
        hrs = max(1, min(168, int(hours)))
    except (TypeError, ValueError):
        hrs = 24

    result = run_lsass_and_edr_integrity_audit(hours=hrs)
    return mask_windows_usernames(result)


def inspect_advanced_persistence() -> Dict[str, Any]:
    """Read-only 10-vector Advanced Persistence Hunt (IFEO/SilentProcessExit, Winlogon, AppInit/AppCert, Tasks XML, COM, PS Profiles, Logon/ActiveSetup, Netsh/Print/Time DLLs, WMI, BITS)."""
    from backend.modules.persistence_hunt import inspect_advanced_persistence as _run_hunt

    result = _run_hunt()
    return mask_windows_usernames(result)


def inspect_deep_artifacts() -> Dict[str, Any]:
    """Read-only 20-Source Deep Forensic Artifacts audit (Prefetch, Shimcache, UserAssist, LNK, RunMRU, PSReadLine, PCA/MUICache, RDP/MountPoints2, MOTW, Defender, JumpLists, Recycle Bin, Firewall, WER, USBSTOR, Proxy/PAC, hosts, RDP BMC, Shell MRU/WordWheelQuery, Env/PATH)."""
    from backend.modules.deep_artifacts import inspect_deep_artifacts as _run_deep

    result = _run_deep()
    return mask_windows_usernames(result)


def inspect_surface_and_signatures() -> Dict[str, Any]:
    """Read-only Binalyze-grade surface audit covering local accounts/SID privileged groups, custom SMB shares, full browser extension inventory (Chromium & Gecko), suspicious Windows Services/ServiceDll, and YARA-style staging signature scan."""
    from backend.modules.surface_hunt import inspect_surface_and_signatures as _run_surface

    result = _run_surface()
    return mask_windows_usernames(result)


def inspect_network_surface() -> Dict[str, Any]:
    """Read-only local network pivot & tunnel surface audit (PortProxy rules, TUN/TAP/VPN adapters, IPv4 routes, ARP neighbors & duplicate-MAC detection, and inbound remote management listeners)."""
    from backend.modules.network_monitor import collect_network_surface

    result = collect_network_surface()
    return mask_windows_usernames(result)


def inspect_usb_and_devices(hours: int = 72) -> Dict[str, Any]:
    """Read-only removable media, USBSTOR/MountedDevices/MountPoints2 history, PnP hardware plug/unplug events, and external-drive execution audit (T1091, T1200, T1052.001)."""
    from backend.modules.usb_device_audit import inspect_usb_and_devices as _run_usb_audit

    try:
        hrs = max(1, min(168, int(hours)))
    except (TypeError, ValueError):
        hrs = 72

    result = _run_usb_audit(hours=hrs)
    return mask_windows_usernames(result)


def inspect_swiss_artifacts() -> Dict[str, Any]:
    """Read-only Swiss-Army forensic artifact audit ($Recycle.Bin $I, PSReadLine history, BAM/DAM & UserAssist, NTFS ADS + verified PE/ELF mismatch, and dual-use RMM traces)."""
    from backend.modules.swiss_artifacts import inspect_swiss_artifacts as _run_swiss

    result = _run_swiss()
    return mask_windows_usernames(result)


def inspect_super_timeline(hours: int = 72, limit: int = 120) -> Dict[str, Any]:
    """Read-only unified chronological UTC Super Timeline (Plaso-Lite) correlating Event Logs, USB, Execution, Recycle Bin, ADS/File, and RMM traces."""
    from backend.modules.super_timeline import inspect_super_timeline as _run_super_timeline

    try:
        hrs = int(hours)
        if hrs < 0:
            hrs = 72
    except (TypeError, ValueError):
        hrs = 72

    try:
        lim = max(1, min(500, int(limit)))
    except (TypeError, ValueError):
        lim = 120

    result = _run_super_timeline(hours=hrs, limit=lim)
    return mask_windows_usernames(result)


def inspect_hosts_file() -> Dict[str, Any]:
    """Read-only inspection of the Windows hosts file, flagging non-loopback or suspicious redirections."""
    hosts_path = HOSTS_FILE_PATH
    try:
        with open(hosts_path, "r", encoding="utf-8", errors="replace") as fh:
            raw_content = fh.read(MAX_HOSTS_FILE_BYTES)
    except FileNotFoundError:
        return mask_windows_usernames(
            {
                "path": hosts_path,
                "exists": False,
                "total_active_entries": 0,
                "non_loopback_count": 0,
                "suspicious_count": 0,
                "is_clean": True,
                "entries": [],
                "suspicious_entries": [],
                "error": "Hosts file not found.",
            }
        )
    except PermissionError:
        return mask_windows_usernames(
            {
                "path": hosts_path,
                "exists": True,
                "error": "Access denied reading hosts file.",
                "entries": [],
                "suspicious_entries": [],
            }
        )
    except OSError as exc:
        return mask_windows_usernames(
            {
                "path": hosts_path,
                "exists": True,
                "error": f"Failed to read hosts file: {exc}",
                "entries": [],
                "suspicious_entries": [],
            }
        )

    entries: List[Dict[str, Any]] = []
    suspicious_entries: List[Dict[str, Any]] = []
    non_loopback_count = 0

    for raw_line in raw_content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ip_str = parts[0].strip()
        hostnames = [h.strip() for h in parts[1:] if h.strip()]
        if not hostnames:
            continue

        try:
            addr = ipaddress.ip_address(ip_str)
            is_loopback = bool(addr.is_loopback or addr.is_unspecified)
            canonical_ip = str(addr)
        except ValueError:
            is_loopback = False
            canonical_ip = ip_str

        is_suspicious = False
        reason = ""
        if not is_loopback:
            non_loopback_count += 1
            is_suspicious = True
            reason = "Non-loopback IP redirection"
        else:
            for host in hostnames:
                low_host = host.lower().rstrip(".")
                if low_host in _HOSTS_LOOPBACK_NAMES:
                    continue
                if any(kw in low_host for kw in _HOSTS_SECURITY_DOMAIN_KEYWORDS):
                    is_suspicious = True
                    reason = "Security or update domain blocked via hosts"
                    break

        entry_obj = {
            "ip": canonical_ip,
            "hostnames": hostnames[:15],
            "is_loopback": is_loopback,
            "is_suspicious": is_suspicious,
            "reason": reason,
        }
        entries.append(entry_obj)
        if is_suspicious:
            suspicious_entries.append(entry_obj)

    return mask_windows_usernames(
        {
            "path": hosts_path,
            "exists": True,
            "total_active_entries": len(entries),
            "non_loopback_count": non_loopback_count,
            "suspicious_count": len(suspicious_entries),
            "is_clean": len(suspicious_entries) == 0,
            "entries": entries[:60],
            "suspicious_entries": suspicious_entries[:30],
        }
    )


# ---------------------------------------------------------------------------
# v2.7.5: Autonomous Threat Intelligence & Keyless CISA KEV Exploit Hunt
# ---------------------------------------------------------------------------

MAX_TI_LOOKUPS_PER_RUN = 5
TI_LOOKUP_TIMEOUT_SECONDS = 8.0
_TI_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CISA_KEV_GITHUB_FALLBACK_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
)
_CISA_KEV_TIMEOUT_SECONDS = 15.0
_CISA_KEV_HEADERS: Dict[str, str] = {
    "User-Agent": "DFIR-Triage/2.7.5 (Authorized Security Triage)",
    "Accept": "application/json",
}
_CISA_KEV_RAM_CACHE: Optional[Dict[str, Any]] = None
_CISA_KEV_RAM_SOURCE: str = ""

_KEV_GENERIC_STOPWORDS = frozenset(
    {
        "microsoft",
        "windows",
        "server",
        "client",
        "update",
        "service",
        "services",
        "pro",
        "runtime",
        "tool",
        "tools",
        "app",
        "application",
        "software",
        "system",
        "enterprise",
        "standard",
        "edition",
        "manager",
        "agent",
        "driver",
        "component",
        "plugin",
        "extension",
        "framework",
        "library",
        "sdk",
        "redistributable",
        "security",
        "desktop",
        "core",
        "base",
        "pack",
        "suite",
        "utility",
        "helper",
        "installer",
        "setup",
        "common",
        "shared",
        "multi",
        "for",
        "and",
        "the",
        "inc",
        "corp",
        "corporation",
        "ltd",
        "llc",
        "edition",
        "version",
        "build",
        "x64",
        "x86",
        "win32",
        "win64",
        "64-bit",
        "32-bit",
        "kernel",
        "os",
        "operating",
        "platform",
        "web",
        "cloud",
        "network",
        "data",
        "center",
        "home",
        "business",
        "professional",
        "ultimate",
        "personal",
        "express",
        "community",
        "developer",
        "studio",
        "remote",
        "access",
        "control",
        "management",
        "support",
        "backup",
        "connect",
        "gateway",
        "portal",
        "engine",
        "viewer",
        "player",
        "browser",
        "mail",
        "chat",
        "media",
        "file",
        "files",
        "archive",
        "vpn",
        "firewall",
        "endpoint",
        "protection",
    }
)

_HIGH_SIGNAL_PRODUCT_ALIASES: Dict[str, Tuple[str, ...]] = {
    "winrar": ("winrar",),
    "7-zip": ("7-zip", "7zip", "7z"),
    "openssh": ("openssh", "sshd"),
    "chrome": ("chrome", "google chrome"),
    "edge": ("microsoft edge", "msedge"),
    "firefox": ("firefox",),
    "anydesk": ("anydesk",),
    "rustdesk": ("rustdesk",),
    "teamviewer": ("teamviewer",),
    "veeam": ("veeam",),
    "ivanti": ("ivanti",),
    "forticlient": ("forticlient",),
    "curl": ("curl",),
    "openssl": ("openssl",),
    "python": ("python",),
    "node.js": ("node.js", "nodejs"),
    "apache": ("apache", "httpd"),
    "nginx": ("nginx",),
    "iis": ("internet information services", "w3wp"),
    "exchange": ("exchange",),
    "outlook": ("outlook",),
    "office": ("microsoft office", "microsoft 365"),
    "acrobat": ("acrobat",),
    "reader": ("adobe reader", "acrobat reader"),
    "vmware": ("vmware",),
    "virtualbox": ("virtualbox",),
    "citrix": ("citrix",),
    "putty": ("putty",),
    "winscp": ("winscp",),
    "filezilla": ("filezilla",),
    "vlc": ("vlc",),
    "zoom": ("zoom",),
    "teams": ("microsoft teams", "ms-teams"),
    "tomcat": ("tomcat",),
    "jenkins": ("jenkins",),
    "gitlab": ("gitlab",),
    "postgresql": ("postgresql", "postgres"),
    "mysql": ("mysql",),
    "mongodb": ("mongodb", "mongod"),
    "redis": ("redis",),
    "elasticsearch": ("elasticsearch",),
    "grafana": ("grafana",),
    "confluence": ("confluence",),
    "jira": ("jira",),
    "moveit": ("moveit",),
    "screenconnect": ("screenconnect",),
    "splashtop": ("splashtop",),
    "keepass": ("keepass",),
    "wireshark": ("wireshark",),
    "git": ("git",),
    "docker": ("docker",),
    "java": ("java", "openjdk", "jdk", "jre"),
}

_SUSPICIOUS_CHILD_PROCESSES = frozenset(
    {
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "rundll32.exe",
        "certutil.exe",
        "bitsadmin.exe",
    }
)

_BROWSER_PROCESS_STEMS = frozenset({"chrome", "msedge", "firefox", "brave", "opera", "vivaldi"})


def _is_non_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def check_hash_virustotal(
    sha256: str,
    ti_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Read-only VirusTotal v3 SHA-256 hash lookup using ephemeral RAM-only API key (never uploads files)."""
    raw_hash = str(sha256 or "").strip().lower()
    if not _TI_SHA256_RE.match(raw_hash):
        return {
            "status": "invalid_hash",
            "sha256": raw_hash,
            "error": "Invalid SHA-256 hash format (expected 64 hexadecimal characters).",
        }

    ctx = ti_context if isinstance(ti_context, dict) else {}
    vt_key = str(ctx.get("vt_api_key") or "").strip()
    if not vt_key:
        return {"status": "not_configured", "sha256": raw_hash}

    # Per-analysis lookup cap (max 5 unique VT lookups per AI run)
    seen_hashes = ctx.setdefault("_vt_lookups", set())
    if isinstance(seen_hashes, set):
        if raw_hash not in seen_hashes and len(seen_hashes) >= MAX_TI_LOOKUPS_PER_RUN:
            return {
                "status": "rate_limit_cap_reached",
                "sha256": raw_hash,
                "cap": MAX_TI_LOOKUPS_PER_RUN,
            }
        seen_hashes.add(raw_hash)

    try:
        with httpx.Client(timeout=TI_LOOKUP_TIMEOUT_SECONDS) as client:
            resp = client.get(
                f"https://www.virustotal.com/api/v3/files/{raw_hash}",
                headers={"x-apikey": vt_key, "Accept": "application/json"},
            )
        if resp.status_code == 404:
            return {
                "status": "not_found",
                "sha256": raw_hash,
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "reputation": 0,
                "popular_threat_label": "",
            }
        if resp.status_code == 429:
            return {"status": "rate_limited", "sha256": raw_hash}
        if resp.status_code >= 400:
            return {
                "status": "offline_or_error",
                "sha256": raw_hash,
                "http_status": resp.status_code,
            }

        body = resp.json()
        attrs = (body.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        ptc = attrs.get("popular_threat_classification") or {}
        return {
            "status": "ok",
            "sha256": raw_hash,
            "malicious": int(stats.get("malicious") or 0),
            "suspicious": int(stats.get("suspicious") or 0),
            "harmless": int(stats.get("harmless") or 0),
            "undetected": int(stats.get("undetected") or 0),
            "reputation": int(attrs.get("reputation") or 0),
            "popular_threat_label": str(ptc.get("suggested_threat_label") or "").strip(),
        }
    except Exception:
        return {"status": "offline_or_error", "sha256": raw_hash}


def check_ip_abuseipdb(
    ip: str,
    ti_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Read-only AbuseIPDB v2 public IP reputation check using ephemeral RAM-only API key."""
    raw_ip = str(ip or "").strip()
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return {
            "status": "invalid_ip",
            "ip": raw_ip,
            "error": f"Invalid IP address format: '{raw_ip}'.",
        }

    canonical_ip = str(addr)
    if _is_non_public_ip(addr):
        return {"status": "skipped_non_public_ip", "ip": canonical_ip}

    ctx = ti_context if isinstance(ti_context, dict) else {}
    abuse_key = str(ctx.get("abuseipdb_api_key") or "").strip()
    if not abuse_key:
        return {"status": "not_configured", "ip": canonical_ip}

    # Per-analysis lookup cap (max 5 unique IP lookups per AI run)
    seen_ips = ctx.setdefault("_abuseipdb_lookups", set())
    if isinstance(seen_ips, set):
        if canonical_ip not in seen_ips and len(seen_ips) >= MAX_TI_LOOKUPS_PER_RUN:
            return {
                "status": "rate_limit_cap_reached",
                "ip": canonical_ip,
                "cap": MAX_TI_LOOKUPS_PER_RUN,
            }
        seen_ips.add(canonical_ip)

    try:
        with httpx.Client(timeout=TI_LOOKUP_TIMEOUT_SECONDS) as client:
            resp = client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": canonical_ip, "maxAgeInDays": "90"},
                headers={"Key": abuse_key, "Accept": "application/json"},
            )
        if resp.status_code == 429:
            return {"status": "rate_limited", "ip": canonical_ip}
        if resp.status_code >= 400:
            return {
                "status": "offline_or_error",
                "ip": canonical_ip,
                "http_status": resp.status_code,
            }

        body = resp.json()
        data = body.get("data") or {}
        return {
            "status": "ok",
            "ip": canonical_ip,
            "abuse_confidence_score": int(data.get("abuseConfidenceScore") or 0),
            "total_reports": int(data.get("totalReports") or 0),
            "country_code": str(data.get("countryCode") or "").strip(),
            "isp": str(data.get("isp") or "").strip(),
            "usage_type": str(data.get("usageType") or "").strip(),
            "domain": str(data.get("domain") or "").strip(),
        }
    except Exception:
        return {"status": "offline_or_error", "ip": canonical_ip}


def _classify_kev_fetch_exception(exc: Exception) -> str:
    """Return a concise, sanitized diagnostic reason for a failed CISA KEV HTTP request."""
    if isinstance(exc, httpx.TimeoutException):
        return "Timeout"
    msg_low = str(exc).lower()
    if "ssl" in msg_low or "tls" in msg_low or "certificate" in msg_low:
        return "SSL/TLS error"
    if isinstance(exc, httpx.ConnectError):
        return "DNS/Network unreachable"
    return f"Network error ({type(exc).__name__})"


def _fetch_cisa_kev_catalog_with_meta() -> Tuple[Optional[Dict[str, Any]], str, str]:
    """Fetch keyless CISA KEV JSON strictly into module RAM cache with official GitHub mirror fallback.

    Returns (catalog_dict_or_none, source_name, sanitized_fetch_error). Never writes to disk.
    """
    global _CISA_KEV_RAM_CACHE, _CISA_KEV_RAM_SOURCE
    if _CISA_KEV_RAM_CACHE is not None:
        return _CISA_KEV_RAM_CACHE, (_CISA_KEV_RAM_SOURCE or "cisa.gov"), ""

    endpoints = (
        ("cisa.gov", _CISA_KEV_URL),
        ("cisa-github-mirror", _CISA_KEV_GITHUB_FALLBACK_URL),
    )
    errors: List[str] = []

    for source_name, url in endpoints:
        try:
            with httpx.Client(timeout=_CISA_KEV_TIMEOUT_SECONDS, follow_redirects=True) as client:
                resp = client.get(url, headers=dict(_CISA_KEV_HEADERS))
            if resp.status_code != 200:
                errors.append(f"{source_name}: HTTP {resp.status_code}")
                continue
            data = resp.json()
            if isinstance(data, dict) and isinstance(data.get("vulnerabilities"), list):
                _CISA_KEV_RAM_CACHE = data
                _CISA_KEV_RAM_SOURCE = source_name
                return _CISA_KEV_RAM_CACHE, source_name, ""
            errors.append(f"{source_name}: Invalid JSON schema")
        except Exception as exc:
            errors.append(f"{source_name}: {_classify_kev_fetch_exception(exc)}")

    return None, "", "; ".join(errors)[:240]


def _fetch_cisa_kev_catalog() -> Optional[Dict[str, Any]]:
    """Fetch keyless CISA KEV JSON strictly into module RAM cache (never written to disk)."""
    catalog, _, _ = _fetch_cisa_kev_catalog_with_meta()
    return catalog


def _collect_installed_software() -> List[Dict[str, str]]:
    """Read installed software display names and versions from Windows Uninstall registry keys."""
    if winreg is None:
        return []

    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    items: List[Dict[str, str]] = []
    seen: set[Tuple[str, str]] = set()

    for hive, subkey in roots:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as root_key:
                num_subkeys, _, _ = winreg.QueryInfoKey(root_key)
                for idx in range(num_subkeys):
                    try:
                        child_name = winreg.EnumKey(root_key, idx)
                        with winreg.OpenKey(root_key, child_name, 0, winreg.KEY_READ) as app_key:
                            try:
                                display_name, _ = winreg.QueryValueEx(app_key, "DisplayName")
                            except OSError:
                                continue
                            name_str = str(display_name or "").strip()
                            if not name_str:
                                continue
                            try:
                                display_ver, _ = winreg.QueryValueEx(app_key, "DisplayVersion")
                                ver_str = str(display_ver or "").strip()
                            except OSError:
                                ver_str = ""
                            dedup = (name_str.lower(), ver_str.lower())
                            if dedup in seen:
                                continue
                            seen.add(dedup)
                            items.append({"name": name_str, "version": ver_str})
                    except OSError:
                        continue
        except OSError:
            continue
    return items


def _collect_exposed_listening_services() -> List[Dict[str, Any]]:
    """Collect externally bound listening services (0.0.0.0, ::, or non-loopback) via psutil."""
    services: List[Dict[str, Any]] = []
    seen: set[Tuple[str, int]] = set()
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        return services

    for conn in conns:
        if getattr(conn, "status", "") != "LISTEN":
            continue
        laddr = getattr(conn, "laddr", None)
        if not laddr:
            continue
        bind_ip = str(getattr(laddr, "ip", "") or "")
        port = int(getattr(laddr, "port", 0) or 0)
        if not port:
            continue
        # Skip pure loopback binds
        if bind_ip in ("127.0.0.1", "::1"):
            continue
        pid = getattr(conn, "pid", None)
        proc_name = ""
        if pid:
            try:
                proc_name = (psutil.Process(pid).name() or "").strip()
            except Exception:
                proc_name = ""
        if not proc_name:
            continue
        key = (proc_name.lower(), port)
        if key in seen:
            continue
        seen.add(key)
        services.append({"process_name": proc_name, "pid": pid, "port": port, "bind_ip": bind_ip})
    return services


def _tokenize_product_text(text: str) -> List[str]:
    raw_tokens = re.findall(r"[a-z0-9][a-z0-9.\-+]*", (text or "").lower())
    out: List[str] = []
    for tok in raw_tokens:
        clean = tok.strip(".-+")
        if not clean:
            continue
        if clean in _KEV_GENERIC_STOPWORDS:
            continue
        if len(clean) < 3 and clean != "7z":
            continue
        if clean.isdigit():
            continue
        out.append(clean)
    return out


def _contains_whole_phrase(haystack: str, needle: str) -> bool:
    if not haystack or not needle:
        return False
    pattern = r"(?<![a-z0-9])" + re.escape(needle.lower()) + r"(?![a-z0-9])"
    return re.search(pattern, haystack.lower()) is not None


def _match_kev_entry_to_inventory(
    kev_product: str,
    kev_vendor: str,
    installed_software: List[Dict[str, str]],
    listening_services: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Match a single CISA KEV entry against local installed software and listening services without generic noise."""
    prod_low = (kev_product or "").strip().lower()
    vendor_low = (kev_vendor or "").strip().lower()
    if not prod_low:
        return []

    # Determine specific search phrases/tokens for this KEV product
    specific_terms: List[str] = []
    for canonical, aliases in _HIGH_SIGNAL_PRODUCT_ALIASES.items():
        if _contains_whole_phrase(prod_low, canonical) or any(_contains_whole_phrase(prod_low, a) for a in aliases):
            specific_terms.extend(aliases)

    if not specific_terms:
        # Fallback: extract non-generic product tokens (require at least 1 strong distinctive token >= 4 chars)
        tokens = _tokenize_product_text(prod_low)
        # Exclude pure vendor name if it's overly broad (e.g. adobe, oracle, apache handled by aliases above)
        strong = [t for t in tokens if len(t) >= 4 and t != vendor_low]
        if not strong:
            return []
        # Use full normalized product phrase when multi-token, or single distinctive token (>= 5 chars)
        if len(strong) == 1 and len(strong[0]) >= 5:
            specific_terms = [strong[0]]
        elif len(strong) >= 2:
            specific_terms = [" ".join(tokens)]
        else:
            return []

    dedup_terms = list(dict.fromkeys(specific_terms))
    hits: List[Dict[str, Any]] = []

    for sw in installed_software:
        sw_name = sw.get("name", "")
        if any(_contains_whole_phrase(sw_name, term) for term in dedup_terms):
            hits.append(
                {
                    "product": sw_name,
                    "installed_version": sw.get("version", ""),
                    "exposed_port": None,
                    "match_terms": dedup_terms,
                }
            )

    for svc in listening_services:
        proc_name = str(svc.get("process_name") or "")
        stem = proc_name[:-4] if proc_name.lower().endswith(".exe") else proc_name
        if any(_contains_whole_phrase(stem, term) for term in dedup_terms):
            hits.append(
                {
                    "product": proc_name,
                    "installed_version": "",
                    "exposed_port": svc.get("port"),
                    "match_terms": dedup_terms,
                }
            )

    return hits


def _collect_recent_crash_exploit_events(hours: int = 72) -> List[Dict[str, str]]:
    """Read recent Application 1000/1001 crash and Defender Exploit Guard events (read-only, capped)."""
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$start = (Get-Date).AddHours(-[int]$env:DFIR_KEV_HOURS); "
        "$out = @(); "
        "$queries = @("
        "  @{ LogName='Application'; Id=@(1000,1001); StartTime=$start },"
        "  @{ LogName='Microsoft-Windows-Windows Defender/Operational'; Id=@(1116,1121,1122); StartTime=$start }"
        "); "
        "foreach ($q in $queries) { "
        "  try { "
        "    $evts = Get-WinEvent -FilterHashtable $q -MaxEvents 40 -ErrorAction Stop; "
        "    foreach ($e in $evts) { "
        "      $msg = [string]$e.Message; if ($msg.Length -gt 320) { $msg = $msg.Substring(0, 320) }; "
        "      $out += @{ id=$e.Id; log=$q.LogName; time=$e.TimeCreated.ToString('o'); message=$msg }; "
        "    } "
        "  } catch {} "
        "}; "
        "$out | ConvertTo-Json -Depth 3 -Compress"
    )
    env = os.environ.copy()
    env["DFIR_KEV_HOURS"] = str(max(1, min(168, int(hours))))
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            env=env,
        )
        raw = (proc.stdout or "").strip()
        if not raw or raw.lower() == "null":
            return []
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return [parsed]
        if isinstance(parsed, list):
            return [x for x in parsed if isinstance(x, dict)]
    except Exception:
        return []
    return []


def _collect_running_process_tree_and_conns() -> Tuple[List[Dict[str, Any]], Dict[int, List[str]]]:
    """Snapshot running processes and active external remote connections by PID."""
    procs: List[Dict[str, Any]] = []
    try:
        for p in psutil.process_iter(["pid", "ppid", "name", "exe"]):
            info = p.info
            procs.append(
                {
                    "pid": info.get("pid"),
                    "ppid": info.get("ppid"),
                    "name": str(info.get("name") or ""),
                    "exe": str(info.get("exe") or ""),
                }
            )
    except Exception:
        pass

    ext_conns_by_pid: Dict[int, List[str]] = {}
    try:
        for conn in psutil.net_connections(kind="inet"):
            if getattr(conn, "status", "") not in ("ESTABLISHED", "SYN_SENT"):
                continue
            raddr = getattr(conn, "raddr", None)
            pid = getattr(conn, "pid", None)
            if not raddr or not pid:
                continue
            rip = str(getattr(raddr, "ip", "") or "")
            rport = getattr(raddr, "port", "")
            try:
                addr = ipaddress.ip_address(rip)
                if _is_non_public_ip(addr):
                    continue
            except ValueError:
                continue
            ext_conns_by_pid.setdefault(int(pid), []).append(f"{rip}:{rport}")
    except Exception:
        pass

    return procs, ext_conns_by_pid


def hunt_cve_and_exploitation() -> Dict[str, Any]:
    """Keyless RAM-only CISA KEV vulnerability matching + targeted post-exploitation artifact hunt."""
    catalog, source, fetch_error = _fetch_cisa_kev_catalog_with_meta()
    if catalog is None:
        return {
            "status": "offline",
            "source": "",
            "kev_catalog_version": "",
            "total_kev_entries": 0,
            "total_matched_products": 0,
            "exploited_count": 0,
            "fetch_error": fetch_error or "DNS/Network unreachable",
            "matches": [],
            "note": "CISA KEV unreachable (offline/air-gapped); local triage unaffected.",
        }

    installed_software = _collect_installed_software()
    listening_services = _collect_exposed_listening_services()
    os_build = f"{platform.system()} {platform.release()} ({platform.version()})"

    # Group matched CVEs by normalized product key
    grouped: Dict[str, Dict[str, Any]] = {}
    vulnerabilities = catalog.get("vulnerabilities") or []
    total_kev_entries = len(vulnerabilities)
    for entry in vulnerabilities:
        if not isinstance(entry, dict):
            continue
        cve_id = str(entry.get("cveID") or "").strip()
        kev_product = str(entry.get("product") or "").strip()
        kev_vendor = str(entry.get("vendorProject") or "").strip()
        ransomware_use = str(entry.get("knownRansomwareCampaignUse") or "Unknown").strip()
        if not cve_id or not kev_product:
            continue

        hits = _match_kev_entry_to_inventory(
            kev_product=kev_product,
            kev_vendor=kev_vendor,
            installed_software=installed_software,
            listening_services=listening_services,
        )
        for hit in hits:
            key = hit["product"].lower()
            rec = grouped.get(key)
            if rec is None:
                rec = {
                    "product": hit["product"],
                    "installed_version": hit["installed_version"],
                    "exposed_port": hit["exposed_port"],
                    "cve_ids": [],
                    "ransomware_campaign_use": "Unknown",
                    "exploitation_evidence_found": False,
                    "exploitation_indicators": [],
                    "_match_terms": set(hit.get("match_terms") or []),
                }
                grouped[key] = rec
            if hit["exposed_port"] is not None and rec["exposed_port"] is None:
                rec["exposed_port"] = hit["exposed_port"]
            if cve_id not in rec["cve_ids"]:
                rec["cve_ids"].append(cve_id)
            if ransomware_use.lower() == "known":
                rec["ransomware_campaign_use"] = "Known"
            rec["_match_terms"].update(hit.get("match_terms") or [])

    if not grouped:
        return mask_windows_usernames(
            {
                "status": "online",
                "source": source or "cisa.gov",
                "kev_catalog_version": str(catalog.get("catalogVersion") or ""),
                "total_kev_entries": total_kev_entries,
                "os_build": os_build,
                "total_matched_products": 0,
                "exploited_count": 0,
                "fetch_error": "",
                "matches": [],
            }
        )

    # Targeted post-exploitation artifact hunt across matched products
    crash_events = _collect_recent_crash_exploit_events(hours=72)
    procs, ext_conns_by_pid = _collect_running_process_tree_and_conns()

    children_by_ppid: Dict[int, List[Dict[str, Any]]] = {}
    for p in procs:
        ppid = p.get("ppid")
        if ppid is not None:
            children_by_ppid.setdefault(int(ppid), []).append(p)

    for rec in grouped.values():
        terms = [t.lower() for t in rec.get("_match_terms") or [] if len(t) >= 3]
        prod_stem = rec["product"].lower()
        if prod_stem.endswith(".exe"):
            prod_stem = prod_stem[:-4]
        if prod_stem and prod_stem not in terms:
            terms.append(prod_stem)

        indicators: List[str] = []

        # 1. Crash / WER / Defender Exploit Guard events referencing the matched binary/product
        for ev in crash_events:
            msg = str(ev.get("message") or "")
            if any(_contains_whole_phrase(msg, t) for t in terms):
                indicators.append(
                    f"Event ID {ev.get('id')} ({ev.get('log', 'Application')}) at {ev.get('time', '')}: {msg[:180]}"
                )
                if len(indicators) >= 6:
                    break

        # 2. Running matched processes spawning suspicious child processes & 3. active external connections
        matched_pids: List[Dict[str, Any]] = []
        for p in procs:
            pname = str(p.get("name") or "").lower()
            pstem = pname[:-4] if pname.endswith(".exe") else pname
            if pstem and any(_contains_whole_phrase(pstem, t) for t in terms):
                matched_pids.append(p)

        for mp in matched_pids:
            mpid = mp.get("pid")
            mpname = mp.get("name") or "unknown"
            mpstem = mpname.lower()[:-4] if mpname.lower().endswith(".exe") else mpname.lower()
            if mpid is None:
                continue
            for child in children_by_ppid.get(int(mpid), []):
                cname = str(child.get("name") or "").lower()
                cexe = str(child.get("exe") or "").lower()
                is_susp_child = cname in _SUSPICIOUS_CHILD_PROCESSES or (
                    bool(cexe) and ("\\temp\\" in cexe or "\\appdata\\" in cexe)
                )
                if is_susp_child:
                    indicators.append(
                        f"Suspicious child process: {mpname} (PID {mpid}) -> {child.get('name')} (PID {child.get('pid')}) [{child.get('exe') or 'N/A'}]"
                    )

            ext_conns = ext_conns_by_pid.get(int(mpid), [])
            if ext_conns and mpstem not in _BROWSER_PROCESS_STEMS:
                # Record active external connections for non-browser matched executables
                sample_conns = ", ".join(ext_conns[:3])
                indicators.append(
                    f"Active external connection from {mpname} (PID {mpid}): {sample_conns}"
                )

        rec["exploitation_indicators"] = indicators[:8]
        # Flag exploitation_evidence_found when crash/exploit logs or suspicious child processes are observed
        # (or external connection combined with exposed service)
        has_strong_indicator = any(
            ind.startswith("Event ID ") or ind.startswith("Suspicious child process:")
            for ind in indicators
        )
        rec["exploitation_evidence_found"] = bool(has_strong_indicator)

    # Sort & cap to top 12 matches
    sorted_matches = sorted(
        grouped.values(),
        key=lambda m: (
            0 if m["exploitation_evidence_found"] else 1,
            0 if m["ransomware_campaign_use"] == "Known" else 1,
            0 if m["exposed_port"] is not None else 1,
            -len(m["cve_ids"]),
            m["product"].lower(),
        ),
    )

    cleaned_matches: List[Dict[str, Any]] = []
    for m in sorted_matches[:12]:
        cleaned_matches.append(
            {
                "product": m["product"],
                "installed_version": m["installed_version"],
                "exposed_port": m["exposed_port"],
                "cve_ids": m["cve_ids"][:10],
                "ransomware_campaign_use": m["ransomware_campaign_use"],
                "exploitation_evidence_found": m["exploitation_evidence_found"],
                "exploitation_indicators": m["exploitation_indicators"],
            }
        )

    exploited_count = sum(
        1 for m in cleaned_matches if m.get("exploitation_evidence_found")
    )

    return mask_windows_usernames(
        {
            "status": "online",
            "source": source or "cisa.gov",
            "kev_catalog_version": str(catalog.get("catalogVersion") or ""),
            "total_kev_entries": total_kev_entries,
            "os_build": os_build,
            "total_matched_products": len(cleaned_matches),
            "exploited_count": exploited_count,
            "fetch_error": "",
            "matches": cleaned_matches,
        }
    )


MAX_LIVE_PROCESSES_RETURNED = 50
MAX_LIVE_SERVICES_RETURNED = 50


def inspect_live_processes_and_services(query: str = "") -> Dict[str, Any]:
    """Strictly read-only live query of running processes and Windows services with optional substring filter."""
    q = (query or "").strip() if isinstance(query, str) else ""
    q_lower = q.lower()

    processes: List[Dict[str, Any]] = []
    total_matching_processes = 0

    try:
        proc_iter = psutil.process_iter(["pid", "name", "exe", "status"])
    except Exception:
        proc_iter = []

    for proc in proc_iter:
        try:
            info = getattr(proc, "info", None)
            if isinstance(info, dict):
                pid = info.get("pid")
                name = str(info.get("name") or "")
                exe = str(info.get("exe") or "")
                status = str(info.get("status") or "")
            else:
                pid = proc.pid
                name = str(proc.name() or "")
                try:
                    exe = str(proc.exe() or "")
                except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                    exe = ""
                try:
                    status = str(proc.status() or "")
                except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                    status = ""
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue

        if q_lower and (q_lower not in name.lower() and q_lower not in exe.lower()):
            continue

        total_matching_processes += 1
        if len(processes) < MAX_LIVE_PROCESSES_RETURNED:
            processes.append(
                {
                    "pid": pid,
                    "name": name,
                    "exe": exe,
                    "status": status,
                }
            )

    services: List[Dict[str, Any]] = []
    total_matching_services = 0

    win_service_iter = getattr(psutil, "win_service_iter", None)
    if callable(win_service_iter):
        try:
            service_iter = win_service_iter()
        except OSError:
            service_iter = []

        for svc in service_iter:
            try:
                svc_name = str(svc.name() or "")
                svc_display = str(svc.display_name() or "")
                try:
                    svc_status = str(svc.status() or "")
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    svc_status = ""
                try:
                    svc_start_type = str(svc.start_type() or "")
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    svc_start_type = ""
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                continue

            if q_lower and (q_lower not in svc_name.lower() and q_lower not in svc_display.lower()):
                continue

            total_matching_services += 1
            if len(services) < MAX_LIVE_SERVICES_RETURNED:
                services.append(
                    {
                        "name": svc_name,
                        "display_name": svc_display,
                        "status": svc_status,
                        "start_type": svc_start_type,
                    }
                )

    return mask_windows_usernames(
        {
            "query": q,
            "processes": processes,
            "services": services,
            "total_matching_processes": total_matching_processes,
            "total_matching_services": total_matching_services,
        }
    )


INSPECT_SECURITY_POSTURE_DEEP_SCHEMA: Dict[str, Any] = {
    "name": "inspect_security_posture_deep",
    "description": (
        "Read-only deep Windows security posture audit covering Rogue/MITM Root CA certificates "
        "(T1553.004), VSS/ShadowCopy & bcdedit boot recovery tampering (T1490), and PowerShell "
        "ScriptBlock/Module/Transcription logging, Language Mode, and PS v2 engine status (T1059.001)."
    ),
    "parameters": {
        "type": "object",
        "properties": {},
        "required": [],
    },
}


def inspect_security_posture_deep() -> Dict[str, Any]:
    """Read-only deep Windows security posture audit returning a compact summary for AI context."""
    from backend.modules.posture_audit import scan_posture_audit

    raw = scan_posture_audit()
    root_ca = raw.get("root_ca") if isinstance(raw.get("root_ca"), dict) else {}
    vss = raw.get("vss_recovery") if isinstance(raw.get("vss_recovery"), dict) else {}
    ps_posture = raw.get("powershell_posture") if isinstance(raw.get("powershell_posture"), dict) else {}
    findings = raw.get("findings") if isinstance(raw.get("findings"), list) else []

    compact = {
        "timestamp": raw.get("timestamp", ""),
        "risk_level": raw.get("risk_level", "clean"),
        "summary": raw.get("summary", {}),
        "root_ca": {
            "status": root_ca.get("status", "unknown"),
            "total_certs": root_ca.get("total_certs", 0),
            "suspicious_count": root_ca.get("suspicious_count", 0),
            "suspicious_certs": list(root_ca.get("suspicious_certs") or [])[:10],
            "error": root_ca.get("error", ""),
        },
        "vss_recovery": {
            "status": vss.get("status", "unknown"),
            "vss_service_status": vss.get("vss_service_status", "unknown"),
            "vss_service_start_type": vss.get("vss_service_start_type", "unknown"),
            "shadow_copy_count": vss.get("shadow_copy_count"),
            "latest_shadow_copy": vss.get("latest_shadow_copy"),
            "recovery_enabled": vss.get("recovery_enabled"),
            "boot_status_policy": vss.get("boot_status_policy"),
            "ransomware_tampering_detected": bool(vss.get("ransomware_tampering_detected", False)),
            "error": vss.get("error", ""),
        },
        "powershell_posture": {
            "status": ps_posture.get("status", "unknown"),
            "script_block_logging": bool(ps_posture.get("script_block_logging", False)),
            "module_logging": bool(ps_posture.get("module_logging", False)),
            "transcription": bool(ps_posture.get("transcription", False)),
            "language_mode": ps_posture.get("language_mode", "Unknown"),
            "ps_v2_enabled": ps_posture.get("ps_v2_enabled"),
            "error": ps_posture.get("error", ""),
        },
        "findings": findings[:20],
    }
    return mask_windows_usernames(compact)


GET_PROCESS_TREE_SCHEMA: Dict[str, Any] = {
    "name": "get_process_tree",
    "description": (
        "Read-only hierarchical Windows process tree analysis returning summary counts and "
        "compact suspicious parent-child, LOLBin, masquerading, staging-path, and encoded "
        "PowerShell branches with redacted user paths and usernames."
    ),
    "parameters": {
        "type": "object",
        "properties": {},
        "required": [],
    },
}

_SYSTEM_ACCOUNT_PREFIXES = (
    "nt authority\\",
    "builtin\\",
    "window manager\\",
    "font driver host\\",
)
_SYSTEM_ACCOUNT_NAMES = {
    "system",
    "local service",
    "network service",
}


def _mask_process_username(username: str) -> str:
    """Mask personal Windows usernames while preserving built-in OS service accounts."""
    masked = mask_windows_usernames(str(username or "").strip())
    if not masked:
        return ""
    low = masked.lower()
    if low in _SYSTEM_ACCOUNT_NAMES or any(low.startswith(p) for p in _SYSTEM_ACCOUNT_PREFIXES):
        return masked
    if "<redacted>" in low:
        return masked
    if "\\" in masked:
        domain, _ = masked.split("\\", 1)
        return f"{domain}\\<REDACTED>"
    return "<REDACTED>"


def _compact_suspicious_tree_node(node: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Keep only suspicious nodes and their ancestor path, with masked exe/cmdline/username."""
    if not isinstance(node, dict):
        return None
    is_susp = bool(node.get("suspicious", False))
    has_desc = bool(node.get("has_suspicious_descendant", False))
    if not is_susp and not has_desc:
        return None

    pruned_children: List[Dict[str, Any]] = []
    for child in node.get("children") or []:
        compact_child = _compact_suspicious_tree_node(child)
        if compact_child is not None:
            pruned_children.append(compact_child)

    return {
        "pid": node.get("pid"),
        "ppid": node.get("ppid"),
        "name": str(node.get("name") or ""),
        "exe": mask_windows_usernames(str(node.get("exe") or "")),
        "cmdline": mask_windows_usernames(str(node.get("cmdline") or "")),
        "username": _mask_process_username(str(node.get("username") or "")),
        "create_time": node.get("create_time"),
        "suspicious": is_susp,
        "has_suspicious_descendant": has_desc,
        "risk_level": str(node.get("risk_level") or "clean"),
        "flags": list(node.get("flags") or []),
        "children": pruned_children,
    }


def get_process_tree() -> Dict[str, Any]:
    """Read-only hierarchical process tree returning summary + compact suspicious branches for AI context."""
    from backend.modules.process_tree import build_process_tree

    raw = build_process_tree()
    suspicious_roots: List[Dict[str, Any]] = []
    for root in raw.get("roots") or []:
        compact_root = _compact_suspicious_tree_node(root)
        if compact_root is not None:
            suspicious_roots.append(compact_root)

    compact = {
        "timestamp": raw.get("timestamp", ""),
        "summary": raw.get("summary", {}),
        "suspicious_roots": suspicious_roots,
    }
    return mask_windows_usernames(compact)


SWEEP_CUSTOM_IOCS_SCHEMA: Dict[str, Any] = {
    "name": "sweep_custom_iocs",
    "description": (
        "Read-only RAM-only bulk Custom IOC Sweep across live running processes, active network "
        "connections, and executable hashes. Supports plain text, CSV, JSON (flat, grouped, "
        "MISP/OTX, STIX 2.1), and defanged indicators ([.], (.), [:], hxxp://, hxxps://)."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "iocs": {
                "type": "string",
                "description": (
                    "Comma/newline-separated, CSV, or JSON IOC list containing hashes "
                    "(SHA-256/SHA-1/MD5), IPv4/IPv6 addresses, domains/URLs, or executable/script filenames."
                ),
            },
            "include_live": {
                "type": "boolean",
                "description": (
                    "Whether to sweep live running processes, active network connections, and "
                    "running executable hashes (default: true)."
                ),
            },
        },
        "required": ["iocs"],
    },
}


MAX_SWEEP_MATCHES_RETURNED = 50


def sweep_custom_iocs(iocs: str, include_live: bool = True) -> Dict[str, Any]:
    """Read-only RAM-only bulk Custom IOC Sweep returning a compact, path-masked summary for AI context."""
    from backend.modules.ioc_sweep import run_ioc_sweep

    raw_text = iocs if isinstance(iocs, str) else str(iocs or "")
    live_flag = bool(include_live) if isinstance(include_live, bool) else str(include_live).strip().lower() not in ("false", "0", "no")

    raw = run_ioc_sweep(
        raw_text=raw_text,
        format_hint="auto",
        scan_context=None,
        include_live=live_flag,
    )
    raw_matches = raw.get("matches") if isinstance(raw.get("matches"), list) else []
    compact_matches: List[Dict[str, Any]] = []
    for item in raw_matches[:MAX_SWEEP_MATCHES_RETURNED]:
        if not isinstance(item, dict):
            continue
        compact_matches.append(
            {
                "id": str(item.get("id") or ""),
                "ioc_value": str(item.get("ioc_value") or ""),
                "ioc_type": str(item.get("ioc_type") or ""),
                "source": str(item.get("source") or ""),
                "severity": str(item.get("severity") or ""),
                "title": str(item.get("title") or ""),
                "detail": mask_windows_usernames(str(item.get("detail") or "")),
                "artifact": mask_windows_usernames(str(item.get("artifact") or "")),
                "mitre_technique": str(item.get("mitre_technique") or ""),
            }
        )

    compact = {
        "timestamp": raw.get("timestamp", ""),
        "risk_level": raw.get("risk_level", "clean"),
        "parsed_summary": raw.get("parsed_summary", {}),
        "sources_scanned": list(raw.get("sources_scanned") or []),
        "summary": raw.get("summary", {}),
        "returned_matches": len(compact_matches),
        "matches": compact_matches,
    }
    return mask_windows_usernames(compact)


READ_ONLY_TOOL_REGISTRY: Dict[str, Callable[..., Dict[str, Any]]] = {
    "inspect_process": inspect_process,
    "inspect_live_processes_and_services": inspect_live_processes_and_services,
    "inspect_file": inspect_file,
    "inspect_registry_key": inspect_registry_key,
    "inspect_scheduled_task": inspect_scheduled_task,
    "query_event_logs": query_event_logs,
    "inspect_dns_cache": inspect_dns_cache,
    "inspect_shares_and_pipes": inspect_shares_and_pipes,
    "inspect_browser_extensions": inspect_browser_extensions,
    "enrich_ioc": enrich_ioc_tool,
    "inspect_browser_history": inspect_browser_history,
    "inspect_infostealer_indicators": inspect_infostealer_indicators,
    "inspect_process_memory": inspect_process_memory,
    "inspect_lsass_and_edr_integrity": inspect_lsass_and_edr_integrity,
    "inspect_advanced_persistence": inspect_advanced_persistence,
    "inspect_deep_artifacts": inspect_deep_artifacts,
    "inspect_surface_and_signatures": inspect_surface_and_signatures,
    "inspect_network_surface": inspect_network_surface,
    "inspect_usb_and_devices": inspect_usb_and_devices,
    "inspect_swiss_artifacts": inspect_swiss_artifacts,
    "inspect_super_timeline": inspect_super_timeline,
    "inspect_hosts_file": inspect_hosts_file,
    "check_hash_virustotal": check_hash_virustotal,
    "check_ip_abuseipdb": check_ip_abuseipdb,
    "hunt_cve_and_exploitation": hunt_cve_and_exploitation,
    "inspect_security_posture_deep": inspect_security_posture_deep,
    "get_process_tree": get_process_tree,
    "sweep_custom_iocs": sweep_custom_iocs,
}


def execute_read_only_tool(
    tool_name: str,
    arguments: Dict[str, Any],
    ti_context: Optional[Dict[str, Optional[str]]] = None,
) -> Dict[str, Any]:
    """Dispatch an allowlisted Tier 1 read-only forensic tool safely."""
    name = (tool_name or "").strip()
    if name not in READ_ONLY_TOOL_REGISTRY:
        return {"error": f"Tool '{name}' is not an allowlisted read-only forensic tool."}

    args = arguments if isinstance(arguments, dict) else {}
    try:
        if name == "inspect_process":
            return inspect_process(pid=args.get("pid"))  # type: ignore[arg-type]
        if name == "inspect_live_processes_and_services":
            return inspect_live_processes_and_services(query=args.get("query", ""))
        if name == "inspect_file":
            return inspect_file(path=args.get("path", ""))
        if name == "inspect_registry_key":
            return inspect_registry_key(hive=args.get("hive", ""), subkey=args.get("subkey", ""))
        if name == "inspect_scheduled_task":
            return inspect_scheduled_task(task_name=args.get("task_name", ""))
        if name == "query_event_logs":
            return query_event_logs(
                event_id=args.get("event_id"),  # type: ignore[arg-type]
                hours=args.get("hours", 24),
                keyword=args.get("keyword", ""),
            )
        if name == "inspect_dns_cache":
            return inspect_dns_cache(keyword=args.get("keyword", ""))
        if name == "inspect_shares_and_pipes":
            return inspect_shares_and_pipes(keyword=args.get("keyword", ""))
        if name == "inspect_browser_extensions":
            return inspect_browser_extensions(browser=args.get("browser", "all"))
        if name == "enrich_ioc":
            return enrich_ioc_tool(
                ioc_type=args.get("ioc_type", ""),
                value=args.get("value", ""),
                ti_context=ti_context,
            )
        if name == "inspect_browser_history":
            return inspect_browser_history(
                keyword=args.get("keyword", ""),
                entry_type=args.get("entry_type", "all"),
                days=args.get("days", 7),
            )
        if name == "inspect_infostealer_indicators":
            return inspect_infostealer_indicators(hours=args.get("hours", 24))
        if name == "inspect_process_memory":
            return inspect_process_memory(pid=args.get("pid"))  # type: ignore[arg-type]
        if name == "inspect_lsass_and_edr_integrity":
            return inspect_lsass_and_edr_integrity(hours=args.get("hours", 24))
        if name == "inspect_advanced_persistence":
            return inspect_advanced_persistence()
        if name == "inspect_deep_artifacts":
            return inspect_deep_artifacts()
        if name == "inspect_surface_and_signatures":
            return inspect_surface_and_signatures()
        if name == "inspect_network_surface":
            return inspect_network_surface()
        if name == "inspect_usb_and_devices":
            return inspect_usb_and_devices(hours=args.get("hours", 72))
        if name == "inspect_swiss_artifacts":
            return inspect_swiss_artifacts()
        if name == "inspect_super_timeline":
            return inspect_super_timeline(
                hours=args.get("hours", 72),
                limit=args.get("limit", 120),
            )
        if name == "inspect_hosts_file":
            return inspect_hosts_file()
        if name == "check_hash_virustotal":
            return check_hash_virustotal(
                sha256=args.get("sha256", ""),
                ti_context=ti_context,
            )
        if name == "check_ip_abuseipdb":
            return check_ip_abuseipdb(
                ip=args.get("ip", ""),
                ti_context=ti_context,
            )
        if name == "hunt_cve_and_exploitation":
            return hunt_cve_and_exploitation()
        if name == "inspect_security_posture_deep":
            return inspect_security_posture_deep()
        if name == "get_process_tree":
            return get_process_tree()
        if name == "sweep_custom_iocs":
            return sweep_custom_iocs(
                iocs=args.get("iocs", ""),
                include_live=args.get("include_live", True),
            )
    except Exception as exc:
        return {"error": f"Tool '{name}' execution failed: {exc}"}

    return {"error": f"Unhandled tool '{name}'."}


# ---------------------------------------------------------------------------
# Tier 2: Allowlisted Remediation Executors (Human-Approved Only)
# ---------------------------------------------------------------------------


def _remediate_kill_process(
    params: Dict[str, Any],
    action_type: str = "kill_process",
) -> Dict[str, Any]:
    raw_pid = params.get("pid")
    expected_name = str(params.get("process_name") or "").strip()

    if isinstance(raw_pid, bool):
        return {
            "success": False,
            "action_type": action_type,
            "message": "Invalid PID provided.",
            "details": f"Received pid={raw_pid!r}",
        }

    try:
        pid = int(raw_pid)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return {
            "success": False,
            "action_type": action_type,
            "message": "Invalid PID provided.",
            "details": f"Received pid={raw_pid!r}",
        }

    if not expected_name:
        return {
            "success": False,
            "action_type": action_type,
            "message": "process_name is required for safety verification before terminating a process.",
            "details": "",
        }

    if pid <= 4:
        return {
            "success": False,
            "action_type": action_type,
            "message": f"Refused: PID {pid} is a protected kernel/system PID (pid <= 4).",
            "details": "",
        }

    if pid == os.getpid():
        return {
            "success": False,
            "action_type": action_type,
            "message": f"Refused: PID {pid} is the current DFIR Triage backend process.",
            "details": "",
        }

    if expected_name.lower() in PROTECTED_PROCESSES:
        return {
            "success": False,
            "action_type": action_type,
            "message": f"Refused: '{expected_name}' is a protected Windows OS process.",
            "details": "",
        }

    try:
        proc = psutil.Process(pid)
        actual_name = (proc.name() or "").strip()
    except psutil.NoSuchProcess:
        return {
            "success": False,
            "action_type": action_type,
            "message": f"Process with PID {pid} is no longer running.",
            "details": "",
        }
    except psutil.AccessDenied:
        return {
            "success": False,
            "action_type": action_type,
            "message": f"Access denied inspecting PID {pid}. Run as Administrator.",
            "details": "",
        }

    if actual_name.lower() in PROTECTED_PROCESSES:
        return {
            "success": False,
            "action_type": action_type,
            "message": f"Refused: PID {pid} belongs to protected Windows OS process '{actual_name}'.",
            "details": "",
        }

    if actual_name.lower() != expected_name.lower():
        return {
            "success": False,
            "action_type": action_type,
            "message": (
                f"Refused: PID {pid} name mismatch (expected '{expected_name}', actual '{actual_name}')."
            ),
            "details": "",
        }

    try:
        proc.terminate()
        return {
            "success": True,
            "action_type": action_type,
            "message": f"Successfully terminated process '{actual_name}' (PID {pid}).",
            "details": f"psutil.Process({pid}).terminate() succeeded.",
        }
    except psutil.AccessDenied:
        return {
            "success": False,
            "action_type": action_type,
            "message": f"Access denied terminating '{actual_name}' (PID {pid}). Run as Administrator.",
            "details": "",
        }
    except psutil.NoSuchProcess:
        return {
            "success": False,
            "action_type": action_type,
            "message": f"Process '{actual_name}' (PID {pid}) exited before termination.",
            "details": "",
        }
    except Exception as exc:
        return {
            "success": False,
            "action_type": action_type,
            "message": f"Failed to terminate '{actual_name}' (PID {pid}).",
            "details": str(exc),
        }


def _remediate_block_ip_firewall(params: Dict[str, Any]) -> Dict[str, Any]:
    raw_ip = str(params.get("ip") or "").strip()
    direction = str(params.get("direction") or "out").strip().lower()

    if not raw_ip or _SHELL_META_RE.search(raw_ip) or any(ch.isspace() for ch in raw_ip):
        return {
            "success": False,
            "action_type": "block_ip_firewall",
            "message": f"Refused: Invalid IP address '{raw_ip}'.",
            "details": "",
        }

    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return {
            "success": False,
            "action_type": "block_ip_firewall",
            "message": f"Refused: '{raw_ip}' is not a valid IPv4 or IPv6 address.",
            "details": "",
        }

    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return {
            "success": False,
            "action_type": "block_ip_firewall",
            "message": f"Refused: Blocking loopback, unspecified, or multicast IP '{addr}' is prohibited.",
            "details": "",
        }

    if direction not in ("in", "out"):
        return {
            "success": False,
            "action_type": "block_ip_firewall",
            "message": f"Refused: Invalid firewall direction '{direction}'. Must be 'in' or 'out'.",
            "details": "",
        }

    canonical_ip = str(addr)
    rule_name = f"DFIR_Block_{canonical_ip}"
    cmd = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={rule_name}",
        f"dir={direction}",
        "action=block",
        f"remoteip={canonical_ip}",
    ]
    try:
        res = subprocess.run(cmd, shell=False, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
        output = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        if res.returncode == 0:
            return {
                "success": True,
                "action_type": "block_ip_firewall",
                "message": f"Firewall rule '{rule_name}' ({direction}) added to block {canonical_ip}.",
                "details": output,
            }
        return {
            "success": False,
            "action_type": "block_ip_firewall",
            "message": f"Failed to add firewall rule for {canonical_ip} (exit code {res.returncode}).",
            "details": output,
        }
    except Exception as exc:
        return {
            "success": False,
            "action_type": "block_ip_firewall",
            "message": f"Error executing netsh firewall command for {canonical_ip}.",
            "details": str(exc),
        }


def _remediate_disable_scheduled_task(params: Dict[str, Any]) -> Dict[str, Any]:
    task_name = str(params.get("task_name") or "").strip()
    if not task_name or _SHELL_META_RE.search(task_name):
        return {
            "success": False,
            "action_type": "disable_scheduled_task",
            "message": "Refused: Invalid or empty task_name.",
            "details": "",
        }

    cmd = ["schtasks", "/Change", "/TN", task_name, "/DISABLE"]
    try:
        res = subprocess.run(cmd, shell=False, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
        output = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        if res.returncode == 0:
            return {
                "success": True,
                "action_type": "disable_scheduled_task",
                "message": f"Scheduled task '{task_name}' disabled successfully.",
                "details": output,
            }
        return {
            "success": False,
            "action_type": "disable_scheduled_task",
            "message": f"Failed to disable scheduled task '{task_name}' (exit code {res.returncode}).",
            "details": output,
        }
    except Exception as exc:
        return {
            "success": False,
            "action_type": "disable_scheduled_task",
            "message": f"Error disabling scheduled task '{task_name}'.",
            "details": str(exc),
        }


def _resolve_windows_service_name(requested_name: str) -> str:
    """Resolve a Windows service DisplayName (e.g. 'AnyDesk Service') to its true internal Name ('AnyDesk')."""
    cleaned = (requested_name or "").strip()
    if not cleaned:
        return cleaned

    win_service_iter = getattr(psutil, "win_service_iter", None)
    if not callable(win_service_iter):
        return cleaned

    target_low = cleaned.lower()
    display_match: Optional[str] = None
    try:
        service_iter = win_service_iter()
    except OSError:
        return cleaned

    for svc in service_iter:
        try:
            svc_name = str(svc.name() or "").strip()
            if svc_name and svc_name.lower() == target_low:
                return svc_name
            if display_match is None:
                svc_display = str(svc.display_name() or "").strip()
                if svc_display and svc_display.lower() == target_low and svc_name:
                    display_match = svc_name
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            continue

    return display_match or cleaned


def _remediate_stop_service(params: Dict[str, Any]) -> Dict[str, Any]:
    service_name = str(params.get("service_name") or "").strip()
    if not service_name or _SHELL_META_RE.search(service_name) or not _SERVICE_NAME_RE.match(service_name):
        return {
            "success": False,
            "action_type": "stop_service",
            "message": f"Refused: Invalid service name '{service_name}'.",
            "details": "",
        }

    if service_name.lower() in PROTECTED_SERVICES:
        return {
            "success": False,
            "action_type": "stop_service",
            "message": f"Refused: '{service_name}' is a protected core Windows service.",
            "details": "",
        }

    resolved_name = _resolve_windows_service_name(service_name)
    if not resolved_name or _SHELL_META_RE.search(resolved_name) or not _SERVICE_NAME_RE.match(resolved_name):
        return {
            "success": False,
            "action_type": "stop_service",
            "message": f"Refused: Invalid resolved service name '{resolved_name}'.",
            "details": "",
        }

    if resolved_name.lower() in PROTECTED_SERVICES:
        return {
            "success": False,
            "action_type": "stop_service",
            "message": f"Refused: '{resolved_name}' is a protected core Windows service.",
            "details": "",
        }

    resolved_note = (
        f" (resolved from '{service_name}')"
        if resolved_name.lower() != service_name.lower()
        else ""
    )

    cmd = ["sc", "stop", resolved_name]
    try:
        res = subprocess.run(cmd, shell=False, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
        output = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        if res.returncode == 0:
            return {
                "success": True,
                "action_type": "stop_service",
                "message": f"Stop signal sent to Windows service '{resolved_name}'{resolved_note}.",
                "details": output,
            }
        return {
            "success": False,
            "action_type": "stop_service",
            "message": f"Failed to stop service '{resolved_name}'{resolved_note} (exit code {res.returncode}).",
            "details": output,
        }
    except Exception as exc:
        return {
            "success": False,
            "action_type": "stop_service",
            "message": f"Error stopping Windows service '{resolved_name}'{resolved_note}.",
            "details": str(exc),
        }


def _remediate_dump_process_memory(params: Dict[str, Any]) -> Dict[str, Any]:
    """Analyst-approved targeted MiniDump of a single non-protected process."""
    from backend.modules.memory_scan import (
        dump_process_memory_to_file,
        is_hard_excluded_process,
    )

    raw_pid = params.get("pid")
    expected_name = str(params.get("process_name") or "").strip()

    try:
        pid = int(raw_pid)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return {
            "success": False,
            "action_type": "dump_process_memory",
            "message": "Invalid PID provided.",
            "details": f"Received pid={raw_pid!r}",
        }

    if not expected_name:
        return {
            "success": False,
            "action_type": "dump_process_memory",
            "message": "process_name is required for safety verification before dumping process memory.",
            "details": "",
        }

    excluded, excl_reason = is_hard_excluded_process(pid, expected_name)
    if excluded:
        return {
            "success": False,
            "action_type": "dump_process_memory",
            "message": f"Refused: '{expected_name}' (PID {pid}) is a {excl_reason or 'protected system/EDR process'}.",
            "details": "",
        }

    try:
        proc = psutil.Process(pid)
        actual_name = (proc.name() or "").strip()
    except psutil.NoSuchProcess:
        return {
            "success": False,
            "action_type": "dump_process_memory",
            "message": f"Process with PID {pid} is no longer running.",
            "details": "",
        }
    except psutil.AccessDenied:
        return {
            "success": False,
            "action_type": "dump_process_memory",
            "message": f"Access denied inspecting PID {pid}. Run as Administrator.",
            "details": "",
        }

    actual_excluded, actual_reason = is_hard_excluded_process(pid, actual_name)
    if actual_excluded:
        return {
            "success": False,
            "action_type": "dump_process_memory",
            "message": f"Refused: PID {pid} belongs to protected process '{actual_name}' ({actual_reason}).",
            "details": "",
        }

    if actual_name.lower() != expected_name.lower():
        return {
            "success": False,
            "action_type": "dump_process_memory",
            "message": (
                f"Refused: PID {pid} name mismatch (expected '{expected_name}', actual '{actual_name}')."
            ),
            "details": "",
        }

    dump_res = dump_process_memory_to_file(pid=pid, process_name=actual_name)
    if not dump_res.get("ok"):
        return {
            "success": False,
            "action_type": "dump_process_memory",
            "message": str(dump_res.get("error") or f"Failed to dump memory for '{actual_name}' (PID {pid})."),
            "details": "",
        }

    dump_path = str(dump_res.get("dump_path") or "")
    size_mb = dump_res.get("size_mb", 0.0)
    sha256 = str(dump_res.get("sha256") or "")
    dump_type = str(dump_res.get("dump_type") or "MiniDump")

    details_lines = [
        f"Path: {dump_path}",
        f"Size: {size_mb} MB ({dump_type})",
        f"SHA-256: {sha256}",
    ]
    return {
        "success": True,
        "action_type": "dump_process_memory",
        "message": f"Captured memory dump for '{actual_name}' (PID {pid}) — {size_mb} MB.",
        "details": "\n".join(details_lines),
    }


def execute_remediation_action(action_type: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """Execute a strictly allowlisted Tier 2 remediation action with safety guardrails."""
    action = (action_type or "").strip()
    safe_params = params if isinstance(params, dict) else {}

    if action not in ALLOWED_REMEDIATION_ACTIONS:
        return {
            "success": False,
            "action_type": action,
            "message": f"Refused: Action '{action}' is not in the allowlisted remediation actions.",
            "details": "",
        }

    if action in ("kill_process", "terminate_process"):
        return _remediate_kill_process(safe_params, action_type=action)
    if action == "dump_process_memory":
        return _remediate_dump_process_memory(safe_params)
    if action == "block_ip_firewall":
        return _remediate_block_ip_firewall(safe_params)
    if action == "disable_scheduled_task":
        return _remediate_disable_scheduled_task(safe_params)
    if action == "stop_service":
        return _remediate_stop_service(safe_params)

    return {
        "success": False,
        "action_type": action,
        "message": f"Unhandled remediation action '{action}'.",
        "details": "",
    }


def execute_approved_hitl_action(
    action_type: str,
    target: Any,
    approved: bool = False,
    reason: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute a strictly allowlisted Human-in-the-Loop (HITL) host-modifying action.

    Security invariants:
    - NEVER registered in READ_ONLY_TOOL_REGISTRY or callable by the LLM.
    - Requires explicit approved=True; raises ValueError (-> HTTP 400) on any invalid input or policy violation.
    - Never raises unhandled exceptions on runtime permission/missing-target failures (returns clean JSON dict).
    """
    if approved is not True:
        raise ValueError("Explicit human approval (approved=true) is required before execution.")

    action = (action_type or "").strip()
    if action not in HITL_APPROVED_ACTIONS:
        raise ValueError(
            f"Disallowed action_type '{action}'. Only block_ip_firewall, terminate_process, "
            "and disable_scheduled_task are permitted."
        )

    if action == "block_ip_firewall":
        raw_ip = str(target or "").strip()
        if not raw_ip or _SHELL_META_RE.search(raw_ip) or any(ch.isspace() for ch in raw_ip):
            raise ValueError(f"Invalid IP address target: '{raw_ip}'.")
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError(f"'{raw_ip}' is not a valid IPv4 or IPv6 address.") from exc

        if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
            raise ValueError(
                f"Refused: Blocking loopback, unspecified, or multicast IP '{addr}' is prohibited."
            )

        canonical_ip = str(addr)
        rule_name = f"DFIR_Triage_Block_{canonical_ip}"
        cmd = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            "dir=out",
            "action=block",
            f"remoteip={canonical_ip}",
        ]
        try:
            res = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            output = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
            if res.returncode == 0:
                return {
                    "success": True,
                    "action_type": action,
                    "target": canonical_ip,
                    "message": f"Outbound firewall block rule '{rule_name}' added for {canonical_ip}.",
                    "detail": output,
                }
            return {
                "success": False,
                "action_type": action,
                "target": canonical_ip,
                "message": f"Failed to add firewall rule for {canonical_ip} (exit code {res.returncode}).",
                "detail": output,
            }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "action_type": action,
                "target": canonical_ip,
                "message": f"Firewall command timed out for {canonical_ip}.",
                "detail": "netsh advfirewall timed out after 15s.",
            }
        except Exception as exc:
            return {
                "success": False,
                "action_type": action,
                "target": canonical_ip,
                "message": f"Error executing firewall block for {canonical_ip}.",
                "detail": str(exc),
            }

    if action == "terminate_process":
        if isinstance(target, bool):
            raise ValueError("Invalid PID: boolean value is not allowed.")
        try:
            pid = int(str(target).strip())
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid PID target: {target!r}. Must be a positive integer.") from exc

        if pid <= 0:
            raise ValueError(f"Refused: PID {pid} must be a positive integer.")
        if pid in (0, 4):
            raise ValueError(f"Refused: PID {pid} is a protected Windows kernel/system PID.")
        if pid == os.getpid() or pid == os.getppid():
            raise ValueError(f"Refused: PID {pid} is the current or parent DFIR Triage process.")

        try:
            proc = psutil.Process(pid)
            actual_name = (proc.name() or "").strip()
        except psutil.NoSuchProcess:
            return {
                "success": False,
                "action_type": action,
                "target": str(pid),
                "message": f"Process with PID {pid} is no longer running.",
                "detail": "",
            }
        except psutil.AccessDenied:
            return {
                "success": False,
                "action_type": action,
                "target": str(pid),
                "message": f"Access denied inspecting PID {pid}. Run as Administrator.",
                "detail": "",
            }

        if actual_name.lower() in HITL_PROTECTED_PROCESSES:
            raise ValueError(
                f"Refused: PID {pid} belongs to protected core system process '{actual_name}'."
            )

        try:
            proc.terminate()
            return {
                "success": True,
                "action_type": action,
                "target": str(pid),
                "message": f"Successfully terminated process '{actual_name}' (PID {pid}).",
                "detail": f"psutil.Process({pid}).terminate() succeeded.",
            }
        except psutil.NoSuchProcess:
            return {
                "success": False,
                "action_type": action,
                "target": str(pid),
                "message": f"Process '{actual_name}' (PID {pid}) exited before termination.",
                "detail": "",
            }
        except psutil.AccessDenied:
            return {
                "success": False,
                "action_type": action,
                "target": str(pid),
                "message": f"Access denied terminating '{actual_name}' (PID {pid}). Run as Administrator.",
                "detail": "",
            }
        except Exception as exc:
            return {
                "success": False,
                "action_type": action,
                "target": str(pid),
                "message": f"Failed to terminate '{actual_name}' (PID {pid}).",
                "detail": str(exc),
            }

    if action == "disable_scheduled_task":
        if not isinstance(target, str):
            raise ValueError("Scheduled task target must be a non-empty string.")
        task_name = target.strip()
        if (
            not task_name
            or len(task_name) > 200
            or task_name.startswith("-")
            or ".." in task_name
            or _HITL_TASK_UNSAFE_RE.search(task_name)
        ):
            raise ValueError(f"Refused: Unsafe or invalid scheduled task name '{task_name}'.")

        cmd = ["schtasks", "/Change", "/TN", task_name, "/DISABLE"]
        try:
            res = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            output = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
            if res.returncode == 0:
                return {
                    "success": True,
                    "action_type": action,
                    "target": task_name,
                    "message": f"Scheduled task '{task_name}' disabled successfully.",
                    "detail": output,
                }
            return {
                "success": False,
                "action_type": action,
                "target": task_name,
                "message": f"Failed to disable scheduled task '{task_name}' (exit code {res.returncode}).",
                "detail": output,
            }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "action_type": action,
                "target": task_name,
                "message": f"Timed out disabling scheduled task '{task_name}'.",
                "detail": "schtasks timed out after 15s.",
            }
        except Exception as exc:
            return {
                "success": False,
                "action_type": action,
                "target": task_name,
                "message": f"Error disabling scheduled task '{task_name}'.",
                "detail": str(exc),
            }

    raise ValueError(f"Unhandled action_type '{action}'.")
