import ipaddress
import json
import re
import subprocess
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional, Tuple

from backend.schemas import EventLogEntry, EventLogResponse

POWERSHELL_TIMEOUT_SECONDS = 20
MAX_TOTAL_EVENTS = 150
MAX_FAILED_LOGON_ROWS = 50
MAX_SESSION_EVENTS = 40
MAX_AUTOMATED_BG_ROWS = 5
MAX_DETAILS_LENGTH = 300

_BOOT_SHUTDOWN_EVENT_TYPES: Dict[int, str] = {
    12: "system_boot",
    13: "system_shutdown",
    6005: "eventlog_started_boot",
    6006: "eventlog_stopped_clean_shutdown",
    6008: "unexpected_shutdown",
    41: "unexpected_power_loss",
}

_LOGON_TYPE_LABELS: Dict[str, str] = {
    "2": "Interactive (Physical/Console)",
    "3": "Network (Remote)",
    "4": "Batch (Automated)",
    "5": "Service (Background)",
    "7": "Unlock (Physical/Local)",
    "10": "RemoteInteractive (RDP)",
    "11": "CachedInteractive (Physical/Local)",
}

_NOISY_SERVICE_ACCOUNTS = {
    "system",
    "local service",
    "network service",
    "anonymous logon",
}

SUSPICIOUS_PS_PATTERN = re.compile(
    r"(?i)("
    r"-enc\b|"
    r"EncodedCommand|"
    r"FromBase64String|"
    r"Invoke-Expression|"
    r"\bIEX\b|"
    r"DownloadString|"
    r"DownloadFile|"
    r"Net\.WebClient|"
    r"Add-MpPreference|"
    r"Set-MpPreference|"
    r"Mimikatz|"
    r"Invoke-WebRequest|"
    r"ExecutionPolicy\s+Bypass"
    r")"
)

_LOGON_FAILURE_STATUS_MAP: Dict[str, str] = {
    "0xc000006a": "Incorrect password",
    "0xc0000064": "User name does not exist",
    "0xc000006d": "Bad username or authentication information",
    "0xc000006e": "Account restriction",
    "0xc000006f": "Logon outside authorized hours",
    "0xc0000070": "Workstation restriction",
    "0xc0000071": "Expired password",
    "0xc0000072": "Account currently disabled",
    "0xc0000193": "Account expired",
    "0xc0000224": "Password must change at next logon",
    "0xc0000234": "Account locked out",
    "0xc000015b": "Logon type not granted",
}


_EVENT_MITRE_MAP: Dict[int, List[str]] = {
    1102: ["T1070.001"],
    104: ["T1070.001"],
    7045: ["T1543.003"],
    4697: ["T1543.003"],
    4625: ["T1110"],
    4624: ["T1021.001"],
    1149: ["T1021.001"],
    21: ["T1021.001"],
    24: ["T1021.001"],
    25: ["T1021.001"],
    4104: ["T1059.001"],
    4720: ["T1136.001"],
    4722: ["T1098"],
    4728: ["T1098"],
    4732: ["T1098"],
    4698: ["T1053.005"],
    106: ["T1053.005"],
    1116: ["T1204"],
    1117: ["T1204"],
    5001: ["T1562.001"],
    5007: ["T1562.001"],
    6: ["T1021.006"],
    91: ["T1021.006"],
    400: ["T1200", "T1091"],
    410: ["T1200", "T1091"],
    420: ["T1200"],
    430: ["T1200"],
    20001: ["T1200"],
    20003: ["T1200"],
}

_SUSPICIOUS_TASK_PATH_RE = re.compile(
    r"(?i)(\\temp\\|\\tmp\\|\\appdata\\|\\users\\public\\|powershell|pwsh|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|certutil|-enc\b)"
)


def map_mitre_techniques(event_id: int) -> List[str]:
    """Deterministically map a Windows DFIR Event ID to MITRE ATT&CK technique IDs."""
    return list(_EVENT_MITRE_MAP.get(int(event_id), []))


def _truncate_text(text: str, max_len: int = MAX_DETAILS_LENGTH) -> str:
    cleaned = re.sub(r"\s+", " ", (text or "").strip())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3].rstrip() + "..."


def _clean_ip(raw_ip: Any) -> str:
    val = str(raw_ip or "").strip()
    if val.upper() in ("", "-", "::", "LOCAL", "LOCALHOST"):
        return ""
    return val


def _is_loopback_or_unspecified_ip(ip_str: str) -> bool:
    cleaned = _clean_ip(ip_str)
    if not cleaned:
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return bool(addr.is_loopback or addr.is_unspecified)


def _clean_remote_ip(raw_ip: Any) -> str:
    cleaned = _clean_ip(raw_ip)
    if not cleaned or _is_loopback_or_unspecified_ip(cleaned):
        return ""
    return cleaned


def _clean_workstation(raw_ws: Any) -> str:
    val = str(raw_ws or "").strip()
    if val in ("", "-"):
        return ""
    return val


def _is_noisy_system_account(raw_user: str) -> bool:
    u = str(raw_user or "").strip().lower()
    if not u or u == "-":
        return True
    if u in _NOISY_SERVICE_ACCOUNTS:
        return True
    if u.endswith("$") or u.startswith("dwm-") or u.startswith("umfd-"):
        return True
    return False


def classify_access_mode(event_id: int, logon_type: str = "") -> str:
    """Deterministically classify an event as 'physical_local', 'remote', or 'automated_background'."""
    lt = str(logon_type or "").strip()
    if event_id in (4800, 4801, 4647):
        return "physical_local"
    if event_id in (1149, 21, 24, 25, 6, 91):
        return "remote"
    if event_id in (4624, 4634):
        if lt in ("2", "7", "11"):
            return "physical_local"
        if lt in ("10", "3"):
            return "remote"
        if lt in ("4", "5"):
            return "automated_background"
    return ""


def _is_external_ip(ip_str: str) -> bool:
    cleaned = _clean_ip(ip_str)
    if not cleaned:
        return False
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _format_username(username: Any, domain: Any = "") -> str:
    user = str(username or "").strip()
    dom = str(domain or "").strip()
    if user in ("", "-"):
        return ""
    if dom and dom not in ("-", ".") and "\\" not in user:
        return f"{dom}\\{user}"
    return user


def _local_tag(tag: str) -> str:
    """Strip XML namespace prefix from an ElementTree tag."""
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def parse_event_xml(xml_text: str) -> Dict[str, Any]:
    """Locale-independent parser for Windows Event XML (<System>, <EventData>, <UserData>).

    Returns a dictionary containing:
      - event_id: int
      - channel: str
      - timestamp: str (YYYY-MM-DD HH:MM:SS if present)
      - event_data: Dict[str, str] (named <Data Name="..."> elements)
      - data_list: List[str] (positional <Data> values)
      - user_data: Dict[str, str] (flattened child elements under <UserData>)
    """
    out: Dict[str, Any] = {
        "event_id": 0,
        "level": None,
        "provider": "",
        "channel": "",
        "timestamp": "",
        "event_data": {},
        "data_list": [],
        "user_data": {},
    }
    if not xml_text or not isinstance(xml_text, str):
        return out

    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError:
        return out

    for child in root:
        tag = _local_tag(child.tag)
        if tag == "System":
            for sys_el in child:
                s_tag = _local_tag(sys_el.tag)
                if s_tag == "EventID" and sys_el.text:
                    try:
                        out["event_id"] = int(sys_el.text.strip())
                    except ValueError:
                        pass
                elif s_tag == "Level" and sys_el.text:
                    try:
                        out["level"] = int(sys_el.text.strip())
                    except ValueError:
                        pass
                elif s_tag == "Provider":
                    out["provider"] = sys_el.attrib.get("Name", "").strip()
                elif s_tag == "Channel" and sys_el.text:
                    out["channel"] = sys_el.text.strip()
                elif s_tag == "TimeCreated":
                    sys_time = sys_el.attrib.get("SystemTime", "").strip()
                    if sys_time:
                        # Normalize ISO8601 "2026-11-25T10:15:30.123456Z" -> "2026-11-25 10:15:30"
                        m_ts = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", sys_time)
                        out["timestamp"] = f"{m_ts.group(1)} {m_ts.group(2)}" if m_ts else sys_time
        elif tag == "EventData":
            for data_el in child:
                if _local_tag(data_el.tag) != "Data":
                    continue
                val = (data_el.text or "").strip()
                out["data_list"].append(val)
                name = data_el.attrib.get("Name", "").strip()
                if name:
                    out["event_data"][name] = val
        elif tag == "UserData":
            for elem in child.iter():
                if elem is child:
                    continue
                e_tag = _local_tag(elem.tag)
                text_val = (elem.text or "").strip()
                if text_val and e_tag not in out["user_data"]:
                    out["user_data"][e_tag] = text_val

    return out


def _get_field(rec: Dict[str, Any], xml_parsed: Dict[str, Any], *keys: str) -> str:
    """Resolve a field from explicit record keys, XML <EventData>, or XML <UserData>."""
    ev_data = xml_parsed.get("event_data") or {}
    usr_data = xml_parsed.get("user_data") or {}
    for k in keys:
        if k in rec and rec[k] not in (None, ""):
            return str(rec[k]).strip()
        if k in ev_data and ev_data[k] != "":
            return str(ev_data[k]).strip()
        if k in usr_data and usr_data[k] != "":
            return str(usr_data[k]).strip()
    return ""


def _build_collection_script(hours: int) -> str:
    """Build a targeted, locale-independent PowerShell script querying high-signal DFIR channels via Event XML."""
    ms_window = int(hours) * 3600 * 1000
    return f"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$start = (Get-Date).AddHours(-{int(hours)})
$result = [ordered]@{{
    system = @()
    security = @()
    security_restricted = $false
    rdp = @()
    defender = @()
    taskscheduler = @()
    winrm = @()
    powershell = @()
    pnp = @()
}}

function Get-PropVal($props, [int]$idx) {{
    if ($null -ne $props -and $props.Count -gt $idx -and $null -ne $props[$idx]) {{
        return [string]$props[$idx].Value
    }}
    return ''
}}

function Safe-ToXml($ev) {{
    try {{ return [string]$ev.ToXml() }} catch {{ return '' }}
}}

# 1. System Log: 104 (Log Cleared), 7045 (New Service) + Boot/Shutdown/Power-Loss (12, 13, 41, 6005, 6006, 6008)
$sysEvents = Get-WinEvent -FilterHashtable @{{ LogName = 'System'; Id = @(104, 7045); StartTime = $start }} -MaxEvents 200 -ErrorAction SilentlyContinue
if ($sysEvents) {{
    foreach ($ev in $sysEvents) {{
        $props = $ev.Properties
        $item = [ordered]@{{
            timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            event_id = [int]$ev.Id
            provider = [string]$ev.ProviderName
            xml = Safe-ToXml $ev
            message = if ($ev.Message) {{ $ev.Message.Substring(0, [Math]::Min(600, $ev.Message.Length)) }} else {{ '' }}
        }}
        if ($ev.Id -eq 104) {{
            $item['username'] = Get-PropVal $props 0
            $item['domain'] = Get-PropVal $props 1
            $item['channel'] = Get-PropVal $props 2
        }} elseif ($ev.Id -eq 7045) {{
            $item['service_name'] = Get-PropVal $props 0
            $item['image_path'] = Get-PropVal $props 1
            $item['service_type'] = Get-PropVal $props 2
            $item['start_type'] = Get-PropVal $props 3
            $item['account_name'] = Get-PropVal $props 4
        }}
        $result.system += $item
    }}
}}

$bootEvents = Get-WinEvent -FilterHashtable @{{ LogName = 'System'; Id = @(12, 13, 41, 6005, 6006, 6008); StartTime = $start }} -MaxEvents 60 -ErrorAction SilentlyContinue
if ($bootEvents) {{
    foreach ($ev in $bootEvents) {{
        $prov = [string]$ev.ProviderName
        if (($ev.Id -in @(12, 13) -and $prov -ne 'Microsoft-Windows-Kernel-General') -or ($ev.Id -eq 41 -and $prov -ne 'Microsoft-Windows-Kernel-Power') -or ($ev.Id -in @(6005, 6006, 6008) -and $prov -ne 'EventLog')) {{
            continue
        }}
        $result.system += [ordered]@{{
            timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            event_id = [int]$ev.Id
            provider = $prov
            xml = Safe-ToXml $ev
        }}
    }}
}}

# 2. Security Log: 1102, 4625, 4720, 4722, 4732, 4728, 4698, 4697 + 4624 (RDP Logon Type 10)
try {{
    $secBasic = Get-WinEvent -FilterHashtable @{{ LogName = 'Security'; Id = @(1102, 4625, 4720, 4722, 4732, 4728, 4698, 4697); StartTime = $start }} -MaxEvents 500 -ErrorAction Stop
    foreach ($ev in $secBasic) {{
        $props = $ev.Properties
        $item = [ordered]@{{
            timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            event_id = [int]$ev.Id
            xml = Safe-ToXml $ev
            message = if ($ev.Message) {{ $ev.Message.Substring(0, [Math]::Min(500, $ev.Message.Length)) }} else {{ '' }}
        }}
        if ($ev.Id -eq 1102) {{
            $item['username'] = Get-PropVal $props 1
            $item['domain'] = Get-PropVal $props 2
        }} elseif ($ev.Id -eq 4625) {{
            $item['username'] = Get-PropVal $props 5
            $item['domain'] = Get-PropVal $props 6
            $item['status'] = Get-PropVal $props 7
            $item['failure_reason'] = Get-PropVal $props 8
            $item['sub_status'] = Get-PropVal $props 9
            $item['logon_type'] = Get-PropVal $props 10
            $item['source_ip'] = Get-PropVal $props 19
        }}
        $result.security += $item
    }}
}} catch {{
    $exMsg = [string]$_.Exception.Message
    $fqId = [string]$_.FullyQualifiedErrorId
    if ($_.Exception -is [System.UnauthorizedAccessException] -or $fqId -match 'UnauthorizedAccess' -or $exMsg -match 'Unauthorized|Access is denied|privilege') {{
        $result.security_restricted = $true
    }}
}}

if (-not $result.security_restricted) {{
    try {{
        $xpath = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= {ms_window}]] and EventData[(Data[@Name='LogonType']='2' or Data[@Name='LogonType']='3' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11')]]"
        $logonEvents = Get-WinEvent -LogName 'Security' -FilterXPath $xpath -MaxEvents 150 -ErrorAction Stop
        foreach ($ev in $logonEvents) {{
            $props = $ev.Properties
            $result.security += [ordered]@{{
                timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                event_id = 4624
                logon_type = Get-PropVal $props 8
                username = Get-PropVal $props 5
                domain = Get-PropVal $props 6
                target_logon_id = Get-PropVal $props 7
                workstation_name = Get-PropVal $props 11
                source_ip = Get-PropVal $props 18
                xml = Safe-ToXml $ev
                message = ''
            }}
        }}
    }} catch {{
        $exMsg = [string]$_.Exception.Message
        $fqId = [string]$_.FullyQualifiedErrorId
        if ($_.Exception -is [System.UnauthorizedAccessException] -or $fqId -match 'UnauthorizedAccess' -or $exMsg -match 'Unauthorized|Access is denied|privilege') {{
            $result.security_restricted = $true
        }}
    }}
}}

if (-not $result.security_restricted) {{
    try {{
        $sessEvents = Get-WinEvent -FilterHashtable @{{ LogName = 'Security'; Id = @(4634, 4647, 4800, 4801); StartTime = $start }} -MaxEvents 100 -ErrorAction SilentlyContinue
        if ($sessEvents) {{
            foreach ($ev in $sessEvents) {{
                $result.security += [ordered]@{{
                    timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                    event_id = [int]$ev.Id
                    xml = Safe-ToXml $ev
                    message = ''
                }}
            }}
        }}
    }} catch {{}}
}}

# 3. Inbound RDP Channels: RemoteConnectionManager (1149) & LocalSessionManager (21, 24, 25)
try {{
    $rcmEvents = Get-WinEvent -FilterHashtable @{{ LogName = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Id = @(1149); StartTime = $start }} -MaxEvents 100 -ErrorAction SilentlyContinue
    if ($rcmEvents) {{
        foreach ($ev in $rcmEvents) {{
            $result.rdp += [ordered]@{{
                timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                event_id = [int]$ev.Id
                channel = 'RemoteConnectionManager'
                xml = Safe-ToXml $ev
            }}
        }}
    }}
}} catch {{}}

try {{
    $lsmEvents = Get-WinEvent -FilterHashtable @{{ LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = @(21, 24, 25); StartTime = $start }} -MaxEvents 100 -ErrorAction SilentlyContinue
    if ($lsmEvents) {{
        foreach ($ev in $lsmEvents) {{
            $result.rdp += [ordered]@{{
                timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                event_id = [int]$ev.Id
                channel = 'LocalSessionManager'
                xml = Safe-ToXml $ev
            }}
        }}
    }}
}} catch {{}}

# 4. Windows Defender Operational: 1116, 1117, 5001, 5007
try {{
    $defEvents = Get-WinEvent -FilterHashtable @{{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = @(1116, 1117, 5001, 5007); StartTime = $start }} -MaxEvents 100 -ErrorAction SilentlyContinue
    if ($defEvents) {{
        foreach ($ev in $defEvents) {{
            $result.defender += [ordered]@{{
                timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                event_id = [int]$ev.Id
                xml = Safe-ToXml $ev
            }}
        }}
    }}
}} catch {{}}

# 5. TaskScheduler Operational: 106 (Task Registered)
try {{
    $tsEvents = Get-WinEvent -FilterHashtable @{{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = @(106); StartTime = $start }} -MaxEvents 100 -ErrorAction SilentlyContinue
    if ($tsEvents) {{
        foreach ($ev in $tsEvents) {{
            $result.taskscheduler += [ordered]@{{
                timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                event_id = [int]$ev.Id
                xml = Safe-ToXml $ev
            }}
        }}
    }}
}} catch {{}}

# 6. WinRM Operational: 6 (Outbound WSMan), 91 (Inbound WSMan Shell)
try {{
    $winrmEvents = Get-WinEvent -FilterHashtable @{{ LogName = 'Microsoft-Windows-WinRM/Operational'; Id = @(6, 91); StartTime = $start }} -MaxEvents 100 -ErrorAction SilentlyContinue
    if ($winrmEvents) {{
        foreach ($ev in $winrmEvents) {{
            $result.winrm += [ordered]@{{
                timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                event_id = [int]$ev.Id
                xml = Safe-ToXml $ev
            }}
        }}
    }}
}} catch {{}}

# 7. PowerShell Operational Log: 4104 (Suspicious script blocks only)
$psRegex = '(?i)(-enc\\b|EncodedCommand|FromBase64String|Invoke-Expression|\\bIEX\\b|DownloadString|DownloadFile|Net\\.WebClient|Add-MpPreference|Set-MpPreference|Mimikatz|Invoke-WebRequest|ExecutionPolicy\\s+Bypass)'
$psEvents = Get-WinEvent -FilterHashtable @{{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $start }} -MaxEvents 500 -ErrorAction SilentlyContinue
if ($psEvents) {{
    foreach ($ev in $psEvents) {{
        $props = $ev.Properties
        $scriptText = Get-PropVal $props 2
        if (-not $scriptText -and $ev.Message) {{
            $scriptText = [string]$ev.Message
        }}
        if ($scriptText -and ($scriptText -match $psRegex)) {{
            $result.powershell += [ordered]@{{
                timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                event_id = 4104
                script_block = $scriptText.Substring(0, [Math]::Min(600, $scriptText.Length))
                path = Get-PropVal $props 4
                user_sid = if ($ev.UserId) {{ [string]$ev.UserId.Value }} else {{ '' }}
            }}
        }}
    }}
}}

# 8. Kernel-PnP Configuration Log: 400 (Configured), 410 (Started), 420 (Deleted/Removed), 430 (Further Install)
try {{
    $pnpEvents = Get-WinEvent -FilterHashtable @{{ LogName = 'Microsoft-Windows-Kernel-PnP/Configuration'; Id = @(400, 410, 420, 430); StartTime = $start }} -MaxEvents 40 -ErrorAction SilentlyContinue
    if ($pnpEvents) {{
        foreach ($ev in $pnpEvents) {{
            $result.pnp += [ordered]@{{
                timestamp = $ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                event_id = [int]$ev.Id
                channel = 'Kernel-PnP'
                xml = Safe-ToXml $ev
            }}
        }}
    }}
}} catch {{}}

$result | ConvertTo-Json -Depth 4 -Compress
"""


def _empty_raw_result() -> Dict[str, Any]:
    return {
        "system": [],
        "security": [],
        "security_restricted": False,
        "rdp": [],
        "defender": [],
        "taskscheduler": [],
        "winrm": [],
        "powershell": [],
        "pnp": [],
    }


def _fetch_raw_event_logs(hours: int) -> Dict[str, Any]:
    """Execute targeted PowerShell Get-WinEvent queries and return parsed JSON."""
    script = _build_collection_script(hours)
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=POWERSHELL_TIMEOUT_SECONDS,
            creationflags=creationflags,
        )
    except (subprocess.TimeoutExpired, OSError):
        return _empty_raw_result()

    stdout = (proc.stdout or "").strip()
    if not stdout:
        return _empty_raw_result()

    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        start_idx = stdout.find("{")
        end_idx = stdout.rfind("}")
        if start_idx == -1 or end_idx <= start_idx:
            return _empty_raw_result()
        try:
            parsed = json.loads(stdout[start_idx : end_idx + 1])
        except json.JSONDecodeError:
            return _empty_raw_result()

    if not isinstance(parsed, dict):
        return _empty_raw_result()

    def _as_list(val: Any) -> List[Dict[str, Any]]:
        if isinstance(val, list):
            return [item for item in val if isinstance(item, dict)]
        if isinstance(val, dict):
            return [val]
        return []

    return {
        "system": _as_list(parsed.get("system")),
        "security": _as_list(parsed.get("security")),
        "security_restricted": bool(parsed.get("security_restricted", False)),
        "rdp": _as_list(parsed.get("rdp")),
        "defender": _as_list(parsed.get("defender")),
        "taskscheduler": _as_list(parsed.get("taskscheduler")),
        "winrm": _as_list(parsed.get("winrm")),
        "powershell": _as_list(parsed.get("powershell")),
        "pnp": _as_list(parsed.get("pnp")),
    }


def _parse_system_events(raw_records: List[Dict[str, Any]]) -> List[EventLogEntry]:
    entries: List[EventLogEntry] = []
    for rec in raw_records:
        xml_p = parse_event_xml(rec.get("xml", "")) if rec.get("xml") else {}
        event_id = int(rec.get("event_id") or xml_p.get("event_id") or 0)
        timestamp = str(rec.get("timestamp") or xml_p.get("timestamp") or "").strip()
        if event_id == 104:
            username = _format_username(
                _get_field(rec, xml_p, "username", "SubjectUserName"),
                _get_field(rec, xml_p, "domain", "SubjectDomainName"),
            )
            channel = _get_field(rec, xml_p, "channel", "Channel") or "System"
            summary = f"Event log cleared ({channel})"
            details = _truncate_text(
                str(rec.get("message") or f"The {channel} event log was cleared by {username or 'Unknown'}.")
            )
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=104,
                    log_name="System",
                    category="Log Cleared",
                    severity="Critical",
                    summary=summary,
                    details=details,
                    username=username,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(104),
                )
            )
        elif event_id == 7045:
            service_name = _get_field(rec, xml_p, "service_name", "ServiceName")
            image_path = _get_field(rec, xml_p, "image_path", "ImagePath")
            start_type = _get_field(rec, xml_p, "start_type", "StartType")
            account_name = _get_field(rec, xml_p, "account_name", "AccountName")
            message = str(rec.get("message") or "").strip()

            summary = f"New service installed: {service_name or 'Unknown Service'}"
            detail_parts = []
            if image_path:
                detail_parts.append(f"ImagePath: {image_path}")
            if start_type:
                detail_parts.append(f"StartType: {start_type}")
            if account_name:
                detail_parts.append(f"Account: {account_name}")
            details = _truncate_text(" | ".join(detail_parts) if detail_parts else message)

            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=7045,
                    log_name="System",
                    category="New Service",
                    severity="High",
                    summary=summary,
                    details=details,
                    username=account_name,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(7045),
                )
            )
        elif event_id in _BOOT_SHUTDOWN_EVENT_TYPES:
            provider = str(rec.get("provider") or xml_p.get("provider") or "").strip()
            low_prov = provider.lower()
            if provider:
                if event_id in (12, 13) and "kernel-general" not in low_prov:
                    continue
                if event_id == 41 and "kernel-power" not in low_prov:
                    continue
                if event_id in (6005, 6006, 6008) and "eventlog" not in low_prov:
                    continue

            boot_labels = {
                12: ("System boot (Kernel-General 12)", "Info"),
                13: ("System shutdown (Kernel-General 13)", "Info"),
                6005: ("System boot / Event Log service started (6005)", "Info"),
                6006: ("Clean shutdown / Event Log service stopped (6006)", "Info"),
                6008: ("Unexpected system shutdown (6008)", "Medium"),
                41: ("Unexpected power loss / Kernel-Power reboot (41)", "Medium"),
            }
            summary, severity = boot_labels[event_id]
            detail_parts = [f"EventType: {_BOOT_SHUTDOWN_EVENT_TYPES[event_id]}"]
            if provider:
                detail_parts.append(f"Provider: {provider}")
            if event_id == 41:
                bugcheck = _get_field(rec, xml_p, "BugcheckCode")
                power_btn = _get_field(rec, xml_p, "PowerButtonTimestamp")
                if bugcheck:
                    detail_parts.append(f"BugcheckCode: {bugcheck}")
                if power_btn and power_btn != "0":
                    detail_parts.append(f"PowerButtonTimestamp: {power_btn}")
            elif event_id in (12, 13):
                start_t = _get_field(rec, xml_p, "StartTime", "StopTime")
                if start_t:
                    detail_parts.append(f"KernelTime: {start_t}")
            elif event_id == 6008:
                data_list = xml_p.get("data_list") or []
                if len(data_list) >= 2 and (data_list[0] or data_list[1]):
                    detail_parts.append(f"UnexpectedShutdownAt: {data_list[1]} {data_list[0]}".strip())

            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=event_id,
                    log_name="System",
                    category="System Boot / Shutdown",
                    severity=severity,
                    summary=summary,
                    details=_truncate_text(" | ".join(detail_parts)),
                    username="",
                    source_ip="",
                    mitre_techniques=[],
                )
            )
    return entries


def _parse_security_events(raw_records: List[Dict[str, Any]]) -> Tuple[List[EventLogEntry], int]:
    """Parse Security log events (XML-first, locale-independent). Caps 4625 rows to latest 50 and bounds noisy session/background events."""
    entries: List[EventLogEntry] = []
    failed_logons: List[EventLogEntry] = []
    session_events: List[EventLogEntry] = []
    automated_bg_events: List[EventLogEntry] = []

    for rec in raw_records:
        xml_p = parse_event_xml(rec.get("xml", "")) if rec.get("xml") else {}
        event_id = int(rec.get("event_id") or xml_p.get("event_id") or 0)
        timestamp = str(rec.get("timestamp") or xml_p.get("timestamp") or "").strip()

        if event_id == 1102:
            username = _format_username(
                _get_field(rec, xml_p, "username", "SubjectUserName"),
                _get_field(rec, xml_p, "domain", "SubjectDomainName"),
            )
            summary = "Security audit log cleared"
            details = _truncate_text(
                str(rec.get("message") or f"Security audit log was cleared by {username or 'Unknown'}.")
            )
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=1102,
                    log_name="Security",
                    category="Log Cleared",
                    severity="Critical",
                    summary=summary,
                    details=details,
                    username=username,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(1102),
                )
            )
        elif event_id == 4625:
            username = _format_username(
                _get_field(rec, xml_p, "username", "TargetUserName"),
                _get_field(rec, xml_p, "domain", "TargetDomainName"),
            )
            source_ip = _clean_ip(_get_field(rec, xml_p, "source_ip", "IpAddress"))
            sub_status = _get_field(rec, xml_p, "sub_status", "SubStatus").lower()
            status_code = _get_field(rec, xml_p, "status", "Status").lower()
            failure_reason = _get_field(rec, xml_p, "failure_reason", "FailureReason")
            logon_type = _get_field(rec, xml_p, "logon_type", "LogonType")

            mapped_reason = (
                _LOGON_FAILURE_STATUS_MAP.get(sub_status)
                or _LOGON_FAILURE_STATUS_MAP.get(status_code)
                or ""
            )
            detail_parts = []
            if mapped_reason:
                detail_parts.append(mapped_reason)
            elif failure_reason and not failure_reason.startswith("%%"):
                detail_parts.append(failure_reason)
            if logon_type:
                detail_parts.append(f"LogonType: {logon_type}")
            if status_code:
                detail_parts.append(f"Status: {status_code}")
            if sub_status and sub_status != "0x0":
                detail_parts.append(f"SubStatus: {sub_status}")

            target_label = username or "Unknown"
            ip_suffix = f" from {source_ip}" if source_ip else ""
            summary = f"Failed logon for {target_label}{ip_suffix}"
            details = _truncate_text(" | ".join(detail_parts) if detail_parts else str(rec.get("message") or ""))

            failed_logons.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=4625,
                    log_name="Security",
                    category="Failed Logon",
                    severity="Medium",
                    summary=summary,
                    details=details,
                    username=username,
                    source_ip=source_ip,
                    mitre_techniques=map_mitre_techniques(4625),
                )
            )
        elif event_id == 4624:
            logon_type = _get_field(rec, xml_p, "logon_type", "LogonType")
            access_mode = classify_access_mode(4624, logon_type)
            if not access_mode:
                continue
            raw_user = _get_field(rec, xml_p, "username", "TargetUserName")
            raw_domain = _get_field(rec, xml_p, "domain", "TargetDomainName")
            username = _format_username(raw_user, raw_domain)
            workstation = _clean_workstation(_get_field(rec, xml_p, "workstation_name", "WorkstationName"))
            target_logon_id = _get_field(rec, xml_p, "target_logon_id", "TargetLogonId")
            raw_ip = _get_field(rec, xml_p, "source_ip", "IpAddress")
            source_ip = _clean_remote_ip(raw_ip) if access_mode == "remote" else _clean_ip(raw_ip)

            if logon_type == "10":
                is_ext = _is_external_ip(source_ip)
                severity = "High" if is_ext else "Info"
                target_label = username or "Unknown"
                ip_suffix = f" from {source_ip}" if source_ip else ""
                summary = f"RDP logon (Type 10) for {target_label}{ip_suffix}"
                detail_parts = [
                    "RemoteInteractive (LogonType 10)",
                    f"Source IP: {source_ip or 'Local/Unknown'}",
                ]
                if workstation:
                    detail_parts.append(f"Workstation: {workstation}")
                if target_logon_id:
                    detail_parts.append(f"LogonId: {target_logon_id}")
                if is_ext:
                    detail_parts.append("External IP")
                entries.append(
                    EventLogEntry(
                        timestamp=timestamp,
                        event_id=4624,
                        log_name="Security",
                        category="RDP Logon",
                        severity=severity,
                        summary=summary,
                        details=_truncate_text(" | ".join(detail_parts)),
                        username=username,
                        source_ip=source_ip,
                        mitre_techniques=map_mitre_techniques(4624),
                        access_mode="remote",
                        logon_type="10",
                        workstation_name=workstation,
                        target_logon_id=target_logon_id,
                    )
                )
            elif logon_type == "3":
                if _is_noisy_system_account(raw_user):
                    continue
                is_ext = _is_external_ip(source_ip)
                severity = "High" if is_ext else "Info"
                target_label = username or "Unknown"
                ip_suffix = f" from {source_ip}" if source_ip else (f" from {workstation}" if workstation else "")
                summary = f"Remote network logon (Type 3) for {target_label}{ip_suffix}"
                detail_parts = ["Network Logon (LogonType 3)", "AccessMode: remote"]
                if source_ip:
                    detail_parts.append(f"Source IP: {source_ip}")
                if workstation:
                    detail_parts.append(f"Workstation: {workstation}")
                if target_logon_id:
                    detail_parts.append(f"LogonId: {target_logon_id}")
                if is_ext:
                    detail_parts.append("External IP")
                session_events.append(
                    EventLogEntry(
                        timestamp=timestamp,
                        event_id=4624,
                        log_name="Security",
                        category="Session / Logon",
                        severity=severity,
                        summary=summary,
                        details=_truncate_text(" | ".join(detail_parts)),
                        username=username,
                        source_ip=source_ip,
                        mitre_techniques=["T1021.002"],
                        access_mode="remote",
                        logon_type="3",
                        workstation_name=workstation,
                        target_logon_id=target_logon_id,
                    )
                )
            elif logon_type in ("2", "7", "11"):
                if _is_noisy_system_account(raw_user):
                    continue
                lt_label = _LOGON_TYPE_LABELS.get(logon_type, f"Type {logon_type}")
                target_label = username or "Unknown"
                summary = f"Physical/local logon (Type {logon_type}) for {target_label}"
                detail_parts = [f"{lt_label} (LogonType {logon_type})", "AccessMode: physical_local"]
                if workstation:
                    detail_parts.append(f"Workstation: {workstation}")
                if target_logon_id:
                    detail_parts.append(f"LogonId: {target_logon_id}")
                session_events.append(
                    EventLogEntry(
                        timestamp=timestamp,
                        event_id=4624,
                        log_name="Security",
                        category="Session / Logon",
                        severity="Info",
                        summary=summary,
                        details=_truncate_text(" | ".join(detail_parts)),
                        username=username,
                        source_ip="",
                        mitre_techniques=["T1078"],
                        access_mode="physical_local",
                        logon_type=logon_type,
                        workstation_name=workstation,
                        target_logon_id=target_logon_id,
                    )
                )
            elif logon_type in ("4", "5"):
                # Filter out high-volume system/service background noise so human timelines are never flooded
                if logon_type == "5" or _is_noisy_system_account(raw_user):
                    continue
                lt_label = _LOGON_TYPE_LABELS.get(logon_type, f"Type {logon_type}")
                target_label = username or "Unknown"
                summary = f"Automated/background logon (Type {logon_type}) for {target_label}"
                detail_parts = [f"{lt_label} (LogonType {logon_type})", "AccessMode: automated_background"]
                if target_logon_id:
                    detail_parts.append(f"LogonId: {target_logon_id}")
                automated_bg_events.append(
                    EventLogEntry(
                        timestamp=timestamp,
                        event_id=4624,
                        log_name="Security",
                        category="Session / Logon",
                        severity="Info",
                        summary=summary,
                        details=_truncate_text(" | ".join(detail_parts)),
                        username=username,
                        source_ip="",
                        mitre_techniques=[],
                        access_mode="automated_background",
                        logon_type=logon_type,
                        workstation_name=workstation,
                        target_logon_id=target_logon_id,
                    )
                )
        elif event_id in (4634, 4647):
            raw_user = _get_field(rec, xml_p, "username", "TargetUserName")
            raw_domain = _get_field(rec, xml_p, "domain", "TargetDomainName")
            logon_type = _get_field(rec, xml_p, "logon_type", "LogonType")
            target_logon_id = _get_field(rec, xml_p, "target_logon_id", "TargetLogonId")
            if _is_noisy_system_account(raw_user) or logon_type == "5":
                continue
            username = _format_username(raw_user, raw_domain)
            access_mode = classify_access_mode(event_id, logon_type)
            action_lbl = "Account logoff (4634)" if event_id == 4634 else "User-initiated logoff (4647)"
            summary = f"{action_lbl} for {username or 'Unknown'}"
            detail_parts = [action_lbl]
            if logon_type:
                detail_parts.append(f"LogonType: {logon_type}")
            if target_logon_id:
                detail_parts.append(f"LogonId: {target_logon_id}")
            if access_mode:
                detail_parts.append(f"AccessMode: {access_mode}")
            session_events.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=event_id,
                    log_name="Security",
                    category="Session / Logon",
                    severity="Info",
                    summary=summary,
                    details=_truncate_text(" | ".join(detail_parts)),
                    username=username,
                    source_ip="",
                    mitre_techniques=[],
                    access_mode=access_mode,
                    logon_type=logon_type,
                    target_logon_id=target_logon_id,
                )
            )
        elif event_id in (4800, 4801):
            raw_user = _get_field(rec, xml_p, "username", "TargetUserName")
            raw_domain = _get_field(rec, xml_p, "domain", "TargetDomainName")
            target_logon_id = _get_field(rec, xml_p, "target_logon_id", "TargetLogonId")
            username = _format_username(raw_user, raw_domain)
            action_lbl = "Workstation locked (4800)" if event_id == 4800 else "Workstation unlocked (4801)"
            summary = f"{action_lbl} by {username or 'Unknown'}"
            detail_parts = [action_lbl, "AccessMode: physical_local"]
            if target_logon_id:
                detail_parts.append(f"LogonId: {target_logon_id}")
            session_events.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=event_id,
                    log_name="Security",
                    category="Session / Logon",
                    severity="Info",
                    summary=summary,
                    details=_truncate_text(" | ".join(detail_parts)),
                    username=username,
                    source_ip="",
                    mitre_techniques=[],
                    access_mode="physical_local",
                    logon_type="",
                    target_logon_id=target_logon_id,
                )
            )
        elif event_id == 4720:
            target_user = _format_username(
                _get_field(rec, xml_p, "target_user", "TargetUserName"),
                _get_field(rec, xml_p, "target_domain", "TargetDomainName"),
            )
            actor = _format_username(
                _get_field(rec, xml_p, "actor", "SubjectUserName"),
                _get_field(rec, xml_p, "actor_domain", "SubjectDomainName"),
            )
            summary = f"Local user account created: {target_user or 'Unknown'}"
            details = _truncate_text(
                f"Target: {target_user or 'Unknown'} | Created by: {actor or 'Unknown'}"
            )
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=4720,
                    log_name="Security",
                    category="Account / Group Change",
                    severity="High",
                    summary=summary,
                    details=details,
                    username=target_user or actor,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(4720),
                )
            )
        elif event_id == 4722:
            raw_target = _get_field(rec, xml_p, "target_user", "TargetUserName")
            target_user = _format_username(
                raw_target,
                _get_field(rec, xml_p, "target_domain", "TargetDomainName"),
            )
            actor = _format_username(
                _get_field(rec, xml_p, "actor", "SubjectUserName"),
                _get_field(rec, xml_p, "actor_domain", "SubjectDomainName"),
            )
            low_target = raw_target.lower()
            severity = "High" if (low_target in ("administrator", "guest", "defaultaccount") or low_target.endswith("$")) else "Medium"
            summary = f"User account enabled: {target_user or 'Unknown'}"
            details = _truncate_text(
                f"Target: {target_user or 'Unknown'} | Enabled by: {actor or 'Unknown'}"
            )
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=4722,
                    log_name="Security",
                    category="Account / Group Change",
                    severity=severity,
                    summary=summary,
                    details=details,
                    username=target_user or actor,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(4722),
                )
            )
        elif event_id in (4732, 4728):
            group_name = _get_field(rec, xml_p, "group_name", "TargetUserName")
            member = _get_field(rec, xml_p, "member_name", "MemberName", "MemberSid")
            actor = _format_username(
                _get_field(rec, xml_p, "actor", "SubjectUserName"),
                _get_field(rec, xml_p, "actor_domain", "SubjectDomainName"),
            )
            scope_lbl = "local" if event_id == 4732 else "global"
            summary = f"Member added to {scope_lbl} group '{group_name or 'Unknown'}'"
            details = _truncate_text(
                f"Group: {group_name or 'Unknown'} | Member: {member or 'Unknown'} | Added by: {actor or 'Unknown'}"
            )
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=event_id,
                    log_name="Security",
                    category="Account / Group Change",
                    severity="High",
                    summary=summary,
                    details=details,
                    username=actor or member,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(event_id),
                )
            )
        elif event_id == 4698:
            task_name = _get_field(rec, xml_p, "task_name", "TaskName")
            task_content = _get_field(rec, xml_p, "task_content", "TaskContent")
            actor = _format_username(
                _get_field(rec, xml_p, "actor", "SubjectUserName"),
                _get_field(rec, xml_p, "actor_domain", "SubjectDomainName"),
            )
            is_susp = bool(_SUSPICIOUS_TASK_PATH_RE.search(f"{task_name} {task_content}"))
            severity = "High" if is_susp else "Medium"
            summary = f"Scheduled task created: {task_name or 'Unknown'}"
            detail_parts = [f"Task: {task_name or 'Unknown'}"]
            if actor:
                detail_parts.append(f"Created by: {actor}")
            if task_content:
                detail_parts.append(f"Content: {task_content[:180]}")
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=4698,
                    log_name="Security",
                    category="Scheduled Task",
                    severity=severity,
                    summary=summary,
                    details=_truncate_text(" | ".join(detail_parts)),
                    username=actor,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(4698),
                )
            )
        elif event_id == 4697:
            service_name = _get_field(rec, xml_p, "service_name", "ServiceName")
            service_file = _get_field(rec, xml_p, "service_file", "ServiceFileName")
            service_account = _get_field(rec, xml_p, "service_account", "ServiceAccount")
            actor = _format_username(
                _get_field(rec, xml_p, "actor", "SubjectUserName"),
                _get_field(rec, xml_p, "actor_domain", "SubjectDomainName"),
            )
            summary = f"Service installed (Security): {service_name or 'Unknown Service'}"
            detail_parts = []
            if service_file:
                detail_parts.append(f"File: {service_file}")
            if service_account:
                detail_parts.append(f"Account: {service_account}")
            if actor:
                detail_parts.append(f"Installed by: {actor}")
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=4697,
                    log_name="Security",
                    category="New Service",
                    severity="High",
                    summary=summary,
                    details=_truncate_text(" | ".join(detail_parts)),
                    username=actor or service_account,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(4697),
                )
            )

    failed_logon_count = len(failed_logons)
    failed_logons.sort(key=lambda e: e.timestamp, reverse=True)
    entries.extend(failed_logons[:MAX_FAILED_LOGON_ROWS])
    session_events.sort(key=lambda e: e.timestamp, reverse=True)
    entries.extend(session_events[:MAX_SESSION_EVENTS])
    automated_bg_events.sort(key=lambda e: e.timestamp, reverse=True)
    entries.extend(automated_bg_events[:MAX_AUTOMATED_BG_ROWS])
    return entries, failed_logon_count


def _parse_rdp_events(raw_records: List[Dict[str, Any]]) -> List[EventLogEntry]:
    """Parse RemoteConnectionManager (1149) and LocalSessionManager (21, 24, 25) via Event XML."""
    entries: List[EventLogEntry] = []
    lsm_labels = {
        21: "RDP session logon",
        24: "RDP session disconnected",
        25: "RDP session reconnected",
    }

    for rec in raw_records:
        xml_p = parse_event_xml(rec.get("xml", "")) if rec.get("xml") else {}
        event_id = int(rec.get("event_id") or xml_p.get("event_id") or 0)
        timestamp = str(rec.get("timestamp") or xml_p.get("timestamp") or "").strip()

        if event_id == 1149:
            user = _get_field(rec, xml_p, "user", "Param1")
            domain = _get_field(rec, xml_p, "domain", "Param2")
            source_ip = _clean_ip(_get_field(rec, xml_p, "source_ip", "Param3"))
            username = _format_username(user, domain)
            is_ext = _is_external_ip(source_ip)
            severity = "High" if is_ext else "Info"
            ip_suffix = f" from {source_ip}" if source_ip else ""
            summary = f"RDP auth succeeded (1149) for {username or 'Unknown'}{ip_suffix}"
            details = _truncate_text(
                f"RemoteConnectionManager 1149 | User: {username or 'Unknown'} | Source IP: {source_ip or 'Local/Unknown'}"
                + (" | External IP" if is_ext else "")
            )
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=1149,
                    log_name="RDP",
                    category="RDP Logon",
                    severity=severity,
                    summary=summary,
                    details=details,
                    username=username,
                    source_ip=source_ip,
                    mitre_techniques=map_mitre_techniques(1149),
                    access_mode="remote",
                )
            )
        elif event_id in (21, 24, 25):
            username = _get_field(rec, xml_p, "user", "User")
            raw_addr = _get_field(rec, xml_p, "address", "Address")
            source_ip = _clean_ip(raw_addr)
            session_id = _get_field(rec, xml_p, "session_id", "SessionID")
            is_ext = _is_external_ip(source_ip)
            severity = "High" if is_ext else "Info"
            action_lbl = lsm_labels[event_id]
            ip_suffix = f" from {source_ip}" if source_ip else ""
            summary = f"{action_lbl} ({event_id}) for {username or 'Unknown'}{ip_suffix}"
            detail_parts = [f"LocalSessionManager {event_id}", f"User: {username or 'Unknown'}"]
            if session_id:
                detail_parts.append(f"SessionID: {session_id}")
            detail_parts.append(f"Source IP: {source_ip or 'LOCAL'}")
            if is_ext:
                detail_parts.append("External IP")
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=event_id,
                    log_name="RDP",
                    category="RDP Logon",
                    severity=severity,
                    summary=summary,
                    details=_truncate_text(" | ".join(detail_parts)),
                    username=username,
                    source_ip=source_ip,
                    mitre_techniques=map_mitre_techniques(event_id),
                    access_mode="remote",
                )
            )

    return entries


_DEFENDER_5007_CRITICAL_TOKENS: Tuple[str, ...] = (
    "\\exclusions\\",
    "\\real-time protection\\",
    "disablerealtimemonitoring",
    "disablebehaviormonitoring",
    "disableioavprotection",
    "disablescriptscanning",
    "disableantispyware",
    "tamper",
    "spynet",
    "submitsamplesconsent",
    "mpengine",
    "features",
)

_DEFENDER_5007_ROUTINE_RE = re.compile(
    r"(?i)(?:"
    r"ux configuration\\toastorssotrigger|"
    r"coreservice\\wdconfighash|"
    r"signature updates\\|"
    r"scan\\last|"
    r"nis\\"
    r")"
)


def _classify_defender_5007(old_val: str, new_val: str) -> Tuple[str, List[str], str]:
    """Classify Defender Event 5007 severity based on the modified registry path/value."""
    combined = f"{new_val} {old_val}".replace("/", "\\")
    combined_lower = combined.lower()

    if any(token in combined_lower for token in _DEFENDER_5007_CRITICAL_TOKENS):
        return (
            "High",
            map_mitre_techniques(5007),
            "Defender security configuration or exclusion changed (5007)",
        )
    if _DEFENDER_5007_ROUTINE_RE.search(combined):
        return (
            "Info",
            [],
            "Defender routine configuration update (5007)",
        )
    return (
        "Info",
        [],
        "Defender configuration changed (5007)",
    )


def _parse_defender_events(raw_records: List[Dict[str, Any]]) -> List[EventLogEntry]:
    """Parse Windows Defender Operational events (1116, 1117, 5001, 5007) via Event XML."""
    entries: List[EventLogEntry] = []
    for rec in raw_records:
        xml_p = parse_event_xml(rec.get("xml", "")) if rec.get("xml") else {}
        event_id = int(rec.get("event_id") or xml_p.get("event_id") or 0)
        timestamp = str(rec.get("timestamp") or xml_p.get("timestamp") or "").strip()

        if event_id == 1116:
            threat = _get_field(rec, xml_p, "threat_name", "Threat Name")
            path = _get_field(rec, xml_p, "path", "Path")
            proc_name = _get_field(rec, xml_p, "process_name", "Process Name")
            user = _get_field(rec, xml_p, "username", "Detection User")
            summary = f"Defender malware/threat detected: {threat or 'Unknown Threat'}"
            detail_parts = []
            if path:
                detail_parts.append(f"Path: {path}")
            if proc_name:
                detail_parts.append(f"Process: {proc_name}")
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=1116,
                    log_name="Defender",
                    category="Defender Alert",
                    severity="High",
                    summary=summary,
                    details=_truncate_text(" | ".join(detail_parts) or summary),
                    username=user,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(1116),
                )
            )
        elif event_id == 1117:
            threat = _get_field(rec, xml_p, "threat_name", "Threat Name")
            action = _get_field(rec, xml_p, "action_name", "Action Name")
            path = _get_field(rec, xml_p, "path", "Path")
            user = _get_field(rec, xml_p, "username", "Detection User")
            summary = f"Defender action taken ({action or 'Action'}): {threat or 'Threat'}"
            detail_parts = []
            if action:
                detail_parts.append(f"Action: {action}")
            if path:
                detail_parts.append(f"Path: {path}")
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=1117,
                    log_name="Defender",
                    category="Defender Alert",
                    severity="Medium",
                    summary=summary,
                    details=_truncate_text(" | ".join(detail_parts) or summary),
                    username=user,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(1117),
                )
            )
        elif event_id == 5001:
            product = _get_field(rec, xml_p, "product_name", "Product Name") or "Windows Defender"
            summary = f"Defender real-time protection disabled ({product})"
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=5001,
                    log_name="Defender",
                    category="Defender Alert",
                    severity="High",
                    summary=summary,
                    details=_truncate_text(f"Real-time antimalware protection was disabled on {product}."),
                    username="",
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(5001),
                )
            )
        elif event_id == 5007:
            old_val = _get_field(rec, xml_p, "old_value", "Old Value")
            new_val = _get_field(rec, xml_p, "new_value", "New Value")
            severity, mitre, summary = _classify_defender_5007(old_val, new_val)
            detail_parts = []
            if new_val:
                detail_parts.append(f"New: {new_val}")
            if old_val:
                detail_parts.append(f"Old: {old_val}")
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=5007,
                    log_name="Defender",
                    category="Defender Alert",
                    severity=severity,
                    summary=summary,
                    details=_truncate_text(" | ".join(detail_parts) or summary),
                    username="",
                    source_ip="",
                    mitre_techniques=mitre,
                )
            )

    return entries


def _parse_taskscheduler_events(raw_records: List[Dict[str, Any]]) -> List[EventLogEntry]:
    """Parse TaskScheduler Operational Event ID 106 (Task Registered) via Event XML."""
    entries: List[EventLogEntry] = []
    for rec in raw_records:
        xml_p = parse_event_xml(rec.get("xml", "")) if rec.get("xml") else {}
        event_id = int(rec.get("event_id") or xml_p.get("event_id") or 0)
        if event_id != 106:
            continue
        timestamp = str(rec.get("timestamp") or xml_p.get("timestamp") or "").strip()
        task_name = _get_field(rec, xml_p, "task_name", "TaskName")
        user_ctx = _get_field(rec, xml_p, "user_context", "UserContext")

        norm_task = task_name.strip().lower()
        is_microsoft = norm_task.startswith("\\microsoft\\")
        if is_microsoft:
            severity = "Info"
        elif _SUSPICIOUS_TASK_PATH_RE.search(task_name):
            severity = "High"
        else:
            severity = "Medium"

        summary = f"Task registered (106): {task_name or 'Unknown'}"
        details = _truncate_text(
            f"TaskName: {task_name or 'Unknown'} | UserContext: {user_ctx or 'Unknown'}"
            + ("" if is_microsoft else " | Non-Microsoft task path")
        )
        entries.append(
            EventLogEntry(
                timestamp=timestamp,
                event_id=106,
                log_name="TaskScheduler",
                category="Scheduled Task",
                severity=severity,
                summary=summary,
                details=details,
                username=user_ctx,
                source_ip="",
                mitre_techniques=map_mitre_techniques(106),
            )
        )
    return entries


def _parse_winrm_events(raw_records: List[Dict[str, Any]]) -> List[EventLogEntry]:
    """Parse WinRM Operational events (6: Outbound WSMan, 91: Inbound WSMan Shell) via Event XML."""
    entries: List[EventLogEntry] = []
    for rec in raw_records:
        xml_p = parse_event_xml(rec.get("xml", "")) if rec.get("xml") else {}
        event_id = int(rec.get("event_id") or xml_p.get("event_id") or 0)
        if event_id not in (6, 91):
            continue
        timestamp = str(rec.get("timestamp") or xml_p.get("timestamp") or "").strip()

        if event_id == 6:
            connection = _get_field(rec, xml_p, "connection", "connection")
            user = _get_field(rec, xml_p, "username", "user")
            summary = f"Outbound WinRM WSMan session (6): {connection or 'Unknown destination'}"
            details = _truncate_text(f"WinRM Outbound Session | Destination: {connection or 'Unknown'}")
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=6,
                    log_name="WinRM",
                    category="WinRM Activity",
                    severity="Medium",
                    summary=summary,
                    details=details,
                    username=user,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(6),
                    access_mode="remote",
                )
            )
        elif event_id == 91:
            resource_uri = _get_field(rec, xml_p, "resource_uri", "resourceUri")
            shell_id = _get_field(rec, xml_p, "shell_id", "shellId")
            user = _get_field(rec, xml_p, "username", "user")
            summary = f"Inbound WinRM shell created (91): {resource_uri or 'WSMan Shell'}"
            detail_parts = ["WinRM Inbound Shell Creation"]
            if resource_uri:
                detail_parts.append(f"ResourceUri: {resource_uri}")
            if shell_id:
                detail_parts.append(f"ShellId: {shell_id}")
            entries.append(
                EventLogEntry(
                    timestamp=timestamp,
                    event_id=91,
                    log_name="WinRM",
                    category="WinRM Activity",
                    severity="High",
                    summary=summary,
                    details=_truncate_text(" | ".join(detail_parts)),
                    username=user,
                    source_ip="",
                    mitre_techniques=map_mitre_techniques(91),
                    access_mode="remote",
                )
            )
    return entries


def _parse_powershell_events(raw_records: List[Dict[str, Any]]) -> List[EventLogEntry]:
    entries: List[EventLogEntry] = []
    for rec in raw_records:
        event_id = int(rec.get("event_id") or 4104)
        if event_id != 4104:
            continue
        script_block = str(rec.get("script_block") or rec.get("message") or "").strip()
        if not script_block:
            continue
        match = SUSPICIOUS_PS_PATTERN.search(script_block)
        if not match:
            continue

        indicator = match.group(0)
        timestamp = str(rec.get("timestamp") or "").strip()
        path = str(rec.get("path") or "").strip()
        username = str(rec.get("username") or rec.get("user_sid") or "").strip()

        summary = f"Suspicious PowerShell indicator matched: {indicator}"
        detail_text = f"[{path}] {script_block}" if path else script_block
        details = _truncate_text(detail_text, MAX_DETAILS_LENGTH)

        entries.append(
            EventLogEntry(
                timestamp=timestamp,
                event_id=4104,
                log_name="PowerShell",
                category="Suspicious PowerShell",
                severity="High",
                summary=summary,
                details=details,
                username=username,
                source_ip="",
                mitre_techniques=map_mitre_techniques(4104),
            )
        )
    return entries


_PNP_ACTION_LABELS: Dict[int, str] = {
    400: "Device configured",
    410: "Device started",
    420: "Device removed/deleted",
    430: "Device requires further install",
    20001: "Driver installation finished",
    20003: "Device service installed",
}


def _parse_pnp_events(raw_records: List[Dict[str, Any]]) -> List[EventLogEntry]:
    """Parse Kernel-PnP/Configuration (400, 410, 420, 430) & device addition/removal events via Event XML."""
    entries: List[EventLogEntry] = []
    for rec in raw_records:
        xml_p = parse_event_xml(rec.get("xml", "")) if rec.get("xml") else {}
        event_id = int(rec.get("event_id") or xml_p.get("event_id") or 0)
        if event_id not in _PNP_ACTION_LABELS:
            continue
        timestamp = str(rec.get("timestamp") or xml_p.get("timestamp") or "").strip()
        device_id = _get_field(rec, xml_p, "device_instance_id", "DeviceInstanceId", "DeviceInstanceID", "DeviceId")
        driver_name = _get_field(rec, xml_p, "driver_name", "DriverName", "ServiceName")

        is_usb = bool(
            re.search(r"(?i)(^|\\)(USB|USBSTOR|WPD)", device_id)
            or "usbstor" in driver_name.lower()
            or "usb" in device_id.lower()
        )
        action_lbl = _PNP_ACTION_LABELS[event_id]
        severity = "Medium" if is_usb else "Info"
        summary = f"{action_lbl} ({event_id}): {device_id or 'Hardware Device'}"
        detail_parts = [f"Kernel-PnP {event_id}"]
        if device_id:
            detail_parts.append(f"DeviceInstanceId: {device_id}")
        if driver_name:
            detail_parts.append(f"Driver: {driver_name}")
        if is_usb:
            detail_parts.append("USB/Removable Hardware")

        entries.append(
            EventLogEntry(
                timestamp=timestamp,
                event_id=event_id,
                log_name="Kernel-PnP",
                category="Hardware / USB",
                severity=severity,
                summary=_truncate_text(summary, 160),
                details=_truncate_text(" | ".join(detail_parts)),
                username="",
                source_ip="",
                mitre_techniques=map_mitre_techniques(event_id),
            )
        )
    return entries


def _emit_progress(
    progress_callback: Optional[Callable[[int, str, str], None]],
    percent: int,
    stage_key: str,
    detail: str,
) -> None:
    if progress_callback is None:
        return
    try:
        progress_callback(int(percent), str(stage_key), str(detail))
    except Exception:
        pass


def collect_event_logs(
    hours: int = 72,
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
) -> EventLogResponse:
    """Collect high-signal Windows DFIR event logs over the requested lookback window (1..168h)."""
    try:
        clamped_hours = max(1, min(168, int(hours)))
    except (TypeError, ValueError):
        clamped_hours = 72

    _emit_progress(
        progress_callback,
        15,
        "ev_security",
        f"Querying Security & Account Event Log (4624, 4625, 4720, 4722, 4732, 4698, 4697, 1102) — last {clamped_hours}h",
    )
    raw = _fetch_raw_event_logs(clamped_hours)
    security_restricted = bool(raw.get("security_restricted", False))

    sec_entries, failed_logon_count = _parse_security_events(raw.get("security") or [])

    _emit_progress(
        progress_callback,
        35,
        "ev_system",
        "Querying System Event Log (7045, 7036, 7040, 104)",
    )
    sys_entries = _parse_system_events(raw.get("system") or [])

    _emit_progress(
        progress_callback,
        50,
        "ev_rdp_winrm",
        "Querying RDP (1149, 21, 24, 25) & WinRM (6, 91) Operational Logs",
    )
    rdp_entries = _parse_rdp_events(raw.get("rdp") or [])
    winrm_entries = _parse_winrm_events(raw.get("winrm") or [])

    _emit_progress(
        progress_callback,
        68,
        "ev_defender_tasks",
        "Querying Windows Defender (1116, 1117, 5001, 5007) & TaskScheduler (106) Logs",
    )
    defender_entries = _parse_defender_events(raw.get("defender") or [])
    ts_entries = _parse_taskscheduler_events(raw.get("taskscheduler") or [])

    _emit_progress(
        progress_callback,
        82,
        "ev_powershell",
        "Querying PowerShell Operational Log (4104)",
    )
    ps_entries = _parse_powershell_events(raw.get("powershell") or [])
    pnp_entries = _parse_pnp_events(raw.get("pnp") or [])

    _emit_progress(
        progress_callback,
        92,
        "ev_correlate",
        "Correlating chronological DFIR timeline & flagging anomalies",
    )
    combined = (
        sys_entries
        + sec_entries
        + rdp_entries
        + winrm_entries
        + defender_entries
        + ts_entries
        + ps_entries
        + pnp_entries
    )
    combined.sort(key=lambda e: e.timestamp, reverse=True)
    capped_events = combined[:MAX_TOTAL_EVENTS]

    log_cleared_count = sum(1 for e in combined if e.category == "Log Cleared")
    new_service_count = sum(1 for e in combined if e.category == "New Service")
    rdp_logon_count = sum(1 for e in combined if e.category == "RDP Logon")
    suspicious_ps_count = sum(1 for e in combined if e.category == "Suspicious PowerShell")
    critical_count = sum(1 for e in capped_events if e.severity == "Critical")
    high_count = sum(1 for e in capped_events if e.severity == "High")

    physical_local_count = sum(1 for e in combined if e.access_mode == "physical_local")
    remote_count = sum(1 for e in combined if e.access_mode == "remote")
    automated_background_count = sum(1 for e in combined if e.access_mode == "automated_background")
    distinct_remote_ips = sorted(
        {
            e.source_ip
            for e in combined
            if e.access_mode == "remote" and e.source_ip and not _is_loopback_or_unspecified_ip(e.source_ip)
        }
    )
    boot_shutdown_events = [
        {
            "timestamp": e.timestamp,
            "event_id": e.event_id,
            "event_type": _BOOT_SHUTDOWN_EVENT_TYPES.get(e.event_id, "system_power"),
            "summary": e.summary,
        }
        for e in combined
        if e.event_id in _BOOT_SHUTDOWN_EVENT_TYPES and e.log_name == "System"
    ]
    session_and_boot_summary = {
        "physical_local_count": physical_local_count,
        "remote_count": remote_count,
        "automated_background_count": automated_background_count,
        "distinct_remote_ips": distinct_remote_ips,
        "boot_shutdown_events": boot_shutdown_events,
        "boot_shutdown_count": len(boot_shutdown_events),
        "unexpected_shutdown_count": sum(1 for b in boot_shutdown_events if b["event_id"] in (41, 6008)),
        "logoff_count": sum(1 for e in combined if e.event_id in (4634, 4647)),
        "lock_unlock_count": sum(1 for e in combined if e.event_id in (4800, 4801)),
    }

    response = EventLogResponse(
        hours_scanned=clamped_hours,
        total_events=len(capped_events),
        critical_count=critical_count,
        high_count=high_count,
        log_cleared_count=log_cleared_count,
        new_service_count=new_service_count,
        failed_logon_count=failed_logon_count,
        rdp_logon_count=rdp_logon_count,
        suspicious_ps_count=suspicious_ps_count,
        security_log_restricted=security_restricted,
        events=capped_events,
        session_and_boot_summary=session_and_boot_summary,
    )
    _emit_progress(
        progress_callback,
        100,
        "complete",
        f"Event log & timeline analysis complete ({len(capped_events)} events)",
    )
    return response


# =============================================================================
# v2.7.1 — Selective Custom Event ID & Channel Scan
# =============================================================================

CUSTOM_EVENT_MAX_IDS = 10
CUSTOM_WEVTUTIL_TIMEOUT_SECONDS = 12

CUSTOM_CHANNEL_ALLOWLIST: Dict[str, str] = {
    "Security": "Security",
    "System": "System",
    "Application": "Application",
    "PowerShell": "Microsoft-Windows-PowerShell/Operational",
    "Defender": "Microsoft-Windows-Windows Defender/Operational",
    "TaskScheduler": "Microsoft-Windows-TaskScheduler/Operational",
    "RDP": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "WinRM": "Microsoft-Windows-WinRM/Operational",
    "Sysmon": "Microsoft-Windows-Sysmon/Operational",
}

_KNOWN_SYSTEM_IDS = {104, 7045, 12, 13, 41, 6005, 6006, 6008}
_KNOWN_SECURITY_IDS = {1102, 4625, 4624, 4634, 4647, 4800, 4801, 4720, 4722, 4732, 4728, 4698, 4697}
_KNOWN_RDP_IDS = {1149, 21, 24, 25}
_KNOWN_DEFENDER_IDS = {1116, 1117, 5001, 5007}
_KNOWN_TASKSCHEDULER_IDS = {106}
_KNOWN_WINRM_IDS = {6, 91}
_KNOWN_POWERSHELL_IDS = {4104}

_EVENT_XML_BLOCK_RE = re.compile(r"<Event\b[^>]*>.*?</Event>", flags=re.DOTALL)


def parse_custom_event_ids(raw: Optional[str]) -> List[int]:
    """Validate and deduplicate comma-separated custom Windows Event IDs (1..65535, max 10).

    Returns an empty list when raw is None or purely whitespace (signaling default scan).
    Raises ValueError on malformed tokens, empty-only comma inputs, out-of-range IDs, or >10 unique IDs.
    """
    if raw is None:
        return []
    text = str(raw).strip()
    if not text:
        return []

    raw_parts = [part.strip() for part in text.split(",")]
    non_empty = [part for part in raw_parts if part != ""]
    if not non_empty:
        raise ValueError("Invalid Event IDs: provide 1 to 10 comma-separated integers (1-65535).")

    seen: set[int] = set()
    unique_ids: List[int] = []
    for token in non_empty:
        if not re.fullmatch(r"\d+", token):
            raise ValueError(f"Invalid Event ID '{token}': must be a positive integer between 1 and 65535.")
        val = int(token)
        if val < 1 or val > 65535:
            raise ValueError(f"Event ID {val} is out of valid range (1-65535).")
        if val not in seen:
            seen.add(val)
            unique_ids.append(val)

    if len(unique_ids) > CUSTOM_EVENT_MAX_IDS:
        raise ValueError(
            f"Too many Event IDs ({len(unique_ids)}). Maximum {CUSTOM_EVENT_MAX_IDS} unique Event IDs per scan."
        )
    return unique_ids


def resolve_custom_channels(channel: str = "all") -> Tuple[str, List[Tuple[str, str]]]:
    """Resolve and strictly validate a channel key against the allowlist."""
    key = str(channel if channel is not None else "all").strip()
    if key == "all":
        return "all", list(CUSTOM_CHANNEL_ALLOWLIST.items())
    if key in CUSTOM_CHANNEL_ALLOWLIST:
        return key, [(key, CUSTOM_CHANNEL_ALLOWLIST[key])]
    allowed = ", ".join(["all", *CUSTOM_CHANNEL_ALLOWLIST.keys()])
    raise ValueError(f"Unsupported event log channel '{channel}'. Allowed values: {allowed}.")


def _build_custom_xpath(event_ids: List[int], hours: int) -> str:
    """Build a strict, injection-proof XPath query from validated integer Event IDs and lookback hours."""
    ms_window = int(hours) * 3600 * 1000
    id_clause = " or ".join(f"EventID={int(eid)}" for eid in event_ids)
    return f"*[System[({id_clause}) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]"


def _query_wevtutil_channel(
    win_channel: str,
    xpath: str,
    max_events: int = 200,
) -> Tuple[List[str], bool]:
    """Query a single Windows Event Log channel via wevtutil with OS-level capping and timeout."""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    cmd = [
        "wevtutil",
        "qe",
        win_channel,
        f"/q:{xpath}",
        "/f:xml",
        "/rd:true",
        f"/c:{max(1, int(max_events))}",
    ]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=CUSTOM_WEVTUTIL_TIMEOUT_SECONDS,
            creationflags=creationflags,
        )
    except (subprocess.TimeoutExpired, OSError):
        return [], False

    if proc.returncode != 0:
        err_text = f"{proc.stderr or ''} {proc.stdout or ''}".lower()
        access_denied = any(
            marker in err_text
            for marker in ("access is denied", "unauthorized", "privilege", "error 5", "(5)")
        )
        return [], access_denied

    stdout = (proc.stdout or "").strip()
    if not stdout:
        return [], False

    blocks = _EVENT_XML_BLOCK_RE.findall(stdout)
    return blocks, False


def _map_xml_level_to_severity(level: Optional[int]) -> str:
    """Map Windows Event XML <Level> integer to DFIR severity label."""
    if level == 1:
        return "Critical"
    if level == 2:
        return "High"
    if level == 3:
        return "Medium"
    return "Info"


def _parse_known_custom_event(
    short_channel: str,
    xml_text: str,
    xml_p: Dict[str, Any],
) -> Optional[EventLogEntry]:
    """Reuse existing DFIR enrichers when a custom-scanned Event ID matches a known rule."""
    event_id = int(xml_p.get("event_id") or 0)
    timestamp = str(xml_p.get("timestamp") or "").strip()
    rec: Dict[str, Any] = {
        "timestamp": timestamp,
        "event_id": event_id,
        "provider": xml_p.get("provider", ""),
        "xml": xml_text,
    }

    if short_channel == "System" and event_id in _KNOWN_SYSTEM_IDS:
        entries = _parse_system_events([rec])
        return entries[0] if entries else None

    if short_channel == "Security" and event_id in _KNOWN_SECURITY_IDS:
        entries, _ = _parse_security_events([rec])
        return entries[0] if entries else None

    if short_channel == "RDP" and event_id in _KNOWN_RDP_IDS:
        entries = _parse_rdp_events([rec])
        return entries[0] if entries else None

    if short_channel == "Defender" and event_id in _KNOWN_DEFENDER_IDS:
        entries = _parse_defender_events([rec])
        return entries[0] if entries else None

    if short_channel == "TaskScheduler" and event_id in _KNOWN_TASKSCHEDULER_IDS:
        entries = _parse_taskscheduler_events([rec])
        return entries[0] if entries else None

    if short_channel == "WinRM" and event_id in _KNOWN_WINRM_IDS:
        entries = _parse_winrm_events([rec])
        return entries[0] if entries else None

    if short_channel == "PowerShell" and event_id in _KNOWN_POWERSHELL_IDS:
        ev_data = xml_p.get("event_data") or {}
        script_block = str(ev_data.get("ScriptBlockText") or "").strip()
        if script_block:
            ps_rec = {
                "timestamp": timestamp,
                "event_id": 4104,
                "script_block": script_block,
                "path": str(ev_data.get("Path") or "").strip(),
                "username": str(ev_data.get("UserId") or "").strip(),
            }
            entries = _parse_powershell_events([ps_rec])
            return entries[0] if entries else None

    return None


def _parse_generic_custom_event(
    short_channel: str,
    xml_p: Dict[str, Any],
) -> Optional[EventLogEntry]:
    """Locale-independent fallback parser for arbitrary Windows Event XML records."""
    event_id = int(xml_p.get("event_id") or 0)
    if event_id <= 0:
        return None

    timestamp = str(xml_p.get("timestamp") or "").strip()
    provider = str(xml_p.get("provider") or "").strip()
    log_name = short_channel or str(xml_p.get("channel") or "EventLog").strip()
    severity = _map_xml_level_to_severity(xml_p.get("level"))

    target_user = _get_field({}, xml_p, "TargetUserName")
    subject_user = _get_field({}, xml_p, "SubjectUserName")
    if target_user and target_user != "-":
        username = _format_username(target_user, _get_field({}, xml_p, "TargetDomainName"))
    elif subject_user and subject_user != "-":
        username = _format_username(subject_user, _get_field({}, xml_p, "SubjectDomainName"))
    else:
        raw_user = _get_field({}, xml_p, "AccountName", "User")
        username = "" if raw_user in ("", "-") else raw_user

    source_ip = _clean_ip(_get_field({}, xml_p, "IpAddress", "SourceNetworkAddress", "ClientAddress"))

    summary_prefix = provider or log_name
    summary = _truncate_text(f"{summary_prefix} / EventID {event_id}", 160)

    ev_data = xml_p.get("event_data") or {}
    usr_data = xml_p.get("user_data") or {}
    data_list = xml_p.get("data_list") or []

    detail_parts: List[str] = []
    if ev_data:
        for k, v in ev_data.items():
            if v and v != "-":
                detail_parts.append(f"{k}: {v}")
    elif data_list:
        for val in data_list:
            if val and val != "-":
                detail_parts.append(val)
    elif usr_data:
        for k, v in usr_data.items():
            if v and v != "-":
                detail_parts.append(f"{k}: {v}")

    details = _truncate_text(" | ".join(detail_parts), MAX_DETAILS_LENGTH) if detail_parts else summary

    return EventLogEntry(
        timestamp=timestamp,
        event_id=event_id,
        log_name=log_name,
        category="Custom Event",
        severity=severity,
        summary=summary,
        details=details,
        username=username,
        source_ip=source_ip,
        mitre_techniques=[],
    )


def collect_custom_event_logs(
    hours: int = 72,
    event_ids: Optional[List[int]] = None,
    channel: str = "all",
    max_per_channel: int = 200,
    max_total: int = 500,
) -> Dict[str, Any]:
    """Collect targeted Windows Event Logs for 1..10 custom Event IDs via bounded wevtutil XPath queries."""
    try:
        clamped_hours = max(1, min(168, int(hours)))
    except (TypeError, ValueError):
        clamped_hours = 72

    if not event_ids:
        raise ValueError("At least one Event ID is required for a custom scan.")

    validated_ids: List[int] = []
    seen: set[int] = set()
    for raw_id in event_ids:
        if isinstance(raw_id, bool) or not isinstance(raw_id, int):
            raise ValueError(f"Invalid Event ID '{raw_id}': must be an integer between 1 and 65535.")
        if raw_id < 1 or raw_id > 65535:
            raise ValueError(f"Event ID {raw_id} is out of valid range (1-65535).")
        if raw_id not in seen:
            seen.add(raw_id)
            validated_ids.append(raw_id)

    if len(validated_ids) > CUSTOM_EVENT_MAX_IDS:
        raise ValueError(
            f"Too many Event IDs ({len(validated_ids)}). Maximum {CUSTOM_EVENT_MAX_IDS} unique Event IDs per scan."
        )

    validated_channel, channel_targets = resolve_custom_channels(channel)
    xpath = _build_custom_xpath(validated_ids, clamped_hours)
    safe_max_per_channel = max(1, min(500, int(max_per_channel)))
    safe_max_total = max(1, min(1000, int(max_total)))

    combined: List[EventLogEntry] = []
    security_restricted = False

    for short_name, win_channel in channel_targets:
        xml_blocks, access_denied = _query_wevtutil_channel(
            win_channel=win_channel,
            xpath=xpath,
            max_events=safe_max_per_channel,
        )
        if access_denied and short_name == "Security":
            security_restricted = True
        for xml_block in xml_blocks:
            xml_p = parse_event_xml(xml_block)
            ev_id = int(xml_p.get("event_id") or 0)
            if ev_id <= 0 or ev_id not in seen:
                continue
            entry = _parse_known_custom_event(short_name, xml_block, xml_p)
            if entry is None:
                entry = _parse_generic_custom_event(short_name, xml_p)
            if entry is not None:
                combined.append(entry)

    combined.sort(key=lambda e: e.timestamp, reverse=True)
    capped_events = combined[:safe_max_total]

    log_cleared_count = sum(1 for e in combined if e.category == "Log Cleared")
    new_service_count = sum(1 for e in combined if e.category == "New Service")
    failed_logon_count = sum(1 for e in combined if e.category == "Failed Logon")
    rdp_logon_count = sum(1 for e in combined if e.category == "RDP Logon")
    suspicious_ps_count = sum(1 for e in combined if e.category == "Suspicious PowerShell")
    critical_count = sum(1 for e in capped_events if e.severity == "Critical")
    high_count = sum(1 for e in capped_events if e.severity == "High")

    physical_local_count = sum(1 for e in combined if e.access_mode == "physical_local")
    remote_count = sum(1 for e in combined if e.access_mode == "remote")
    automated_background_count = sum(1 for e in combined if e.access_mode == "automated_background")
    distinct_remote_ips = sorted(
        {
            e.source_ip
            for e in combined
            if e.access_mode == "remote" and e.source_ip and not _is_loopback_or_unspecified_ip(e.source_ip)
        }
    )
    boot_shutdown_events = [
        {
            "timestamp": e.timestamp,
            "event_id": e.event_id,
            "event_type": _BOOT_SHUTDOWN_EVENT_TYPES.get(e.event_id, "system_power"),
            "summary": e.summary,
        }
        for e in combined
        if e.event_id in _BOOT_SHUTDOWN_EVENT_TYPES and e.log_name == "System"
    ]
    session_and_boot_summary = {
        "physical_local_count": physical_local_count,
        "remote_count": remote_count,
        "automated_background_count": automated_background_count,
        "distinct_remote_ips": distinct_remote_ips,
        "boot_shutdown_events": boot_shutdown_events,
        "boot_shutdown_count": len(boot_shutdown_events),
        "unexpected_shutdown_count": sum(1 for b in boot_shutdown_events if b["event_id"] in (41, 6008)),
        "logoff_count": sum(1 for e in combined if e.event_id in (4634, 4647)),
        "lock_unlock_count": sum(1 for e in combined if e.event_id in (4800, 4801)),
    }

    base_response = EventLogResponse(
        hours_scanned=clamped_hours,
        total_events=len(capped_events),
        critical_count=critical_count,
        high_count=high_count,
        log_cleared_count=log_cleared_count,
        new_service_count=new_service_count,
        failed_logon_count=failed_logon_count,
        rdp_logon_count=rdp_logon_count,
        suspicious_ps_count=suspicious_ps_count,
        security_log_restricted=security_restricted,
        events=capped_events,
        session_and_boot_summary=session_and_boot_summary,
    )
    payload = base_response.model_dump()
    payload["custom_scan"] = True
    payload["custom_event_ids"] = validated_ids
    payload["custom_channel"] = validated_channel
    return payload
