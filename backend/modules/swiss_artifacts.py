"""v2.6.5 Hardened Swiss-Army Forensic Artifact Suite (Strictly Read-Only).

Covers 5 high-value Windows DFIR artifact families with zero write side effects:
1. $Recycle.Bin ($I v1/v2 binary metadata parser — T1070.004)
2. PowerShell PSReadLine ConsoleHost_history.txt (word-boundary tiered regex — T1059.001)
3. BAM/DAM & UserAssist Execution Provenance (binary FILETIME & ROT13 72-byte parser — T1204)
4. NTFS ADS (Zone.Identifier anti-evasion + hidden streams via Win32 FindFirstStreamW)
   & Verified PE/ELF Magic-Byte Mismatch (T1564.004, T1036.007)
5. Dual-Use RMM Tool Traces (AnyDesk, TeamViewer, RustDesk, ScreenConnect, Splashtop,
   MeshAgent, Atera, ngrok/cloudflared — T1219)
"""

from __future__ import annotations

import codecs
import ctypes
from datetime import datetime, timezone
import os
import re
import struct
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import psutil

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

from backend.schemas import AnomalyFinding

# ---------------------------------------------------------------------------
# Constants & Safety Guardrails
# ---------------------------------------------------------------------------

# Windows FILETIME epoch delta: seconds between 1601-01-01 and 1970-01-01
_FILETIME_EPOCH_DELTA_100NS = 116444736000000000
_FILETIME_MAX_VALID = 2650467743990000000  # ~9999-12-31

# OneDrive / Cloud Files placeholder attributes (skip before reading headers)
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
CLOUD_PLACEHOLDER_MASK = (
    FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)

# Mask both C:\Users\<user>\ and \Device\HarddiskVolume*\Users\<user>\
_USER_PATH_MASK_RE = re.compile(
    r"(?i)((?:[A-Z]:|[\\/]Device[\\/]HarddiskVolume[^\\/]*)[\\/]Users[\\/])"
    r"(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))"
    r"([^\\/\r\n\"'<>|]+)"
)

# Recycle Bin staging escalation rules
RECYCLE_HIGH_RISK_EXTS: Set[str] = {
    ".exe",
    ".dll",
    ".ps1",
    ".bat",
    ".vbs",
    ".hta",
    ".lnk",
    ".iso",
}

STAGING_PATH_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\appdata\\",
)

_DOUBLE_EXT_RE = re.compile(
    r"(?i)\.(?:pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|jpeg|png|gif|txt|csv|rtf|zip)\."
    r"(?:exe|dll|ps1|bat|vbs|hta|lnk|iso|scr|cmd|js|wsf)$"
)

# PSReadLine word-boundary tiered regex rules (prevents substring false positives)
_PS_HIGH_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("mimikatz", re.compile(r"(?i)\bmimikatz\b")),
    ("sekurlsa", re.compile(r"(?i)\bsekurlsa\b")),
    ("procdump", re.compile(r"(?i)\bprocdump(?:64)?(?:\.exe)?\b")),
    ("vssadmin delete", re.compile(r"(?i)\bvssadmin(?:\.exe)?\s+delete\b")),
    ("wbadmin delete", re.compile(r"(?i)\bwbadmin(?:\.exe)?\s+delete\b")),
    ("Add-MpPreference", re.compile(r"(?i)\bAdd-MpPreference\b")),
    ("Set-MpPreference", re.compile(r"(?i)\bSet-MpPreference\b")),
    ("FromBase64String", re.compile(r"(?i)\bFromBase64String\b")),
)

_PS_ENC_FLAG_RE = re.compile(r"(?i)(?:^|\s)-(?:enc|encodedcommand)\b")
_PS_EXEC_OR_DL_RE = re.compile(r"(?i)(?:\biex\b|\bInvoke-Expression\b|\bDownloadString\b)")

_PS_MEDIUM_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("IEX", re.compile(r"(?i)\biex\b")),
    ("Invoke-Expression", re.compile(r"(?i)\bInvoke-Expression\b")),
    ("DownloadString", re.compile(r"(?i)\bDownloadString\b")),
    ("Invoke-WebRequest", re.compile(r"(?i)\bInvoke-WebRequest\b")),
    ("certutil", re.compile(r"(?i)\bcertutil(?:\.exe)?\b")),
    ("nltest", re.compile(r"(?i)\bnltest(?:\.exe)?\b")),
    ("net user", re.compile(r"(?i)\bnet(?:\.exe)?\s+user\b")),
    ("rundll32", re.compile(r"(?i)\brundll32(?:\.exe)?\b")),
)

# BAM / DAM / UserAssist staging escalation
_EXEC_STAGING_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
)
_EXEC_HIGH_RISK_EXTS: Set[str] = {".exe", ".dll", ".ps1", ".bat", ".vbs", ".hta", ".scr", ".com"}

# ADS & Magic-byte mismatch constants
MOTW_HIGH_RISK_EXTS: Set[str] = {
    ".exe",
    ".msi",
    ".dll",
    ".ps1",
    ".bat",
    ".vbs",
    ".hta",
    ".lnk",
    ".iso",
    ".zip",
    ".rar",
    ".7z",
}

BENIGN_DOCUMENT_MEDIA_EXTS: Set[str] = {
    ".pdf",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".txt",
    ".docx",
    ".xlsx",
    ".csv",
    ".log",
}

BENIGN_ADS_STREAMS: Set[str] = {
    "::$data",
    ":zone.identifier:$data",
    ":smartscreen:$data",
    ":encryptable:$data",
    ":favicon:$data",
    ":com.dropbox.attributes:$data",
    ":afp_afpinfo:$data",
    ":oecustomproperty:$data",
}

ZONE_ID_EVASION_SIZE_THRESHOLD = 8192
MAX_ADS_FILES_DEFAULT = 350
MAX_WALK_DEPTH_DEFAULT = 2

# RMM active log recency window (days)
RMM_RECENT_LOG_DAYS = 14


# ---------------------------------------------------------------------------
# Shared Helpers
# ---------------------------------------------------------------------------


def mask_user_paths(value: Any) -> Any:
    """Recursively mask Windows usernames in both C:\\Users\\... and \\Device\\HarddiskVolume*\\Users\\... paths."""
    if isinstance(value, str):
        return _USER_PATH_MASK_RE.sub(r"\1<REDACTED>", value)
    if isinstance(value, list):
        return [mask_user_paths(item) for item in value]
    if isinstance(value, dict):
        return {k: mask_user_paths(v) for k, v in value.items()}
    return value


def filetime_to_iso_utc(ft: int) -> str:
    """Convert a 64-bit Windows FILETIME integer to ISO-8601 UTC string, or '' if invalid/zero."""
    if not isinstance(ft, int) or ft <= _FILETIME_EPOCH_DELTA_100NS or ft > _FILETIME_MAX_VALID:
        return ""
    try:
        unix_seconds = (ft - _FILETIME_EPOCH_DELTA_100NS) / 10_000_000.0
        return datetime.fromtimestamp(unix_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, OverflowError, ValueError):
        return ""


def is_cloud_placeholder(path: str) -> bool:
    """Return True if path has Windows offline/OneDrive cloud placeholder attributes."""
    try:
        st = os.stat(path)
        attrs = getattr(st, "st_file_attributes", 0) or 0
        return bool(attrs & CLOUD_PLACEHOLDER_MASK)
    except OSError:
        return False


def _iter_accessible_user_profiles() -> List[Tuple[str, str]]:
    """Return list of (username, profile_dir) for accessible Windows user profiles."""
    profiles: List[Tuple[str, str]] = []
    seen: Set[str] = set()
    users_root = os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, "Users")
    skip_names = {"public", "default", "default user", "all users"}

    if os.path.isdir(users_root):
        try:
            for name in os.listdir(users_root):
                if name.lower() in skip_names:
                    continue
                full = os.path.join(users_root, name)
                if os.path.isdir(full):
                    norm = os.path.normcase(full)
                    if norm not in seen:
                        seen.add(norm)
                        profiles.append((name, full))
        except (PermissionError, OSError):
            pass

    home = os.path.expanduser("~")
    if home and os.path.isdir(home):
        norm = os.path.normcase(home)
        if norm not in seen:
            seen.add(norm)
            profiles.append((os.path.basename(home) or "CurrentUser", home))

    return profiles


def _bounded_walk_files(
    scan_dirs: List[str],
    max_depth: int = MAX_WALK_DEPTH_DEFAULT,
    max_files: int = MAX_ADS_FILES_DEFAULT,
) -> Tuple[List[str], int]:
    """Bounded, read-only directory walk skipping cloud placeholders and symlinks."""
    collected: List[str] = []
    placeholders_skipped = 0
    visited_dirs: Set[str] = set()

    for root_dir in scan_dirs:
        if len(collected) >= max_files:
            break
        if not root_dir or not os.path.isdir(root_dir):
            continue
        norm_root = os.path.normcase(os.path.abspath(root_dir))
        if norm_root in visited_dirs:
            continue
        visited_dirs.add(norm_root)

        queue: List[Tuple[str, int]] = [(root_dir, 0)]
        while queue and len(collected) < max_files:
            cur_dir, depth = queue.pop(0)
            try:
                with os.scandir(cur_dir) as it:
                    for entry in it:
                        if len(collected) >= max_files:
                            break
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if depth < max_depth:
                                    queue.append((entry.path, depth + 1))
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            if is_cloud_placeholder(entry.path):
                                placeholders_skipped += 1
                                continue
                            collected.append(entry.path)
                        except (PermissionError, OSError):
                            continue
            except (PermissionError, OSError):
                continue

    return collected, placeholders_skipped


# ---------------------------------------------------------------------------
# 1. $Recycle.Bin ($I Metadata Parser — T1070.004)
# ---------------------------------------------------------------------------


def parse_recycle_bin_i_buffer(
    data: bytes,
    source_file: str = "",
    sid: str = "",
) -> Optional[Dict[str, Any]]:
    """Parse a raw Windows $Recycle.Bin $I binary buffer (v1 Vista/7/8 and v2 Win10/11)."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 28:
        return None

    try:
        version, orig_size, del_ft = struct.unpack_from("<QQQ", data, 0)
    except struct.error:
        return None

    orig_path = ""
    if version == 1:
        # Vista/7/8: 24-byte header + fixed 520-byte UTF-16LE path
        raw_path = data[24:544]
        if len(raw_path) < 2:
            return None
        # Ensure even byte length for UTF-16LE decoding
        even_len = len(raw_path) - (len(raw_path) % 2)
        orig_path = raw_path[:even_len].decode("utf-16le", errors="replace").split("\x00", 1)[0].strip()
    elif version == 2:
        # Win10/11: 24-byte header + 4-byte char count + UTF-16LE path
        char_count = struct.unpack_from("<I", data, 24)[0]
        if char_count == 0 or char_count > 4096:
            return None
        byte_len = min(char_count * 2, len(data) - 28)
        byte_len -= byte_len % 2
        if byte_len < 2:
            return None
        orig_path = data[28 : 28 + byte_len].decode("utf-16le", errors="replace").split("\x00", 1)[0].strip()
    else:
        return None

    if not orig_path:
        return None

    deleted_utc = filetime_to_iso_utc(del_ft)
    filename = os.path.basename(orig_path)
    ext = os.path.splitext(filename)[1].lower()
    lower_path = orig_path.replace("/", "\\").lower()

    in_staging = any(marker in lower_path for marker in STAGING_PATH_MARKERS)
    has_double_ext = bool(_DOUBLE_EXT_RE.search(filename))

    is_suspicious = False
    risk_reason = ""
    if has_double_ext:
        is_suspicious = True
        risk_reason = f"Deleted file with suspicious double extension ({filename})"
    elif ext in RECYCLE_HIGH_RISK_EXTS and in_staging:
        is_suspicious = True
        risk_reason = f"Deleted executable/script/archive ({ext}) from high-risk staging directory"

    return {
        "version": int(version),
        "sid": sid,
        "i_file": source_file,
        "original_path": orig_path,
        "original_size": int(orig_size),
        "deleted_utc": deleted_utc,
        "is_suspicious": is_suspicious,
        "risk_reason": risk_reason,
    }


def _discover_recycle_bin_roots() -> List[str]:
    """Discover accessible $Recycle.Bin folders across fixed local drives."""
    roots: List[str] = []
    seen: Set[str] = set()

    def _add(drive_root: str) -> None:
        rb = os.path.join(drive_root, "$Recycle.Bin")
        norm = os.path.normcase(rb)
        if norm not in seen and os.path.isdir(rb):
            seen.add(norm)
            roots.append(rb)

    sys_drive = os.environ.get("SystemDrive", "C:") + os.sep
    _add(sys_drive)

    try:
        for part in psutil.disk_partitions(all=False):
            opts = (part.opts or "").lower()
            if "fixed" in opts or "ntfs" in (part.fstype or "").lower():
                _add(part.mountpoint)
    except Exception:
        pass

    return roots


def parse_recycle_bin(
    roots: Optional[List[str]] = None,
    max_entries: int = 200,
) -> Dict[str, Any]:
    """Scan accessible $Recycle.Bin SID folders for $I* files and return all entries + staging findings."""
    target_roots = roots if roots is not None else _discover_recycle_bin_roots()
    entries: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for rb_root in target_roots:
        if len(entries) >= max_entries:
            break
        if not rb_root or not os.path.isdir(rb_root):
            continue
        try:
            sid_dirs = os.listdir(rb_root)
        except (PermissionError, OSError):
            continue

        for sid_name in sid_dirs:
            if len(entries) >= max_entries:
                break
            sid_path = os.path.join(rb_root, sid_name)
            if not os.path.isdir(sid_path):
                continue
            try:
                with os.scandir(sid_path) as it:
                    for item in it:
                        if len(entries) >= max_entries:
                            break
                        if not item.name.startswith("$I"):
                            continue
                        try:
                            if not item.is_file(follow_symlinks=False):
                                continue
                            with open(item.path, "rb") as fh:
                                raw = fh.read(2048)
                        except (PermissionError, OSError):
                            continue

                        parsed = parse_recycle_bin_i_buffer(raw, source_file=item.path, sid=sid_name)
                        if parsed is None:
                            continue
                        entries.append(parsed)

                        if parsed["is_suspicious"]:
                            fname = os.path.basename(parsed["original_path"]) or item.name
                            ts_part = f" | Deleted: {parsed['deleted_utc']}" if parsed["deleted_utc"] else ""
                            findings.append(
                                AnomalyFinding(
                                    severity="Medium",
                                    category="Recycle Bin Artifact",
                                    process_name=fname,
                                    pid=None,
                                    reason=f"{parsed['risk_reason']} (potential anti-forensic cleanup).",
                                    evidence=f"{parsed['original_path']}{ts_part}",
                                    mitre_techniques=["T1070.004"],
                                )
                            )
            except (PermissionError, OSError):
                continue

    entries.sort(key=lambda e: e.get("deleted_utc") or "", reverse=True)
    suspicious_count = sum(1 for e in entries if e.get("is_suspicious"))
    return {
        "entries": entries,
        "total_entries": len(entries),
        "suspicious_count": suspicious_count,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 2. PowerShell PSReadLine Console History (T1059.001)
# ---------------------------------------------------------------------------


def analyze_psreadline_lines(
    lines: List[str],
    source_path: str = "",
    max_lines: int = 300,
) -> Dict[str, Any]:
    """Analyze PSReadLine history lines with word-boundary tiered regex rules."""
    tail = lines[-max_lines:] if len(lines) > max_lines else list(lines)
    flagged_commands: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []
    seen_cmds: Set[str] = set()

    for idx, raw_line in enumerate(tail, start=1):
        cmd = (raw_line or "").strip()
        if not cmd:
            continue
        if len(cmd) > 500:
            cmd = cmd[:500] + "..."

        high_hits: List[str] = [
            label for label, pat in _PS_HIGH_PATTERNS if pat.search(cmd)
        ]
        if _PS_ENC_FLAG_RE.search(cmd) and _PS_EXEC_OR_DL_RE.search(cmd):
            high_hits.append("EncodedCommand+Exec/Download")

        severity = ""
        matched_rules: List[str] = []
        if high_hits:
            severity = "High"
            matched_rules = high_hits
        else:
            med_hits = [label for label, pat in _PS_MEDIUM_PATTERNS if pat.search(cmd)]
            if med_hits:
                severity = "Medium"
                matched_rules = med_hits

        if not severity:
            continue

        dedup_key = cmd.lower()
        if dedup_key in seen_cmds:
            continue
        seen_cmds.add(dedup_key)

        entry = {
            "line_number": idx,
            "severity": severity,
            "matched_rules": matched_rules,
            "command": cmd,
            "source_path": source_path,
        }
        flagged_commands.append(entry)

        findings.append(
            AnomalyFinding(
                severity=severity,
                category="PowerShell History",
                process_name="powershell.exe",
                pid=None,
                reason=f"Suspicious PowerShell PSReadLine command matched: {', '.join(matched_rules)}.",
                evidence=cmd,
                mitre_techniques=["T1059.001"],
            )
        )

    return {
        "lines_inspected": len(tail),
        "flagged_commands": flagged_commands,
        "high_count": sum(1 for c in flagged_commands if c["severity"] == "High"),
        "medium_count": sum(1 for c in flagged_commands if c["severity"] == "Medium"),
        "findings": findings,
    }


def parse_psreadline_history(
    history_paths: Optional[List[str]] = None,
    max_lines: int = 300,
) -> Dict[str, Any]:
    """Read PSReadLine ConsoleHost_history.txt across accessible user profiles (read-only)."""
    paths: List[str] = []
    if history_paths is not None:
        paths = list(history_paths)
    else:
        for _user, prof_dir in _iter_accessible_user_profiles():
            cand = os.path.join(
                prof_dir,
                "AppData",
                "Roaming",
                "Microsoft",
                "Windows",
                "PowerShell",
                "PSReadLine",
                "ConsoleHost_history.txt",
            )
            if os.path.isfile(cand):
                paths.append(cand)

    all_flagged: List[Dict[str, Any]] = []
    all_findings: List[AnomalyFinding] = []
    total_lines = 0
    files_read = 0

    for hpath in paths:
        if not hpath or not os.path.isfile(hpath) or is_cloud_placeholder(hpath):
            continue
        try:
            with open(hpath, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        except (PermissionError, OSError):
            continue

        files_read += 1
        res = analyze_psreadline_lines(lines, source_path=hpath, max_lines=max_lines)
        total_lines += res["lines_inspected"]
        all_flagged.extend(res["flagged_commands"])
        all_findings.extend(res["findings"])

    return {
        "files_read": files_read,
        "total_lines_inspected": total_lines,
        "flagged_commands": all_flagged[:100],
        "high_count": sum(1 for c in all_flagged if c["severity"] == "High"),
        "medium_count": sum(1 for c in all_flagged if c["severity"] == "Medium"),
        "findings": all_findings[:50],
    }


# ---------------------------------------------------------------------------
# 3. BAM/DAM & UserAssist Execution Provenance (T1204)
# ---------------------------------------------------------------------------


def parse_bam_binary_timestamp(raw_bytes: bytes) -> str:
    """Parse the first 8 bytes of a BAM/DAM REG_BINARY value as Windows FILETIME -> ISO-8601 UTC."""
    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) < 8:
        return ""
    try:
        ft = struct.unpack_from("<Q", raw_bytes, 0)[0]
    except struct.error:
        return ""
    return filetime_to_iso_utc(ft)


def parse_userassist_entry(rot13_name: str, raw_bytes: bytes) -> Optional[Dict[str, Any]]:
    """Decode a UserAssist ROT13 value name and Windows 10/11 72-byte REG_BINARY counters."""
    if not isinstance(rot13_name, str) or not rot13_name.strip():
        return None

    decoded = codecs.decode(rot13_name, "rot_13").strip()
    if not decoded or "ueme_ctlsession" in decoded.lower():
        return None

    if not isinstance(raw_bytes, (bytes, bytearray)) or len(raw_bytes) < 68:
        return None

    try:
        run_count = struct.unpack_from("<I", raw_bytes, 4)[0]
        ft = struct.unpack_from("<Q", raw_bytes, 60)[0]
    except struct.error:
        return None

    if ft == 0:
        return None

    last_executed = filetime_to_iso_utc(ft)
    if not last_executed:
        return None

    return {
        "decoded_path": decoded,
        "run_count": int(run_count),
        "last_executed_utc": last_executed,
    }


def _is_suspicious_exec_path(path_str: str) -> bool:
    norm = (path_str or "").replace("/", "\\").lower()
    ext = os.path.splitext(norm)[1]
    if ext not in _EXEC_HIGH_RISK_EXTS:
        return False
    return any(marker in norm for marker in _EXEC_STAGING_MARKERS)


def parse_bam_dam_and_userassist(
    bam_records_override: Optional[List[Tuple[str, str, bytes]]] = None,
    userassist_records_override: Optional[List[Tuple[str, bytes]]] = None,
    max_entries: int = 150,
) -> Dict[str, Any]:
    """Enumerate BAM/DAM and UserAssist execution provenance (strictly read-only)."""
    bam_entries: List[Dict[str, Any]] = []
    userassist_entries: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []
    bam_access_restricted = False

    # --- BAM / DAM ---
    if bam_records_override is not None:
        for sid, val_name, raw_bytes in bam_records_override[:max_entries]:
            ts = parse_bam_binary_timestamp(raw_bytes)
            if not ts:
                continue
            is_susp = _is_suspicious_exec_path(val_name)
            bam_entries.append(
                {
                    "source": "BAM/DAM",
                    "sid": sid,
                    "path": val_name,
                    "last_executed_utc": ts,
                    "is_suspicious": is_susp,
                }
            )
    elif winreg is not None:
        for svc in ("bam", "dam"):
            base_subkey = rf"SYSTEM\CurrentControlSet\Services\{svc}\State\UserSettings"
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_subkey, 0, winreg.KEY_READ) as root_key:
                    num_subkeys, _, _ = winreg.QueryInfoKey(root_key)
                    for idx in range(num_subkeys):
                        if len(bam_entries) >= max_entries:
                            break
                        try:
                            sid = winreg.EnumKey(root_key, idx)
                        except OSError:
                            continue
                        try:
                            with winreg.OpenKey(root_key, sid, 0, winreg.KEY_READ) as sid_key:
                                _, num_vals, _ = winreg.QueryInfoKey(sid_key)
                                for vidx in range(num_vals):
                                    if len(bam_entries) >= max_entries:
                                        break
                                    try:
                                        vname, vdata, vtype = winreg.EnumValue(sid_key, vidx)
                                    except OSError:
                                        continue
                                    if vtype != winreg.REG_BINARY or not isinstance(vdata, (bytes, bytearray)):
                                        continue
                                    ts = parse_bam_binary_timestamp(vdata)
                                    if not ts:
                                        continue
                                    is_susp = _is_suspicious_exec_path(vname)
                                    bam_entries.append(
                                        {
                                            "source": svc.upper(),
                                            "sid": sid,
                                            "path": vname,
                                            "last_executed_utc": ts,
                                            "is_suspicious": is_susp,
                                        }
                                    )
                        except PermissionError:
                            bam_access_restricted = True
                        except OSError:
                            continue
            except PermissionError:
                bam_access_restricted = True
            except (FileNotFoundError, OSError):
                continue

    # --- UserAssist ---
    if userassist_records_override is not None:
        for rot13_name, raw_bytes in userassist_records_override[:max_entries]:
            parsed = parse_userassist_entry(rot13_name, raw_bytes)
            if parsed is None:
                continue
            parsed["is_suspicious"] = _is_suspicious_exec_path(parsed["decoded_path"])
            userassist_entries.append(parsed)
    elif winreg is not None:
        ua_root_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ua_root_path, 0, winreg.KEY_READ) as ua_root:
                num_guids, _, _ = winreg.QueryInfoKey(ua_root)
                for gidx in range(num_guids):
                    if len(userassist_entries) >= max_entries:
                        break
                    try:
                        guid_name = winreg.EnumKey(ua_root, gidx)
                    except OSError:
                        continue
                    try:
                        with winreg.OpenKey(ua_root, f"{guid_name}\\Count", 0, winreg.KEY_READ) as cnt_key:
                            _, num_vals, _ = winreg.QueryInfoKey(cnt_key)
                            for vidx in range(num_vals):
                                if len(userassist_entries) >= max_entries:
                                    break
                                try:
                                    vname, vdata, vtype = winreg.EnumValue(cnt_key, vidx)
                                except OSError:
                                    continue
                                if vtype != winreg.REG_BINARY or not isinstance(vdata, (bytes, bytearray)):
                                    continue
                                parsed = parse_userassist_entry(vname, vdata)
                                if parsed is None:
                                    continue
                                parsed["is_suspicious"] = _is_suspicious_exec_path(parsed["decoded_path"])
                                userassist_entries.append(parsed)
                    except (FileNotFoundError, PermissionError, OSError):
                        continue
        except (FileNotFoundError, PermissionError, OSError):
            pass

    bam_entries.sort(key=lambda e: e.get("last_executed_utc") or "", reverse=True)
    userassist_entries.sort(key=lambda e: e.get("last_executed_utc") or "", reverse=True)

    seen_finding_paths: Set[str] = set()
    for entry in bam_entries:
        if entry.get("is_suspicious"):
            p = entry["path"]
            if p.lower() not in seen_finding_paths:
                seen_finding_paths.add(p.lower())
                findings.append(
                    AnomalyFinding(
                        severity="Medium",
                        category="Execution Provenance",
                        process_name=os.path.basename(p) or p,
                        pid=None,
                        reason=f"{entry['source']} recorded execution from high-risk staging directory.",
                        evidence=f"{p} | Last Executed: {entry['last_executed_utc']}",
                        mitre_techniques=["T1204"],
                    )
                )

    for entry in userassist_entries:
        if entry.get("is_suspicious"):
            p = entry["decoded_path"]
            if p.lower() not in seen_finding_paths:
                seen_finding_paths.add(p.lower())
                findings.append(
                    AnomalyFinding(
                        severity="Medium",
                        category="Execution Provenance",
                        process_name=os.path.basename(p) or p,
                        pid=None,
                        reason=(
                            f"UserAssist recorded interactive execution from staging path "
                            f"(run_count={entry['run_count']})."
                        ),
                        evidence=f"{p} | Last Executed: {entry['last_executed_utc']}",
                        mitre_techniques=["T1204"],
                    )
                )

    return {
        "bam_dam": bam_entries[:100],
        "userassist": userassist_entries[:100],
        "bam_access_restricted": bam_access_restricted,
        "findings": findings[:40],
    }


# ---------------------------------------------------------------------------
# 4. NTFS ADS (Zone.Identifier + Hidden Streams) & Verified PE/ELF Mismatch
#    (T1564.004, T1036.007)
# ---------------------------------------------------------------------------


class WIN32_FIND_STREAM_DATA(ctypes.Structure):
    """Exact 600-byte Win32 WIN32_FIND_STREAM_DATA structure (8-byte LARGE_INTEGER + 296 WCHARs)."""

    _fields_ = [
        ("StreamSize", ctypes.c_int64),
        ("cStreamName", ctypes.c_wchar * 296),
    ]


_FindFirstStreamW = None
_FindNextStreamW = None
_FindClose = None
if os.name == "nt":
    try:
        _k32 = ctypes.windll.kernel32
        _FindFirstStreamW = _k32.FindFirstStreamW
        _FindFirstStreamW.argtypes = [ctypes.c_wchar_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        _FindFirstStreamW.restype = ctypes.c_void_p

        _FindNextStreamW = _k32.FindNextStreamW
        _FindNextStreamW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        _FindNextStreamW.restype = ctypes.c_int

        _FindClose = _k32.FindClose
        _FindClose.argtypes = [ctypes.c_void_p]
        _FindClose.restype = ctypes.c_int
    except Exception:  # pragma: no cover
        _FindFirstStreamW = None
        _FindNextStreamW = None
        _FindClose = None

_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def enumerate_ntfs_streams(file_path: str) -> List[Tuple[str, int]]:
    """Enumerate NTFS alternate data streams via 64-bit safe Win32 FindFirstStreamW/FindNextStreamW."""
    if os.name != "nt" or _FindFirstStreamW is None or _FindNextStreamW is None or _FindClose is None:
        return []

    streams: List[Tuple[str, int]] = []
    data = WIN32_FIND_STREAM_DATA()
    handle = _FindFirstStreamW(file_path, 0, ctypes.byref(data), 0)
    if not handle or handle == _INVALID_HANDLE_VALUE:
        return streams

    try:
        while True:
            name = data.cStreamName or ""
            if name:
                streams.append((name, int(data.StreamSize)))
            if not _FindNextStreamW(handle, ctypes.byref(data)):
                break
    finally:
        _FindClose(handle)

    return streams


def verify_pe_or_elf_header(data: bytes) -> Optional[str]:
    """Verify real Windows PE (MZ + valid e_lfanew -> PE\\x00\\x00) or ELF (\\x7fELF) header."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 4:
        return None

    # Verified ELF
    if data[:4] == b"\x7fELF":
        return "ELF"

    # Verified Windows PE (eliminates plain-text "MZ..." false positives)
    if data[:2] == b"MZ" and len(data) >= 0x40:
        try:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        except struct.error:
            return None
        if 64 <= e_lfanew <= len(data) - 4:
            if data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                return "PE"

    return None


def classify_hidden_ads_streams(
    file_path: str,
    streams: List[Tuple[str, int]],
) -> List[Dict[str, Any]]:
    """Filter out known benign NTFS ADS streams and return unexpected hidden streams."""
    unexpected: List[Dict[str, Any]] = []
    for stream_name, stream_size in streams:
        norm = (stream_name or "").strip().lower()
        if not norm or norm in BENIGN_ADS_STREAMS:
            continue
        unexpected.append(
            {
                "file_path": file_path,
                "stream_name": stream_name,
                "stream_size": int(stream_size),
            }
        )
    return unexpected


def _parse_zone_identifier_bytes(raw: bytes) -> Dict[str, Any]:
    """Parse Zone.Identifier raw bytes and perform anti-evasion checks."""
    size_bytes = len(raw)
    contains_pe = verify_pe_or_elf_header(raw) == "PE"
    evasion_flag = size_bytes > ZONE_ID_EVASION_SIZE_THRESHOLD or contains_pe

    text = raw[:ZONE_ID_EVASION_SIZE_THRESHOLD].decode("utf-8", errors="replace").replace("\x00", "")
    parsed: Dict[str, str] = {}
    for line in text.splitlines():
        s = line.replace("\x00", "").strip()
        if not s or s.startswith("[") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        parsed[k.replace("\x00", "").strip()] = v.replace("\x00", "").strip()

    return {
        "zone_id": parsed.get("ZoneId", "").replace("\x00", "").strip(),
        "host_url": parsed.get("HostUrl", "").replace("\x00", "").strip(),
        "referrer_url": parsed.get("ReferrerUrl", "").replace("\x00", "").strip(),
        "stream_size": size_bytes,
        "contains_pe": contains_pe,
        "evasion_detected": evasion_flag,
    }


def _default_ads_scan_dirs() -> List[str]:
    home = os.path.expanduser("~")
    temp_dir = os.environ.get("TEMP") or os.path.join(home, "AppData", "Local", "Temp")
    sys_drive = os.environ.get("SystemDrive", "C:") + os.sep
    return [
        os.path.join(home, "Downloads"),
        os.path.join(home, "Desktop"),
        temp_dir,
        os.path.join(sys_drive, "Users", "Public"),
        os.path.join(sys_drive, "ProgramData"),
    ]


def scan_ads_and_magic_mismatch(
    scan_dirs: Optional[List[str]] = None,
    max_depth: int = MAX_WALK_DEPTH_DEFAULT,
    max_files: int = MAX_ADS_FILES_DEFAULT,
    enum_streams_fn: Optional[Callable[[str], List[Tuple[str, int]]]] = None,
    read_zone_fn: Optional[Callable[[str], Optional[bytes]]] = None,
) -> Dict[str, Any]:
    """Scan bounded staging dirs for MOTW Zone.Identifier, hidden NTFS ADS, and verified PE/ELF mismatches."""
    dirs = scan_dirs if scan_dirs is not None else _default_ads_scan_dirs()
    files, placeholders_skipped = _bounded_walk_files(dirs, max_depth=max_depth, max_files=max_files)
    stream_enumerator = enum_streams_fn if enum_streams_fn is not None else enumerate_ntfs_streams

    motw_entries: List[Dict[str, Any]] = []
    hidden_ads: List[Dict[str, Any]] = []
    magic_mismatches: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for fpath in files:
        fname = os.path.basename(fpath)
        ext = os.path.splitext(fname)[1].lower()

        # 1. Mark-of-the-Web (Zone.Identifier) for high-risk extensions
        if ext in MOTW_HIGH_RISK_EXTS:
            raw_zone: Optional[bytes] = None
            if read_zone_fn is not None:
                try:
                    raw_zone = read_zone_fn(fpath)
                except Exception:
                    raw_zone = None
            elif os.name == "nt":
                try:
                    with open(f"{fpath}:Zone.Identifier", "rb") as zf:
                        raw_zone = zf.read(16384)
                except (FileNotFoundError, PermissionError, OSError):
                    raw_zone = None

            if raw_zone:
                zinfo = _parse_zone_identifier_bytes(raw_zone)
                if zinfo["zone_id"] or zinfo["host_url"] or zinfo["evasion_detected"]:
                    motw_entries.append({"file_path": fpath, **zinfo})
                if zinfo["evasion_detected"]:
                    reason_detail = (
                        "Zone.Identifier stream contains an embedded PE executable header"
                        if zinfo["contains_pe"]
                        else f"Oversized Zone.Identifier stream ({zinfo['stream_size']} bytes > 8192)"
                    )
                    findings.append(
                        AnomalyFinding(
                            severity="High",
                            category="NTFS ADS Evasion",
                            process_name=fname,
                            pid=None,
                            reason=f"Mark-of-the-Web anti-evasion anomaly: {reason_detail}.",
                            evidence=f"{fpath}:Zone.Identifier ({zinfo['stream_size']} bytes)",
                            mitre_techniques=["T1564.004"],
                        )
                    )

        # 2. Hidden NTFS ADS Enumeration
        try:
            streams = stream_enumerator(fpath)
        except Exception:
            streams = []
        unexpected = classify_hidden_ads_streams(fpath, streams)
        for item in unexpected:
            hidden_ads.append(item)
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Hidden NTFS ADS",
                    process_name=fname,
                    pid=None,
                    reason=f"Unexpected hidden NTFS Alternate Data Stream '{item['stream_name']}' detected.",
                    evidence=f"{fpath}{item['stream_name']} ({item['stream_size']} bytes)",
                    mitre_techniques=["T1564.004"],
                )
            )

        # 3. Verified PE/ELF Magic-Byte vs. Benign Extension Mismatch
        if ext in BENIGN_DOCUMENT_MEDIA_EXTS:
            try:
                with open(fpath, "rb") as fh:
                    header = fh.read(4096)
            except (PermissionError, OSError):
                header = b""

            detected_type = verify_pe_or_elf_header(header)
            if detected_type:
                magic_mismatches.append(
                    {
                        "file_path": fpath,
                        "extension": ext,
                        "detected_binary_type": detected_type,
                    }
                )
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Magic-Byte Mismatch",
                        process_name=fname,
                        pid=None,
                        reason=(
                            f"Disguised {detected_type} executable masquerading with benign "
                            f"'{ext}' extension."
                        ),
                        evidence=f"{fpath} (verified {detected_type} header)",
                        mitre_techniques=["T1036.007"],
                    )
                )

    return {
        "files_scanned": len(files),
        "cloud_placeholders_skipped": placeholders_skipped,
        "motw_entries": motw_entries[:80],
        "hidden_ads": hidden_ads[:50],
        "magic_mismatches": magic_mismatches[:50],
        "findings": findings[:50],
    }


# ---------------------------------------------------------------------------
# 5. Dual-Use RMM Tool Traces (T1219)
# ---------------------------------------------------------------------------


def _build_default_rmm_candidates() -> List[Dict[str, str]]:
    """Build standard install/config/log candidate paths for dual-use RMM tools."""
    prog_data = os.environ.get("ProgramData", r"C:\ProgramData")
    prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    prog_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    home = os.path.expanduser("~")
    roaming = os.path.join(home, "AppData", "Roaming")
    local_app = os.path.join(home, "AppData", "Local")

    candidates: List[Dict[str, str]] = [
        # AnyDesk
        {"tool": "AnyDesk", "kind": "log", "path": os.path.join(prog_data, "AnyDesk", "ad.trace")},
        {"tool": "AnyDesk", "kind": "log", "path": os.path.join(roaming, "AnyDesk", "ad.trace")},
        {"tool": "AnyDesk", "kind": "config", "path": os.path.join(prog_data, "AnyDesk", "service.conf")},
        {"tool": "AnyDesk", "kind": "config", "path": os.path.join(prog_data, "AnyDesk", "system.conf")},
        {"tool": "AnyDesk", "kind": "config", "path": os.path.join(roaming, "AnyDesk", "service.conf")},
        {"tool": "AnyDesk", "kind": "config", "path": os.path.join(roaming, "AnyDesk", "system.conf")},
        {"tool": "AnyDesk", "kind": "install", "path": os.path.join(prog_files_x86, "AnyDesk", "AnyDesk.exe")},
        {"tool": "AnyDesk", "kind": "install", "path": os.path.join(prog_files, "AnyDesk", "AnyDesk.exe")},
        # TeamViewer
        {"tool": "TeamViewer", "kind": "log", "path": os.path.join(prog_files, "TeamViewer", "Connections_incoming.txt")},
        {"tool": "TeamViewer", "kind": "log", "path": os.path.join(prog_files_x86, "TeamViewer", "Connections_incoming.txt")},
        {"tool": "TeamViewer", "kind": "install", "path": os.path.join(prog_files, "TeamViewer", "TeamViewer.exe")},
        {"tool": "TeamViewer", "kind": "install", "path": os.path.join(prog_files_x86, "TeamViewer", "TeamViewer.exe")},
        # RustDesk
        {"tool": "RustDesk", "kind": "config", "path": os.path.join(roaming, "RustDesk", "config", "RustDesk.toml")},
        {"tool": "RustDesk", "kind": "config", "path": os.path.join(roaming, "RustDesk", "config", "RustDesk2.toml")},
        {"tool": "RustDesk", "kind": "install", "path": os.path.join(prog_files, "RustDesk", "rustdesk.exe")},
        # ScreenConnect / ConnectWise
        {"tool": "ScreenConnect", "kind": "install", "path": os.path.join(prog_files_x86, "ScreenConnect Client")},
        {"tool": "ScreenConnect", "kind": "install", "path": os.path.join(prog_data, "ScreenConnect")},
        # Splashtop
        {"tool": "Splashtop", "kind": "install", "path": os.path.join(prog_files_x86, "Splashtop", "Splashtop Remote", "Server", "SRService.exe")},
        {"tool": "Splashtop", "kind": "install", "path": os.path.join(prog_files, "Splashtop", "Splashtop Remote", "Server", "SRService.exe")},
        # MeshAgent
        {"tool": "MeshAgent", "kind": "install", "path": os.path.join(prog_files, "Mesh Agent", "MeshAgent.exe")},
        {"tool": "MeshAgent", "kind": "config", "path": os.path.join(prog_files, "Mesh Agent", "MeshAgent.db")},
        # Atera
        {"tool": "Atera", "kind": "install", "path": os.path.join(prog_files, "ATERA Networks", "AteraAgent", "AteraAgent.exe")},
        # ngrok / cloudflared
        {"tool": "ngrok", "kind": "config", "path": os.path.join(local_app, "ngrok", "ngrok.yml")},
        {"tool": "ngrok", "kind": "config", "path": os.path.join(home, ".ngrok2", "ngrok.yml")},
        {"tool": "cloudflared", "kind": "install", "path": os.path.join(prog_files, "cloudflared", "cloudflared.exe")},
        {"tool": "cloudflared", "kind": "install", "path": os.path.join(prog_files_x86, "cloudflared", "cloudflared.exe")},
    ]
    return candidates


_STAGING_RMM_TOKENS: Tuple[Tuple[str, str], ...] = (
    ("anydesk", "AnyDesk"),
    ("teamviewer", "TeamViewer"),
    ("rustdesk", "RustDesk"),
    ("screenconnect", "ScreenConnect"),
    ("connectwise", "ScreenConnect"),
    ("splashtop", "Splashtop"),
    ("meshagent", "MeshAgent"),
    ("ateraagent", "Atera"),
    ("ngrok", "ngrok"),
    ("cloudflared", "cloudflared"),
)


def classify_rmm_trace(
    tool: str,
    path: str,
    kind: str,
    mtime_epoch: float = 0.0,
    size_bytes: int = 0,
    now_epoch: Optional[float] = None,
) -> Tuple[Dict[str, Any], Optional[AnomalyFinding]]:
    """Classify a discovered RMM artifact into static Low/Info vs. active/staging Medium (T1219)."""
    now = now_epoch if now_epoch is not None else time.time()
    recent_cutoff = now - (RMM_RECENT_LOG_DAYS * 86400)
    modified_utc = (
        datetime.fromtimestamp(mtime_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if mtime_epoch > 0
        else ""
    )

    is_staging_portable = kind == "staging_portable"
    is_recent_log = kind == "log" and size_bytes > 0 and mtime_epoch >= recent_cutoff

    if is_staging_portable:
        severity = "Medium"
        status = "Dual-Use RMM (Verify Authorization) - Portable Binary in Staging Folder"
    elif is_recent_log:
        severity = "Medium"
        status = "Dual-Use RMM (Verify Authorization) - Recent Connection Log Activity"
    else:
        severity = "Low"
        status = "Dual-Use RMM (Verify Authorization) - Static Install/Config Presence"

    trace = {
        "tool": tool,
        "kind": kind,
        "path": path,
        "severity": severity,
        "status": status,
        "size_bytes": int(size_bytes),
        "modified_utc": modified_utc,
        "is_active_or_staging": bool(is_staging_portable or is_recent_log),
    }

    finding: Optional[AnomalyFinding] = None
    if is_staging_portable or is_recent_log:
        finding = AnomalyFinding(
            severity="Medium",
            category="Dual-Use RMM Trace",
            process_name=os.path.basename(path) or tool,
            pid=None,
            reason=f"{status}: {tool}.",
            evidence=f"{path}" + (f" | Modified: {modified_utc}" if modified_utc else ""),
            mitre_techniques=["T1219"],
        )

    return trace, finding


def detect_rmm_traces(
    candidates_override: Optional[List[Dict[str, str]]] = None,
    staging_dirs_override: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Detect standard install/config/log traces and staging portable binaries for dual-use RMM tools."""
    candidates = candidates_override if candidates_override is not None else _build_default_rmm_candidates()
    now_epoch = time.time()
    traces: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []
    seen_paths: Set[str] = set()

    for item in candidates:
        p = item.get("path") or ""
        if not p or not os.path.exists(p):
            continue
        norm = os.path.normcase(os.path.abspath(p))
        if norm in seen_paths:
            continue
        seen_paths.add(norm)

        mtime = 0.0
        size = 0
        try:
            st = os.stat(p)
            mtime = st.st_mtime
            size = st.st_size if os.path.isfile(p) else 0
        except OSError:
            pass

        trace, finding = classify_rmm_trace(
            tool=item.get("tool", "Unknown RMM"),
            path=p,
            kind=item.get("kind", "install"),
            mtime_epoch=mtime,
            size_bytes=size,
            now_epoch=now_epoch,
        )
        traces.append(trace)
        if finding is not None:
            findings.append(finding)

    # Scan staging folders (Downloads, Temp, Desktop, Public) for portable RMM executables
    if staging_dirs_override is not None:
        staging_dirs = list(staging_dirs_override)
    else:
        home = os.path.expanduser("~")
        temp_dir = os.environ.get("TEMP") or os.path.join(home, "AppData", "Local", "Temp")
        sys_drive = os.environ.get("SystemDrive", "C:") + os.sep
        staging_dirs = [
            os.path.join(home, "Downloads"),
            os.path.join(home, "Desktop"),
            temp_dir,
            os.path.join(sys_drive, "Users", "Public"),
        ]

    staging_files, _ = _bounded_walk_files(staging_dirs, max_depth=1, max_files=250)
    for fpath in staging_files:
        fname = os.path.basename(fpath)
        fname_lower = fname.lower()
        ext = os.path.splitext(fname_lower)[1]
        if ext not in (".exe", ".msi"):
            continue
        matched_tool = ""
        for tok, label in _STAGING_RMM_TOKENS:
            if tok in fname_lower:
                matched_tool = label
                break
        if not matched_tool:
            continue

        norm = os.path.normcase(os.path.abspath(fpath))
        if norm in seen_paths:
            continue
        seen_paths.add(norm)

        mtime = 0.0
        size = 0
        try:
            st = os.stat(fpath)
            mtime = st.st_mtime
            size = st.st_size
        except OSError:
            pass

        trace, finding = classify_rmm_trace(
            tool=matched_tool,
            path=fpath,
            kind="staging_portable",
            mtime_epoch=mtime,
            size_bytes=size,
            now_epoch=now_epoch,
        )
        traces.append(trace)
        if finding is not None:
            findings.append(finding)

    detected_tools = sorted({t["tool"] for t in traces})
    active_or_staging_count = sum(1 for t in traces if t.get("is_active_or_staging"))
    return {
        "traces": traces[:100],
        "detected_tools": detected_tools,
        "total_traces": len(traces),
        "active_or_staging_count": active_or_staging_count,
        "findings": findings[:40],
    }


# ---------------------------------------------------------------------------
# Unified Orchestrator
# ---------------------------------------------------------------------------


def _emit_progress(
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


def run_swiss_artifacts_audit(
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
) -> Dict[str, Any]:
    """Run all 5 read-only Swiss-Army forensic artifact checks and return structured data + AnomalyFindings."""
    _emit_progress(progress_callback, 94, "swiss_artifacts", "Swiss-Army Artifacts (Recycle Bin, PSReadLine, BAM/UA, ADS, RMM)")

    try:
        recycle = parse_recycle_bin()
    except Exception:
        recycle = {"entries": [], "total_entries": 0, "suspicious_count": 0, "findings": []}

    try:
        psreadline = parse_psreadline_history()
    except Exception:
        psreadline = {"files_read": 0, "total_lines_inspected": 0, "flagged_commands": [], "high_count": 0, "medium_count": 0, "findings": []}

    try:
        bam_ua = parse_bam_dam_and_userassist()
    except Exception:
        bam_ua = {"bam_dam": [], "userassist": [], "bam_access_restricted": False, "findings": []}

    try:
        ads_magic = scan_ads_and_magic_mismatch()
    except Exception:
        ads_magic = {"files_scanned": 0, "cloud_placeholders_skipped": 0, "motw_entries": [], "hidden_ads": [], "magic_mismatches": [], "findings": []}

    try:
        rmm = detect_rmm_traces()
    except Exception:
        rmm = {"traces": [], "detected_tools": [], "total_traces": 0, "active_or_staging_count": 0, "findings": []}

    all_findings: List[AnomalyFinding] = []
    for section in (recycle, psreadline, bam_ua, ads_magic, rmm):
        all_findings.extend(section.get("findings") or [])

    structured = {
        "recycle_bin": {
            "total_entries": recycle["total_entries"],
            "suspicious_count": recycle["suspicious_count"],
            "entries": recycle["entries"][:80],
        },
        "psreadline_history": {
            "files_read": psreadline["files_read"],
            "total_lines_inspected": psreadline["total_lines_inspected"],
            "high_count": psreadline["high_count"],
            "medium_count": psreadline["medium_count"],
            "flagged_commands": psreadline["flagged_commands"][:60],
        },
        "bam_userassist": {
            "bam_count": len(bam_ua["bam_dam"]),
            "userassist_count": len(bam_ua["userassist"]),
            "bam_access_restricted": bam_ua["bam_access_restricted"],
            "bam_dam": bam_ua["bam_dam"][:60],
            "userassist": bam_ua["userassist"][:60],
        },
        "ads_and_magic": {
            "files_scanned": ads_magic["files_scanned"],
            "cloud_placeholders_skipped": ads_magic["cloud_placeholders_skipped"],
            "motw_count": len(ads_magic["motw_entries"]),
            "hidden_ads_count": len(ads_magic["hidden_ads"]),
            "magic_mismatch_count": len(ads_magic["magic_mismatches"]),
            "motw_entries": ads_magic["motw_entries"][:50],
            "hidden_ads": ads_magic["hidden_ads"][:40],
            "magic_mismatches": ads_magic["magic_mismatches"][:40],
        },
        "rmm_traces": {
            "detected_tools": rmm["detected_tools"],
            "total_traces": rmm["total_traces"],
            "active_or_staging_count": rmm["active_or_staging_count"],
            "traces": rmm["traces"][:60],
        },
        "summary": {
            "total_findings": len(all_findings),
            "high_risk_count": sum(1 for f in all_findings if f.severity in ("Critical", "High")),
            "medium_risk_count": sum(1 for f in all_findings if f.severity == "Medium"),
            "recycle_bin_entries": recycle["total_entries"],
            "recycle_bin_suspicious": recycle["suspicious_count"],
            "psreadline_flagged": len(psreadline["flagged_commands"]),
            "bam_entries": len(bam_ua["bam_dam"]),
            "userassist_entries": len(bam_ua["userassist"]),
            "hidden_ads_count": len(ads_magic["hidden_ads"]),
            "magic_mismatch_count": len(ads_magic["magic_mismatches"]),
            "rmm_tools_detected": len(rmm["detected_tools"]),
            "rmm_active_or_staging": rmm["active_or_staging_count"],
        },
    }

    return {
        "structured": structured,
        "findings": all_findings,
    }


def inspect_swiss_artifacts() -> Dict[str, Any]:
    """Agent-tool friendly read-only entrypoint returning JSON-serializable, path-masked Swiss-Army artifact telemetry."""
    audit = run_swiss_artifacts_audit()
    payload = dict(audit["structured"])
    payload["findings"] = [f.model_dump() for f in audit["findings"]]
    return mask_user_paths(payload)
