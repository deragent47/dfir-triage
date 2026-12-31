"""v2.6 — 20-Source Deep Forensic Artifacts Suite (Strictly Read-Only).

Pure Python + built-in Win32 APIs (winreg, struct, ctypes ntdll.dll).
Zero external compiled dependencies. Never opens kernel-locked Amcache.hve or SRUDB.dat.
Handles PermissionError/OSError gracefully on non-Admin sessions.
"""

from __future__ import annotations

import codecs
import ctypes
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import struct
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

from backend.schemas import AnomalyFinding, ExecutionArtifactEntry

# ---------------------------------------------------------------------------
# Constants & Shared Detection Rules
# ---------------------------------------------------------------------------

_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]Users[\\/])(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))([^\\/\r\n\"'<>|]+)"
)

PURE_OFFENSIVE_TOOLS: Tuple[str, ...] = (
    "mimikatz",
    "procdump",
    "nanodump",
    "rclone",
    "psexec",
    "paexec",
    "sharphound",
    "bloodhound",
    "adfind",
    "chisel",
    "ligolo",
    "ngrok",
    "cobalt",
    "meterpreter",
    "winpeas",
    "seatbelt",
    "lazagne",
)

BUILTIN_WINDOWS_LOLBINS: Tuple[str, ...] = (
    "certutil",
    "vssadmin",
    "wbadmin",
    "mshta",
    "bitsadmin",
)

OFFENSIVE_TOOLS: Tuple[str, ...] = PURE_OFFENSIVE_TOOLS + BUILTIN_WINDOWS_LOLBINS

REMOTE_ACCESS_TOOLS: Tuple[str, ...] = (
    "anydesk",
    "teamviewer",
    "rustdesk",
    "screenconnect",
    "splashtop",
    "ammyy",
    "ultraviewer",
    "radmin",
)

STAGING_PATH_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\perflogs\\",
    "c:\\programdata\\",
    "\\$recycle.bin\\",
    "\\appdata\\local\\temp\\",
)

TRUSTED_PROGRAMDATA_SUBFOLDERS: Tuple[str, ...] = (
    "\\programdata\\microsoft\\",
    "\\programdata\\crowdstrike\\",
    "\\programdata\\package cache\\",
)

_SYSTEM32_PATH_RE = re.compile(r"^[a-z]:\\windows\\(?:system32|syswow64)\\")

SUSPICIOUS_ARCHIVE_KEYWORDS: Tuple[str, ...] = (
    "lsass",
    "dump",
    "mimikatz",
    "exfil",
    "creds",
    "ntds",
    "sam",
)

RUNMRU_SUSPICIOUS_RE = re.compile(
    r"(?i)(?:\b(?:mshta|curl|certutil|bitsadmin|rundll32|regsvr32|wscript|cscript)(?:\.exe)?\b|\b(?:powershell|pwsh)(?:\.exe)?\s+\S|\bcmd(?:\.exe)?\s+/c\b|https?://|\\\\[^\\]+\\(?:c\$|admin\$|ipc\$))"
)

PS_HISTORY_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("Invoke-Expression", re.compile(r"(?i)invoke-expression")),
    ("IEX", re.compile(r"(?i)\biex\b")),
    ("DownloadString", re.compile(r"(?i)downloadstring")),
    ("FromBase64String", re.compile(r"(?i)frombase64string")),
    ("-enc/EncodedCommand", re.compile(r"(?i)(?:^|\s)-enc(?:odedcommand)?(?:\s|$)")),
    ("Defender Tampering", re.compile(r"(?i)(?:add-mppreference|set-mppreference)")),
    ("vssadmin", re.compile(r"(?i)\bvssadmin\b")),
    ("mimikatz", re.compile(r"(?i)mimikatz")),
    ("comsvcs/MiniDump", re.compile(r"(?i)(?:comsvcs|minidump)")),
    ("procdump", re.compile(r"(?i)procdump")),
    ("rclone", re.compile(r"(?i)\brclone\b")),
    ("sekurlsa", re.compile(r"(?i)sekurlsa")),
    ("reg save SAM", re.compile(r"(?i)reg\s+save.*sam")),
)

UNC_ADMIN_SHARE_RE = re.compile(r"(?i)\\\\[^\\/\s\"'<>|]+\\(?:c\$|admin\$|ipc\$)(?:\\|$|\s)")

MOTW_RISKY_EXTENSIONS: Set[str] = {
    ".exe",
    ".msi",
    ".ps1",
    ".vbs",
    ".js",
    ".hta",
    ".bat",
    ".cmd",
    ".iso",
    ".lnk",
    ".zip",
    ".7z",
    ".rar",
}

MOTW_HIGH_RISK_SCRIPT_EXEC: Set[str] = {
    ".hta",
    ".vbs",
    ".js",
    ".ps1",
    ".bat",
    ".iso",
    ".lnk",
}

RAW_IP_URL_RE = re.compile(r"(?i)https?://((?:\d{1,3}\.){3}\d{1,3})(?:[:/]|$)")

LOOPBACK_HOSTS: Set[str] = {
    "127.0.0.1",
    "localhost",
    "[::1]",
    "::1",
    "0.0.0.0",
}

DEFENDER_BROAD_PATHS: Set[str] = {
    "c:",
    "c:\\",
    "c:\\users",
    "c:\\users\\",
    "c:\\users\\public",
    "c:\\windows\\temp",
    "c:\\programdata",
}

DEFENDER_RISKY_EXTENSIONS: Set[str] = {".exe", ".dll", ".ps1", "exe", "dll", "ps1"}
DEFENDER_RISKY_PROCESSES: Set[str] = {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe"}

FIREWALL_LOLBINS: Set[str] = {"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "rundll32.exe"}

SECURITY_DOMAINS: Tuple[str, ...] = (
    "crowdstrike",
    "microsoft",
    "windowsupdate",
    "defender",
    "virustotal",
    "kaspersky",
    "sophos",
    "sentinelone",
    "malwarebytes",
    "symantec",
)

SENSITIVE_SEARCH_TERMS: Tuple[str, ...] = (
    "password",
    "parola",
    "sifre",
    "şifre",
    "confidential",
    "gizli",
    "wallet",
    "seed",
    "rdp",
    "vpn",
    "sam",
    "ntds",
    "lsass",
)

SUSPICIOUS_RUNTIME_ENV_VARS: Set[str] = {
    "COR_PROFILER",
    "COR_ENABLE_PROFILING",
    "DOTNET_STARTUP_HOOKS",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "JAVA_TOOL_OPTIONS",
}

_KNOWN_FOLDER_GUIDS: Dict[str, str] = {
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": r"C:\Windows\System32",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": r"C:\Windows\SysWOW64",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": r"C:\Windows",
    "{905E63B6-C1BF-494E-B29C-65B732D3D21A}": r"C:\Program Files",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": r"C:\Program Files (x86)",
    "{6D809377-6AF0-444B-8957-A3773F02200E}": r"C:\Program Files",
}

_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:\\")
_ASCII_PATH_RE = re.compile(rb"(?:[A-Za-z]:\\|\\\\[A-Za-z0-9._-]+\\)[\x20-\x7e]{3,240}")
# Match UTF-16LE printable strings including ASCII (U+0020-U+007E),
# Latin-1 Supplement (U+00A0-U+00FF: Ç, ç, Ö, ö, Ü, ü), and
# Latin Extended-A (U+0100-U+017F: Ğ, ğ, İ, ı, Ş, ş).
_UTF16_CHUNK_RE = re.compile(rb"(?:[\x20-\x7e\xa0-\xff]\x00|[\x00-\x7f]\x01){4,240}")
_UTF16_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|\\\\[A-Za-z0-9._-]+\\)[^\x00\r\n\"'<>|]{3,240}")

WER_BENIGN_SERVICING_PATH_MARKERS: Tuple[str, ...] = (
    "\\program files (x86)\\microsoft\\edge\\",
    "\\program files (x86)\\microsoft\\edgewebview\\",
    "\\program files (x86)\\microsoft\\edgeupdate\\",
    "\\windows\\winsxs\\",
)

_FILETIME_EPOCH_DIFF = 116444736000000000


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def mask_windows_usernames(value: Any) -> Any:
    """Recursively mask Windows usernames (C:\\Users\\<REDACTED>\\)."""
    if isinstance(value, str):
        return _WINDOWS_USER_PATH_RE.sub(r"\1<REDACTED>", value)
    if isinstance(value, list):
        return [mask_windows_usernames(item) for item in value]
    if isinstance(value, dict):
        return {k: mask_windows_usernames(v) for k, v in value.items()}
    return value


def _filetime_to_iso(ft: int) -> str:
    """Convert 64-bit Windows FILETIME to ISO-8601 UTC string."""
    if not isinstance(ft, int) or ft <= _FILETIME_EPOCH_DIFF:
        return ""
    try:
        unix_ts = (ft - _FILETIME_EPOCH_DIFF) / 10_000_000.0
        if unix_ts < 0 or unix_ts > 4102444800:  # year 2100 sanity bound
            return ""
        return datetime.fromtimestamp(unix_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, OverflowError, ValueError):
        return ""


def _mtime_to_iso(ts: float) -> str:
    try:
        if ts <= 0:
            return ""
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, OverflowError, ValueError):
        return ""


def _is_staging_path(path: str) -> bool:
    low = (path or "").replace("/", "\\").lower()
    is_trusted_pd = any(trusted in low for trusted in TRUSTED_PROGRAMDATA_SUBFOLDERS)
    for marker in STAGING_PATH_MARKERS:
        if marker == "c:\\programdata\\" and is_trusted_pd:
            continue
        if marker in low:
            return True
    return False


def _is_system32_path(path: str) -> bool:
    low = (path or "").replace("/", "\\").strip().lower()
    return bool(_SYSTEM32_PATH_RE.match(low))


def _is_raw_non_loopback_ip_url(url: str) -> bool:
    """Return True if url targets a raw non-loopback IP address."""
    if not url:
        return False
    for m in RAW_IP_URL_RE.finditer(url):
        host = (m.group(1) or "").strip().lower()
        if host and host not in LOOPBACK_HOSTS and not host.startswith("127."):
            return True
    return False


def _match_offensive_tool(text: str, full_path: Optional[str] = None) -> Optional[str]:
    low = (text or "").lower()
    for tool in PURE_OFFENSIVE_TOOLS:
        if tool in low:
            return tool
    if full_path:
        for lolbin in BUILTIN_WINDOWS_LOLBINS:
            if lolbin in low:
                if _is_system32_path(full_path):
                    return None
                return lolbin
    return None


def _match_remote_access_tool(text: str) -> Optional[str]:
    low = (text or "").lower()
    for tool in REMOTE_ACCESS_TOOLS:
        if tool in low:
            return tool
    return None


def _strip_nt_prefix(path: str) -> str:
    p = (path or "").strip()
    for prefix in ("\\??\\", "\\\\?\\", "SYSVOL\\"):
        if p.startswith(prefix):
            p = p[len(prefix) :]
    return p


def _is_wer_benign_servicing_path(path: str) -> bool:
    low = (path or "").replace("/", "\\").lower()
    return any(marker in low for marker in WER_BENIGN_SERVICING_PATH_MARKERS)


def _extract_paths_from_binary(data: bytes, max_results: int = 30) -> List[str]:
    """Extract unique UTF-16LE (Unicode-preserving) and ASCII Windows drive/UNC paths from binary blobs."""
    found: List[str] = []
    seen: Set[str] = set()

    def _add(candidate: str, skip_if_prefix_of_existing: bool = False) -> None:
        cleaned = candidate.strip().rstrip("\x00").strip("\"'")
        # Trim trailing control characters if any
        cleaned = re.split(r"[\x00-\x1f]", cleaned, maxsplit=1)[0]
        # Strip stray trailing backticks (e.g. 0x60 0x00 TrackerDataBlock BlockSize bleed)
        cleaned = cleaned.rstrip("` \t")
        if len(cleaned) < 5:
            return
        key = cleaned.lower()
        if skip_if_prefix_of_existing and any(existing.startswith(key) for existing in seen):
            return
        if key not in seen and len(found) < max_results:
            seen.add(key)
            found.append(cleaned)

    # Prefer UTF-16LE paths first so full Unicode/Turkish paths take precedence over truncated ANSI fallbacks
    for chunk in _UTF16_CHUNK_RE.findall(data):
        try:
            decoded = chunk.decode("utf-16le", errors="ignore")
        except Exception:
            continue
        for pm in _UTF16_PATH_RE.finditer(decoded):
            _add(pm.group(0))
            if len(found) >= max_results:
                return found

    for m in _ASCII_PATH_RE.finditer(data):
        try:
            _add(m.group(0).decode("ascii", errors="ignore"), skip_if_prefix_of_existing=True)
        except Exception:
            continue
        if len(found) >= max_results:
            return found

    return found


_SHLLINK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"


def _read_cstr_ansi(buf: bytes, start: int, end: int) -> str:
    if start < 0 or start >= end or end > len(buf):
        return ""
    nul = buf.find(b"\x00", start, end)
    raw = buf[start:nul] if nul != -1 else buf[start:end]
    if not raw:
        return ""
    encoding = "mbcs" if os.name == "nt" else "cp1252"
    try:
        return raw.decode(encoding, errors="replace").strip()
    except LookupError:
        return raw.decode("cp1252", errors="replace").strip()


def _read_cstr_utf16(buf: bytes, start: int, end: int) -> str:
    if start < 0 or start + 2 > end or end > len(buf):
        return ""
    pos = start
    while pos + 2 <= end:
        if buf[pos] == 0 and buf[pos + 1] == 0:
            break
        pos += 2
    if pos <= start:
        return ""
    return buf[start:pos].decode("utf-16le", errors="ignore").strip()


def _join_lnk_parts(base: str, suffix: str) -> str:
    b = base.rstrip("\x00").strip()
    s = suffix.rstrip("\x00").strip()
    if not b:
        return s
    if not s:
        return b
    if b.endswith("\\") or s.startswith("\\"):
        return b.rstrip("\\") + "\\" + s.lstrip("\\")
    return f"{b}\\{s}"


def _parse_lnk_idlist_path(idlist_bytes: bytes) -> str:
    """Best-effort reconstruction of full Unicode drive path from MS-SHLLINK LinkTargetIDList."""
    segments: List[str] = []
    pos = 0
    total = len(idlist_bytes)
    while pos + 2 <= total:
        item_size = struct.unpack_from("<H", idlist_bytes, pos)[0]
        if item_size < 3 or pos + item_size > total:
            break
        item = idlist_bytes[pos : pos + item_size]
        pos += item_size

        item_type = item[2]
        type_group = item_type & 0x70
        if type_group == 0x20 and len(item) > 5:
            # Volume / Drive root (e.g. "C:\")
            drive = _read_cstr_ansi(item, 3, len(item))
            if _DRIVE_PATH_RE.match(drive):
                segments = [drive.rstrip("\\")]
        elif type_group == 0x30 and len(item) > 14 and segments:
            # File / Directory entry shell item — prefer BEEF0004 UTF-16LE long name
            seg_name = ""
            beef_idx = item.find(b"\x04\x00\xef\xbe", 14)
            if beef_idx >= 4:
                ext_start = beef_idx - 4
                ext_size, ext_ver = struct.unpack_from("<HH", item, ext_start)
                ext_end = min(len(item), ext_start + ext_size)
                if ext_ver >= 9:
                    name_off = 46
                elif ext_ver == 8:
                    name_off = 42
                elif ext_ver >= 7:
                    name_off = 38
                else:
                    name_off = 20
                if ext_start + name_off + 2 <= ext_end:
                    cand_u = _read_cstr_utf16(item, ext_start + name_off, ext_end)
                    if cand_u and all(ord(ch) >= 0x20 for ch in cand_u):
                        seg_name = cand_u
            if not seg_name:
                if item_type & 0x04:
                    seg_name = _read_cstr_utf16(item, 14, len(item))
                else:
                    seg_name = _read_cstr_ansi(item, 14, len(item))
            if seg_name:
                segments.append(seg_name)

    if len(segments) >= 2 and _DRIVE_PATH_RE.match(segments[0] + "\\"):
        return "\\".join(segments)
    return ""


def _parse_lnk_target_paths(blob: bytes) -> List[str]:
    """Parse canonical target paths from a valid MS-SHLLINK (.lnk) binary structure.

    Strictly respects LinkInfo, LinkTargetIDList, StringData length prefixes, and
    ExtraData block boundaries so length-prefixed WorkingDir strings never bleed into
    subsequent TrackerDataBlock headers (0x60 0x00 -> stray trailing backtick).
    """
    if len(blob) < 76:
        return []
    if struct.unpack_from("<I", blob, 0)[0] != 0x4C or blob[4:20] != _SHLLINK_CLSID:
        return []

    link_flags = struct.unpack_from("<I", blob, 20)[0]
    pos = 76
    total = len(blob)

    idlist_path = ""
    linkinfo_unc = ""
    linkinfo_unicode = ""
    linkinfo_ansi = ""
    working_dir = ""
    env_target = ""

    # 1. LinkTargetIDList (HasLinkTargetIDList = 0x01)
    if link_flags & 0x01:
        if pos + 2 > total:
            return []
        idlist_size = struct.unpack_from("<H", blob, pos)[0]
        pos += 2
        if pos + idlist_size <= total:
            try:
                idlist_path = _parse_lnk_idlist_path(blob[pos : pos + idlist_size])
            except Exception:
                idlist_path = ""
            pos += idlist_size
        else:
            return []

    # 2. LinkInfo (HasLinkInfo = 0x02)
    if link_flags & 0x02 and pos + 28 <= total:
        li_size = struct.unpack_from("<I", blob, pos)[0]
        li_hdr_size = struct.unpack_from("<I", blob, pos + 4)[0]
        li_flags = struct.unpack_from("<I", blob, pos + 8)[0]
        local_base_off = struct.unpack_from("<I", blob, pos + 16)[0]
        cnrl_off = struct.unpack_from("<I", blob, pos + 20)[0]
        suffix_off = struct.unpack_from("<I", blob, pos + 24)[0]
        li_end = min(total, pos + li_size) if li_size >= 28 else pos

        local_base_u_off = 0
        suffix_u_off = 0
        if li_hdr_size >= 0x24 and pos + 36 <= li_end:
            local_base_u_off = struct.unpack_from("<I", blob, pos + 28)[0]
            suffix_u_off = struct.unpack_from("<I", blob, pos + 32)[0]

        if li_flags & 0x01:
            if local_base_u_off:
                base_u = _read_cstr_utf16(blob, pos + local_base_u_off, li_end)
                suf_u = _read_cstr_utf16(blob, pos + suffix_u_off, li_end) if suffix_u_off else ""
                linkinfo_unicode = _join_lnk_parts(base_u, suf_u)
            if local_base_off:
                base_a = _read_cstr_ansi(blob, pos + local_base_off, li_end)
                suf_a = _read_cstr_ansi(blob, pos + suffix_off, li_end) if suffix_off else ""
                linkinfo_ansi = _join_lnk_parts(base_a, suf_a)

        if (li_flags & 0x02) and cnrl_off and pos + cnrl_off + 20 <= li_end:
            cnrl_pos = pos + cnrl_off
            cnrl_size = struct.unpack_from("<I", blob, cnrl_pos)[0]
            cnrl_end = min(li_end, cnrl_pos + cnrl_size) if cnrl_size >= 20 else li_end
            net_name_off = struct.unpack_from("<I", blob, cnrl_pos + 8)[0]
            net_name = ""
            if net_name_off > 0x14 and cnrl_pos + 24 <= cnrl_end:
                net_name_u_off = struct.unpack_from("<I", blob, cnrl_pos + 20)[0]
                if net_name_u_off:
                    net_name = _read_cstr_utf16(blob, cnrl_pos + net_name_u_off, cnrl_end)
            if not net_name and net_name_off:
                net_name = _read_cstr_ansi(blob, cnrl_pos + net_name_off, cnrl_end)
            suf = (
                _read_cstr_utf16(blob, pos + suffix_u_off, li_end)
                if suffix_u_off
                else (_read_cstr_ansi(blob, pos + suffix_off, li_end) if suffix_off else "")
            )
            linkinfo_unc = _join_lnk_parts(net_name, suf)

        if li_size >= 28 and pos + li_size <= total:
            pos += li_size

    # 3. StringData (exact length-prefixed reads — no bleed into ExtraData)
    is_unicode = bool(link_flags & 0x80)
    for flag in (0x04, 0x08, 0x10, 0x20, 0x40):
        if not (link_flags & flag):
            continue
        if pos + 2 > total:
            break
        char_count = struct.unpack_from("<H", blob, pos)[0]
        pos += 2
        byte_len = char_count * 2 if is_unicode else char_count
        if pos + byte_len > total:
            break
        raw_str = blob[pos : pos + byte_len]
        pos += byte_len
        if flag == 0x10 and raw_str:
            if is_unicode:
                working_dir = raw_str.decode("utf-16le", errors="ignore").rstrip("\x00").strip()
            else:
                working_dir = _read_cstr_ansi(raw_str, 0, len(raw_str))

    # 4. ExtraData blocks (EnvironmentVariableDataBlock = 0xA0000001)
    while pos + 4 <= total:
        block_size = struct.unpack_from("<I", blob, pos)[0]
        if block_size < 4 or pos + block_size > total:
            break
        if block_size >= 8:
            block_sig = struct.unpack_from("<I", blob, pos + 4)[0]
            if block_sig == 0xA0000001 and block_size >= 0x314:
                env_u = _read_cstr_utf16(blob, pos + 268, pos + 788)
                env_a = _read_cstr_ansi(blob, pos + 8, pos + 268)
                env_target = env_u or env_a
        pos += block_size

    ordered_raw = [
        linkinfo_unc,
        linkinfo_unicode,
        idlist_path,
        linkinfo_ansi,
        env_target,
        working_dir,
    ]
    results: List[str] = []
    seen: Set[str] = set()
    for cand in ordered_raw:
        clean = (cand or "").replace("\x00", "").strip().strip("\"'")
        if len(clean) < 4:
            continue
        if not (_DRIVE_PATH_RE.match(clean) or clean.startswith("\\\\")):
            continue
        key = clean.lower()
        if key not in seen:
            seen.add(key)
            results.append(clean)
    return results


def _safe_emit(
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


# ---------------------------------------------------------------------------
# 1. Windows Prefetch (MAM\x04 XPRESS_HUFF + SCCA v23/v26/v30)
# ---------------------------------------------------------------------------


def _decompress_mam_prefetch(raw: bytes) -> Optional[bytes]:
    """Decompress Windows 10/11 MAM\\x04 Prefetch buffer via ntdll.dll!RtlDecompressBufferEx."""
    if len(raw) < 12 or raw[:4] != b"MAM\x04":
        return None
    uncompressed_size = struct.unpack_from("<I", raw, 4)[0]
    if uncompressed_size <= 0 or uncompressed_size > 32 * 1024 * 1024:
        return None
    compressed = raw[8:]
    if os.name != "nt":
        return None
    try:
        ntdll = ctypes.windll.ntdll  # type: ignore[attr-defined]
        COMPRESSION_FORMAT_XPRESS_HUFF = 4
        buf_ws = ctypes.c_ulong(0)
        frag_ws = ctypes.c_ulong(0)
        status = ntdll.RtlGetCompressionWorkSpaceSize(
            ctypes.c_ushort(COMPRESSION_FORMAT_XPRESS_HUFF),
            ctypes.byref(buf_ws),
            ctypes.byref(frag_ws),
        )
        if status != 0:
            return None
        workspace = ctypes.create_string_buffer(max(1, frag_ws.value))
        out_buf = ctypes.create_string_buffer(uncompressed_size)
        final_size = ctypes.c_ulong(0)
        comp_buf = ctypes.create_string_buffer(compressed, len(compressed))
        status = ntdll.RtlDecompressBufferEx(
            ctypes.c_ushort(COMPRESSION_FORMAT_XPRESS_HUFF),
            out_buf,
            ctypes.c_ulong(uncompressed_size),
            comp_buf,
            ctypes.c_ulong(len(compressed)),
            ctypes.byref(final_size),
            workspace,
        )
        if status != 0:
            return None
        return out_buf.raw[: final_size.value]
    except Exception:
        return None


def _parse_scca_buffer(data: bytes) -> Optional[Dict[str, Any]]:
    """Parse an uncompressed SCCA Prefetch buffer (v17/v23/v26/v30/v31)."""
    if len(data) < 84 or data[4:8] != b"SCCA":
        return None
    version = struct.unpack_from("<I", data, 0)[0]
    raw_name = data[16:76]
    exe_name = raw_name.decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()
    pf_hash = f"{struct.unpack_from('<I', data, 76)[0]:08X}"

    last_run_time = ""
    run_count = 0

    if version == 23 and len(data) >= 156:
        ft = struct.unpack_from("<Q", data, 128)[0]
        last_run_time = _filetime_to_iso(ft)
        run_count = struct.unpack_from("<I", data, 152)[0]
    elif version in (26, 30, 31) and len(data) >= 212:
        ft = struct.unpack_from("<Q", data, 128)[0]
        last_run_time = _filetime_to_iso(ft)
        rc_208 = struct.unpack_from("<I", data, 208)[0]
        rc_200 = struct.unpack_from("<I", data, 200)[0]
        run_count = rc_208 if (0 < rc_208 < 10_000_000) else (rc_200 if (0 < rc_200 < 10_000_000) else rc_208)
    elif version == 17 and len(data) >= 148:
        ft = struct.unpack_from("<Q", data, 120)[0]
        last_run_time = _filetime_to_iso(ft)
        run_count = struct.unpack_from("<I", data, 144)[0]

    return {
        "version": version,
        "executable_name": exe_name,
        "prefetch_hash": pf_hash,
        "run_count": int(run_count),
        "last_run_time": last_run_time,
    }


def parse_prefetch_artifacts(
    prefetch_dir: str = r"C:\Windows\Prefetch",
    max_files: int = 200,
) -> Dict[str, Any]:
    """1. Parse Windows Prefetch (*.pf) files with native MAM\\x04 decompression."""
    if not prefetch_dir or not os.path.isdir(prefetch_dir):
        return {"status": "unavailable", "items": [], "findings": []}

    try:
        names = [n for n in os.listdir(prefetch_dir) if n.lower().endswith(".pf")]
    except PermissionError:
        return {"status": "admin_required", "items": [], "findings": []}
    except OSError:
        return {"status": "unavailable", "items": [], "findings": []}

    file_entries: List[Tuple[float, str, str]] = []
    for fname in names:
        fpath = os.path.join(prefetch_dir, fname)
        try:
            mtime = os.path.getmtime(fpath)
        except OSError:
            mtime = 0.0
        file_entries.append((mtime, fname, fpath))

    file_entries.sort(key=lambda x: x[0], reverse=True)
    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for mtime, fname, fpath in file_entries[:max_files]:
        parsed: Optional[Dict[str, Any]] = None
        try:
            with open(fpath, "rb") as fh:
                raw = fh.read(1024 * 1024)
            if raw[:4] == b"MAM\x04":
                decompressed = _decompress_mam_prefetch(raw)
                if decompressed:
                    parsed = _parse_scca_buffer(decompressed)
            elif raw[4:8] == b"SCCA":
                parsed = _parse_scca_buffer(raw)
        except (PermissionError, OSError):
            parsed = None

        if parsed and parsed.get("executable_name"):
            exe_name = str(parsed["executable_name"])
            pf_hash = str(parsed["prefetch_hash"])
            run_count = int(parsed.get("run_count") or 0)
            last_run = str(parsed.get("last_run_time") or "") or _mtime_to_iso(mtime)
        else:
            stem = fname[:-3]
            if "-" in stem:
                exe_part, hash_part = stem.rsplit("-", 1)
            else:
                exe_part, hash_part = stem, ""
            exe_name = exe_part
            pf_hash = hash_part
            run_count = 0
            last_run = _mtime_to_iso(mtime)

        matched_tool = _match_offensive_tool(exe_name)
        is_suspicious = matched_tool is not None
        risk_reason = f"Known offensive/exfil tool executed (Prefetch match: {matched_tool})" if matched_tool else ""

        items.append(
            {
                "executable_name": exe_name,
                "prefetch_hash": pf_hash,
                "run_count": run_count,
                "last_run_time": last_run,
                "file_path": fpath,
                "is_suspicious": is_suspicious,
                "risk_reason": risk_reason,
            }
        )

        if is_suspicious:
            mitre = ["T1059"]
            if matched_tool in ("mimikatz", "procdump", "nanodump", "lazagne"):
                mitre = ["T1003.001"]
            elif matched_tool in ("vssadmin", "wbadmin"):
                mitre = ["T1490"]
            elif matched_tool in ("rclone", "chisel", "ligolo", "ngrok"):
                mitre = ["T1567", "T1572"]
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Deep Forensic Artifact",
                    process_name=exe_name,
                    pid=None,
                    reason=f"Prefetch evidence of offensive/exfil tool '{exe_name}' (Run Count: {run_count}).",
                    evidence=f"{fpath} | Hash: {pf_hash} | Last Run: {last_run}",
                    mitre_techniques=mitre,
                )
            )

    return {"status": "ok", "items": items, "findings": findings}


# ---------------------------------------------------------------------------
# 2. Shimcache / AppCompatCache (Win10/11 10ts blocks)
# ---------------------------------------------------------------------------


def parse_shimcache_artifacts(
    raw_bytes: Optional[bytes] = None,
    path_exists_fn: Callable[[str], bool] = os.path.exists,
    max_items: int = 80,
) -> Dict[str, Any]:
    """2. Parse Windows 10/11 AppCompatCache (Shimcache) 10ts binary entries."""
    if raw_bytes is None:
        if winreg is None:
            return {"status": "unavailable", "items": [], "findings": []}
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache",
                0,
                winreg.KEY_READ,
            ) as key:
                val, _ = winreg.QueryValueEx(key, "AppCompatCache")
                if not isinstance(val, (bytes, bytearray)):
                    return {"status": "unavailable", "items": [], "findings": []}
                raw_bytes = bytes(val)
        except PermissionError:
            return {"status": "admin_required", "items": [], "findings": []}
        except (FileNotFoundError, OSError):
            return {"status": "unavailable", "items": [], "findings": []}

    idx = raw_bytes.find(b"10ts")
    if idx < 0:
        return {"status": "unsupported_format", "items": [], "findings": []}

    parsed_entries: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []
    seen_paths: Set[str] = set()
    total_len = len(raw_bytes)

    while idx + 14 <= total_len and raw_bytes[idx : idx + 4] == b"10ts":
        entry_data_size = struct.unpack_from("<I", raw_bytes, idx + 8)[0]
        next_idx = idx + 12 + entry_data_size
        if entry_data_size < 10 or next_idx > total_len or next_idx <= idx:
            break

        path_len = struct.unpack_from("<H", raw_bytes, idx + 12)[0]
        path_start = idx + 14
        path_end = path_start + path_len
        if path_end + 8 > next_idx:
            idx = next_idx
            continue

        raw_path = raw_bytes[path_start:path_end].decode("utf-16le", errors="ignore").rstrip("\x00")
        clean_path = _strip_nt_prefix(raw_path)
        ft = struct.unpack_from("<Q", raw_bytes, path_end)[0]
        last_mod = _filetime_to_iso(ft)
        idx = next_idx

        if not clean_path:
            continue
        low_key = clean_path.lower()
        if low_key in seen_paths:
            continue
        seen_paths.add(low_key)

        exists_on_disk = True
        if _DRIVE_PATH_RE.match(clean_path):
            try:
                exists_on_disk = bool(path_exists_fn(clean_path))
            except OSError:
                exists_on_disk = True

        in_staging = _is_staging_path(clean_path)
        matched_tool = _match_offensive_tool(os.path.basename(clean_path), full_path=clean_path)
        is_suspicious = False
        reasons: List[str] = []

        if in_staging and not exists_on_disk:
            is_suspicious = True
            reasons.append("Deleted staging-path binary in Shimcache (possible self-deletion)")
        if matched_tool:
            is_suspicious = True
            reasons.append(f"Offensive tool recorded in Shimcache ({matched_tool})")

        parsed_entries.append(
            {
                "path": clean_path,
                "last_modified": last_mod,
                "exists_on_disk": exists_on_disk,
                "is_suspicious": is_suspicious,
                "risk_reason": "; ".join(reasons),
            }
        )

        if is_suspicious:
            sev = "High" if (matched_tool or (in_staging and not exists_on_disk)) else "Medium"
            mitre = ["T1070.004", "T1059"] if not exists_on_disk else ["T1059"]
            findings.append(
                AnomalyFinding(
                    severity=sev,
                    category="Deep Forensic Artifact",
                    process_name=os.path.basename(clean_path) or clean_path,
                    pid=None,
                    reason="; ".join(reasons),
                    evidence=f"{clean_path} | Last Modified: {last_mod} | Exists: {exists_on_disk}",
                    mitre_techniques=mitre,
                )
            )

    parsed_entries.sort(key=lambda x: (0 if x["is_suspicious"] else 1, 0 if not x["exists_on_disk"] else 1))
    return {"status": "ok", "items": parsed_entries[:max_items], "findings": findings}


# ---------------------------------------------------------------------------
# 3. UserAssist ROT13
# ---------------------------------------------------------------------------


def _resolve_userassist_guids(path: str) -> str:
    for guid, resolved in _KNOWN_FOLDER_GUIDS.items():
        if path.upper().startswith(guid):
            return resolved + path[len(guid) :]
    return path


def parse_userassist_artifacts(
    entries: Optional[List[Tuple[str, bytes]]] = None,
    max_items: int = 80,
) -> Dict[str, Any]:
    """3. Parse HKCU UserAssist ROT13-encoded GUI execution entries."""
    raw_entries: List[Tuple[str, bytes]] = []
    if entries is not None:
        raw_entries = list(entries)
    else:
        if winreg is None:
            return {"status": "unavailable", "items": [], "findings": []}
        base_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base_path, 0, winreg.KEY_READ) as root:
                num_subkeys, _, _ = winreg.QueryInfoKey(root)
                for idx in range(num_subkeys):
                    guid_name = winreg.EnumKey(root, idx)
                    try:
                        with winreg.OpenKey(root, f"{guid_name}\\Count", 0, winreg.KEY_READ) as cnt_key:
                            _, num_vals, _ = winreg.QueryInfoKey(cnt_key)
                            for v_idx in range(num_vals):
                                vname, vdata, _ = winreg.EnumValue(cnt_key, v_idx)
                                if isinstance(vdata, (bytes, bytearray)):
                                    raw_entries.append((str(vname), bytes(vdata)))
                    except (FileNotFoundError, PermissionError, OSError):
                        continue
        except (FileNotFoundError, PermissionError, OSError):
            return {"status": "unavailable", "items": [], "findings": []}

    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for enc_name, blob in raw_entries:
        decoded_name = _resolve_userassist_guids(codecs.decode(enc_name, "rot_13"))
        if not decoded_name or decoded_name.upper().startswith("UEME_CTLSESSION"):
            continue
        run_count = 0
        last_run = ""
        if len(blob) >= 72:
            run_count = struct.unpack_from("<I", blob, 4)[0]
            ft = struct.unpack_from("<Q", blob, 60)[0]
            last_run = _filetime_to_iso(ft)
        elif len(blob) >= 16:
            run_count = max(0, struct.unpack_from("<I", blob, 4)[0] - 5)
            ft = struct.unpack_from("<Q", blob, 8)[0]
            last_run = _filetime_to_iso(ft)

        in_staging = _is_staging_path(decoded_name)
        off_tool = _match_offensive_tool(os.path.basename(decoded_name), full_path=decoded_name)
        rmm_tool = _match_remote_access_tool(decoded_name)
        is_suspicious = bool(in_staging or off_tool or rmm_tool)

        reasons: List[str] = []
        if off_tool:
            reasons.append(f"Offensive tool executed via GUI ({off_tool})")
        if rmm_tool:
            reasons.append(f"Remote access / RMM tool executed via GUI ({rmm_tool})")
        if in_staging:
            reasons.append("GUI execution from high-risk staging directory")

        items.append(
            {
                "target": decoded_name,
                "run_count": int(run_count),
                "last_run": last_run,
                "is_suspicious": is_suspicious,
                "risk_reason": "; ".join(reasons),
            }
        )

        if off_tool or in_staging:
            findings.append(
                AnomalyFinding(
                    severity="High" if off_tool else "Medium",
                    category="Deep Forensic Artifact",
                    process_name=os.path.basename(decoded_name) or decoded_name,
                    pid=None,
                    reason=f"UserAssist: {'; '.join(reasons)} (Run Count: {run_count}).",
                    evidence=f"{decoded_name} | Last Run: {last_run}",
                    mitre_techniques=["T1204.002", "T1059"],
                )
            )

    items.sort(key=lambda x: (0 if x["is_suspicious"] else 1, -x["run_count"]))
    return {"status": "ok", "items": items[:max_items], "findings": findings}


# ---------------------------------------------------------------------------
# 4. Recent .lnk & UNC Targets
# ---------------------------------------------------------------------------


def parse_recent_lnk_artifacts(
    recent_dir: Optional[str] = None,
    max_files: int = 120,
) -> Dict[str, Any]:
    """4. Scan %APPDATA%\\Microsoft\\Windows\\Recent\\*.lnk via safe binary path/UNC extraction."""
    if recent_dir is None:
        appdata = os.environ.get("APPDATA", "")
        recent_dir = os.path.join(appdata, r"Microsoft\Windows\Recent") if appdata else ""

    if not recent_dir or not os.path.isdir(recent_dir):
        return {"status": "unavailable", "items": [], "findings": []}

    try:
        lnk_files = [
            os.path.join(recent_dir, n)
            for n in os.listdir(recent_dir)
            if n.lower().endswith(".lnk")
        ]
    except (PermissionError, OSError):
        return {"status": "unavailable", "items": [], "findings": []}

    lnk_files.sort(key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0.0, reverse=True)
    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []
    suspicious_script_dump_exts = (".ps1", ".vbs", ".hta", ".bat", ".cmd", ".dmp")
    archive_exts = (".7z", ".rar", ".zip")

    for fpath in lnk_files[:max_files]:
        try:
            mtime = os.path.getmtime(fpath)
            with open(fpath, "rb") as fh:
                blob = fh.read(512 * 1024)
        except (PermissionError, OSError):
            continue

        structured = _parse_lnk_target_paths(blob)
        extracted = structured if structured else _extract_paths_from_binary(blob, max_results=10)
        target = extracted[0] if extracted else os.path.basename(fpath)
        # Prefer UNC path if present, otherwise prefer a more specific full file path over a parent folder prefix
        unc_cand = next((c for c in extracted if c.startswith("\\\\")), None)
        if unc_cand is not None:
            target = unc_cand
        elif extracted:
            target_prefix = target.rstrip("\\").lower() + "\\"
            for cand in extracted[1:]:
                if cand.lower().startswith(target_prefix) and len(cand) > len(target):
                    target = cand
                    target_prefix = target.rstrip("\\").lower() + "\\"

        ts = _mtime_to_iso(mtime)
        is_unc_admin = any(UNC_ADMIN_SHARE_RE.search(c) for c in extracted)

        def _is_suspicious_lnk_candidate(cand: str) -> bool:
            if _match_offensive_tool(os.path.basename(cand), full_path=cand) is not None:
                return True
            low_c = cand.replace("/", "\\").lower()
            if low_c.endswith(suspicious_script_dump_exts) and _is_staging_path(cand):
                return True
            if low_c.endswith(archive_exts):
                base_c = os.path.basename(low_c)
                if "\\downloads\\" in low_c and "\\temp\\" not in low_c and "\\users\\public\\" not in low_c:
                    return any(kw in base_c for kw in SUSPICIOUS_ARCHIVE_KEYWORDS)
                return _is_staging_path(cand)
            return False

        is_susp_target = any(_is_suspicious_lnk_candidate(c) for c in extracted)
        is_suspicious = is_unc_admin or is_susp_target
        reasons: List[str] = []
        if is_unc_admin:
            reasons.append("Administrative UNC share accessed via Recent LNK")
        if is_susp_target:
            reasons.append("Suspicious script/dump/archive or offensive tool target in Recent LNK")

        items.append(
            {
                "lnk_name": os.path.basename(fpath),
                "target": target,
                "timestamp": ts,
                "is_suspicious": is_suspicious,
                "risk_reason": "; ".join(reasons),
            }
        )

        if is_suspicious:
            mitre = ["T1021.002"] if is_unc_admin else ["T1074.001"]
            findings.append(
                AnomalyFinding(
                    severity="High" if is_unc_admin else "Medium",
                    category="Deep Forensic Artifact",
                    process_name=os.path.basename(fpath),
                    pid=None,
                    reason="; ".join(reasons),
                    evidence=f"{target} (LNK: {fpath})",
                    mitre_techniques=mitre,
                )
            )

    items.sort(key=lambda x: (0 if x["is_suspicious"] else 1, x["timestamp"]), reverse=False)
    return {"status": "ok", "items": items[:60], "findings": findings}


# ---------------------------------------------------------------------------
# 5. RunMRU (Win+R) & Explorer TypedPaths
# ---------------------------------------------------------------------------


def parse_runmru_and_typed_paths(
    runmru_values: Optional[Dict[str, str]] = None,
    typed_paths_values: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """5. Parse Win+R RunMRU and Explorer TypedPaths for ClickFix / LOLBin / UNC abuse."""
    if runmru_values is None:
        runmru_values = {}
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
                    0,
                    winreg.KEY_READ,
                ) as key:
                    _, num_vals, _ = winreg.QueryInfoKey(key)
                    for idx in range(num_vals):
                        name, val, _ = winreg.EnumValue(key, idx)
                        if name.lower() != "mrulist" and isinstance(val, str):
                            runmru_values[name] = val
            except (FileNotFoundError, PermissionError, OSError):
                pass

    if typed_paths_values is None:
        typed_paths_values = {}
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
                    0,
                    winreg.KEY_READ,
                ) as key:
                    _, num_vals, _ = winreg.QueryInfoKey(key)
                    for idx in range(num_vals):
                        name, val, _ = winreg.EnumValue(key, idx)
                        if isinstance(val, str):
                            typed_paths_values[name] = val
            except (FileNotFoundError, PermissionError, OSError):
                pass

    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for key_name, raw_cmd in runmru_values.items():
        if key_name.lower() == "mrulist":
            continue
        cmd = raw_cmd.rstrip("\\1").strip() if raw_cmd.endswith("\\1") else raw_cmd.strip()
        if not cmd:
            continue
        is_suspicious = bool(RUNMRU_SUSPICIOUS_RE.search(cmd))
        reason = "ClickFix / LOLBin or admin UNC share executed via Win+R RunMRU" if is_suspicious else ""
        items.append(
            {
                "source": "RunMRU",
                "entry": key_name,
                "value": cmd,
                "is_suspicious": is_suspicious,
                "risk_reason": reason,
            }
        )
        if is_suspicious:
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Deep Forensic Artifact",
                    process_name="explorer.exe (RunMRU)",
                    pid=None,
                    reason=reason,
                    evidence=cmd,
                    mitre_techniques=["T1204.002", "T1059"],
                )
            )

    for key_name, raw_path in typed_paths_values.items():
        val = (raw_path or "").strip()
        if not val:
            continue
        is_suspicious = bool(RUNMRU_SUSPICIOUS_RE.search(val))
        reason = "Suspicious UNC admin share or LOLBin URL entered in Explorer TypedPaths" if is_suspicious else ""
        items.append(
            {
                "source": "TypedPaths",
                "entry": key_name,
                "value": val,
                "is_suspicious": is_suspicious,
                "risk_reason": reason,
            }
        )
        if is_suspicious:
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Deep Forensic Artifact",
                    process_name="explorer.exe (TypedPaths)",
                    pid=None,
                    reason=reason,
                    evidence=val,
                    mitre_techniques=["T1204.002", "T1059"],
                )
            )

    return {"status": "ok", "items": items, "findings": findings}


# ---------------------------------------------------------------------------
# 6. PowerShell ConsoleHost_history.txt (Tail 500 lines / 128 KB cap)
# ---------------------------------------------------------------------------


def parse_psreadline_history(
    history_path: Optional[str] = None,
) -> Dict[str, Any]:
    """6. Read tail (last 500 lines, capped at 128 KB) of PSReadLine ConsoleHost_history.txt."""
    if history_path is None:
        appdata = os.environ.get("APPDATA", "")
        history_path = (
            os.path.join(appdata, r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt")
            if appdata
            else ""
        )

    if not history_path or not os.path.isfile(history_path):
        return {"status": "unavailable", "items": [], "findings": []}

    try:
        mtime = os.path.getmtime(history_path)
        size = os.path.getsize(history_path)
        max_bytes = 128 * 1024
        with open(history_path, "rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
            raw_data = fh.read(max_bytes)
        text = raw_data.decode("utf-8", errors="replace")
    except (PermissionError, OSError):
        return {"status": "unavailable", "items": [], "findings": []}

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()][-500:]
    ts = _mtime_to_iso(mtime)
    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for cmd_line in lines:
        matched = [label for label, pat in PS_HISTORY_RULES if pat.search(cmd_line)]
        is_suspicious = bool(matched)
        reason = f"Suspicious PowerShell history indicator: {', '.join(matched)}" if matched else ""
        items.append(
            {
                "command": cmd_line[:400],
                "timestamp": ts,
                "is_suspicious": is_suspicious,
                "risk_reason": reason,
            }
        )
        if is_suspicious:
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Deep Forensic Artifact",
                    process_name="powershell.exe (PSReadLine)",
                    pid=None,
                    reason=reason,
                    evidence=cmd_line[:400],
                    mitre_techniques=["T1059.001"],
                )
            )

    # Keep all suspicious + last 20 normal lines
    susp_items = [i for i in items if i["is_suspicious"]]
    normal_items = [i for i in items if not i["is_suspicious"]][-20:]
    return {"status": "ok", "items": susp_items + normal_items, "findings": findings[:25]}


# ---------------------------------------------------------------------------
# 7. PCA (Compatibility Assistant\Store) & MUICache
# ---------------------------------------------------------------------------


def parse_pca_and_muicache(
    pca_entries: Optional[List[str]] = None,
    muicache_entries: Optional[List[str]] = None,
    path_exists_fn: Callable[[str], bool] = os.path.exists,
    max_items: int = 80,
) -> Dict[str, Any]:
    """7. Parse Program Compatibility Assistant (Store) and Shell MUICache."""
    if pca_entries is None:
        pca_entries = []
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
                    0,
                    winreg.KEY_READ,
                ) as key:
                    _, num_vals, _ = winreg.QueryInfoKey(key)
                    for idx in range(num_vals):
                        name, _, _ = winreg.EnumValue(key, idx)
                        if name and _DRIVE_PATH_RE.match(name):
                            pca_entries.append(name)
            except (FileNotFoundError, PermissionError, OSError):
                pass

    if muicache_entries is None:
        muicache_entries = []
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
                    0,
                    winreg.KEY_READ,
                ) as key:
                    _, num_vals, _ = winreg.QueryInfoKey(key)
                    for idx in range(num_vals):
                        name, _, _ = winreg.EnumValue(key, idx)
                        if not name or name.lower() == "langid":
                            continue
                        clean = re.sub(r"(?i)\.(?:FriendlyAppName|ApplicationCompany)$", "", name).strip()
                        if _DRIVE_PATH_RE.match(clean):
                            muicache_entries.append(clean)
            except (FileNotFoundError, PermissionError, OSError):
                pass

    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []
    seen: Set[Tuple[str, str]] = set()

    for src, path_list in (("PCA", pca_entries), ("MUICache", muicache_entries)):
        for p in path_list:
            clean_p = p.strip()
            key = (src, clean_p.lower())
            if not clean_p or key in seen:
                continue
            seen.add(key)

            exists = True
            if _DRIVE_PATH_RE.match(clean_p):
                try:
                    exists = bool(path_exists_fn(clean_p))
                except OSError:
                    exists = True

            in_staging = _is_staging_path(clean_p)
            off_tool = _match_offensive_tool(os.path.basename(clean_p), full_path=clean_p)
            is_suspicious = (in_staging and not exists) or (off_tool is not None)
            reasons: List[str] = []
            if in_staging and not exists:
                reasons.append(f"Deleted staging-path binary recorded in {src}")
            if off_tool:
                reasons.append(f"Offensive tool recorded in {src} ({off_tool})")

            items.append(
                {
                    "source": src,
                    "path": clean_p,
                    "exists_on_disk": exists,
                    "is_suspicious": is_suspicious,
                    "risk_reason": "; ".join(reasons),
                }
            )

            if is_suspicious:
                findings.append(
                    AnomalyFinding(
                        severity="High" if off_tool else "Medium",
                        category="Deep Forensic Artifact",
                        process_name=os.path.basename(clean_p) or clean_p,
                        pid=None,
                        reason="; ".join(reasons),
                        evidence=f"{src}: {clean_p} | Exists: {exists}",
                        mitre_techniques=["T1070.004"],
                    )
                )

    items.sort(key=lambda x: (0 if x["is_suspicious"] else 1, 0 if not x["exists_on_disk"] else 1))
    return {"status": "ok", "items": items[:max_items], "findings": findings}


# ---------------------------------------------------------------------------
# 8. Outbound RDP History & MountPoints2 SMB Shares
# ---------------------------------------------------------------------------


def parse_lateral_movement_artifacts(
    rdp_default: Optional[Dict[str, str]] = None,
    rdp_servers: Optional[Dict[str, str]] = None,
    mountpoints2: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """8. Parse Outbound RDP MRU/Servers and MountPoints2 SMB shares."""
    if rdp_default is None:
        rdp_default = {}
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Terminal Server Client\Default",
                    0,
                    winreg.KEY_READ,
                ) as key:
                    _, num_vals, _ = winreg.QueryInfoKey(key)
                    for idx in range(num_vals):
                        name, val, _ = winreg.EnumValue(key, idx)
                        if name.upper().startswith("MRU") and isinstance(val, str):
                            rdp_default[name] = val
            except (FileNotFoundError, PermissionError, OSError):
                pass

    if rdp_servers is None:
        rdp_servers = {}
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Terminal Server Client\Servers",
                    0,
                    winreg.KEY_READ,
                ) as root:
                    num_sub, _, _ = winreg.QueryInfoKey(root)
                    for idx in range(num_sub):
                        host = winreg.EnumKey(root, idx)
                        hint = ""
                        try:
                            with winreg.OpenKey(root, host, 0, winreg.KEY_READ) as sk:
                                val, _ = winreg.QueryValueEx(sk, "UsernameHint")
                                hint = str(val or "")
                        except (FileNotFoundError, OSError):
                            pass
                        rdp_servers[host] = hint
            except (FileNotFoundError, PermissionError, OSError):
                pass

    if mountpoints2 is None:
        mountpoints2 = []
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2",
                    0,
                    winreg.KEY_READ,
                ) as root:
                    num_sub, _, _ = winreg.QueryInfoKey(root)
                    for idx in range(num_sub):
                        sub = winreg.EnumKey(root, idx)
                        if sub.startswith("##"):
                            mountpoints2.append(sub)
            except (FileNotFoundError, PermissionError, OSError):
                pass

    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []
    seen_rdp: Set[str] = set()

    for mru_key, target_host in rdp_default.items():
        host = target_host.strip()
        if not host:
            continue
        seen_rdp.add(host.lower())
        items.append(
            {
                "source": "RDP History",
                "target": host,
                "details": f"Outbound RDP target ({mru_key})",
                "is_suspicious": False,
                "risk_reason": "",
            }
        )

    for host, username_hint in rdp_servers.items():
        if host.lower() in seen_rdp and not username_hint:
            continue
        items.append(
            {
                "source": "RDP History",
                "target": host,
                "details": f"UsernameHint: {username_hint}" if username_hint else "Outbound RDP server",
                "is_suspicious": False,
                "risk_reason": "",
            }
        )

    for raw_mp in mountpoints2:
        if not raw_mp.startswith("##"):
            continue
        parts = [p for p in raw_mp[2:].split("#") if p]
        if len(parts) < 2:
            continue
        unc_path = "\\\\" + "\\".join(parts)
        share_name = parts[1].upper()
        is_admin_share = share_name in ("C$", "ADMIN$", "IPC$")
        reason = f"Administrative SMB share mounted ({unc_path})" if is_admin_share else ""
        items.append(
            {
                "source": "MountPoints2",
                "target": unc_path,
                "details": reason or "Mounted SMB share history",
                "is_suspicious": is_admin_share,
                "risk_reason": reason,
            }
        )
        if is_admin_share:
            findings.append(
                AnomalyFinding(
                    severity="High" if share_name in ("C$", "ADMIN$") else "Medium",
                    category="Deep Forensic Artifact",
                    process_name="MountPoints2",
                    pid=None,
                    reason=f"Lateral movement indicator: {reason}.",
                    evidence=unc_path,
                    mitre_techniques=["T1021.002"],
                )
            )

    return {"status": "ok", "items": items, "findings": findings}


# ---------------------------------------------------------------------------
# 9. Mark-of-the-Web Zone.Identifier ADS
# ---------------------------------------------------------------------------


def parse_motw_downloads(
    scan_dirs: Optional[List[str]] = None,
    read_ads_fn: Optional[Callable[[str], Optional[str]]] = None,
    max_files: int = 50,
) -> Dict[str, Any]:
    """9. Inspect NTFS Zone.Identifier ADS on Downloads, TEMP, and Public risky files."""
    if scan_dirs is None:
        home = os.path.expanduser("~")
        temp_dir = os.environ.get("TEMP", "")
        scan_dirs = [
            os.path.join(home, "Downloads"),
            temp_dir,
            r"C:\Users\Public",
        ]

    candidates: List[Tuple[float, str, str]] = []
    for folder in scan_dirs:
        if not folder or not os.path.isdir(folder):
            continue
        try:
            for fname in os.listdir(folder):
                ext = os.path.splitext(fname)[1].lower()
                if ext not in MOTW_RISKY_EXTENSIONS:
                    continue
                fpath = os.path.join(folder, fname)
                if not os.path.isfile(fpath):
                    continue
                try:
                    mtime = os.path.getmtime(fpath)
                except OSError:
                    mtime = 0.0
                candidates.append((mtime, fpath, ext))
        except (PermissionError, OSError):
            continue

    candidates.sort(key=lambda x: x[0], reverse=True)
    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for mtime, fpath, ext in candidates[:max_files]:
        ads_text: Optional[str] = None
        if read_ads_fn is not None:
            try:
                ads_text = read_ads_fn(fpath)
            except Exception:
                ads_text = None
        elif os.name == "nt":
            try:
                with open(f"{fpath}:Zone.Identifier", "r", encoding="utf-8", errors="replace") as fh:
                    ads_text = fh.read()
            except (FileNotFoundError, PermissionError, OSError):
                ads_text = None

        if not ads_text:
            continue

        kv: Dict[str, str] = {}
        for line in ads_text.replace("\x00", "").splitlines():
            if "=" in line and not line.strip().startswith("["):
                k, v = line.split("=", 1)
                kv[k.replace("\x00", "").strip()] = v.replace("\x00", "").strip()

        zone_id = kv.get("ZoneId", "").replace("\x00", "").strip()
        host_url = kv.get("HostUrl", "").replace("\x00", "").strip()
        referrer_url = kv.get("ReferrerUrl", "").replace("\x00", "").strip()
        if zone_id != "3" and not host_url:
            continue

        raw_ip = _is_raw_non_loopback_ip_url(host_url) or _is_raw_non_loopback_ip_url(referrer_url)
        risky_script = ext in MOTW_HIGH_RISK_SCRIPT_EXEC
        is_suspicious = raw_ip or risky_script

        reasons: List[str] = []
        if raw_ip:
            reasons.append("Downloaded directly from raw IP address URL")
        if risky_script:
            reasons.append(f"High-risk script/container ({ext}) downloaded from Internet (ZoneId=3)")

        ts = _mtime_to_iso(mtime)
        items.append(
            {
                "path": fpath,
                "zone_id": zone_id,
                "host_url": host_url,
                "referrer_url": referrer_url,
                "timestamp": ts,
                "is_suspicious": is_suspicious,
                "risk_reason": "; ".join(reasons),
            }
        )

        if is_suspicious:
            findings.append(
                AnomalyFinding(
                    severity="High" if raw_ip else "Medium",
                    category="Deep Forensic Artifact",
                    process_name=os.path.basename(fpath),
                    pid=None,
                    reason="; ".join(reasons),
                    evidence=f"{fpath} | HostUrl: {host_url or 'N/A'} | Referrer: {referrer_url or 'N/A'}",
                    mitre_techniques=["T1105", "T1566"],
                )
            )

    return {"status": "ok", "items": items, "findings": findings}


# ---------------------------------------------------------------------------
# 10. Windows Defender Exclusions Tampering
# ---------------------------------------------------------------------------


def check_defender_exclusions(
    exclusions: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, Any]:
    """10. Audit HKLM Windows Defender Exclusions for overly broad/high-risk evasion."""
    if exclusions is None:
        exclusions = {"paths": [], "processes": [], "extensions": []}
        if winreg is None:
            return {"status": "unavailable", "exclusions": exclusions, "findings": []}
        base = r"SOFTWARE\Microsoft\Windows Defender\Exclusions"
        any_access_denied = False
        for sub_key, bucket in (("Paths", "paths"), ("Processes", "processes"), ("Extensions", "extensions")):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{base}\\{sub_key}", 0, winreg.KEY_READ) as key:
                    _, num_vals, _ = winreg.QueryInfoKey(key)
                    for idx in range(num_vals):
                        name, _, _ = winreg.EnumValue(key, idx)
                        if name:
                            exclusions[bucket].append(str(name))
            except PermissionError:
                any_access_denied = True
            except (FileNotFoundError, OSError):
                continue
        if any_access_denied and not any(exclusions.values()):
            return {"status": "admin_required", "exclusions": exclusions, "findings": []}

    findings: List[AnomalyFinding] = []
    flagged: List[Dict[str, str]] = []

    for p in exclusions.get("paths") or []:
        norm = p.strip().rstrip("\\").lower()
        if norm in DEFENDER_BROAD_PATHS or f"{norm}\\" in DEFENDER_BROAD_PATHS or _is_staging_path(p + "\\"):
            flagged.append({"type": "Path", "value": p})
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Defense Evasion",
                    process_name="Windows Defender",
                    pid=None,
                    reason=f"Overly broad or high-risk Windows Defender Path exclusion: '{p}'.",
                    evidence=f"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths -> {p}",
                    mitre_techniques=["T1562.001"],
                )
            )

    for ext in exclusions.get("extensions") or []:
        if ext.strip().lower() in DEFENDER_RISKY_EXTENSIONS:
            flagged.append({"type": "Extension", "value": ext})
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Defense Evasion",
                    process_name="Windows Defender",
                    pid=None,
                    reason=f"High-risk Windows Defender Extension exclusion: '{ext}'.",
                    evidence=f"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions -> {ext}",
                    mitre_techniques=["T1562.001"],
                )
            )

    for proc in exclusions.get("processes") or []:
        if os.path.basename(proc.strip()).lower() in DEFENDER_RISKY_PROCESSES:
            flagged.append({"type": "Process", "value": proc})
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Defense Evasion",
                    process_name=os.path.basename(proc.strip()),
                    pid=None,
                    reason=f"High-risk Windows Defender Process exclusion: '{proc}'.",
                    evidence=f"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes -> {proc}",
                    mitre_techniques=["T1562.001"],
                )
            )

    return {"status": "ok", "exclusions": exclusions, "flagged": flagged, "findings": findings}


# ---------------------------------------------------------------------------
# 11. Jump Lists (AutomaticDestinations & CustomDestinations)
# ---------------------------------------------------------------------------


def parse_jumplist_artifacts(
    jumplist_dirs: Optional[List[str]] = None,
    max_files: int = 60,
) -> Dict[str, Any]:
    """11. Extract paths and UNC shares from AutomaticDestinations and CustomDestinations."""
    if jumplist_dirs is None:
        appdata = os.environ.get("APPDATA", "")
        jumplist_dirs = (
            [
                os.path.join(appdata, r"Microsoft\Windows\Recent\AutomaticDestinations"),
                os.path.join(appdata, r"Microsoft\Windows\Recent\CustomDestinations"),
            ]
            if appdata
            else []
        )

    files: List[Tuple[float, str]] = []
    for d in jumplist_dirs:
        if not d or not os.path.isdir(d):
            continue
        try:
            for fname in os.listdir(d):
                low = fname.lower()
                if low.endswith(".automaticdestinations-ms") or low.endswith(".customdestinations-ms"):
                    fpath = os.path.join(d, fname)
                    try:
                        mtime = os.path.getmtime(fpath)
                    except OSError:
                        mtime = 0.0
                    files.append((mtime, fpath))
        except (PermissionError, OSError):
            continue

    files.sort(key=lambda x: x[0], reverse=True)
    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []
    seen_targets: Set[str] = set()
    script_exec_exts = (".exe", ".ps1", ".vbs", ".hta", ".bat", ".cmd", ".js", ".msi")

    for mtime, fpath in files[:max_files]:
        try:
            with open(fpath, "rb") as fh:
                blob = fh.read(2 * 1024 * 1024)
        except (PermissionError, OSError):
            continue

        ts = _mtime_to_iso(mtime)
        extracted = _extract_paths_from_binary(blob, max_results=20)
        for cand in extracted:
            low_cand = cand.lower()
            if low_cand in seen_targets:
                continue
            seen_targets.add(low_cand)

            is_unc_admin = bool(UNC_ADMIN_SHARE_RE.search(cand))
            is_staging_exec = _is_staging_path(cand) and low_cand.endswith(script_exec_exts)
            is_suspicious = is_unc_admin or is_staging_exec

            reasons: List[str] = []
            if is_unc_admin:
                reasons.append("Administrative UNC share recorded in Jump List")
            if is_staging_exec:
                reasons.append("Staging-path executable/script recorded in Jump List")

            items.append(
                {
                    "jumplist_file": os.path.basename(fpath),
                    "target": cand,
                    "timestamp": ts,
                    "is_suspicious": is_suspicious,
                    "risk_reason": "; ".join(reasons),
                }
            )

            if is_suspicious:
                findings.append(
                    AnomalyFinding(
                        severity="High" if is_unc_admin else "Medium",
                        category="Deep Forensic Artifact",
                        process_name=os.path.basename(cand) or "JumpList",
                        pid=None,
                        reason="; ".join(reasons),
                        evidence=f"{cand} (JumpList: {os.path.basename(fpath)})",
                        mitre_techniques=["T1021.002"] if is_unc_admin else ["T1059"],
                    )
                )

    items.sort(key=lambda x: (0 if x["is_suspicious"] else 1, x["timestamp"]))
    return {"status": "ok", "items": items[:60], "findings": findings}


# ---------------------------------------------------------------------------
# 12. Recycle Bin $I Metadata
# ---------------------------------------------------------------------------


def _parse_recycle_i_bytes(data: bytes) -> Optional[Dict[str, Any]]:
    """Parse Windows Vista/7/8 (v1) and Win10/11 (v2) $I metadata header."""
    if len(data) < 28:
        return None
    version, orig_size, del_ft = struct.unpack_from("<QQQ", data, 0)
    if version == 1:
        raw_path = data[24:544]
        orig_path = raw_path.decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()
    elif version == 2:
        char_len = struct.unpack_from("<I", data, 24)[0]
        byte_len = min(char_len * 2, len(data) - 28)
        raw_path = data[28 : 28 + byte_len]
        orig_path = raw_path.decode("utf-16le", errors="ignore").rstrip("\x00").strip()
    else:
        return None

    return {
        "version": int(version),
        "original_size": int(orig_size),
        "deleted_time": _filetime_to_iso(del_ft),
        "original_path": orig_path,
    }


def parse_recycle_bin_artifacts(
    recycle_root: str = r"C:\$Recycle.Bin",
    max_items: int = 80,
) -> Dict[str, Any]:
    """12. Parse C:\\$Recycle.Bin\\*\\$I* deleted file metadata headers."""
    if not recycle_root or not os.path.isdir(recycle_root):
        return {"status": "unavailable", "items": [], "findings": []}

    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []
    risky_exts = (".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".hta", ".js", ".dmp")

    try:
        sid_dirs = os.listdir(recycle_root)
    except (PermissionError, OSError):
        return {"status": "admin_required", "items": [], "findings": []}

    for sid_name in sid_dirs:
        sid_path = os.path.join(recycle_root, sid_name)
        if not os.path.isdir(sid_path):
            continue
        try:
            entries = [n for n in os.listdir(sid_path) if n.startswith("$I")]
        except (PermissionError, OSError):
            continue

        for fname in entries[:max_items]:
            fpath = os.path.join(sid_path, fname)
            try:
                with open(fpath, "rb") as fh:
                    raw = fh.read(2048)
            except (PermissionError, OSError):
                continue

            parsed = _parse_recycle_i_bytes(raw)
            if not parsed or not parsed.get("original_path"):
                continue

            orig_path = str(parsed["original_path"])
            low_p = orig_path.lower()
            off_tool = _match_offensive_tool(os.path.basename(orig_path), full_path=orig_path)
            is_dmp = low_p.endswith(".dmp")
            is_staging_exec = _is_staging_path(orig_path) and low_p.endswith(risky_exts)
            is_suspicious = bool(off_tool or is_dmp or is_staging_exec)

            reasons: List[str] = []
            if off_tool:
                reasons.append(f"Deleted offensive tool in Recycle Bin ({off_tool})")
            if is_dmp:
                reasons.append("Deleted memory dump (.dmp) file in Recycle Bin")
            if is_staging_exec:
                reasons.append("Deleted executable/script from staging directory")

            items.append(
                {
                    "sid": sid_name,
                    "original_path": orig_path,
                    "original_size": parsed["original_size"],
                    "deleted_time": parsed["deleted_time"],
                    "is_suspicious": is_suspicious,
                    "risk_reason": "; ".join(reasons),
                }
            )

            if is_suspicious:
                findings.append(
                    AnomalyFinding(
                        severity="High" if (off_tool or is_dmp) else "Medium",
                        category="Deep Forensic Artifact",
                        process_name=os.path.basename(orig_path) or orig_path,
                        pid=None,
                        reason="; ".join(reasons),
                        evidence=f"Recycle Bin ({sid_name}): {orig_path} | Deleted: {parsed['deleted_time']}",
                        mitre_techniques=["T1070.004"],
                    )
                )

    items.sort(key=lambda x: (0 if x["is_suspicious"] else 1, x["deleted_time"]))
    return {"status": "ok", "items": items[:max_items], "findings": findings}


# ---------------------------------------------------------------------------
# 13. Windows Firewall Rules Tampering
# ---------------------------------------------------------------------------


def check_firewall_rules(
    rules: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """13. Audit FirewallRules for Action=Allow rules targeting staging apps or LOLBins."""
    if rules is None:
        rules = {}
        if winreg is None:
            return {"status": "unavailable", "items": [], "findings": []}
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
                0,
                winreg.KEY_READ,
            ) as key:
                _, num_vals, _ = winreg.QueryInfoKey(key)
                for idx in range(num_vals):
                    name, val, _ = winreg.EnumValue(key, idx)
                    if isinstance(val, str):
                        rules[name] = val
        except PermissionError:
            return {"status": "admin_required", "items": [], "findings": []}
        except (FileNotFoundError, OSError):
            return {"status": "unavailable", "items": [], "findings": []}

    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for rule_id, rule_str in rules.items():
        fields: Dict[str, str] = {}
        for part in rule_str.split("|"):
            if "=" in part:
                k, v = part.split("=", 1)
                fields[k.strip()] = v.strip()

        if fields.get("Action", "").lower() != "allow":
            continue
        if fields.get("Active", "TRUE").lower() == "false":
            continue

        app_path = fields.get("App", "")
        rule_name = fields.get("Name", rule_id)
        direction = fields.get("Dir", "")
        lport = fields.get("LPort", "")
        if not app_path:
            continue

        expanded_app = os.path.expandvars(app_path)
        app_base = os.path.basename(expanded_app).lower()
        in_staging = _is_staging_path(expanded_app)
        is_lolbin = app_base in FIREWALL_LOLBINS
        if not (in_staging or is_lolbin):
            continue

        reason = (
            f"Firewall Allow rule ({direction or 'Any'}) for LOLBin '{app_base}'"
            if is_lolbin
            else f"Firewall Allow rule ({direction or 'Any'}) for staging-path executable '{expanded_app}'"
        )
        items.append(
            {
                "rule_name": rule_name,
                "app": expanded_app,
                "direction": direction,
                "lport": lport,
                "is_suspicious": True,
                "risk_reason": reason,
            }
        )
        findings.append(
            AnomalyFinding(
                severity="High" if is_lolbin else "Medium",
                category="Defense Evasion",
                process_name=app_base or rule_name,
                pid=None,
                reason=reason,
                evidence=f"Rule: {rule_name} | App: {expanded_app} | Dir: {direction} | LPort: {lport or '*'}",
                mitre_techniques=["T1562.004"],
            )
        )

    return {"status": "ok", "items": items[:50], "findings": findings}


# ---------------------------------------------------------------------------
# 14. WER Crash Reports (Report.wer)
# ---------------------------------------------------------------------------


def parse_wer_crash_reports(
    wer_dirs: Optional[List[str]] = None,
    path_exists_fn: Callable[[str], bool] = os.path.exists,
    max_reports: int = 60,
) -> Dict[str, Any]:
    """14. Parse Windows Error Reporting Report.wer files for crashed staging/deleted binaries."""
    if wer_dirs is None:
        wer_dirs = [
            r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive",
            r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue",
        ]

    report_files: List[Tuple[float, str]] = []
    for base_dir in wer_dirs:
        if not base_dir or not os.path.isdir(base_dir):
            continue
        try:
            for sub in os.listdir(base_dir):
                rpath = os.path.join(base_dir, sub, "Report.wer")
                if os.path.isfile(rpath):
                    try:
                        mtime = os.path.getmtime(rpath)
                    except OSError:
                        mtime = 0.0
                    report_files.append((mtime, rpath))
        except (PermissionError, OSError):
            continue

    report_files.sort(key=lambda x: x[0], reverse=True)
    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for mtime, rpath in report_files[:max_reports]:
        try:
            with open(rpath, "rb") as fh:
                raw = fh.read(64 * 1024)
            if raw.startswith(b"\xff\xfe") or b"\x00" in raw[:200]:
                text = raw.decode("utf-16le", errors="ignore")
            else:
                text = raw.decode("utf-8", errors="replace")
        except (PermissionError, OSError):
            continue

        fields: Dict[str, str] = {}
        for line in text.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                k = k.strip().lstrip("\ufeff")
                if k in ("AppPath", "OriginalFileName", "EventTime", "AppName"):
                    fields[k] = v.strip()

        app_path = fields.get("AppPath", "")
        orig_name = fields.get("OriginalFileName") or fields.get("AppName") or os.path.basename(app_path)
        ev_time_raw = fields.get("EventTime", "")
        ev_time = _filetime_to_iso(int(ev_time_raw)) if ev_time_raw.isdigit() else _mtime_to_iso(mtime)
        if not app_path and not orig_name:
            continue

        exists = True
        if app_path and _DRIVE_PATH_RE.match(app_path):
            try:
                exists = bool(path_exists_fn(app_path))
            except OSError:
                exists = True

        in_staging = _is_staging_path(app_path)
        in_benign_servicing = _is_wer_benign_servicing_path(app_path)
        deleted_non_servicing = bool(app_path) and not exists and not in_benign_servicing
        is_suspicious = in_staging or deleted_non_servicing
        reasons: List[str] = []
        if in_staging:
            reasons.append("Crashed binary executed from high-risk staging directory")
        if deleted_non_servicing:
            reasons.append("Crashed binary no longer exists on disk")

        items.append(
            {
                "app_path": app_path or orig_name,
                "original_filename": orig_name,
                "event_time": ev_time,
                "exists_on_disk": exists,
                "is_suspicious": is_suspicious,
                "risk_reason": "; ".join(reasons),
            }
        )

        if is_suspicious:
            findings.append(
                AnomalyFinding(
                    severity="High" if (in_staging and not exists) else "Medium",
                    category="Deep Forensic Artifact",
                    process_name=orig_name or os.path.basename(app_path),
                    pid=None,
                    reason=f"WER Crash Report: {'; '.join(reasons)}.",
                    evidence=f"{app_path or orig_name} | EventTime: {ev_time} | Exists: {exists}",
                    mitre_techniques=["T1070.004"],
                )
            )

    return {"status": "ok", "items": items, "findings": findings}


# ---------------------------------------------------------------------------
# 15. USB / External Storage History (USBSTOR)
# ---------------------------------------------------------------------------


def parse_usbstor_artifacts(
    usbstor_entries: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """15. Enumerate HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR external storage history."""
    if usbstor_entries is not None:
        return {"status": "ok", "items": list(usbstor_entries), "findings": []}

    if winreg is None:
        return {"status": "unavailable", "items": [], "findings": []}

    items: List[Dict[str, Any]] = []
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Enum\USBSTOR",
            0,
            winreg.KEY_READ,
        ) as root:
            num_classes, _, _ = winreg.QueryInfoKey(root)
            for c_idx in range(num_classes):
                dev_class = winreg.EnumKey(root, c_idx)
                try:
                    with winreg.OpenKey(root, dev_class, 0, winreg.KEY_READ) as cls_key:
                        num_inst, _, _ = winreg.QueryInfoKey(cls_key)
                        for i_idx in range(num_inst):
                            serial = winreg.EnumKey(cls_key, i_idx)
                            friendly = ""
                            last_write = ""
                            try:
                                with winreg.OpenKey(cls_key, serial, 0, winreg.KEY_READ) as inst_key:
                                    _, _, last_write_ft = winreg.QueryInfoKey(inst_key)
                                    last_write = _filetime_to_iso(last_write_ft)
                                    try:
                                        fval, _ = winreg.QueryValueEx(inst_key, "FriendlyName")
                                        friendly = str(fval or "")
                                    except FileNotFoundError:
                                        pass
                            except (PermissionError, OSError):
                                pass
                            items.append(
                                {
                                    "device_class": dev_class,
                                    "serial_number": serial,
                                    "friendly_name": friendly or dev_class,
                                    "last_write_time": last_write,
                                    "is_suspicious": False,
                                    "risk_reason": "",
                                }
                            )
                except (PermissionError, OSError):
                    continue
    except (FileNotFoundError, PermissionError, OSError):
        return {"status": "unavailable", "items": [], "findings": []}

    return {"status": "ok", "items": items, "findings": []}


# ---------------------------------------------------------------------------
# 16. Proxy / PAC File Hijacking
# ---------------------------------------------------------------------------


def check_proxy_hijack(
    settings: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """16. Inspect HKCU and HKLM Internet Settings for ProxyServer / AutoConfigURL hijacking."""
    if settings is None:
        settings = []
        if winreg is not None:
            for hive_label, hive_root in (
                ("HKCU", winreg.HKEY_CURRENT_USER),
                ("HKLM", winreg.HKEY_LOCAL_MACHINE),
            ):
                try:
                    with winreg.OpenKey(
                        hive_root,
                        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                        0,
                        winreg.KEY_READ,
                    ) as key:
                        entry: Dict[str, Any] = {"hive": hive_label, "proxy_enable": 0, "proxy_server": "", "auto_config_url": ""}
                        for reg_name, field_name in (
                            ("ProxyEnable", "proxy_enable"),
                            ("ProxyServer", "proxy_server"),
                            ("AutoConfigURL", "auto_config_url"),
                        ):
                            try:
                                val, _ = winreg.QueryValueEx(key, reg_name)
                                entry[field_name] = val
                            except FileNotFoundError:
                                pass
                        settings.append(entry)
                except (FileNotFoundError, PermissionError, OSError):
                    continue

    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for s in settings:
        hive = str(s.get("hive") or "HKCU")
        proxy_enable = int(s.get("proxy_enable") or 0)
        proxy_server = str(s.get("proxy_server") or "").strip()
        pac_url = str(s.get("auto_config_url") or "").strip()

        if pac_url:
            reason = f"PAC AutoConfigURL configured in {hive} Internet Settings (possible traffic hijack)"
            items.append({"hive": hive, "type": "AutoConfigURL", "value": pac_url, "is_suspicious": True, "risk_reason": reason})
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Network Tampering",
                    process_name=f"{hive} Internet Settings",
                    pid=None,
                    reason=reason,
                    evidence=f"AutoConfigURL={pac_url}",
                    mitre_techniques=["T1090"],
                )
            )

        if proxy_enable == 1 and proxy_server:
            reason = f"Active system ProxyServer configured in {hive} Internet Settings"
            items.append({"hive": hive, "type": "ProxyServer", "value": proxy_server, "is_suspicious": True, "risk_reason": reason})
            findings.append(
                AnomalyFinding(
                    severity="Medium",
                    category="Network Tampering",
                    process_name=f"{hive} Internet Settings",
                    pid=None,
                    reason=reason,
                    evidence=f"ProxyEnable=1 | ProxyServer={proxy_server}",
                    mitre_techniques=["T1090"],
                )
            )

    return {"status": "ok", "items": items, "findings": findings}


# ---------------------------------------------------------------------------
# 17. Windows hosts File Tampering
# ---------------------------------------------------------------------------


def check_hosts_file_tampering(
    hosts_path: str = r"C:\Windows\System32\drivers\etc\hosts",
) -> Dict[str, Any]:
    """17. Parse Windows hosts file and flag redirections of security/EDR/update domains."""
    if not hosts_path or not os.path.isfile(hosts_path):
        return {"status": "unavailable", "items": [], "findings": []}

    try:
        with open(hosts_path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except (PermissionError, OSError):
        return {"status": "unavailable", "items": [], "findings": []}

    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for raw_line in lines:
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        for domain in parts[1:]:
            dom_low = domain.lower()
            matched_sec = next((tok for tok in SECURITY_DOMAINS if tok in dom_low), None)
            is_suspicious = matched_sec is not None
            reason = (
                f"Security/EDR/update domain '{domain}' redirected to {ip} in hosts file"
                if is_suspicious
                else ""
            )
            items.append(
                {
                    "ip": ip,
                    "domain": domain,
                    "is_suspicious": is_suspicious,
                    "risk_reason": reason,
                }
            )
            if is_suspicious:
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Hosts File Anomaly",
                        process_name="hosts",
                        pid=None,
                        reason=reason,
                        evidence=f"{ip} {domain} ({hosts_path})",
                        mitre_techniques=["T1565.001", "T1562"],
                    )
                )

    return {"status": "ok", "items": items, "findings": findings}


# ---------------------------------------------------------------------------
# 18. RDP Bitmap Cache Evidence
# ---------------------------------------------------------------------------


def parse_rdp_bitmap_cache(
    cache_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """18. Inspect %LOCALAPPDATA%\\Microsoft\\Terminal Server Client\\Cache for *.bmc / Cache*.bin."""
    if cache_dir is None:
        local_app = os.environ.get("LOCALAPPDATA", "")
        cache_dir = os.path.join(local_app, r"Microsoft\Terminal Server Client\Cache") if local_app else ""

    if not cache_dir or not os.path.isdir(cache_dir):
        return {"status": "unavailable", "file_count": 0, "total_size_bytes": 0, "latest_modified": "", "files": [], "findings": []}

    bmc_files: List[Dict[str, Any]] = []
    total_size = 0
    latest_mtime = 0.0

    try:
        for fname in os.listdir(cache_dir):
            low = fname.lower()
            if low.endswith(".bmc") or (low.startswith("cache") and low.endswith(".bin")):
                fpath = os.path.join(cache_dir, fname)
                if not os.path.isfile(fpath):
                    continue
                try:
                    st = os.stat(fpath)
                    total_size += st.st_size
                    latest_mtime = max(latest_mtime, st.st_mtime)
                    bmc_files.append(
                        {
                            "name": fname,
                            "path": fpath,
                            "size_bytes": st.st_size,
                            "modified": _mtime_to_iso(st.st_mtime),
                        }
                    )
                except OSError:
                    continue
    except (PermissionError, OSError):
        return {"status": "unavailable", "file_count": 0, "total_size_bytes": 0, "latest_modified": "", "files": [], "findings": []}

    return {
        "status": "ok",
        "file_count": len(bmc_files),
        "total_size_bytes": total_size,
        "latest_modified": _mtime_to_iso(latest_mtime),
        "files": bmc_files,
        "findings": [],
    }


# ---------------------------------------------------------------------------
# 19. OpenSavePidlMRU / LastVisitedPidlMRU & WordWheelQuery
# ---------------------------------------------------------------------------


def parse_shell_mru_artifacts(
    opensave_entries: Optional[List[str]] = None,
    lastvisited_entries: Optional[List[str]] = None,
    wordwheel_terms: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """19. Parse ComDlg32 OpenSavePidlMRU, LastVisitedPidlMRU, and Explorer WordWheelQuery."""
    if opensave_entries is None:
        opensave_entries = []
        if winreg is not None:
            base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU"
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base, 0, winreg.KEY_READ) as root:
                    num_sub, _, _ = winreg.QueryInfoKey(root)
                    for idx in range(min(num_sub, 40)):
                        ext_key = winreg.EnumKey(root, idx)
                        try:
                            with winreg.OpenKey(root, ext_key, 0, winreg.KEY_READ) as sk:
                                _, num_vals, _ = winreg.QueryInfoKey(sk)
                                for v_idx in range(min(num_vals, 20)):
                                    vname, vdata, _ = winreg.EnumValue(sk, v_idx)
                                    if vname.lower() == "mrulistex" or not isinstance(vdata, (bytes, bytearray)):
                                        continue
                                    chunks = _UTF16_CHUNK_RE.findall(bytes(vdata))
                                    names = [c.decode("utf-16le", errors="ignore").strip() for c in chunks if len(c) >= 6]
                                    if names:
                                        opensave_entries.append(f"[{ext_key}] " + " \\ ".join(names[-3:]))
                        except (PermissionError, OSError):
                            continue
            except (FileNotFoundError, PermissionError, OSError):
                pass

    if lastvisited_entries is None:
        lastvisited_entries = []
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
                    0,
                    winreg.KEY_READ,
                ) as key:
                    _, num_vals, _ = winreg.QueryInfoKey(key)
                    for idx in range(min(num_vals, 30)):
                        vname, vdata, _ = winreg.EnumValue(key, idx)
                        if vname.lower() == "mrulistex" or not isinstance(vdata, (bytes, bytearray)):
                            continue
                        chunks = _UTF16_CHUNK_RE.findall(bytes(vdata))
                        names = [c.decode("utf-16le", errors="ignore").strip() for c in chunks if len(c) >= 6]
                        if names:
                            lastvisited_entries.append(" | ".join(names[:3]))
            except (FileNotFoundError, PermissionError, OSError):
                pass

    if wordwheel_terms is None:
        wordwheel_terms = []
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
                    0,
                    winreg.KEY_READ,
                ) as key:
                    _, num_vals, _ = winreg.QueryInfoKey(key)
                    for idx in range(min(num_vals, 50)):
                        vname, vdata, _ = winreg.EnumValue(key, idx)
                        if vname.lower() == "mrulistex" or not isinstance(vdata, (bytes, bytearray)):
                            continue
                        term = bytes(vdata).decode("utf-16le", errors="ignore").rstrip("\x00").strip()
                        if term:
                            wordwheel_terms.append(term)
            except (FileNotFoundError, PermissionError, OSError):
                pass

    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for term in wordwheel_terms:
        low_t = term.lower()
        matched = next((kw for kw in SENSITIVE_SEARCH_TERMS if kw in low_t), None)
        is_suspicious = matched is not None
        reason = f"Suspicious discovery search query in Explorer WordWheelQuery (matched: {matched})" if matched else ""
        items.append({"source": "WordWheelQuery", "value": term, "is_suspicious": is_suspicious, "risk_reason": reason})
        if is_suspicious:
            findings.append(
                AnomalyFinding(
                    severity="Medium",
                    category="Discovery / Collection",
                    process_name="explorer.exe (WordWheelQuery)",
                    pid=None,
                    reason=reason,
                    evidence=f"Search query: {term}",
                    mitre_techniques=["T1083", "T1005"],
                )
            )

    for entry in opensave_entries[:25]:
        items.append({"source": "Shell MRU", "value": entry, "is_suspicious": False, "risk_reason": ""})

    for entry in lastvisited_entries[:25]:
        items.append({"source": "Shell MRU", "value": entry, "is_suspicious": False, "risk_reason": ""})

    return {"status": "ok", "items": items, "findings": findings}


# ---------------------------------------------------------------------------
# 20. Environment Variable & PATH Hijacking
# ---------------------------------------------------------------------------


def check_env_and_path_hijacking(
    hkcu_env: Optional[Dict[str, str]] = None,
    hklm_env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """20. Audit HKCU/HKLM Environment variables for PATH hijacking and runtime profiler injection."""
    if hkcu_env is None:
        hkcu_env = {}
        if winreg is not None:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_READ) as key:
                    _, num_vals, _ = winreg.QueryInfoKey(key)
                    for idx in range(num_vals):
                        name, val, _ = winreg.EnumValue(key, idx)
                        hkcu_env[str(name)] = str(val)
            except (FileNotFoundError, PermissionError, OSError):
                pass

    if hklm_env is None:
        hklm_env = {}
        if winreg is not None:
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
                    0,
                    winreg.KEY_READ,
                ) as key:
                    _, num_vals, _ = winreg.QueryInfoKey(key)
                    for idx in range(num_vals):
                        name, val, _ = winreg.EnumValue(key, idx)
                        hklm_env[str(name)] = str(val)
            except (FileNotFoundError, PermissionError, OSError):
                pass

    items: List[Dict[str, Any]] = []
    findings: List[AnomalyFinding] = []

    for scope, env_dict in (("HKLM", hklm_env), ("HKCU", hkcu_env)):
        for var_name, var_val in env_dict.items():
            upper_name = var_name.strip().upper()
            val_str = str(var_val or "").strip()

            # Check runtime/profiler injection variables
            if upper_name in SUSPICIOUS_RUNTIME_ENV_VARS and val_str:
                if upper_name == "COR_ENABLE_PROFILING" and val_str != "1":
                    continue
                reason = f"Suspicious runtime/profiler injection variable '{var_name}' set in {scope}\\Environment"
                items.append({"scope": scope, "variable": var_name, "value": val_str, "is_suspicious": True, "risk_reason": reason})
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Persistence / Hijacking",
                        process_name=f"{scope} Environment",
                        pid=None,
                        reason=reason,
                        evidence=f"{var_name}={val_str}",
                        mitre_techniques=["T1574.012"],
                    )
                )

            # Check PATH hijacking (staging/user-writable paths in system PATH, especially before System32)
            if upper_name == "PATH" and scope == "HKLM" and val_str:
                segments = [seg.strip() for seg in val_str.split(";") if seg.strip()]
                sys32_idx = next(
                    (i for i, s in enumerate(segments) if "system32" in s.lower()),
                    len(segments),
                )
                for idx, seg in enumerate(segments):
                    seg_norm = seg.replace("/", "\\").lower().rstrip("\\") + "\\"
                    if any(m in seg_norm for m in ("\\temp\\", "\\users\\public\\", "\\downloads\\", "\\appdata\\")):
                        before_sys32 = idx < sys32_idx
                        reason = (
                            f"User-writable/staging path '{seg}' placed BEFORE System32 in system PATH"
                            if before_sys32
                            else f"User-writable/staging path '{seg}' present in system PATH"
                        )
                        items.append({"scope": scope, "variable": "Path", "value": seg, "is_suspicious": True, "risk_reason": reason})
                        findings.append(
                            AnomalyFinding(
                                severity="High" if before_sys32 else "Medium",
                                category="Persistence / Hijacking",
                                process_name="System PATH",
                                pid=None,
                                reason=reason,
                                evidence=f"HKLM\\...\\Environment\\Path contains: {seg}",
                                mitre_techniques=["T1574.007"],
                            )
                        )

    return {"status": "ok", "items": items, "findings": findings}


# ---------------------------------------------------------------------------
# Unified 20-Source Orchestrator & Agent Tool #16 Entry Point
# ---------------------------------------------------------------------------


def collect_deep_forensic_artifacts(
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
) -> Tuple[List[ExecutionArtifactEntry], List[AnomalyFinding], Dict[str, Any]]:
    """Run all 20 read-only deep forensic artifact parsers with granular progress reporting."""
    artifacts: List[ExecutionArtifactEntry] = []
    findings: List[AnomalyFinding] = []
    summary_by_source: Dict[str, Any] = {}

    def _run_step(pct: int, stage_key: str, detail: str, fn: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
        _safe_emit(progress_callback, pct, stage_key, detail)
        try:
            return fn()
        except Exception as exc:
            return {"status": "error", "error": str(exc), "items": [], "findings": []}

    # 1. Prefetch (36%)
    r1 = _run_step(36, "deep_prefetch", "Windows Prefetch (*.pf)", parse_prefetch_artifacts)
    findings.extend(r1.get("findings") or [])
    for it in (r1.get("items") or [])[:40]:
        rc = it.get("run_count", 0)
        details = f"Run Count: {rc} | Hash: {it.get('prefetch_hash', '')}"
        artifacts.append(
            ExecutionArtifactEntry(
                source="Prefetch",
                timestamp=str(it.get("last_run_time") or ""),
                target=str(it.get("executable_name") or ""),
                details=details,
                deleted_from_disk=False,
                is_suspicious=bool(it.get("is_suspicious")),
                risk_reason=str(it.get("risk_reason") or ""),
            )
        )
    summary_by_source["prefetch"] = {"status": r1.get("status"), "count": len(r1.get("items") or []), "alerts": len(r1.get("findings") or [])}

    # 2. Shimcache (40%) — surface all deleted/staging items in Execution Artifacts; emit only offensive-tool matches to Findings
    r2 = _run_step(40, "deep_shimcache", "Shimcache / AppCompatCache", parse_shimcache_artifacts)
    findings.extend([f for f in (r2.get("findings") or []) if any(t in (f.process_name or "").lower() for t in OFFENSIVE_TOOLS)])
    for it in (r2.get("items") or [])[:40]:
        exists = bool(it.get("exists_on_disk", True))
        artifacts.append(
            ExecutionArtifactEntry(
                source="Shimcache",
                timestamp=str(it.get("last_modified") or ""),
                target=str(it.get("path") or ""),
                details="Deleted from disk" if not exists else "Present on disk",
                deleted_from_disk=not exists,
                is_suspicious=bool(it.get("is_suspicious")),
                risk_reason=str(it.get("risk_reason") or ""),
            )
        )
    summary_by_source["shimcache"] = {"status": r2.get("status"), "count": len(r2.get("items") or []), "alerts": len(r2.get("findings") or [])}

    # 3. UserAssist (44%) — surface all items in Execution Artifacts; emit only offensive-tool matches to Findings
    r3 = _run_step(44, "deep_userassist", "UserAssist ROT13", parse_userassist_artifacts)
    findings.extend([f for f in (r3.get("findings") or []) if any(t in (f.process_name or "").lower() for t in OFFENSIVE_TOOLS)])
    for it in (r3.get("items") or [])[:40]:
        rc = it.get("run_count", 0)
        artifacts.append(
            ExecutionArtifactEntry(
                source="UserAssist",
                timestamp=str(it.get("last_run") or ""),
                target=str(it.get("target") or ""),
                details=f"Run Count: {rc}",
                deleted_from_disk=False,
                is_suspicious=bool(it.get("is_suspicious")),
                risk_reason=str(it.get("risk_reason") or ""),
            )
        )
    summary_by_source["userassist"] = {"status": r3.get("status"), "count": len(r3.get("items") or []), "alerts": len(r3.get("findings") or [])}

    # 4. Recent .lnk (47%)
    r4 = _run_step(47, "deep_recent_lnk", "Recent LNK & UNC targets", parse_recent_lnk_artifacts)
    findings.extend(r4.get("findings") or [])
    for it in (r4.get("items") or [])[:25]:
        artifacts.append(
            ExecutionArtifactEntry(
                source="Recent LNK",
                timestamp=str(it.get("timestamp") or ""),
                target=str(it.get("target") or ""),
                details=f"Shortcut: {it.get('lnk_name', '')}",
                deleted_from_disk=False,
                is_suspicious=bool(it.get("is_suspicious")),
                risk_reason=str(it.get("risk_reason") or ""),
            )
        )
    summary_by_source["recent_lnk"] = {"status": r4.get("status"), "count": len(r4.get("items") or []), "alerts": len(r4.get("findings") or [])}

    # 5. RunMRU & TypedPaths (50%)
    r5 = _run_step(50, "deep_runmru", "RunMRU (Win+R) & TypedPaths", parse_runmru_and_typed_paths)
    findings.extend(r5.get("findings") or [])
    for it in (r5.get("items") or []):
        artifacts.append(
            ExecutionArtifactEntry(
                source=str(it.get("source") or "RunMRU"),
                timestamp="",
                target=str(it.get("value") or ""),
                details=f"Registry value: {it.get('entry', '')}",
                deleted_from_disk=False,
                is_suspicious=bool(it.get("is_suspicious")),
                risk_reason=str(it.get("risk_reason") or ""),
            )
        )
    summary_by_source["runmru_typedpaths"] = {"status": r5.get("status"), "count": len(r5.get("items") or []), "alerts": len(r5.get("findings") or [])}

    # 6. PSReadLine History (53%)
    r6 = _run_step(53, "deep_psreadline", "PowerShell ConsoleHost_history.txt", parse_psreadline_history)
    findings.extend(r6.get("findings") or [])
    summary_by_source["psreadline"] = {"status": r6.get("status"), "count": len(r6.get("items") or []), "alerts": len(r6.get("findings") or [])}

    # 7. PCA & MUICache (56%) — surface all items in Execution Artifacts; emit only offensive-tool matches to Findings
    r7 = _run_step(56, "deep_pca_muicache", "PCA Store & MUICache", parse_pca_and_muicache)
    findings.extend([f for f in (r7.get("findings") or []) if any(t in (f.process_name or "").lower() for t in OFFENSIVE_TOOLS)])
    for it in (r7.get("items") or [])[:30]:
        exists = bool(it.get("exists_on_disk", True))
        artifacts.append(
            ExecutionArtifactEntry(
                source=str(it.get("source") or "PCA"),
                timestamp="",
                target=str(it.get("path") or ""),
                details="Deleted from disk" if not exists else "Present on disk",
                deleted_from_disk=not exists,
                is_suspicious=bool(it.get("is_suspicious")),
                risk_reason=str(it.get("risk_reason") or ""),
            )
        )
    summary_by_source["pca_muicache"] = {"status": r7.get("status"), "count": len(r7.get("items") or []), "alerts": len(r7.get("findings") or [])}

    # 8. Outbound RDP & MountPoints2 (59%)
    r8 = _run_step(59, "deep_lateral", "Outbound RDP & MountPoints2", parse_lateral_movement_artifacts)
    findings.extend(r8.get("findings") or [])
    for it in (r8.get("items") or [])[:30]:
        artifacts.append(
            ExecutionArtifactEntry(
                source=str(it.get("source") or "RDP History"),
                timestamp="",
                target=str(it.get("target") or ""),
                details=str(it.get("details") or ""),
                deleted_from_disk=False,
                is_suspicious=bool(it.get("is_suspicious")),
                risk_reason=str(it.get("risk_reason") or ""),
            )
        )
    summary_by_source["lateral_rdp_smb"] = {"status": r8.get("status"), "count": len(r8.get("items") or []), "alerts": len(r8.get("findings") or [])}

    # 9. MOTW Zone.Identifier (62%)
    r9 = _run_step(62, "deep_motw", "Mark-of-the-Web Zone.Identifier", parse_motw_downloads)
    findings.extend(r9.get("findings") or [])
    summary_by_source["motw"] = {"status": r9.get("status"), "count": len(r9.get("items") or []), "alerts": len(r9.get("findings") or [])}

    # 10. Defender Exclusions (65%)
    r10 = _run_step(65, "deep_defender", "Windows Defender Exclusions", check_defender_exclusions)
    findings.extend(r10.get("findings") or [])
    summary_by_source["defender_exclusions"] = {"status": r10.get("status"), "alerts": len(r10.get("findings") or [])}

    # 11. Jump Lists (68%)
    r11 = _run_step(68, "deep_jumplists", "Jump Lists (Auto/Custom)", parse_jumplist_artifacts)
    findings.extend(r11.get("findings") or [])
    for it in (r11.get("items") or [])[:25]:
        artifacts.append(
            ExecutionArtifactEntry(
                source="JumpList",
                timestamp=str(it.get("timestamp") or ""),
                target=str(it.get("target") or ""),
                details=str(it.get("jumplist_file") or ""),
                deleted_from_disk=False,
                is_suspicious=bool(it.get("is_suspicious")),
                risk_reason=str(it.get("risk_reason") or ""),
            )
        )
    summary_by_source["jumplists"] = {"status": r11.get("status"), "count": len(r11.get("items") or []), "alerts": len(r11.get("findings") or [])}

    # 12. Recycle Bin $I (71%)
    r12 = _run_step(71, "deep_recycle_bin", "Recycle Bin $I Metadata", parse_recycle_bin_artifacts)
    findings.extend(r12.get("findings") or [])
    for it in (r12.get("items") or [])[:25]:
        artifacts.append(
            ExecutionArtifactEntry(
                source="Recycle Bin",
                timestamp=str(it.get("deleted_time") or ""),
                target=str(it.get("original_path") or ""),
                details=f"Size: {it.get('original_size', 0)} B | SID: {it.get('sid', '')}",
                deleted_from_disk=True,
                is_suspicious=bool(it.get("is_suspicious")),
                risk_reason=str(it.get("risk_reason") or ""),
            )
        )
    summary_by_source["recycle_bin"] = {"status": r12.get("status"), "count": len(r12.get("items") or []), "alerts": len(r12.get("findings") or [])}

    # 13. Firewall Rules (74%) — emit only High-severity LOLBin Allow rules to Findings to keep clean hosts noise-free
    r13 = _run_step(74, "deep_firewall", "Windows Firewall Rules", check_firewall_rules)
    findings.extend([f for f in (r13.get("findings") or []) if f.severity in ("Critical", "High")])
    summary_by_source["firewall_rules"] = {"status": r13.get("status"), "alerts": len(r13.get("findings") or [])}

    # 14. WER Crash Reports (77%)
    r14 = _run_step(77, "deep_wer", "WER Crash Reports", parse_wer_crash_reports)
    findings.extend(r14.get("findings") or [])
    for it in (r14.get("items") or [])[:25]:
        exists = bool(it.get("exists_on_disk", True))
        artifacts.append(
            ExecutionArtifactEntry(
                source="WER Crash",
                timestamp=str(it.get("event_time") or ""),
                target=str(it.get("app_path") or ""),
                details=f"WER Crash ({it.get('original_filename', '')})",
                deleted_from_disk=not exists,
                is_suspicious=bool(it.get("is_suspicious")),
                risk_reason=str(it.get("risk_reason") or ""),
            )
        )
    summary_by_source["wer_crashes"] = {"status": r14.get("status"), "count": len(r14.get("items") or []), "alerts": len(r14.get("findings") or [])}

    # 15. USBSTOR (80%)
    r15 = _run_step(80, "deep_usbstor", "USB / External Storage (USBSTOR)", parse_usbstor_artifacts)
    for it in (r15.get("items") or [])[:25]:
        artifacts.append(
            ExecutionArtifactEntry(
                source="USBSTOR",
                timestamp=str(it.get("last_write_time") or ""),
                target=str(it.get("friendly_name") or it.get("device_class") or ""),
                details=f"Serial: {it.get('serial_number', '')}",
                deleted_from_disk=False,
                is_suspicious=False,
                risk_reason="",
            )
        )
    summary_by_source["usbstor"] = {"status": r15.get("status"), "count": len(r15.get("items") or [])}

    # 16. Proxy / PAC Hijack (82%)
    r16 = _run_step(82, "deep_proxy", "Proxy / PAC Hijacking", check_proxy_hijack)
    findings.extend(r16.get("findings") or [])
    summary_by_source["proxy_pac"] = {"status": r16.get("status"), "alerts": len(r16.get("findings") or [])}

    # 17. Hosts File Tampering (84%)
    r17 = _run_step(84, "deep_hosts", "Windows hosts File Tampering", check_hosts_file_tampering)
    findings.extend(r17.get("findings") or [])
    summary_by_source["hosts_file"] = {"status": r17.get("status"), "count": len(r17.get("items") or []), "alerts": len(r17.get("findings") or [])}

    # 18. RDP Bitmap Cache (86%)
    r18 = _run_step(86, "deep_rdp_bmc", "RDP Bitmap Cache (*.bmc)", parse_rdp_bitmap_cache)
    if (r18.get("file_count") or 0) > 0:
        artifacts.append(
            ExecutionArtifactEntry(
                source="RDP Bitmap Cache",
                timestamp=str(r18.get("latest_modified") or ""),
                target=f"{r18.get('file_count')} RDP bitmap cache file(s)",
                details=f"Total size: {r18.get('total_size_bytes', 0)} bytes",
                deleted_from_disk=False,
                is_suspicious=False,
                risk_reason="",
            )
        )
    summary_by_source["rdp_bitmap_cache"] = {"status": r18.get("status"), "file_count": r18.get("file_count", 0)}

    # 19. Shell MRU & WordWheelQuery (88%)
    r19 = _run_step(88, "deep_shell_mru", "OpenSavePidlMRU & WordWheelQuery", parse_shell_mru_artifacts)
    findings.extend(r19.get("findings") or [])
    for it in (r19.get("items") or [])[:25]:
        artifacts.append(
            ExecutionArtifactEntry(
                source=str(it.get("source") or "Shell MRU"),
                timestamp="",
                target=str(it.get("value") or ""),
                details=str(it.get("risk_reason") or "Explorer MRU / Search"),
                deleted_from_disk=False,
                is_suspicious=bool(it.get("is_suspicious")),
                risk_reason=str(it.get("risk_reason") or ""),
            )
        )
    summary_by_source["shell_mru"] = {"status": r19.get("status"), "count": len(r19.get("items") or []), "alerts": len(r19.get("findings") or [])}

    # 20. Env & PATH Hijacking (90%)
    r20 = _run_step(90, "deep_env_path", "Environment Variable & PATH Hijacking", check_env_and_path_hijacking)
    findings.extend(r20.get("findings") or [])
    summary_by_source["env_path_hijack"] = {"status": r20.get("status"), "alerts": len(r20.get("findings") or [])}

    return artifacts, findings, summary_by_source


def inspect_deep_artifacts() -> Dict[str, Any]:
    """Read-only Agent Tool #16 returning structured JSON across all 20 deep forensic artifact sources."""
    artifacts, findings, summary_by_source = collect_deep_forensic_artifacts()
    suspicious_artifacts = [a.model_dump() for a in artifacts if a.is_suspicious or a.deleted_from_disk][:40]
    finding_dicts = [f.model_dump() for f in findings][:40]

    result = {
        "sources_checked": 20,
        "total_artifacts_collected": len(artifacts),
        "total_suspicious_findings": len(findings),
        "high_risk_count": sum(1 for f in findings if f.severity in ("Critical", "High")),
        "summary_by_source": summary_by_source,
        "findings": finding_dicts,
        "suspicious_artifacts": suspicious_artifacts,
    }
    return mask_windows_usernames(result)
