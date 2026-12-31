"""Opt-In Live Process Memory Forensics (v2.3).

Capabilities:
- Detection A: Unbacked executable memory (MEM_PRIVATE RWX/RX) & reflective PE headers (T1055, T1620).
- Detection B: In-memory ransomware precursor/extortion & fileless C2 strings (T1486, T1071).
- Targeted Process MiniDump via built-in Windows dbghelp.dll (MiniDumpWriteDump) to preserve
  volatile encryption keys or unpacked payloads before termination.

Safety & High-RAM (96GB+) Guardrails:
- Hard-exclude list strictly blocks OpenProcess / ReadProcessMemory / MiniDumpWriteDump on
  LSASS, core Windows OS processes, EDR/AV agents, kernel PIDs (<=4), and os.getpid().
- Strict caps: max 256 memory regions per process, max 8 MB read per process, and 10.0s
  global wall-clock budget for bulk candidate scans.
- Pure Windows built-in Win32 APIs via ctypes (kernel32.dll, dbghelp.dll) with clean fallback
  on non-Windows or test environments.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import os
import re
import struct
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import psutil

from backend.schemas import AnomalyFinding

# ---------------------------------------------------------------------------
# Hard-Exclude List & Safety Constants (CRITICAL — NEVER OPEN OR DUMP)
# ---------------------------------------------------------------------------

HARD_EXCLUDED_PROCESSES: Set[str] = {
    "lsass.exe",
    "csrss.exe",
    "wininit.exe",
    "smss.exe",
    "services.exe",
    "winlogon.exe",
    "system",
    "registry",
    "memcompression",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "csfalconservice.exe",
    "csfalconcontainer.exe",
    "sentinelagent.exe",
    "cb.exe",
}

# Performance caps for high-RAM (96GB+) hosts
MAX_REGIONS_PER_PROCESS: int = 256
MAX_BYTES_READ_PER_PROCESS: int = 8 * 1024 * 1024  # 8 MB cap per process
MAX_CHUNK_READ_BYTES: int = 256 * 1024  # 256 KB per region read slice
BULK_SCAN_TIME_BUDGET_SECONDS: float = 10.0
LARGE_RWX_REGION_THRESHOLD: int = 64 * 1024  # 64 KB
PE_HEADER_READ_BYTES: int = 1024

# Win32 Memory & Process Constants
PROCESS_QUERY_INFORMATION: int = 0x0400
PROCESS_VM_READ: int = 0x0010

MEM_COMMIT: int = 0x1000
MEM_PRIVATE: int = 0x20000

PAGE_NOACCESS: int = 0x01
PAGE_READONLY: int = 0x02
PAGE_READWRITE: int = 0x04
PAGE_WRITECOPY: int = 0x08
PAGE_EXECUTE: int = 0x10
PAGE_EXECUTE_READ: int = 0x20
PAGE_EXECUTE_READWRITE: int = 0x40
PAGE_EXECUTE_WRITECOPY: int = 0x80
PAGE_GUARD: int = 0x100

READABLE_PROTECT_MASK: int = (
    PAGE_READONLY
    | PAGE_READWRITE
    | PAGE_WRITECOPY
    | PAGE_EXECUTE_READ
    | PAGE_EXECUTE_READWRITE
    | PAGE_EXECUTE_WRITECOPY
)

# MiniDumpWriteDump flags
MINIDUMP_NORMAL: int = 0x00000000
MINIDUMP_WITH_PRIVATE_RW_MEMORY: int = 0x00000200

# Known JIT runtimes (exempt from Medium-only RWX heuristic to avoid FP; still flagged High on unbacked PE)
JIT_PROCESS_NAMES: Set[str] = {
    "node.exe",
    "electron.exe",
    "code.exe",
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox.exe",
    "brave.exe",
    "helium.exe",
    "zen.exe",
    "opera.exe",
    "vivaldi.exe",
    "discord.exe",
    "slack.exe",
    "teams.exe",
    "antigravity.exe",
    "java.exe",
    "javaw.exe",
    "dotnet.exe",
    "pwsh.exe",
    "powershell.exe",
    "python.exe",
    "pythonw.exe",
}

CANDIDATE_LOLBINS: Set[str] = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "wscript.exe",
    "cscript.exe",
    "certutil.exe",
    "bitsadmin.exe",
}

CANDIDATE_PATH_MARKERS: Tuple[str, ...] = (
    "\\users\\",
    "\\temp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
)

_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]Users[\\/])(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))([^\\/\r\n\"'<>|]+)"
)

# Detection B: Compiled In-Memory Ransomware & Fileless C2 Regexes
_RANSOMWARE_RECOVERY_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("vssadmin delete shadows", re.compile(r"(?i)vssadmin(?:\.exe)?[^\r\n]{0,80}delete\s+shadows")),
    ("wbadmin delete catalog", re.compile(r"(?i)wbadmin(?:\.exe)?[^\r\n]{0,80}delete\s+catalog")),
    ("bcdedit recoveryenabled no", re.compile(r"(?i)bcdedit(?:\.exe)?[^\r\n]{0,80}recoveryenabled\s+no")),
    ("wmic shadowcopy delete", re.compile(r"(?i)wmic(?:\.exe)?[^\r\n]{0,80}shadowcopy\s+delete")),
)

KNOWN_BROWSER_PROCESSES: Set[str] = {
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "helium.exe",
    "zen.exe",
    "opera.exe",
    "vivaldi.exe",
}

BROWSER_ONION_CONTEXT_NOTE = "Browser memory — may reflect open tab or extension text"

_RANSOM_NOTE_DIRECT_RE = re.compile(
    r"(?i)(?:YOUR\s+FILES\s+ARE\s+ENCRYPTED|ALL\s+YOUR\s+FILES\s+HAVE\s+BEEN\s+ENCRYPTED)"
)
_ONION_RE = re.compile(r"(?i)\b(?:[a-z2-7]{16}|[a-z2-7]{56})\.onion\b")
_EXTORTION_KEYWORD_RE = re.compile(r"(?i)\b(?:decrypt|ransom|bitcoin|monero)\b")

_UTF16LE_PRINTABLE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")


# ---------------------------------------------------------------------------
# Path Masking & Sanitization Helpers
# ---------------------------------------------------------------------------


def mask_windows_usernames(value: Any) -> Any:
    """Recursively mask Windows usernames in strings, lists, and dicts."""
    if isinstance(value, str):
        return _WINDOWS_USER_PATH_RE.sub(r"\1<REDACTED>", value)
    if isinstance(value, list):
        return [mask_windows_usernames(item) for item in value]
    if isinstance(value, dict):
        return {k: mask_windows_usernames(v) for k, v in value.items()}
    return value


def _sanitize_snippet(text: str, max_len: int = 140) -> str:
    """Return a short printable, username-masked snippet without raw binary noise."""
    cleaned = re.sub(r"[^\x20-\x7e]+", " ", text or "").strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return str(mask_windows_usernames(cleaned))


def _resolve_process_metadata(pid: int) -> Tuple[str, str]:
    """Safely resolve (process_name, exe_path) via psutil without raising."""
    name = ""
    exe = ""
    try:
        proc = psutil.Process(pid)
        try:
            name = (proc.name() or "").strip()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            pass
        try:
            exe = (proc.exe() or "").strip()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            pass
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        pass
    return name, exe


def is_hard_excluded_process(pid: int, process_name: str = "") -> Tuple[bool, str]:
    """Enforce the critical hard-exclude guardrail for LSASS, OS core, EDR/AV, and self PID."""
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return True, "Invalid PID"

    if pid_int <= 4:
        return True, "Protected system/EDR process"

    if pid_int == os.getpid():
        return True, "Protected system/EDR process"

    resolved_name = (process_name or "").strip()
    if not resolved_name:
        resolved_name, _ = _resolve_process_metadata(pid_int)

    if resolved_name and resolved_name.lower() in HARD_EXCLUDED_PROCESSES:
        return True, "Protected system/EDR process"

    return False, ""


# ---------------------------------------------------------------------------
# Win32 ctypes Layer (kernel32.dll & dbghelp.dll)
# ---------------------------------------------------------------------------

_IS_64BIT = ctypes.sizeof(ctypes.c_void_p) == 8


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    if _IS_64BIT:
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64),
            ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", wintypes.DWORD),
            ("__alignment1", wintypes.DWORD),
            ("RegionSize", ctypes.c_uint64),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("__alignment2", wintypes.DWORD),
        ]
    else:
        _fields_ = [
            ("BaseAddress", ctypes.c_uint32),
            ("AllocationBase", ctypes.c_uint32),
            ("AllocationProtect", wintypes.DWORD),
            ("RegionSize", ctypes.c_uint32),
            ("State", wintypes.DWORD),
            ("Protect", wintypes.DWORD),
            ("Type", wintypes.DWORD),
        ]


def _get_kernel32() -> Any:
    if os.name != "nt":
        return None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.POINTER(MEMORY_BASIC_INFORMATION),
        ctypes.c_size_t,
    ]
    kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL
    return kernel32


def _open_process_for_read(pid: int) -> Optional[int]:
    """Open a Windows process with PROCESS_QUERY_INFORMATION | PROCESS_VM_READ."""
    kernel32 = _get_kernel32()
    if kernel32 is None:
        return None
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, int(pid))
    return int(handle) if handle else None


def _close_handle(handle: Optional[int]) -> None:
    if not handle or os.name != "nt":
        return
    try:
        kernel32 = _get_kernel32()
        if kernel32 is not None:
            kernel32.CloseHandle(handle)
    except Exception:
        pass


def _enumerate_memory_regions(
    handle: int,
    max_regions: int = MAX_REGIONS_PER_PROCESS,
) -> List[Dict[str, int]]:
    """Enumerate committed MEM_PRIVATE virtual memory regions via VirtualQueryEx."""
    kernel32 = _get_kernel32()
    if kernel32 is None:
        return []

    regions: List[Dict[str, int]] = []
    address = 0
    max_address = 0x7FFFFFFFFFFF if _IS_64BIT else 0x7FFFFFFF
    mbi = MEMORY_BASIC_INFORMATION()
    mbi_size = ctypes.sizeof(mbi)
    visited = 0

    while address < max_address and visited < max_regions * 8 and len(regions) < max_regions:
        res = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), mbi_size)
        if res == 0:
            break
        visited += 1

        region_size = int(mbi.RegionSize)
        if region_size <= 0:
            break

        if mbi.State == MEM_COMMIT and mbi.Type == MEM_PRIVATE:
            regions.append(
                {
                    "base_address": int(mbi.BaseAddress),
                    "region_size": region_size,
                    "state": int(mbi.State),
                    "protect": int(mbi.Protect),
                    "type": int(mbi.Type),
                }
            )

        next_addr = int(mbi.BaseAddress) + region_size
        if next_addr <= address:
            break
        address = next_addr

    return regions


def _read_process_memory(handle: int, base_address: int, size: int) -> bytes:
    """Read up to `size` bytes from target process memory via ReadProcessMemory."""
    if size <= 0 or os.name != "nt":
        return b""
    kernel32 = _get_kernel32()
    if kernel32 is None:
        return b""

    buf = ctypes.create_string_buffer(size)
    bytes_read = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(
        handle,
        ctypes.c_void_p(base_address),
        buf,
        size,
        ctypes.byref(bytes_read),
    )
    if not ok or bytes_read.value == 0:
        return b""
    return buf.raw[: bytes_read.value]


def _write_minidump(pid: int, handle: int, dump_path: str) -> Tuple[bool, str, str]:
    """Invoke dbghelp.dll MiniDumpWriteDump with PrivateRW -> Normal fallback."""
    if os.name != "nt":
        return False, "", "MiniDumpWriteDump is only supported on Windows."

    try:
        dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)
        dbghelp.MiniDumpWriteDump.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        dbghelp.MiniDumpWriteDump.restype = wintypes.BOOL
    except OSError as exc:
        return False, "", f"Failed to load dbghelp.dll: {exc}"

    import msvcrt

    for dump_type, label in (
        (MINIDUMP_WITH_PRIVATE_RW_MEMORY, "MiniDumpWithPrivateReadWriteMemory"),
        (MINIDUMP_NORMAL, "MiniDumpNormal"),
    ):
        try:
            with open(dump_path, "wb") as fh:
                file_handle = msvcrt.get_osfhandle(fh.fileno())
                ok = dbghelp.MiniDumpWriteDump(
                    handle,
                    int(pid),
                    file_handle,
                    dump_type,
                    None,
                    None,
                    None,
                )
            if ok and os.path.isfile(dump_path) and os.path.getsize(dump_path) > 0:
                return True, label, ""
        except Exception as exc:
            last_err = str(exc)
            continue
        last_err = f"Win32 error {ctypes.get_last_error()}"

    # Remove empty/partial file on failure
    try:
        if os.path.isfile(dump_path) and os.path.getsize(dump_path) == 0:
            os.remove(dump_path)
    except OSError:
        pass
    return False, "", f"MiniDumpWriteDump failed ({last_err})."


# ---------------------------------------------------------------------------
# Detection Helpers (A: Unbacked PE/RWX, B: Ransomware & C2 Strings)
# ---------------------------------------------------------------------------


def _has_embedded_pe_header(header_bytes: bytes) -> bool:
    """Return True if header_bytes begins with 'MZ' and contains a valid 'PE\\x00\\x00' header."""
    if not header_bytes or len(header_bytes) < 64:
        return False
    if header_bytes[:2] != b"MZ":
        return False

    try:
        e_lfanew = struct.unpack_from("<I", header_bytes, 0x3C)[0]
        if 0x40 <= e_lfanew <= len(header_bytes) - 4:
            if header_bytes[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                return True
    except struct.error:
        pass

    # Secondary check: PE\x00\x00 within the first 1024 bytes when MZ is at offset 0
    return b"PE\x00\x00" in header_bytes[:PE_HEADER_READ_BYTES]


def _extract_ascii_and_utf16_text(chunk: bytes) -> str:
    """Decode both ASCII and UTF-16LE printable strings from a memory chunk."""
    if not chunk:
        return ""
    ascii_text = chunk.decode("latin-1", errors="ignore")
    utf16_matches = _UTF16LE_PRINTABLE_RE.findall(chunk)
    if not utf16_matches:
        return ascii_text
    utf16_text = "\n".join(m.decode("utf-16le", errors="ignore") for m in utf16_matches)
    return f"{ascii_text}\n{utf16_text}"


def _scan_text_for_ransomware_and_c2(
    text: str,
    seen_keys: Set[str],
    ransomware_hits: List[Dict[str, Any]],
    c2_hits: List[Dict[str, Any]],
    onion_seen: List[str],
    extortion_kw_seen: List[str],
) -> None:
    """Match high-confidence ransomware precursor, ransom note, and .onion extortion markers."""
    if not text:
        return

    # 1. Shadow copy / recovery destruction
    for label, pattern in _RANSOMWARE_RECOVERY_PATTERNS:
        m = pattern.search(text)
        if m:
            key = f"recovery:{label}"
            if key not in seen_keys:
                seen_keys.add(key)
                ransomware_hits.append(
                    {
                        "category": "Shadow Copy / Recovery Destruction",
                        "pattern": label,
                        "snippet": _sanitize_snippet(m.group(0)),
                        "mitre": ["T1486", "T1490"],
                    }
                )

    # 2. Direct ransom note phrases
    m_note = _RANSOM_NOTE_DIRECT_RE.search(text)
    if m_note:
        key = "ransom_note:direct"
        if key not in seen_keys:
            seen_keys.add(key)
            start = max(0, m_note.start() - 20)
            end = min(len(text), m_note.end() + 60)
            ransomware_hits.append(
                {
                    "category": "Ransom Note Marker",
                    "pattern": "encrypted_files_banner",
                    "snippet": _sanitize_snippet(text[start:end]),
                    "mitre": ["T1486"],
                }
            )

    # 3. Track .onion & extortion keywords across chunks
    m_onion = _ONION_RE.search(text)
    if m_onion:
        onion_val = m_onion.group(0).strip()
        if onion_val and onion_val.lower() not in [o.lower() for o in onion_seen]:
            onion_seen.append(onion_val)

    m_ext = _EXTORTION_KEYWORD_RE.search(text)
    if m_ext:
        kw_val = m_ext.group(0).strip().lower()
        if kw_val and kw_val not in extortion_kw_seen:
            extortion_kw_seen.append(kw_val)

    # Trigger .onion + extortion combination immediately when both observed
    if onion_seen and extortion_kw_seen and "ransom_note:onion_extortion" not in seen_keys:
        seen_keys.add("ransom_note:onion_extortion")
        snippet = _sanitize_snippet(f"{onion_seen[0]} | keywords: {', '.join(extortion_kw_seen[:4])}")
        hit = {
            "category": "Ransomware Extortion / Tor C2 Marker",
            "pattern": "onion_with_extortion_terms",
            "snippet": snippet,
            "mitre": ["T1486", "T1071"],
        }
        ransomware_hits.append(hit)
        c2_hits.append(
            {
                "category": "Tor .onion Indicator",
                "indicator": _sanitize_snippet(onion_seen[0]),
                "mitre": ["T1071"],
            }
        )


# ---------------------------------------------------------------------------
# Public API 1: Single Process Memory Inspection
# ---------------------------------------------------------------------------


def inspect_single_process_memory(
    pid: int,
    process_name: str = "",
    exe_path: str = "",
    max_regions: int = MAX_REGIONS_PER_PROCESS,
    max_bytes_read: int = MAX_BYTES_READ_PER_PROCESS,
) -> Dict[str, Any]:
    """Inspect a single live process's private virtual memory for RWX/PE injection and ransomware/C2 strings."""
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return {"status": "error", "error": f"Invalid PID: {pid!r}"}

    resolved_name = (process_name or "").strip()
    resolved_exe = (exe_path or "").strip()
    if not resolved_name or not resolved_exe:
        ps_name, ps_exe = _resolve_process_metadata(pid_int)
        if not resolved_name:
            resolved_name = ps_name
        if not resolved_exe:
            resolved_exe = ps_exe

    excluded, excl_reason = is_hard_excluded_process(pid_int, resolved_name)
    if excluded:
        return mask_windows_usernames(
            {
                "pid": pid_int,
                "process_name": resolved_name or f"PID-{pid_int}",
                "status": "protected_excluded",
                "reason": excl_reason or "Protected system/EDR process",
            }
        )

    handle = _open_process_for_read(pid_int)
    if not handle:
        return mask_windows_usernames(
            {
                "pid": pid_int,
                "process_name": resolved_name or f"PID-{pid_int}",
                "exe_path": resolved_exe,
                "status": "access_denied",
                "reason": "Unable to open process for memory read (Access Denied or non-Windows environment).",
            }
        )

    rwx_private_count = 0
    rx_private_count = 0
    large_rwx_count = 0
    unbacked_pe_regions: List[Dict[str, Any]] = []
    ransomware_hits: List[Dict[str, Any]] = []
    c2_hits: List[Dict[str, Any]] = []
    seen_keys: Set[str] = set()
    onion_seen: List[str] = []
    extortion_kw_seen: List[str] = []

    regions_inspected = 0
    total_bytes_read = 0
    truncated_by_cap = False

    try:
        regions = _enumerate_memory_regions(handle, max_regions=max_regions)
        if len(regions) >= max_regions:
            truncated_by_cap = True

        for reg in regions[:max_regions]:
            regions_inspected += 1
            base_addr = int(reg.get("base_address", 0))
            reg_size = int(reg.get("region_size", 0))
            state = int(reg.get("state", 0))
            protect = int(reg.get("protect", 0))
            mem_type = int(reg.get("type", 0))

            if state != MEM_COMMIT or mem_type != MEM_PRIVATE:
                continue
            if protect & (PAGE_GUARD | PAGE_NOACCESS):
                continue

            base_protect = protect & 0xFF
            is_rwx = base_protect == PAGE_EXECUTE_READWRITE
            is_rx = base_protect == PAGE_EXECUTE_READ
            is_exec = is_rwx or is_rx

            if is_rwx:
                rwx_private_count += 1
                if reg_size >= LARGE_RWX_REGION_THRESHOLD:
                    large_rwx_count += 1
            elif is_rx:
                rx_private_count += 1

            remaining_budget = max_bytes_read - total_bytes_read
            if remaining_budget <= 0:
                truncated_by_cap = True
                break

            # Read slice for PE header + string scanning within budget
            is_readable = bool(base_protect & READABLE_PROTECT_MASK)
            if not is_readable:
                continue

            read_len = min(reg_size, MAX_CHUNK_READ_BYTES, remaining_budget)
            if is_exec and read_len < PE_HEADER_READ_BYTES and remaining_budget >= PE_HEADER_READ_BYTES:
                read_len = min(reg_size, PE_HEADER_READ_BYTES)

            chunk = _read_process_memory(handle, base_addr, read_len)
            if not chunk:
                continue
            total_bytes_read += len(chunk)

            # Detection A: Unbacked PE header in executable MEM_PRIVATE region
            if is_exec and _has_embedded_pe_header(chunk[:PE_HEADER_READ_BYTES]):
                unbacked_pe_regions.append(
                    {
                        "base_address": hex(base_addr),
                        "region_size": reg_size,
                        "protection": "PAGE_EXECUTE_READWRITE" if is_rwx else "PAGE_EXECUTE_READ",
                    }
                )

            # Detection B: In-memory ransomware & C2 strings
            decoded = _extract_ascii_and_utf16_text(chunk)
            _scan_text_for_ransomware_and_c2(
                decoded,
                seen_keys,
                ransomware_hits,
                c2_hits,
                onion_seen,
                extortion_kw_seen,
            )
    finally:
        _close_handle(handle)

    is_jit = (resolved_name or "").lower() in JIT_PROCESS_NAMES
    is_known_browser = (resolved_name or "").lower() in KNOWN_BROWSER_PROCESSES
    has_injection_indicators = bool(unbacked_pe_regions) or rwx_private_count > 0
    norm_exe_lower = resolved_exe.lower()
    is_staging_or_user = any(m in norm_exe_lower for m in CANDIDATE_PATH_MARKERS) or (
        bool(norm_exe_lower)
        and not norm_exe_lower.startswith(("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\"))
    )

    severity = "None"
    mitre_techniques: List[str] = []
    browser_context_downgraded = False

    def _add_mitre(*tids: str) -> None:
        for tid in tids:
            if tid not in mitre_techniques:
                mitre_techniques.append(tid)

    if unbacked_pe_regions:
        severity = "High"
        _add_mitre("T1055", "T1620")

    if ransomware_hits:
        all_onion_extortion_only = all(
            str(h.get("pattern") or "") == "onion_with_extortion_terms" for h in ransomware_hits
        )
        if is_known_browser and not has_injection_indicators and all_onion_extortion_only:
            browser_context_downgraded = True
            for hit in ransomware_hits:
                hit["context_note"] = BROWSER_ONION_CONTEXT_NOTE
            if severity == "None":
                severity = "Low"
        else:
            severity = "High"
        for hit in ransomware_hits:
            for tid in hit.get("mitre") or []:
                _add_mitre(tid)

    if severity == "None" and not is_jit and is_staging_or_user and large_rwx_count >= 2:
        severity = "Medium"
        _add_mitre("T1055")

    return mask_windows_usernames(
        {
            "pid": pid_int,
            "process_name": resolved_name or f"PID-{pid_int}",
            "exe_path": resolved_exe,
            "status": "inspected",
            "regions_inspected": regions_inspected,
            "bytes_read": total_bytes_read,
            "truncated_by_cap": truncated_by_cap,
            "rwx_private_count": rwx_private_count,
            "rx_private_count": rx_private_count,
            "large_rwx_count": large_rwx_count,
            "unbacked_pe_count": len(unbacked_pe_regions),
            "unbacked_pe_regions": unbacked_pe_regions[:10],
            "ransomware_indicators": ransomware_hits[:10],
            "c2_indicators": c2_hits[:10],
            "is_jit_runtime": is_jit,
            "context_note": BROWSER_ONION_CONTEXT_NOTE if browser_context_downgraded else "",
            "severity": severity,
            "mitre_techniques": mitre_techniques,
        }
    )


# ---------------------------------------------------------------------------
# Public API 2: Bulk Candidate Process Memory Scan (Opt-In, Time-Budgeted)
# ---------------------------------------------------------------------------


def _select_candidate_processes(
    processes: Union[Dict[int, Dict[str, Any]], List[Dict[str, Any]]],
    existing_findings: Optional[List[AnomalyFinding]] = None,
) -> List[Dict[str, Any]]:
    """Filter down to suspicious/unsigned/staging/LOLBin/flagged candidate processes only."""
    flagged_pids: Set[int] = set()
    for f in existing_findings or []:
        if getattr(f, "pid", None) is not None:
            try:
                flagged_pids.add(int(f.pid))  # type: ignore[arg-type]
            except (TypeError, ValueError):
                pass

    proc_items: List[Dict[str, Any]] = []
    if isinstance(processes, dict):
        proc_items = [v for v in processes.values() if isinstance(v, dict)]
    elif isinstance(processes, list):
        proc_items = [v for v in processes if isinstance(v, dict)]

    candidates: List[Dict[str, Any]] = []
    for info in proc_items:
        raw_pid = info.get("pid")
        try:
            pid = int(raw_pid)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue

        name = str(info.get("name") or "").strip()
        exe = str(info.get("exe") or info.get("exe_path") or "").strip()

        excluded, _ = is_hard_excluded_process(pid, name)
        if excluded:
            continue

        name_lower = name.lower()
        exe_lower = os.path.normpath(exe).lower() if exe else ""
        is_flagged = pid in flagged_pids
        is_unsigned = bool(info.get("is_unsigned")) or str(info.get("signature_status") or "").lower() in (
            "notsigned",
            "invalid",
            "hashmismatch",
        )
        is_lolbin = name_lower in CANDIDATE_LOLBINS
        is_staging_path = any(marker in exe_lower for marker in CANDIDATE_PATH_MARKERS)
        is_non_standard = bool(exe_lower) and not exe_lower.startswith(
            ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\")
        )

        if is_flagged or is_unsigned or is_lolbin or is_staging_path or is_non_standard:
            priority = 0 if is_flagged else (1 if is_unsigned or is_staging_path else 2)
            candidates.append(
                {
                    "pid": pid,
                    "name": name or f"PID-{pid}",
                    "exe": exe,
                    "_priority": priority,
                }
            )

    candidates.sort(key=lambda c: (c["_priority"], c["pid"]))
    return candidates


def scan_candidate_processes_memory(
    processes: Union[Dict[int, Dict[str, Any]], List[Dict[str, Any]]],
    existing_findings: Optional[List[AnomalyFinding]] = None,
    time_budget_seconds: float = BULK_SCAN_TIME_BUDGET_SECONDS,
) -> List[AnomalyFinding]:
    """Opt-in bulk memory scan of candidate processes within a strict wall-clock budget."""
    candidates = _select_candidate_processes(processes, existing_findings)
    findings: List[AnomalyFinding] = []
    deadline = time.monotonic() + max(0.1, float(time_budget_seconds))

    for cand in candidates:
        if time.monotonic() >= deadline:
            break

        pid = cand["pid"]
        name = cand["name"]
        exe = cand["exe"]

        res = inspect_single_process_memory(pid=pid, process_name=name, exe_path=exe)
        if res.get("status") != "inspected":
            continue

        unbacked_pe = res.get("unbacked_pe_regions") or []
        ransomware_hits = res.get("ransomware_indicators") or []
        large_rwx_count = int(res.get("large_rwx_count") or 0)
        is_jit = bool(res.get("is_jit_runtime"))

        if unbacked_pe:
            first_reg = unbacked_pe[0]
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Memory Injection",
                    process_name=res.get("process_name") or name,
                    pid=pid,
                    reason=(
                        f"Unbacked executable PE header (MZ/PE) detected in {len(unbacked_pe)} "
                        f"MEM_PRIVATE region(s) (possible reflective DLL/PE injection)."
                    ),
                    evidence=(
                        f"Region {first_reg.get('base_address')} ({first_reg.get('protection')}, "
                        f"{first_reg.get('region_size')} bytes) | Exe: {res.get('exe_path') or '-'}"
                    ),
                    mitre_techniques=["T1055", "T1620"],
                )
            )
        elif not is_jit and large_rwx_count >= 2 and res.get("severity") == "Medium":
            findings.append(
                AnomalyFinding(
                    severity="Medium",
                    category="Memory Injection",
                    process_name=res.get("process_name") or name,
                    pid=pid,
                    reason=(
                        f"Non-JIT process allocated {large_rwx_count} large MEM_PRIVATE "
                        f"PAGE_EXECUTE_READWRITE regions (potential shellcode/injection)."
                    ),
                    evidence=f"Large RWX regions: {large_rwx_count} | Exe: {res.get('exe_path') or '-'}",
                    mitre_techniques=["T1055"],
                )
            )

        if ransomware_hits:
            patterns = ", ".join(str(h.get("pattern") or "") for h in ransomware_hits[:3])
            snippets = " | ".join(str(h.get("snippet") or "") for h in ransomware_hits[:2])
            mitre_list: List[str] = []
            for h in ransomware_hits:
                for tid in h.get("mitre") or []:
                    if tid not in mitre_list:
                        mitre_list.append(tid)
            if "T1486" not in mitre_list:
                mitre_list.insert(0, "T1486")
            context_note = str(res.get("context_note") or "").strip()
            finding_severity = "Low" if (res.get("severity") == "Low" and context_note) else "High"
            reason_text = f"In-memory ransomware/extortion indicators detected ({patterns})."
            if context_note:
                reason_text = f"{reason_text} ({context_note})"
            findings.append(
                AnomalyFinding(
                    severity=finding_severity,
                    category="Ransomware Indicator",
                    process_name=res.get("process_name") or name,
                    pid=pid,
                    reason=reason_text,
                    evidence=snippets or f"Matched {len(ransomware_hits)} in-memory ransomware indicator(s).",
                    mitre_techniques=mitre_list,
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Public API 3: Targeted Process MiniDump (Analyst-Approved Preservation)
# ---------------------------------------------------------------------------


def _compute_file_sha256(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def dump_process_memory_to_file(
    pid: int,
    output_dir: str = "dumps",
    process_name: str = "",
) -> Dict[str, Any]:
    """Capture a targeted compact MiniDump (.dmp) of a single non-protected process."""
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return {"ok": False, "error": f"Invalid PID: {pid!r}"}

    resolved_name = (process_name or "").strip()
    if not resolved_name:
        resolved_name, _ = _resolve_process_metadata(pid_int)

    excluded, excl_reason = is_hard_excluded_process(pid_int, resolved_name)
    if excluded:
        return {
            "ok": False,
            "pid": pid_int,
            "process_name": resolved_name or f"PID-{pid_int}",
            "status": "protected_excluded",
            "error": f"Refused: {excl_reason or 'Protected system/EDR process'} cannot be dumped.",
        }

    safe_name = re.sub(r"[^A-Za-z0-9_.\-]+", "_", resolved_name or "process").strip("_") or "process"
    utc_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    os.makedirs(output_dir, exist_ok=True)
    dump_path = os.path.join(output_dir, f"pid_{pid_int}_{safe_name}_{utc_ts}.dmp")

    handle = _open_process_for_read(pid_int)
    if not handle:
        return {
            "ok": False,
            "pid": pid_int,
            "process_name": resolved_name or f"PID-{pid_int}",
            "error": "Unable to open target process for MiniDump (Access Denied or non-Windows environment).",
        }

    try:
        ok, dump_type, err_msg = _write_minidump(pid_int, handle, dump_path)
    finally:
        _close_handle(handle)

    if not ok:
        return {
            "ok": False,
            "pid": pid_int,
            "process_name": resolved_name or f"PID-{pid_int}",
            "error": err_msg or "MiniDumpWriteDump failed.",
        }

    try:
        size_bytes = os.path.getsize(dump_path)
        size_mb = round(size_bytes / (1024 * 1024), 3)
        sha256_hash = _compute_file_sha256(dump_path)
    except OSError as exc:
        return {
            "ok": False,
            "pid": pid_int,
            "process_name": resolved_name or f"PID-{pid_int}",
            "error": f"Dump written but failed to hash/stat: {exc}",
        }

    return {
        "ok": True,
        "pid": pid_int,
        "process_name": resolved_name or f"PID-{pid_int}",
        "dump_path": os.path.abspath(dump_path),
        "size_mb": size_mb,
        "sha256": sha256_hash,
        "dump_type": dump_type,
    }
