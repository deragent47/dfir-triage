"""Binalyze-Grade Surface, Account, Browser Extension, ServiceDll & Staging Signature Audit.

Strictly read-only, pure Python + built-in Win32 APIs (ctypes advapi32/netapi32 + winreg),
zero external compiled dependencies, OS-locale independent via Well-Known SIDs, and low-noise.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse
import zipfile

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore

from backend.schemas import AnomalyFinding, PersistenceEntry

# ---------------------------------------------------------------------------
# Constants & Safety Rules
# ---------------------------------------------------------------------------

_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]Users[\\/])(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))([^\\/\r\n\"'<>|]+)"
)

WELL_KNOWN_SID_ADMINISTRATORS = "S-1-5-32-544"
WELL_KNOWN_SID_RDP_USERS = "S-1-5-32-555"

# Local account flags (LMACCESS.H)
UF_ACCOUNTDISABLE = 0x0002
UF_DONT_EXPIRE_PASSWD = 0x10000

SUSPICIOUS_ADMIN_NAME_TOKENS: Tuple[str, ...] = (
    "support",
    "helpdesk",
    "temp",
    "test",
    "admin2",
    "backdoor",
)

BUILTIN_IGNORE_ADMIN_NAMES: Set[str] = {
    "administrator",
    "yönetici",
    "defaultaccount",
    "wdagutilityaccount",
}

GUEST_ACCOUNT_NAMES: Set[str] = {
    "guest",
    "konuk",
}

_DEFAULT_ADMIN_SHARE_RE = re.compile(r"(?i)^(?:admin\$|ipc\$|print\$|[a-z]\$)$")
_ROOT_DRIVE_RE = re.compile(r"(?i)^[a-z]:\\?$")

# Browser Extension Audit (T1176)
HIGH_RISK_EXTENSION_PERMISSIONS: Set[str] = {
    "cookies",
    "webrequest",
    "webrequestblocking",
    "nativemessaging",
    "clipboardread",
    "proxy",
    "<all_urls>",
    "*://*/*",
    "http://*/*",
    "https://*/*",
}

OFFICIAL_EXTENSION_UPDATE_DOMAINS: Tuple[str, ...] = (
    "clients2.google.com",
    "edge.microsoft.com",
    "addons.mozilla.org",
    "addons.opera.com",
    "brave.com",
    "vivaldi.com",
)

# Chromium Preferences location codes indicating unpacked/external/sideloaded extensions
# 4 = LOAD (unpacked), 5 = EXTERNAL_PREF_DOWNLOAD / command-line, 8 = EXTERNAL_REGISTRY / policy sideload
CHROMIUM_SIDELOAD_LOCATIONS: Set[int] = {4, 5, 8}

# Gecko non-store / sideloaded locations
GECKO_TRUSTED_LOCATIONS: Set[str] = {
    "app-profile",
    "app-builtin",
    "app-system-defaults",
    "app-system-addons",
}

# Deep Windows Services & ServiceDll Audit (T1543.003)
_SERVICE_LOLBIN_RE = re.compile(
    r"(?i)(?:\bcmd(?:\.exe)?\s+/[ck]\b|\b(?:powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?\b)"
)

SERVICE_STAGING_DIR_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\perflogs\\",
    "\\appdata\\",
)

KNOWN_PROGRAMDATA_VENDORS: Set[str] = {
    "microsoft",
    "crowdstrike",
    "packages",
    "sentinelone",
    "carbonblack",
    "sophos",
    "symantec",
    "trend micro",
    "kaspersky",
    "kaspersky lab",
    "eset",
    "bitdefender",
    "malwarebytes",
    "mcafee",
    "trellix",
    "palo alto networks",
    "fortinet",
    "cisco",
    "vmware",
    "oracle",
    "nvidia",
    "nvidia corporation",
    "intel",
    "amd",
    "google",
    "mozilla",
    "docker",
    "chocolatey",
    "package cache",
}

# Staging Signature Scanner
MAX_STAGING_FILE_BYTES = 10 * 1024 * 1024  # 10 MB strict cap
MAX_STAGING_FILES_SCANNED = 250

STAGING_TARGET_EXTENSIONS: Set[str] = {
    ".exe",
    ".dll",
    ".scr",
    ".ps1",
    ".hta",
    ".vbs",
    ".js",
    ".bat",
    ".cmd",
    ".aspx",
    ".php",
    ".jsp",
}

PE_EXTENSIONS: Set[str] = {".exe", ".dll", ".scr"}
WEBSHELL_EXTENSIONS: Set[str] = {".aspx", ".php", ".jsp"}
DROPPER_SCRIPT_EXTENSIONS: Set[str] = {".ps1", ".bat", ".cmd", ".vbs", ".hta", ".js"}

STAGING_EXCLUDED_PATH_TOKENS: Tuple[str, ...] = (
    "\\dfir-triage\\",
    "windows defender",
    "crowdstrike",
    "package cache",
)

# Compiled YARA-Style Multi-Indicator Rules
_RE_WEBSHELL_SINK = re.compile(
    rb"(?i)(?:eval\s*\(|Process\.Start|Runtime\.getRuntime\(\)\.exec|WScript\.Shell)"
)
_RE_WEBSHELL_INPUT = re.compile(
    rb"(?i)(?:Request\[|\$_POST\[|\$_GET\[|request\.getParameter)"
)
_RE_RANSOM_RECOVERY = re.compile(
    rb"(?i)(?:vssadmin(?:\.exe)?[^\r\n]{0,80}delete\s+shadows|wbadmin(?:\.exe)?[^\r\n]{0,80}delete\s+catalog|bcdedit(?:\.exe)?[^\r\n]{0,80}recoveryenabled\s+no)"
)
_RE_RANSOM_SECONDARY = re.compile(
    rb"(?i)(?:net\s+stop\b|sc(?:\.exe)?\s+(?:stop|config)\b|stop-service\b|taskkill\b|your files have been encrypted|readme_decrypt|bitcoin|monero|\.onion\b|resize\s+shadowstorage)"
)
_RE_STEALER_TARGET = re.compile(rb"(?i)(?:Login Data|Local State|Web Data)")
_RE_STEALER_EXFIL = re.compile(rb"(?i)(?:api\.telegram\.org/bot|discord\.com/api/webhooks)")

PROJECT_ROOT_NORM = os.path.normcase(str(Path(__file__).resolve().parent.parent.parent))


# ---------------------------------------------------------------------------
# Shared Helpers
# ---------------------------------------------------------------------------


def mask_windows_usernames(value: Any) -> Any:
    """Recursively mask Windows usernames (C:\\Users\\<REDACTED>\\) in strings, lists, and dicts."""
    if isinstance(value, str):
        return _WINDOWS_USER_PATH_RE.sub(r"\1<REDACTED>", value)
    if isinstance(value, list):
        return [mask_windows_usernames(item) for item in value]
    if isinstance(value, dict):
        return {k: mask_windows_usernames(v) for k, v in value.items()}
    return value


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


def _compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Win32 SID & Account / Share Enumeration (OS-Locale Independent)
# ---------------------------------------------------------------------------


class _USER_INFO_2(ctypes.Structure):
    _fields_ = [
        ("usri2_name", wintypes.LPWSTR),
        ("usri2_password", wintypes.LPWSTR),
        ("usri2_password_age", wintypes.DWORD),
        ("usri2_priv", wintypes.DWORD),
        ("usri2_home_dir", wintypes.LPWSTR),
        ("usri2_comment", wintypes.LPWSTR),
        ("usri2_flags", wintypes.DWORD),
        ("usri2_script_path", wintypes.LPWSTR),
        ("usri2_auth_flags", wintypes.DWORD),
        ("usri2_full_name", wintypes.LPWSTR),
        ("usri2_usr_comment", wintypes.LPWSTR),
        ("usri2_parms", wintypes.LPWSTR),
        ("usri2_workstations", wintypes.LPWSTR),
        ("usri2_last_logon", wintypes.DWORD),
        ("usri2_last_logoff", wintypes.DWORD),
        ("usri2_acct_expires", wintypes.DWORD),
        ("usri2_max_storage", wintypes.DWORD),
        ("usri2_units_per_week", wintypes.DWORD),
        ("usri2_logon_hours", ctypes.c_void_p),
        ("usri2_bad_pw_count", wintypes.DWORD),
        ("usri2_num_logons", wintypes.DWORD),
        ("usri2_logon_server", wintypes.LPWSTR),
        ("usri2_country_code", wintypes.DWORD),
        ("usri2_code_page", wintypes.DWORD),
    ]


class _LOCALGROUP_MEMBERS_INFO_3(ctypes.Structure):
    _fields_ = [
        ("lgrmi3_domainandname", wintypes.LPWSTR),
    ]


class _SHARE_INFO_2(ctypes.Structure):
    _fields_ = [
        ("shi2_netname", wintypes.LPWSTR),
        ("shi2_type", wintypes.DWORD),
        ("shi2_remark", wintypes.LPWSTR),
        ("shi2_permissions", wintypes.DWORD),
        ("shi2_max_uses", wintypes.DWORD),
        ("shi2_current_uses", wintypes.DWORD),
        ("shi2_path", wintypes.LPWSTR),
        ("shi2_passwd", wintypes.LPWSTR),
    ]


def resolve_well_known_sid_name(sid_str: str) -> Optional[str]:
    """Resolve a Well-Known Windows SID (e.g., S-1-5-32-544) to its localized group/account name via advapi32."""
    if os.name != "nt":
        return None
    try:
        advapi32 = ctypes.windll.advapi32  # type: ignore[attr-defined]
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]

        advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL

        advapi32.LookupAccountSidW.argtypes = [
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.LookupAccountSidW.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        psid = ctypes.c_void_p()
        if not advapi32.ConvertStringSidToSidW(sid_str, ctypes.byref(psid)):
            return None
        try:
            name_len = wintypes.DWORD(256)
            dom_len = wintypes.DWORD(256)
            name_buf = ctypes.create_unicode_buffer(name_len.value)
            dom_buf = ctypes.create_unicode_buffer(dom_len.value)
            sid_use = wintypes.DWORD(0)

            ok = advapi32.LookupAccountSidW(
                None,
                psid,
                name_buf,
                ctypes.byref(name_len),
                dom_buf,
                ctypes.byref(dom_len),
                ctypes.byref(sid_use),
            )
            if not ok and name_len.value > 256:
                name_buf = ctypes.create_unicode_buffer(name_len.value)
                dom_buf = ctypes.create_unicode_buffer(max(dom_len.value, 256))
                ok = advapi32.LookupAccountSidW(
                    None,
                    psid,
                    name_buf,
                    ctypes.byref(name_len),
                    dom_buf,
                    ctypes.byref(dom_len),
                    ctypes.byref(sid_use),
                )
            if ok and name_buf.value:
                return str(name_buf.value)
        finally:
            if psid.value:
                kernel32.LocalFree(psid)
    except Exception:
        return None
    return None


def _lookup_account_rid(username: str) -> Optional[int]:
    """Return the relative identifier (RID, e.g., 500=Administrator, 501=Guest) for a local account via advapi32."""
    if os.name != "nt" or not username:
        return None
    try:
        advapi32 = ctypes.windll.advapi32  # type: ignore[attr-defined]
        advapi32.LookupAccountNameW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.LookupAccountNameW.restype = wintypes.BOOL
        advapi32.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
        advapi32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
        advapi32.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        advapi32.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)

        sid_size = wintypes.DWORD(128)
        dom_size = wintypes.DWORD(128)
        sid_buf = ctypes.create_string_buffer(sid_size.value)
        dom_buf = ctypes.create_unicode_buffer(dom_size.value)
        pe_use = wintypes.DWORD(0)

        ok = advapi32.LookupAccountNameW(
            None,
            username,
            sid_buf,
            ctypes.byref(sid_size),
            dom_buf,
            ctypes.byref(dom_size),
            ctypes.byref(pe_use),
        )
        if not ok:
            return None
        count_ptr = advapi32.GetSidSubAuthorityCount(sid_buf)
        if not count_ptr:
            return None
        sub_count = int(count_ptr.contents.value)
        if sub_count <= 0:
            return None
        rid_ptr = advapi32.GetSidSubAuthority(sid_buf, sub_count - 1)
        return int(rid_ptr.contents.value) if rid_ptr else None
    except Exception:
        return None


def _enum_local_group_members_win32(group_name: str) -> Set[str]:
    """Enumerate local group members via NetLocalGroupGetMembers (level 3) returning lowercased usernames."""
    members: Set[str] = set()
    if os.name != "nt" or not group_name:
        return members
    try:
        netapi32 = ctypes.windll.netapi32  # type: ignore[attr-defined]
        netapi32.NetLocalGroupGetMembers.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        netapi32.NetLocalGroupGetMembers.restype = wintypes.DWORD
        netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        netapi32.NetApiBufferFree.restype = wintypes.DWORD

        buf_ptr = ctypes.c_void_p()
        entries_read = wintypes.DWORD(0)
        total_entries = wintypes.DWORD(0)
        resume_handle = ctypes.c_size_t(0)
        status = netapi32.NetLocalGroupGetMembers(
            None,
            group_name,
            3,
            ctypes.byref(buf_ptr),
            0xFFFFFFFF,  # MAX_PREFERRED_LENGTH
            ctypes.byref(entries_read),
            ctypes.byref(total_entries),
            ctypes.byref(resume_handle),
        )
        try:
            if status in (0, 234) and buf_ptr.value:
                arr = ctypes.cast(
                    buf_ptr,
                    ctypes.POINTER(_LOCALGROUP_MEMBERS_INFO_3 * entries_read.value),
                ).contents
                for item in arr:
                    raw = (item.lgrmi3_domainandname or "").strip()
                    if not raw:
                        continue
                    acct = raw.split("\\")[-1].strip().lower()
                    if acct:
                        members.add(acct)
        finally:
            if buf_ptr.value:
                netapi32.NetApiBufferFree(buf_ptr)
    except Exception:
        pass
    return members


def _enum_local_users_win32() -> List[Dict[str, Any]]:
    """Enumerate local user accounts via NetUserEnum (level 2) using ctypes netapi32.dll."""
    users: List[Dict[str, Any]] = []
    if os.name != "nt":
        return users
    try:
        netapi32 = ctypes.windll.netapi32  # type: ignore[attr-defined]
        netapi32.NetUserEnum.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
        ]
        netapi32.NetUserEnum.restype = wintypes.DWORD
        netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        netapi32.NetApiBufferFree.restype = wintypes.DWORD

        buf_ptr = ctypes.c_void_p()
        entries_read = wintypes.DWORD(0)
        total_entries = wintypes.DWORD(0)
        resume_handle = wintypes.DWORD(0)
        # FILTER_NORMAL_ACCOUNT = 0x0002
        status = netapi32.NetUserEnum(
            None,
            2,
            0x0002,
            ctypes.byref(buf_ptr),
            0xFFFFFFFF,
            ctypes.byref(entries_read),
            ctypes.byref(total_entries),
            ctypes.byref(resume_handle),
        )
        try:
            if status in (0, 234) and buf_ptr.value:
                arr = ctypes.cast(
                    buf_ptr,
                    ctypes.POINTER(_USER_INFO_2 * entries_read.value),
                ).contents
                for u in arr:
                    name = (u.usri2_name or "").strip()
                    if not name:
                        continue
                    flags = int(u.usri2_flags or 0)
                    last_logon_ts = int(u.usri2_last_logon or 0)
                    if last_logon_ts > 0:
                        last_logon_str = datetime.fromtimestamp(
                            last_logon_ts, tz=timezone.utc
                        ).strftime("%Y-%m-%d %H:%M:%S UTC")
                    else:
                        last_logon_str = "Never"
                    users.append(
                        {
                            "username": name,
                            "enabled": not bool(flags & UF_ACCOUNTDISABLE),
                            "password_never_expires": bool(flags & UF_DONT_EXPIRE_PASSWD),
                            "last_logon": last_logon_str,
                            "num_logons": int(u.usri2_num_logons or 0),
                            "rid": _lookup_account_rid(name),
                        }
                    )
        finally:
            if buf_ptr.value:
                netapi32.NetApiBufferFree(buf_ptr)
    except Exception:
        pass
    return users


def _enum_smb_shares_win32() -> List[Dict[str, str]]:
    """Enumerate SMB shares via NetShareEnum (level 2) with HKLM LanmanServer\\Shares fallback."""
    shares: List[Dict[str, str]] = []
    if os.name == "nt":
        try:
            netapi32 = ctypes.windll.netapi32  # type: ignore[attr-defined]
            netapi32.NetShareEnum.argtypes = [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                ctypes.POINTER(ctypes.c_void_p),
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
            ]
            netapi32.NetShareEnum.restype = wintypes.DWORD
            netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]
            netapi32.NetApiBufferFree.restype = wintypes.DWORD

            buf_ptr = ctypes.c_void_p()
            entries_read = wintypes.DWORD(0)
            total_entries = wintypes.DWORD(0)
            resume_handle = wintypes.DWORD(0)
            status = netapi32.NetShareEnum(
                None,
                2,
                ctypes.byref(buf_ptr),
                0xFFFFFFFF,
                ctypes.byref(entries_read),
                ctypes.byref(total_entries),
                ctypes.byref(resume_handle),
            )
            try:
                if status in (0, 234) and buf_ptr.value:
                    arr = ctypes.cast(
                        buf_ptr,
                        ctypes.POINTER(_SHARE_INFO_2 * entries_read.value),
                    ).contents
                    for s in arr:
                        name = (s.shi2_netname or "").strip()
                        if not name:
                            continue
                        shares.append(
                            {
                                "name": name,
                                "path": (s.shi2_path or "").strip(),
                                "remark": (s.shi2_remark or "").strip(),
                            }
                        )
            finally:
                if buf_ptr.value:
                    netapi32.NetApiBufferFree(buf_ptr)
        except Exception:
            shares = []

    if shares:
        return shares

    # Fallback: read HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares
    if winreg is not None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\LanmanServer\Shares",
                0,
                winreg.KEY_READ,
            ) as key:
                _, num_values, _ = winreg.QueryInfoKey(key)
                for idx in range(num_values):
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        path_val = ""
                        remark_val = ""
                        lines = val if isinstance(val, list) else [str(val)]
                        for line in lines:
                            sline = str(line)
                            if sline.lower().startswith("path="):
                                path_val = sline.split("=", 1)[1].strip()
                            elif sline.lower().startswith("remark="):
                                remark_val = sline.split("=", 1)[1].strip()
                        shares.append({"name": str(name), "path": path_val, "remark": remark_val})
                    except OSError:
                        continue
        except OSError:
            pass
    return shares


# ---------------------------------------------------------------------------
# Detector 1: Local Accounts, Privileged Groups & SMB Shares
# ---------------------------------------------------------------------------


def audit_accounts_and_shares(
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
    enum_users_fn: Optional[Callable[[], List[Dict[str, Any]]]] = None,
    resolve_sid_fn: Optional[Callable[[str], Optional[str]]] = None,
    enum_group_members_fn: Optional[Callable[[str], Set[str]]] = None,
    enum_shares_fn: Optional[Callable[[], List[Dict[str, str]]]] = None,
) -> Tuple[List[AnomalyFinding], Dict[str, Any]]:
    """Audit local user accounts, Well-Known SID privileged groups (S-1-5-32-544/555), and SMB shares."""
    _emit_progress(
        progress_callback,
        91,
        "surface_accounts_shares",
        "Auditing local accounts, privileged SID groups & SMB shares",
    )

    findings: List[AnomalyFinding] = []
    sid_resolver = resolve_sid_fn or resolve_well_known_sid_name
    group_enum = enum_group_members_fn or _enum_local_group_members_win32
    users_enum = enum_users_fn or _enum_local_users_win32
    shares_enum = enum_shares_fn or _enum_smb_shares_win32

    admin_group_name = sid_resolver(WELL_KNOWN_SID_ADMINISTRATORS) or "Administrators"
    rdp_group_name = sid_resolver(WELL_KNOWN_SID_RDP_USERS) or "Remote Desktop Users"

    admin_members = {m.lower() for m in (group_enum(admin_group_name) or set())}
    rdp_members = {m.lower() for m in (group_enum(rdp_group_name) or set())}

    raw_users = users_enum() or []
    normalized_users: List[Dict[str, Any]] = []
    suspicious_accounts_count = 0

    for u in raw_users:
        if not isinstance(u, dict):
            continue
        username = str(u.get("username") or "").strip()
        if not username:
            continue
        uname_lower = username.lower()
        enabled = bool(u.get("enabled", False))
        pwd_never_expires = bool(u.get("password_never_expires", False))
        last_logon = str(u.get("last_logon") or "Never").strip() or "Never"
        num_logons = int(u.get("num_logons") or 0)
        rid = u.get("rid")
        is_admin = bool(u.get("is_admin")) or (uname_lower in admin_members)
        is_rdp_user = bool(u.get("is_rdp_user")) or (uname_lower in rdp_members)

        user_entry = {
            "username": username,
            "enabled": enabled,
            "password_never_expires": pwd_never_expires,
            "last_logon": last_logon,
            "num_logons": num_logons,
            "is_admin": is_admin,
            "is_rdp_user": is_rdp_user,
        }
        normalized_users.append(user_entry)

        if not enabled:
            continue

        # 1. Hidden backdoor local user ending with '$'
        if username.endswith("$"):
            suspicious_accounts_count += 1
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Account Anomaly",
                    process_name=username,
                    pid=None,
                    reason=(
                        f"Enabled hidden local account '{username}' ending with '$' detected "
                        f"(Admin={is_admin}, RDP={is_rdp_user})."
                    ),
                    evidence=f"LocalUser: {username} | Enabled=True | Admin={is_admin} | LastLogon={last_logon}",
                    mitre_techniques=["T1136.001", "T1098"] if is_admin else ["T1136.001"],
                )
            )
            continue

        # 2. Enabled Guest account (by RID 501 or localized name)
        if rid == 501 or uname_lower in GUEST_ACCOUNT_NAMES:
            suspicious_accounts_count += 1
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Account Anomaly",
                    process_name=username,
                    pid=None,
                    reason=f"Built-in Guest account '{username}' is enabled (Admin={is_admin}).",
                    evidence=f"LocalUser: {username} | Enabled=True | Admin={is_admin} | LastLogon={last_logon}",
                    mitre_techniques=["T1098"],
                )
            )
            continue

        # 3. Enabled non-builtin Administrator with suspicious naming or zero logon history
        is_builtin_admin = (rid == 500) or (uname_lower in BUILTIN_IGNORE_ADMIN_NAMES)
        if is_admin and not is_builtin_admin:
            susp_name_match = any(tok in uname_lower for tok in SUSPICIOUS_ADMIN_NAME_TOKENS)
            never_logged_on = (last_logon.lower() in ("never", "", "none")) and num_logons == 0
            if susp_name_match or never_logged_on:
                suspicious_accounts_count += 1
                trigger = (
                    "suspicious naming pattern"
                    if susp_name_match
                    else "zero logon history (never logged on)"
                )
                findings.append(
                    AnomalyFinding(
                        severity="High",
                        category="Account Anomaly",
                        process_name=username,
                        pid=None,
                        reason=(
                            f"Enabled local Administrator '{username}' (SID {WELL_KNOWN_SID_ADMINISTRATORS}) "
                            f"flagged for {trigger}."
                        ),
                        evidence=(
                            f"LocalUser: {username} | Group={admin_group_name} ({WELL_KNOWN_SID_ADMINISTRATORS}) "
                            f"| LastLogon={last_logon} | NumLogons={num_logons}"
                        ),
                        mitre_techniques=["T1136.001", "T1098"],
                    )
                )

    # SMB Shares Audit (T1021.002)
    raw_shares = shares_enum() or []
    all_shares: List[Dict[str, str]] = []
    custom_shares: List[Dict[str, str]] = []
    suspicious_shares_count = 0

    for sh in raw_shares:
        if not isinstance(sh, dict):
            continue
        sname = str(sh.get("name") or "").strip()
        spath = str(sh.get("path") or "").strip()
        sremark = str(sh.get("remark") or "").strip()
        if not sname:
            continue
        entry = {"name": sname, "path": spath, "remark": sremark}
        all_shares.append(entry)

        if _DEFAULT_ADMIN_SHARE_RE.match(sname):
            continue

        custom_shares.append(entry)
        norm_path = os.path.normpath(spath).lower() if spath else ""
        if not norm_path:
            continue

        is_root = bool(_ROOT_DRIVE_RE.match(norm_path))
        exposes_users = norm_path == r"c:\users" or norm_path.startswith("c:\\users\\") and norm_path.count("\\") <= 2
        exposes_windows = norm_path == r"c:\windows" or norm_path.startswith("c:\\windows\\")
        exposes_programdata = norm_path == r"c:\programdata" or norm_path.startswith("c:\\programdata\\")

        if is_root or exposes_users or exposes_windows:
            suspicious_shares_count += 1
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="SMB Share Anomaly",
                    process_name=sname,
                    pid=None,
                    reason=(
                        f"Non-default SMB share '{sname}' exposes sensitive root/system path '{spath}'."
                    ),
                    evidence=f"SMB Share: \\\\localhost\\{sname} -> {spath}",
                    mitre_techniques=["T1021.002"],
                )
            )
        elif exposes_programdata:
            suspicious_shares_count += 1
            findings.append(
                AnomalyFinding(
                    severity="Medium",
                    category="SMB Share Anomaly",
                    process_name=sname,
                    pid=None,
                    reason=f"Non-default SMB share '{sname}' exposes ProgramData path '{spath}'.",
                    evidence=f"SMB Share: \\\\localhost\\{sname} -> {spath}",
                    mitre_techniques=["T1021.002"],
                )
            )

    inventory = {
        "admin_group_sid": WELL_KNOWN_SID_ADMINISTRATORS,
        "admin_group_name": admin_group_name,
        "rdp_group_sid": WELL_KNOWN_SID_RDP_USERS,
        "rdp_group_name": rdp_group_name,
        "local_users": normalized_users,
        "total_users": len(normalized_users),
        "suspicious_accounts_count": suspicious_accounts_count,
        "all_shares_count": len(all_shares),
        "custom_shares": custom_shares,
        "suspicious_shares_count": suspicious_shares_count,
    }
    return findings, inventory


# ---------------------------------------------------------------------------
# Detector 2: Browser Extensions Security Audit (T1176)
# ---------------------------------------------------------------------------


def _default_chromium_user_data_roots() -> List[Tuple[str, str]]:
    local_app = os.environ.get("LOCALAPPDATA", "")
    roaming_app = os.environ.get("APPDATA", "")
    candidates = [
        ("Chrome", os.path.join(local_app, "Google", "Chrome", "User Data")),
        ("Edge", os.path.join(local_app, "Microsoft", "Edge", "User Data")),
        ("Brave", os.path.join(local_app, "BraveSoftware", "Brave-Browser", "User Data")),
        ("Opera", os.path.join(roaming_app, "Opera Software", "Opera Stable")),
        ("Opera GX", os.path.join(roaming_app, "Opera Software", "Opera GX Stable")),
        ("Vivaldi", os.path.join(local_app, "Vivaldi", "User Data")),
        ("Helium", os.path.join(local_app, "imput", "Helium", "User Data")),
        ("Helium", os.path.join(local_app, "Helium", "User Data")),
    ]
    return [(b, p) for b, p in candidates if p and os.path.isdir(p)]


def _default_firefox_profile_roots() -> List[Tuple[str, str]]:
    roaming_app = os.environ.get("APPDATA", "")
    ff_profiles = os.path.join(roaming_app, "Mozilla", "Firefox", "Profiles")
    if not ff_profiles or not os.path.isdir(ff_profiles):
        return []
    roots: List[Tuple[str, str]] = []
    try:
        for entry in os.listdir(ff_profiles):
            full = os.path.join(ff_profiles, entry)
            if os.path.isdir(full):
                roots.append(("Firefox", full))
    except OSError:
        pass
    return roots


def _resolve_chromium_i18n_name(ver_dir: str, raw_name: str) -> str:
    if not raw_name or not raw_name.startswith("__MSG_") or not raw_name.endswith("__"):
        return raw_name
    msg_key = raw_name[6:-2]
    for locale in ("en", "en_US", "en_GB"):
        msg_file = os.path.join(ver_dir, "_locales", locale, "messages.json")
        if os.path.isfile(msg_file):
            try:
                with open(msg_file, "r", encoding="utf-8", errors="replace") as fh:
                    msgs = json.load(fh)
                if isinstance(msgs, dict):
                    for k, v in msgs.items():
                        if k.lower() == msg_key.lower() and isinstance(v, dict) and v.get("message"):
                            return str(v["message"])
            except Exception:
                continue
    return raw_name


def _load_chromium_pref_extension_settings(profile_dir: str) -> Dict[str, Dict[str, Any]]:
    """Read Chromium Secure Preferences / Preferences extension settings for sideload flags."""
    settings: Dict[str, Dict[str, Any]] = {}
    for pref_name in ("Secure Preferences", "Preferences"):
        pref_path = os.path.join(profile_dir, pref_name)
        if not os.path.isfile(pref_path):
            continue
        try:
            with open(pref_path, "r", encoding="utf-8", errors="replace") as fh:
                data = json.load(fh)
            ext_settings = (data.get("extensions") or {}).get("settings") or {}
            if isinstance(ext_settings, dict):
                for ext_id, meta in ext_settings.items():
                    if isinstance(meta, dict) and ext_id not in settings:
                        settings[ext_id] = meta
        except Exception:
            continue
    return settings


def _is_suspicious_update_url(update_url: str) -> bool:
    """Return True if update_url points to a raw IP or non-official store domain."""
    if not update_url:
        return False
    try:
        parsed = urlparse(update_url.strip())
        host = (parsed.hostname or "").strip().lower()
        if not host:
            return False
        try:
            ipaddress.ip_address(host)
            return True  # Raw IP update_url is always suspicious
        except ValueError:
            pass
        for official in OFFICIAL_EXTENSION_UPDATE_DOMAINS:
            if host == official or host.endswith(f".{official}"):
                return False
        return True
    except Exception:
        return False


def _evaluate_extension_risk(ext: Dict[str, Any]) -> Tuple[bool, str]:
    """Low-noise evaluation: flag ONLY sideloaded + high-risk perms OR suspicious update_url + cookies + <all_urls>."""
    all_perms = [str(p).strip() for p in (ext.get("permissions") or []) + (ext.get("host_permissions") or []) if p]
    high_risk_perms = sorted({p for p in all_perms if p.lower() in HIGH_RISK_EXTENSION_PERMISSIONS})
    lower_perms = {p.lower() for p in all_perms}
    is_sideloaded = bool(ext.get("is_sideloaded"))
    update_url = str(ext.get("update_url") or "").strip()

    if is_sideloaded and high_risk_perms:
        return (
            True,
            f"Sideloaded/unpacked {ext.get('browser')} extension '{ext.get('name')}' requests high-risk permissions: "
            f"{', '.join(high_risk_perms)}.",
        )

    has_cookies = "cookies" in lower_perms
    has_all_urls = bool(lower_perms & {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"})
    if update_url and _is_suspicious_update_url(update_url) and has_cookies and has_all_urls:
        return (
            True,
            f"Extension '{ext.get('name')}' uses non-store/IP update_url ({update_url}) with cookies + <all_urls> access.",
        )

    return False, ""


def audit_browser_extensions(
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
    chromium_roots: Optional[List[Tuple[str, str]]] = None,
    firefox_roots: Optional[List[Tuple[str, str]]] = None,
) -> Tuple[List[AnomalyFinding], Dict[str, Any]]:
    """Audit Chromium (Chrome, Edge, Brave, Opera, Vivaldi, Helium) and Gecko/Firefox extensions (T1176)."""
    _emit_progress(
        progress_callback,
        92,
        "surface_extensions",
        "Auditing Chromium & Firefox browser extensions for sideloading",
    )

    findings: List[AnomalyFinding] = []
    extensions: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str, str]] = set()

    c_roots = chromium_roots if chromium_roots is not None else _default_chromium_user_data_roots()
    for browser_name, user_data_dir in c_roots:
        if not os.path.isdir(user_data_dir):
            continue
        # Discover profile directories (Default, Profile *, or user_data_dir itself for Opera)
        profile_dirs: List[str] = []
        if os.path.isdir(os.path.join(user_data_dir, "Extensions")):
            profile_dirs.append(user_data_dir)
        try:
            for sub in os.listdir(user_data_dir):
                sub_path = os.path.join(user_data_dir, sub)
                if os.path.isdir(sub_path) and os.path.isdir(os.path.join(sub_path, "Extensions")):
                    if sub_path not in profile_dirs:
                        profile_dirs.append(sub_path)
        except OSError:
            pass

        for prof_dir in profile_dirs:
            pref_settings = _load_chromium_pref_extension_settings(prof_dir)
            ext_root = os.path.join(prof_dir, "Extensions")
            try:
                ext_ids = os.listdir(ext_root)
            except OSError:
                continue

            for ext_id in ext_ids:
                ext_id_dir = os.path.join(ext_root, ext_id)
                if not os.path.isdir(ext_id_dir):
                    continue
                try:
                    versions = sorted(
                        [v for v in os.listdir(ext_id_dir) if os.path.isdir(os.path.join(ext_id_dir, v))],
                        reverse=True,
                    )
                except OSError:
                    continue
                if not versions:
                    continue
                ver_dir = os.path.join(ext_id_dir, versions[0])
                manifest_path = os.path.join(ver_dir, "manifest.json")
                if not os.path.isfile(manifest_path):
                    continue
                try:
                    with open(manifest_path, "r", encoding="utf-8", errors="replace") as fh:
                        manifest = json.load(fh)
                    if not isinstance(manifest, dict):
                        continue
                except Exception:
                    continue

                raw_name = str(manifest.get("name") or ext_id)
                name = _resolve_chromium_i18n_name(ver_dir, raw_name)
                version = str(manifest.get("version") or versions[0])
                perms = [str(p) for p in (manifest.get("permissions") or []) if isinstance(p, str)]
                host_perms = [str(p) for p in (manifest.get("host_permissions") or []) if isinstance(p, str)]
                update_url = str(manifest.get("update_url") or "").strip()

                verified_contents = os.path.join(ver_dir, "_metadata", "verified_contents.json")
                has_verified_contents = os.path.isfile(verified_contents)

                pref_meta = pref_settings.get(ext_id) or {}
                pref_loc = pref_meta.get("location")
                from_webstore = pref_meta.get("from_webstore")

                is_sideloaded = (
                    (not has_verified_contents)
                    or (isinstance(pref_loc, int) and pref_loc in CHROMIUM_SIDELOAD_LOCATIONS)
                    or (from_webstore is False)
                )

                dedup = (browser_name.lower(), ext_id.lower(), version)
                if dedup in seen_keys:
                    continue
                seen_keys.add(dedup)

                ext_rec = {
                    "browser": browser_name,
                    "extension_id": ext_id,
                    "name": name,
                    "version": version,
                    "permissions": perms,
                    "host_permissions": host_perms,
                    "update_url": update_url,
                    "is_sideloaded": is_sideloaded,
                    "path": ver_dir,
                }
                is_susp, reason = _evaluate_extension_risk(ext_rec)
                ext_rec["is_suspicious"] = is_susp
                extensions.append(ext_rec)

                if is_susp:
                    findings.append(
                        AnomalyFinding(
                            severity="High",
                            category="Browser Extension Anomaly",
                            process_name=f"{browser_name}: {name}",
                            pid=None,
                            reason=reason,
                            evidence=f"{manifest_path} (id={ext_id}, sideloaded={is_sideloaded})",
                            mitre_techniques=["T1176"],
                        )
                    )

    # Gecko / Firefox extensions
    f_roots = firefox_roots if firefox_roots is not None else _default_firefox_profile_roots()
    for browser_name, prof_dir in f_roots:
        if not os.path.isdir(prof_dir):
            continue
        ext_json_path = os.path.join(prof_dir, "extensions.json")
        parsed_any_from_json = False
        if os.path.isfile(ext_json_path):
            try:
                with open(ext_json_path, "r", encoding="utf-8", errors="replace") as fh:
                    data = json.load(fh)
                addons = data.get("addons") if isinstance(data, dict) else None
                if isinstance(addons, list):
                    for addon in addons:
                        if not isinstance(addon, dict):
                            continue
                        if str(addon.get("type") or "extension").lower() != "extension":
                            continue
                        loc = str(addon.get("location") or "").strip().lower()
                        if loc in ("app-builtin", "app-system-defaults"):
                            continue
                        ext_id = str(addon.get("id") or "").strip()
                        if not ext_id:
                            continue
                        default_locale = addon.get("defaultLocale") or {}
                        name = str(
                            (default_locale.get("name") if isinstance(default_locale, dict) else None)
                            or addon.get("name")
                            or ext_id
                        )
                        version = str(addon.get("version") or "")
                        user_perms = addon.get("userPermissions") or {}
                        perms = [str(p) for p in (user_perms.get("permissions") or []) if isinstance(p, str)]
                        host_perms = [str(p) for p in (user_perms.get("origins") or []) if isinstance(p, str)]
                        update_url = str(addon.get("updateURL") or "").strip()
                        install_src = str(
                            ((addon.get("installTelemetryInfo") or {}).get("source") or "")
                        ).strip().lower()
                        signed_state = addon.get("signedState")

                        is_sideloaded = (
                            (bool(loc) and loc not in GECKO_TRUSTED_LOCATIONS)
                            or install_src in ("temporary-addon", "file", "sideload", "winreg")
                            or (isinstance(signed_state, int) and signed_state <= 0)
                        )

                        dedup = (browser_name.lower(), ext_id.lower(), version)
                        if dedup in seen_keys:
                            continue
                        seen_keys.add(dedup)
                        parsed_any_from_json = True

                        ext_rec = {
                            "browser": browser_name,
                            "extension_id": ext_id,
                            "name": name,
                            "version": version,
                            "permissions": perms,
                            "host_permissions": host_perms,
                            "update_url": update_url,
                            "is_sideloaded": is_sideloaded,
                            "path": str(addon.get("path") or ext_json_path),
                        }
                        is_susp, reason = _evaluate_extension_risk(ext_rec)
                        ext_rec["is_suspicious"] = is_susp
                        extensions.append(ext_rec)
                        if is_susp:
                            findings.append(
                                AnomalyFinding(
                                    severity="High",
                                    category="Browser Extension Anomaly",
                                    process_name=f"{browser_name}: {name}",
                                    pid=None,
                                    reason=reason,
                                    evidence=f"{ext_rec['path']} (id={ext_id}, sideloaded={is_sideloaded})",
                                    mitre_techniques=["T1176"],
                                )
                            )
            except Exception:
                pass

        # Fallback: inspect extensions/*.xpi if extensions.json absent/empty
        if not parsed_any_from_json:
            xpi_dir = os.path.join(prof_dir, "extensions")
            if os.path.isdir(xpi_dir):
                try:
                    for fname in os.listdir(xpi_dir):
                        if not fname.lower().endswith(".xpi"):
                            continue
                        xpi_path = os.path.join(xpi_dir, fname)
                        try:
                            with zipfile.ZipFile(xpi_path, "r") as zf:
                                if "manifest.json" not in zf.namelist():
                                    continue
                                manifest = json.loads(zf.read("manifest.json").decode("utf-8", errors="replace"))
                                has_cose = any(n.startswith("META-INF/") for n in zf.namelist())
                        except Exception:
                            continue
                        if not isinstance(manifest, dict):
                            continue
                        ext_id = fname[:-4]
                        name = str(manifest.get("name") or ext_id)
                        version = str(manifest.get("version") or "")
                        perms = [str(p) for p in (manifest.get("permissions") or []) if isinstance(p, str)]
                        host_perms = [str(p) for p in (manifest.get("host_permissions") or []) if isinstance(p, str)]
                        is_sideloaded = not has_cose
                        dedup = (browser_name.lower(), ext_id.lower(), version)
                        if dedup in seen_keys:
                            continue
                        seen_keys.add(dedup)
                        ext_rec = {
                            "browser": browser_name,
                            "extension_id": ext_id,
                            "name": name,
                            "version": version,
                            "permissions": perms,
                            "host_permissions": host_perms,
                            "update_url": "",
                            "is_sideloaded": is_sideloaded,
                            "path": xpi_path,
                        }
                        is_susp, reason = _evaluate_extension_risk(ext_rec)
                        ext_rec["is_suspicious"] = is_susp
                        extensions.append(ext_rec)
                        if is_susp:
                            findings.append(
                                AnomalyFinding(
                                    severity="High",
                                    category="Browser Extension Anomaly",
                                    process_name=f"{browser_name}: {name}",
                                    pid=None,
                                    reason=reason,
                                    evidence=f"{xpi_path} (id={ext_id}, sideloaded={is_sideloaded})",
                                    mitre_techniques=["T1176"],
                                )
                            )
                except OSError:
                    pass

    extensions.sort(key=lambda e: (0 if e.get("is_suspicious") else 1, 0 if e.get("is_sideloaded") else 1, str(e.get("name") or "").lower()))

    inventory = {
        "total_extensions": len(extensions),
        "sideloaded_count": sum(1 for e in extensions if e.get("is_sideloaded")),
        "suspicious_count": len(findings),
        "extensions": extensions[:150],
    }
    return findings, inventory


# ---------------------------------------------------------------------------
# Detector 3: Deep Windows Services & ServiceDll Audit (T1543.003)
# ---------------------------------------------------------------------------


def _expand_windows_env(path_str: str) -> str:
    if not path_str:
        return ""
    s = path_str.strip()
    sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
    s = re.sub(r"(?i)%SystemRoot%|%windir%", sys_root.replace("\\", "\\\\"), s)
    if s.lower().startswith("\\systemroot\\"):
        s = sys_root + s[len("\\systemroot") :]
    elif s.lower().startswith("system32\\"):
        s = os.path.join(sys_root, s)
    return s


def _iter_windows_services_registry() -> List[Dict[str, Any]]:
    """Read all subkeys under HKLM\\SYSTEM\\CurrentControlSet\\Services."""
    services: List[Dict[str, Any]] = []
    if winreg is None:
        return services
    base_path = r"SYSTEM\CurrentControlSet\Services"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_path, 0, winreg.KEY_READ) as root:
            num_subkeys, _, _ = winreg.QueryInfoKey(root)
            for idx in range(num_subkeys):
                try:
                    svc_name = winreg.EnumKey(root, idx)
                except OSError:
                    continue
                svc_data: Dict[str, Any] = {
                    "name": svc_name,
                    "image_path": "",
                    "start": None,
                    "type": None,
                    "object_name": "",
                    "service_dll": "",
                }
                try:
                    with winreg.OpenKey(root, svc_name, 0, winreg.KEY_READ) as sk:
                        for reg_val, field in (
                            ("ImagePath", "image_path"),
                            ("Start", "start"),
                            ("Type", "type"),
                            ("ObjectName", "object_name"),
                        ):
                            try:
                                val, _ = winreg.QueryValueEx(sk, reg_val)
                                svc_data[field] = val
                            except FileNotFoundError:
                                pass
                        try:
                            with winreg.OpenKey(sk, "Parameters", 0, winreg.KEY_READ) as pk:
                                dll_val, _ = winreg.QueryValueEx(pk, "ServiceDll")
                                svc_data["service_dll"] = str(dll_val or "")
                        except OSError:
                            pass
                except OSError:
                    continue
                services.append(svc_data)
    except OSError:
        pass
    return services


def audit_windows_services(
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
    services_iter: Optional[Iterable[Dict[str, Any]]] = None,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry], Dict[str, Any]]:
    """Audit HKLM Services & Parameters\\ServiceDll for inline LOLBins, staging paths, and rogue ServiceDlls (T1543.003)."""
    _emit_progress(
        progress_callback,
        93,
        "surface_services",
        "Auditing Windows Services & svchost Parameters\\ServiceDll",
    )

    findings: List[AnomalyFinding] = []
    persistence_entries: List[PersistenceEntry] = []
    suspicious_services: List[Dict[str, Any]] = []

    raw_services = list(services_iter) if services_iter is not None else _iter_windows_services_registry()
    total_audited = 0

    for svc in raw_services:
        if not isinstance(svc, dict):
            continue
        name = str(svc.get("name") or "").strip()
        if not name:
            continue
        total_audited += 1

        raw_image = str(svc.get("image_path") or "").strip()
        expanded_image = _expand_windows_env(raw_image)
        img_lower = expanded_image.lower()

        raw_dll = str(svc.get("service_dll") or "").strip()
        expanded_dll = _expand_windows_env(raw_dll)
        dll_lower = expanded_dll.lower()

        obj_name = str(svc.get("object_name") or "").strip()
        is_local_system = (not obj_name) or obj_name.lower() in ("localsystem", "nt authority\\system", "system")

        flagged_severity: Optional[str] = None
        flagged_reason: str = ""
        flagged_evidence: str = ""

        # Check 1: svchost.exe ServiceDll pointing outside System32 / SysWOW64
        if "svchost.exe" in img_lower and expanded_dll:
            is_standard_dll = (
                "\\windows\\system32\\" in dll_lower
                or "\\windows\\syswow64\\" in dll_lower
            )
            if not is_standard_dll:
                flagged_severity = "High"
                flagged_reason = (
                    f"svchost.exe service '{name}' loads Parameters\\ServiceDll from non-standard path outside System32/SysWOW64."
                )
                flagged_evidence = f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}\\Parameters\\ServiceDll = {raw_dll}"

        # Check 2: Inline shell / LOLBin or staging path in ImagePath
        if not flagged_severity and expanded_image:
            lolbin_match = _SERVICE_LOLBIN_RE.search(expanded_image)
            staging_hit = next((m for m in SERVICE_STAGING_DIR_MARKERS if m in img_lower), None)
            if lolbin_match:
                flagged_severity = "High"
                flagged_reason = (
                    f"Windows service '{name}' ImagePath invokes inline shell/LOLBin ({lolbin_match.group(0).strip()})."
                )
                flagged_evidence = f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}\\ImagePath = {raw_image}"
            elif staging_hit:
                flagged_severity = "High"
                flagged_reason = (
                    f"Windows service '{name}' ImagePath points to high-risk staging directory ({staging_hit.strip(chr(92))})."
                )
                flagged_evidence = f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}\\ImagePath = {raw_image}"

        # Check 3: LocalSystem service executing from non-standard C:\ProgramData\ path
        if not flagged_severity and expanded_image and is_local_system:
            # Skip clean System32/SysWOW64/Program Files services
            if (
                "\\windows\\system32\\" not in img_lower
                and "\\windows\\syswow64\\" not in img_lower
                and "\\program files\\" not in img_lower
                and "\\program files (x86)\\" not in img_lower
                and "c:\\programdata\\" in img_lower
            ):
                # Extract first folder under C:\ProgramData\
                after_pd = img_lower.split("c:\\programdata\\", 1)[1]
                first_seg = after_pd.split("\\", 1)[0].strip(' "\'')
                # If it's a direct file in C:\ProgramData\ or not a known vendor folder
                is_known_vendor = ("\\" in after_pd) and (first_seg in KNOWN_PROGRAMDATA_VENDORS)
                if not is_known_vendor:
                    flagged_severity = "Medium"
                    flagged_reason = (
                        f"LocalSystem service '{name}' executes from non-standard C:\\ProgramData\\ path."
                    )
                    flagged_evidence = f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}\\ImagePath = {raw_image}"

        if flagged_severity:
            findings.append(
                AnomalyFinding(
                    severity=flagged_severity,
                    category="Service Anomaly",
                    process_name=name,
                    pid=None,
                    reason=flagged_reason,
                    evidence=flagged_evidence,
                    mitre_techniques=["T1543.003"],
                )
            )
            persistence_entries.append(
                PersistenceEntry(
                    name=name,
                    location=f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}",
                    command=raw_dll if ("ServiceDll" in flagged_evidence) else raw_image,
                    is_suspicious=True,
                )
            )
            suspicious_services.append(
                {
                    "name": name,
                    "severity": flagged_severity,
                    "image_path": raw_image,
                    "service_dll": raw_dll,
                    "object_name": obj_name or "LocalSystem",
                    "start": svc.get("start"),
                    "reason": flagged_reason,
                }
            )

    inventory = {
        "total_services_audited": total_audited,
        "suspicious_count": len(suspicious_services),
        "suspicious_services": suspicious_services[:80],
    }
    return findings, persistence_entries, inventory


# ---------------------------------------------------------------------------
# Detector 4: YARA-Style Multi-Indicator Staging Signature Scanner
# ---------------------------------------------------------------------------


def _default_staging_targets() -> List[Tuple[str, int]]:
    targets: List[Tuple[str, int]] = []
    temp_dir = os.environ.get("TEMP") or os.environ.get("TMP") or ""
    user_profile = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    if temp_dir and os.path.isdir(temp_dir):
        targets.append((temp_dir, 2))
    if os.path.isdir(r"C:\Users\Public"):
        targets.append((r"C:\Users\Public", 2))
    downloads_dir = os.path.join(user_profile, "Downloads") if user_profile else ""
    if downloads_dir and os.path.isdir(downloads_dir):
        targets.append((downloads_dir, 2))
    if os.path.isdir(r"C:\ProgramData"):
        targets.append((r"C:\ProgramData", 1))
    return targets


def _is_excluded_staging_path(path: str, extra_exclusions: Sequence[str] = ()) -> bool:
    norm = os.path.normcase(os.path.normpath(path))
    if norm == PROJECT_ROOT_NORM or norm.startswith(PROJECT_ROOT_NORM + os.sep):
        return True
    low = norm.lower()
    for tok in STAGING_EXCLUDED_PATH_TOKENS:
        if tok in low:
            return True
    for ex in extra_exclusions:
        if ex and os.path.normcase(ex) in low:
            return True
    return False


def _match_staging_rules(ext: str, data: bytes) -> List[Tuple[str, List[str], List[str]]]:
    """Evaluate compiled multi-indicator YARA-style rules against file bytes.

    Returns list of (rule_name, matched_indicators, mitre_techniques).
    """
    hits: List[Tuple[str, List[str], List[str]]] = []
    is_pe = len(data) >= 2 and data[:2] == b"MZ"
    low = data.lower()

    if is_pe and ext in PE_EXTENSIONS:
        # 1. CobaltStrike_Beacon
        if b"reflectiveloader" in low and b"beacon.dll" in low:
            hits.append(
                ("CobaltStrike_Beacon", ["PE(MZ)", "ReflectiveLoader", "beacon.dll"], ["T1059", "T1071.001"])
            )
        elif b"%s as %s\\%s: %d" in low and b"iex (new-object net.webclient)" in low:
            hits.append(
                (
                    "CobaltStrike_Beacon",
                    ["PE(MZ)", "%s as %s\\%s: %d", "IEX (New-Object Net.Webclient)"],
                    ["T1059", "T1071.001"],
                )
            )

        # 2. Sliver_C2_Implant
        if b"sliverpb" in low and b"bishopfox" in low:
            hits.append(
                ("Sliver_C2_Implant", ["PE(MZ)", "sliverpb", "bishopfox"], ["T1059", "T1071.001"])
            )
        elif b"github.com/bishopfox/sliver" in low:
            hits.append(
                ("Sliver_C2_Implant", ["PE(MZ)", "github.com/bishopfox/sliver"], ["T1059", "T1071.001"])
            )

        # 3. Mimikatz_Credential_Dumper
        if b"sekurlsa::logonpasswords" in low:
            hits.append(
                (
                    "Mimikatz_Credential_Dumper",
                    ["PE(MZ)", "sekurlsa::logonpasswords"],
                    ["T1003.001", "T1003.002"],
                )
            )
        elif b"gentilkiwi" in low and (b"mimikatz" in low or b"lsadump::sam" in low):
            second = "mimikatz" if b"mimikatz" in low else "lsadump::sam"
            hits.append(
                (
                    "Mimikatz_Credential_Dumper",
                    ["PE(MZ)", "gentilkiwi", second],
                    ["T1003.001", "T1003.002"],
                )
            )

    # 4. Webshell_Backdoor
    if ext in WEBSHELL_EXTENSIONS:
        sink_m = _RE_WEBSHELL_SINK.search(data)
        input_m = _RE_WEBSHELL_INPUT.search(data)
        if sink_m and input_m:
            hits.append(
                (
                    "Webshell_Backdoor",
                    [
                        sink_m.group(0).decode("latin-1", errors="ignore"),
                        input_m.group(0).decode("latin-1", errors="ignore"),
                    ],
                    ["T1505.003", "T1059"],
                )
            )

    # 5. Ransomware_Dropper_Script
    if ext in DROPPER_SCRIPT_EXTENSIONS:
        rec_m = _RE_RANSOM_RECOVERY.search(data)
        sec_m = _RE_RANSOM_SECONDARY.search(data)
        if rec_m and sec_m:
            hits.append(
                (
                    "Ransomware_Dropper_Script",
                    [
                        rec_m.group(0).decode("latin-1", errors="ignore")[:60],
                        sec_m.group(0).decode("latin-1", errors="ignore")[:60],
                    ],
                    ["T1486", "T1490", "T1059"],
                )
            )

    # 6. Infostealer_Script_Dropper (scripts or binaries)
    target_m = _RE_STEALER_TARGET.search(data)
    exfil_m = _RE_STEALER_EXFIL.search(data)
    if target_m and exfil_m:
        hits.append(
            (
                "Infostealer_Script_Dropper",
                [
                    target_m.group(0).decode("latin-1", errors="ignore"),
                    exfil_m.group(0).decode("latin-1", errors="ignore"),
                ],
                ["T1555.003", "T1059"],
            )
        )

    return hits


def scan_staging_signatures(
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
    scan_targets: Optional[List[Tuple[str, int]]] = None,
    extra_exclusions: Sequence[str] = (),
    max_files: int = MAX_STAGING_FILES_SCANNED,
    max_file_bytes: int = MAX_STAGING_FILE_BYTES,
) -> Tuple[List[AnomalyFinding], Dict[str, Any]]:
    """Scan attacker staging folders with compiled multi-indicator YARA-style byte/regex rules."""
    _emit_progress(
        progress_callback,
        94,
        "surface_signatures",
        "Scanning staging directories with multi-indicator YARA-style rules",
    )

    targets = scan_targets if scan_targets is not None else _default_staging_targets()
    candidates: List[Tuple[float, str, str, int]] = []
    seen_paths: Set[str] = set()

    for root_dir, max_depth in targets:
        if not root_dir or not os.path.isdir(root_dir):
            continue
        if _is_excluded_staging_path(root_dir, extra_exclusions):
            continue
        root_norm = os.path.normpath(root_dir)
        root_depth = root_norm.count(os.sep)

        for cur_dir, dirnames, filenames in os.walk(root_norm, topdown=True):
            if _is_excluded_staging_path(cur_dir, extra_exclusions):
                dirnames[:] = []
                continue
            cur_depth = cur_dir.count(os.sep) - root_depth
            if cur_depth >= max_depth:
                dirnames[:] = []
            else:
                # Prune excluded subdirectories early
                dirnames[:] = [
                    d
                    for d in dirnames
                    if not _is_excluded_staging_path(os.path.join(cur_dir, d), extra_exclusions)
                ]

            for fname in filenames:
                ext = os.path.splitext(fname)[1].lower()
                if ext not in STAGING_TARGET_EXTENSIONS:
                    continue
                full_path = os.path.join(cur_dir, fname)
                norm_key = os.path.normcase(full_path)
                if norm_key in seen_paths:
                    continue
                if _is_excluded_staging_path(full_path, extra_exclusions):
                    continue
                try:
                    st = os.stat(full_path)
                    if st.st_size <= 0 or st.st_size > max_file_bytes:
                        continue
                    seen_paths.add(norm_key)
                    candidates.append((st.st_mtime, full_path, ext, st.st_size))
                except OSError:
                    continue

    # Prioritize the most recently modified files up to cap
    candidates.sort(key=lambda item: item[0], reverse=True)
    selected = candidates[: max(1, int(max_files))]

    findings: List[AnomalyFinding] = []
    matches: List[Dict[str, Any]] = []
    files_scanned = 0

    for _mtime, full_path, ext, fsize in selected:
        try:
            with open(full_path, "rb") as fh:
                data = fh.read(max_file_bytes + 1)
            if len(data) > max_file_bytes or not data:
                continue
        except OSError:
            continue

        files_scanned += 1
        rule_hits = _match_staging_rules(ext, data)
        if not rule_hits:
            continue

        sha256 = _compute_sha256_bytes(data)
        base_name = os.path.basename(full_path)
        for rule_name, indicators, mitre in rule_hits:
            matches.append(
                {
                    "rule": rule_name,
                    "file_path": full_path,
                    "file_name": base_name,
                    "size_bytes": fsize,
                    "sha256": sha256,
                    "matched_indicators": indicators,
                    "mitre_techniques": mitre,
                }
            )
            findings.append(
                AnomalyFinding(
                    severity="High",
                    category="Staging Signature Match",
                    process_name=base_name,
                    pid=None,
                    reason=(
                        f"YARA-style signature '{rule_name}' matched in staging file "
                        f"(indicators: {', '.join(indicators)})."
                    ),
                    evidence=f"{full_path} | SHA256: {sha256}",
                    mitre_techniques=list(mitre),
                )
            )

    inventory = {
        "files_scanned": files_scanned,
        "total_candidates": len(candidates),
        "match_count": len(matches),
        "matches": matches,
    }
    return findings, inventory


# ---------------------------------------------------------------------------
# Unified Orchestrator & Read-Only Agent Tool Entrypoint
# ---------------------------------------------------------------------------


def run_surface_and_signature_hunt(
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
) -> Tuple[List[AnomalyFinding], List[PersistenceEntry], Dict[str, Any]]:
    """Run all 4 Binalyze-grade surface & staging signature detectors with graceful isolation."""
    all_findings: List[AnomalyFinding] = []
    all_persistence: List[PersistenceEntry] = []

    accounts_inv: Dict[str, Any] = {}
    extensions_inv: Dict[str, Any] = {}
    services_inv: Dict[str, Any] = {}
    signatures_inv: Dict[str, Any] = {}

    try:
        acc_findings, accounts_inv = audit_accounts_and_shares(progress_callback=progress_callback)
        all_findings.extend(acc_findings)
    except Exception:
        pass

    try:
        ext_findings, extensions_inv = audit_browser_extensions(progress_callback=progress_callback)
        all_findings.extend(ext_findings)
    except Exception:
        pass

    try:
        svc_findings, svc_persist, services_inv = audit_windows_services(progress_callback=progress_callback)
        all_findings.extend(svc_findings)
        all_persistence.extend(svc_persist)
    except Exception:
        pass

    try:
        sig_findings, signatures_inv = scan_staging_signatures(progress_callback=progress_callback)
        all_findings.extend(sig_findings)
    except Exception:
        pass

    combined_inventory = {
        "accounts_and_shares": accounts_inv,
        "browser_extensions": extensions_inv,
        "windows_services": services_inv,
        "staging_signatures": signatures_inv,
    }
    return all_findings, all_persistence, combined_inventory


def inspect_surface_and_signatures() -> Dict[str, Any]:
    """Read-only Agent Tool returning full structured surface, account, extension, ServiceDll & staging signature audit."""
    findings, _persist, inv = run_surface_and_signature_hunt(progress_callback=None)

    high_count = sum(1 for f in findings if f.severity in ("Critical", "High"))
    med_count = sum(1 for f in findings if f.severity == "Medium")

    payload = {
        "accounts_and_shares": inv.get("accounts_and_shares") or {},
        "browser_extensions": inv.get("browser_extensions") or {},
        "windows_services": inv.get("windows_services") or {},
        "staging_signatures": inv.get("staging_signatures") or {},
        "findings": [f.model_dump() for f in findings],
        "summary": {
            "total_findings": len(findings),
            "high_risk_count": high_count,
            "medium_risk_count": med_count,
            "accounts_audited": int((inv.get("accounts_and_shares") or {}).get("total_users", 0)),
            "custom_shares_count": len((inv.get("accounts_and_shares") or {}).get("custom_shares") or []),
            "extensions_audited": int((inv.get("browser_extensions") or {}).get("total_extensions", 0)),
            "services_audited": int((inv.get("windows_services") or {}).get("total_services_audited", 0)),
            "staging_files_scanned": int((inv.get("staging_signatures") or {}).get("files_scanned", 0)),
            "signature_matches": int((inv.get("staging_signatures") or {}).get("match_count", 0)),
        },
    }
    return mask_windows_usernames(payload)
