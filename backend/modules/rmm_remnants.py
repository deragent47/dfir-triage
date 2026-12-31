"""Phase 3D — RMM & Tunneling Remnants Scanner (Strictly Read-Only, RAM-Only).

Detects installed or uninstalled remnants (Uninstall keys, Regedit software keys,
Windows Services / orphaned services, and top-level ProgramData/AppData/LocalAppData
profile & log folders) strictly for a deterministic catalog of RMM and tunneling tools.

Zero noise: never enumerates arbitrary general software.
Zero disk writes, zero subprocess/shell execution.
All user profile paths are masked with C:\\Users\\<REDACTED>\\...
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
import re
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Path Masking (matches deep_artifacts.py convention)
# ---------------------------------------------------------------------------

_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]Users[\\/])(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))([^\\/\r\n\"'<>|]+)"
)


def mask_user_path(value: Any) -> Any:
    """Recursively mask Windows user profile names as C:\\Users\\<REDACTED>\\."""
    if isinstance(value, str):
        return _WINDOWS_USER_PATH_RE.sub(r"\1<REDACTED>", value)
    if isinstance(value, list):
        return [mask_user_path(item) for item in value]
    if isinstance(value, dict):
        return {k: mask_user_path(v) for k, v in value.items()}
    return value


# ---------------------------------------------------------------------------
# Deterministic RMM & Tunneling Tool Catalog
# ---------------------------------------------------------------------------

RMM_TUNNEL_CATALOG: Tuple[Dict[str, Any], ...] = (
    # ---- RMM Tools (category: "rmm") ----
    {
        "tool_name": "AnyDesk",
        "category": "rmm",
        "uninstall_patterns": (r"\banydesk\b",),
        "reg_keys": ("AnyDesk",),
        "services": ("AnyDesk",),
        "service_prefixes": ("anydesk",),
        "folders": ("AnyDesk",),
    },
    {
        "tool_name": "TeamViewer",
        "category": "rmm",
        "uninstall_patterns": (r"\bteamviewer\b",),
        "reg_keys": ("TeamViewer",),
        "services": ("TeamViewer", "TeamViewer7", "TeamViewer8", "TeamViewer9", "TeamViewer10", "TeamViewer11", "TeamViewer12", "TeamViewer13", "TeamViewer14", "TeamViewer15"),
        "service_prefixes": ("teamviewer",),
        "folders": ("TeamViewer",),
    },
    {
        "tool_name": "RustDesk",
        "category": "rmm",
        "uninstall_patterns": (r"\brustdesk\b",),
        "reg_keys": ("RustDesk",),
        "services": ("RustDesk",),
        "service_prefixes": ("rustdesk",),
        "folders": ("RustDesk",),
    },
    {
        "tool_name": "ScreenConnect (ConnectWise Control)",
        "category": "rmm",
        "uninstall_patterns": (r"\bscreenconnect\b", r"connectwise\s+control"),
        "reg_keys": ("ScreenConnect Client", "ScreenConnect", "ConnectWiseControl"),
        "services": ("ScreenConnect Client",),
        "service_prefixes": ("screenconnect client",),
        "folders": ("ScreenConnect Client", "ScreenConnect", "ConnectWiseControl"),
    },
    {
        "tool_name": "MeshAgent (MeshCentral)",
        "category": "rmm",
        "uninstall_patterns": (r"\bmeshagent\b", r"\bmeshcentral\b", r"mesh\s+agent"),
        "reg_keys": ("MeshAgent", "Open Source\\MeshAgent"),
        "services": ("Mesh Agent", "MeshAgent"),
        "service_prefixes": ("mesh agent", "meshagent"),
        "folders": ("MeshAgent", "Mesh Agent"),
    },
    {
        "tool_name": "Splashtop",
        "category": "rmm",
        "uninstall_patterns": (r"\bsplashtop\b",),
        "reg_keys": ("Splashtop Inc.", "Splashtop"),
        "services": ("SplashtopRemoteService", "SSUService"),
        "service_prefixes": ("splashtop",),
        "folders": ("Splashtop", "Splashtop Inc."),
    },
    {
        "tool_name": "Atera",
        "category": "rmm",
        "uninstall_patterns": (r"\batera\s*agent\b", r"\batera\b"),
        "reg_keys": ("ATERA Networks", "AteraNetworks"),
        "services": ("AteraAgent",),
        "service_prefixes": ("ateraagent",),
        "folders": ("AteraNetworks", "ATERA Networks", "Atera"),
    },
    {
        "tool_name": "NinjaRMM (NinjaOne)",
        "category": "rmm",
        "uninstall_patterns": (r"\bninjarmm\b", r"\bninjaone\b"),
        "reg_keys": ("NinjaRMM LLC", "NinjaOne"),
        "services": ("NinjaRMMAgent", "ncstreamer"),
        "service_prefixes": ("ninjarmm", "ninjaone"),
        "folders": ("NinjaRMMAgent", "NinjaRMM", "NinjaOne"),
    },
    {
        "tool_name": "UltraViewer",
        "category": "rmm",
        "uninstall_patterns": (r"\bultraviewer\b",),
        "reg_keys": ("UltraViewer",),
        "services": ("UltraViewerService",),
        "service_prefixes": ("ultraviewer",),
        "folders": ("UltraViewer",),
    },
    {
        "tool_name": "RealVNC",
        "category": "rmm",
        "uninstall_patterns": (r"\brealvnc\b", r"\bvnc\s+server\b", r"\bvnc\s+viewer\b"),
        "reg_keys": ("RealVNC",),
        "services": ("vncserver", "RealVNC"),
        "service_prefixes": ("realvnc",),
        "folders": ("RealVNC",),
    },
    {
        "tool_name": "TightVNC",
        "category": "rmm",
        "uninstall_patterns": (r"\btightvnc\b",),
        "reg_keys": ("TightVNC",),
        "services": ("tvnserver",),
        "service_prefixes": ("tvnserver", "tightvnc"),
        "folders": ("TightVNC",),
    },
    {
        "tool_name": "UltraVNC",
        "category": "rmm",
        "uninstall_patterns": (r"\bultravnc\b",),
        "reg_keys": ("UltraVNC", "ORL\\WinVNC3"),
        "services": ("uvnc_service",),
        "service_prefixes": ("uvnc_service", "ultravnc"),
        "folders": ("UltraVNC", "uvnc bvba"),
    },
    {
        "tool_name": "Ammyy Admin",
        "category": "rmm",
        "uninstall_patterns": (r"\bammyy\b",),
        "reg_keys": ("Ammyy",),
        "services": ("AmmyyAdmin",),
        "service_prefixes": ("ammyy",),
        "folders": ("Ammyy", "AMMYY"),
    },
    {
        "tool_name": "Supremo",
        "category": "rmm",
        "uninstall_patterns": (r"\bsupremo\b",),
        "reg_keys": ("Supremo", "Nanosystems\\Supremo"),
        "services": ("SupremoService",),
        "service_prefixes": ("supremo",),
        "folders": ("Supremo", "SupremoRemoteDesktop"),
    },
    {
        "tool_name": "Action1",
        "category": "rmm",
        "uninstall_patterns": (r"\baction1\b",),
        "reg_keys": ("Action1",),
        "services": ("A1Agent",),
        "service_prefixes": ("a1agent", "action1"),
        "folders": ("Action1",),
    },
    {
        "tool_name": "LogMeIn",
        "category": "rmm",
        "uninstall_patterns": (r"\blogmein\b",),
        "reg_keys": ("LogMeIn",),
        "services": ("LogMeIn", "LMIGuardianSvc", "LogMeInMaintenance"),
        "service_prefixes": ("logmein", "lmiguardian"),
        "folders": ("LogMeIn",),
    },
    {
        "tool_name": "GoToAssist / GoToMyPC",
        "category": "rmm",
        "uninstall_patterns": (r"\bgotoassist\b", r"\bgotomypc\b", r"\bgoto\s+resolve\b"),
        "reg_keys": ("Citrix\\GoToAssist", "LogMeInInc\\GoToAssist", "Citrix\\GoToMyPC", "GoToAssist", "GoToMyPC"),
        "services": ("GoToAssist", "g2a_rs_service", "GoToMyPC"),
        "service_prefixes": ("gotoassist", "gotomypc", "g2a_"),
        "folders": ("GoToAssist", "GoToMyPC", "GoTo Resolve"),
    },
    {
        "tool_name": "Tactical RMM",
        "category": "rmm",
        "uninstall_patterns": (r"tactical\s*rmm",),
        "reg_keys": ("TacticalRMM",),
        "services": ("tacticalrmm", "tacticalagent"),
        "service_prefixes": ("tacticalrmm", "tacticalagent"),
        "folders": ("TacticalRMM",),
    },
    {
        "tool_name": "SimpleHelp",
        "category": "rmm",
        "uninstall_patterns": (r"\bsimplehelp\b",),
        "reg_keys": ("SimpleHelp",),
        "services": ("SimpleHelp Remote Access", "SimpleHelp"),
        "service_prefixes": ("simplehelp",),
        "folders": ("SimpleHelp", "JWrapper-Remote Access"),
    },
    {
        "tool_name": "Zoho Assist",
        "category": "rmm",
        "uninstall_patterns": (r"zoho\s*assist",),
        "reg_keys": ("Zoho Assist", "ZohoCorp\\Zoho Assist"),
        "services": ("ZohoAssist", "ZA_Unattended_Agent"),
        "service_prefixes": ("zohoassist", "za_unattended"),
        "folders": ("Zoho Assist", "ZohoAssist"),
    },
    # ---- Tunneling / Remote Proxy Tools (category: "tunnel") ----
    {
        "tool_name": "Ngrok",
        "category": "tunnel",
        "uninstall_patterns": (r"\bngrok\b",),
        "reg_keys": ("ngrok",),
        "services": ("ngrok",),
        "service_prefixes": ("ngrok",),
        "folders": ("ngrok",),
    },
    {
        "tool_name": "Cloudflared (Argo Tunnel)",
        "category": "tunnel",
        "uninstall_patterns": (r"\bcloudflared\b", r"argo\s+tunnel"),
        "reg_keys": ("Cloudflare\\cloudflared", "cloudflared"),
        "services": ("Cloudflared", "cloudflared"),
        "service_prefixes": ("cloudflared",),
        "folders": ("cloudflared", "Cloudflared"),
    },
    {
        "tool_name": "Tailscale",
        "category": "tunnel",
        "uninstall_patterns": (r"\btailscale\b",),
        "reg_keys": ("Tailscale IPN", "Tailscale"),
        "services": ("Tailscale",),
        "service_prefixes": ("tailscale",),
        "folders": ("Tailscale",),
    },
    {
        "tool_name": "ZeroTier",
        "category": "tunnel",
        "uninstall_patterns": (r"\bzerotier\b",),
        "reg_keys": ("ZeroTier", "ZeroTier, Inc."),
        "services": ("ZeroTierOneService",),
        "service_prefixes": ("zerotier",),
        "folders": ("ZeroTier",),
    },
    {
        "tool_name": "Chisel",
        "category": "tunnel",
        "uninstall_patterns": (r"\bchisel(?:\.exe)?\b",),
        "reg_keys": ("chisel",),
        "services": ("chisel",),
        "service_prefixes": ("chisel",),
        "folders": ("chisel",),
    },
    {
        "tool_name": "Frp (frpc / frps)",
        "category": "tunnel",
        "uninstall_patterns": (r"\bfrp[cs]?(?:\.exe)?\b", r"\bfast\s+reverse\s+proxy\b"),
        "reg_keys": ("frp", "frpc", "frps"),
        "services": ("frpc", "frps", "frp"),
        "service_prefixes": ("frpc", "frps"),
        "folders": ("frp", "frpc", "frps"),
    },
    {
        "tool_name": "Localtonet",
        "category": "tunnel",
        "uninstall_patterns": (r"\blocaltonet\b",),
        "reg_keys": ("Localtonet", "localtonet"),
        "services": ("localtonet", "Localtonet"),
        "service_prefixes": ("localtonet",),
        "folders": ("localtonet", "Localtonet"),
    },
    {
        "tool_name": "Bore",
        "category": "tunnel",
        "uninstall_patterns": (r"\bbore(?:\.exe)?\b",),
        "reg_keys": ("bore",),
        "services": ("bore",),
        "service_prefixes": ("bore",),
        "folders": ("bore",),
    },
    {
        "tool_name": "Pinggy",
        "category": "tunnel",
        "uninstall_patterns": (r"\bpinggy\b",),
        "reg_keys": ("pinggy", "Pinggy"),
        "services": ("pinggy", "Pinggy"),
        "service_prefixes": ("pinggy",),
        "folders": ("pinggy", "Pinggy"),
    },
)

# Pre-compile regex patterns for deterministic, fast matching
_COMPILED_UNINSTALL_PATTERNS: Tuple[Tuple[Dict[str, Any], Tuple[re.Pattern[str], ...]], ...] = tuple(
    (entry, tuple(re.compile(pat, re.IGNORECASE) for pat in entry["uninstall_patterns"]))
    for entry in RMM_TUNNEL_CATALOG
)

_LOG_EXTENSIONS = (".log", ".txt", ".conf", ".cfg", ".yml", ".yaml", ".toml", ".json", ".ini")

_EXE_PATH_QUOTED_RE = re.compile(r'^\s*"([^"]+)"')
_EXE_PATH_UNQUOTED_RE = re.compile(r'^\s*([^\s,]+?\.(?:exe|com|bat|cmd|msi|dll|sys))', re.IGNORECASE)


# ---------------------------------------------------------------------------
# Path Extraction Helpers
# ---------------------------------------------------------------------------


def _expand_windows_path(raw: str) -> str:
    """Normalize registry/service executable paths (e.g. \\??\\, \\SystemRoot\\, %ENV%)."""
    text = (raw or "").strip()
    if not text:
        return ""
    if text.startswith("\\??\\"):
        text = text[4:]
    if text.lower().startswith("\\systemroot\\"):
        sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        text = sys_root.rstrip("\\/") + "\\" + text[len("\\systemroot\\"):]
    if text.lower().startswith("system32\\"):
        sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        text = sys_root.rstrip("\\/") + "\\" + text
    try:
        text = os.path.expandvars(text)
    except Exception:
        pass
    return text.strip()


def _extract_executable_path(raw_cmd: str) -> str:
    """Extract the binary path from an UninstallString, DisplayIcon, or service ImagePath."""
    text = (raw_cmd or "").strip()
    if not text:
        return ""

    # Strip trailing icon index (e.g. "C:\Program Files\AnyDesk\AnyDesk.exe,0")
    quoted_match = _EXE_PATH_QUOTED_RE.match(text)
    if quoted_match:
        candidate = quoted_match.group(1).strip()
        # Handle DisplayIcon comma index inside or after quotes
        if "," in candidate and not os.path.exists(candidate):
            candidate = candidate.split(",", 1)[0].strip()
        return _expand_windows_path(candidate)

    unquoted_match = _EXE_PATH_UNQUOTED_RE.match(text)
    if unquoted_match:
        return _expand_windows_path(unquoted_match.group(1))

    # Fallback: strip icon index if present, take first token if path-like
    no_comma = text.split(",", 1)[0].strip()
    if re.match(r"^[A-Za-z]:[\\/]", no_comma):
        # If there are CLI args after an executable-like token, try splitting on " /" or " -"
        split_args = re.split(r"\s+[-/]", no_comma, maxsplit=1)[0].strip()
        return _expand_windows_path(split_args)

    return ""


def _safe_path_exists(path_str: str) -> bool:
    if not path_str:
        return False
    try:
        return bool(os.path.exists(path_str))
    except (PermissionError, FileNotFoundError, OSError):
        return False


def _read_reg_str(key: Any, value_name: str) -> str:
    if winreg is None:
        return ""
    try:
        val, _ = winreg.QueryValueEx(key, value_name)
        return str(val).strip() if val is not None else ""
    except (FileNotFoundError, PermissionError, OSError):
        return ""


def _enum_subkeys(key: Any) -> List[str]:
    if winreg is None:
        return []
    names: List[str] = []
    idx = 0
    while True:
        try:
            names.append(winreg.EnumKey(key, idx))
            idx += 1
        except OSError:
            break
    return names


def _match_catalog_for_uninstall(
    subkey_name: str,
    display_name: str,
    install_location: str,
    uninstall_string: str,
    display_icon: str,
) -> Optional[Dict[str, Any]]:
    haystack = " | ".join(
        part for part in (display_name, subkey_name, install_location, uninstall_string, display_icon) if part
    )
    if not haystack:
        return None
    for entry, patterns in _COMPILED_UNINSTALL_PATTERNS:
        if any(pat.search(haystack) for pat in patterns):
            return entry
    return None


def _match_catalog_for_service(svc_name: str) -> Optional[Dict[str, Any]]:
    low = (svc_name or "").strip().lower()
    if not low:
        return None
    for entry in RMM_TUNNEL_CATALOG:
        exact_set = {s.lower() for s in entry["services"]}
        if low in exact_set:
            return entry
        for prefix in entry.get("service_prefixes", ()):
            if low.startswith(prefix.lower()):
                return entry
    return None


# ---------------------------------------------------------------------------
# 4 Read-Only Detection Layers
# ---------------------------------------------------------------------------


def _scan_uninstall_layer(
    findings_by_tool: Dict[str, List[Dict[str, Any]]],
    tool_meta: Dict[str, Dict[str, Any]],
) -> None:
    """Layer 1: Scan HKLM/WOW6432Node/HKCU Uninstall keys strictly against the catalog."""
    if winreg is None:
        return

    uninstall_roots: Tuple[Tuple[int, str, str], ...] = (
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    )

    for hive, hive_label, base_path in uninstall_roots:
        try:
            root_key = winreg.OpenKey(hive, base_path, 0, winreg.KEY_READ)
        except (FileNotFoundError, PermissionError, OSError):
            continue

        try:
            subkeys = _enum_subkeys(root_key)
        finally:
            try:
                winreg.CloseKey(root_key)
            except OSError:
                pass

        for sub_name in subkeys:
            full_sub_path = f"{base_path}\\{sub_name}"
            try:
                sub_key = winreg.OpenKey(hive, full_sub_path, 0, winreg.KEY_READ)
            except (FileNotFoundError, PermissionError, OSError):
                continue

            try:
                display_name = _read_reg_str(sub_key, "DisplayName")
                install_location = _read_reg_str(sub_key, "InstallLocation")
                uninstall_string = _read_reg_str(sub_key, "UninstallString")
                display_icon = _read_reg_str(sub_key, "DisplayIcon")
            finally:
                try:
                    winreg.CloseKey(sub_key)
                except OSError:
                    pass

            matched = _match_catalog_for_uninstall(
                sub_name, display_name, install_location, uninstall_string, display_icon
            )
            if matched is None:
                continue

            # Determine if installed binary/folder still exists on disk
            candidate_paths: List[str] = []
            if install_location:
                expanded_loc = _expand_windows_path(install_location.strip('"'))
                if expanded_loc:
                    candidate_paths.append(expanded_loc)
            for raw_val in (display_icon, uninstall_string):
                exe = _extract_executable_path(raw_val)
                if exe and not exe.lower().endswith("msiexec.exe"):
                    candidate_paths.append(exe)

            binary_exists: Optional[bool] = None
            checked_path = ""
            if candidate_paths:
                checked_path = candidate_paths[0]
                binary_exists = any(_safe_path_exists(p) for p in candidate_paths)

            tname = matched["tool_name"]
            tool_meta[tname] = matched
            detail_parts = []
            if display_name:
                detail_parts.append(f"DisplayName={display_name}")
            if checked_path:
                status_tag = "exists" if binary_exists else "missing on disk"
                detail_parts.append(f"Path={mask_user_path(checked_path)} ({status_tag})")
            elif uninstall_string:
                detail_parts.append(f"UninstallString={mask_user_path(uninstall_string)}")

            findings_by_tool.setdefault(tname, []).append(
                {
                    "layer": "uninstall",
                    "location": f"{hive_label}\\{full_sub_path}",
                    "path": mask_user_path(checked_path) if checked_path else "",
                    "binary_exists": binary_exists,
                    "orphaned": binary_exists is False,
                    "detail": "; ".join(detail_parts) or f"Uninstall key {sub_name}",
                }
            )


def _scan_registry_software_layer(
    findings_by_tool: Dict[str, List[Dict[str, Any]]],
    tool_meta: Dict[str, Dict[str, Any]],
) -> None:
    """Layer 2: Check HKLM/WOW6432Node/HKCU SOFTWARE\\<key> leftovers for catalog tools."""
    if winreg is None:
        return

    software_roots: Tuple[Tuple[int, str, str], ...] = (
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE"),
        (winreg.HKEY_LOCAL_MACHINE, "HKLM", r"SOFTWARE\WOW6432Node"),
        (winreg.HKEY_CURRENT_USER, "HKCU", r"SOFTWARE"),
    )

    seen_locations: set[str] = set()

    for entry in RMM_TUNNEL_CATALOG:
        tname = entry["tool_name"]
        for reg_sub in entry.get("reg_keys", ()):
            for hive, hive_label, base_path in software_roots:
                full_sub = f"{base_path}\\{reg_sub}"
                loc_key = f"{hive_label}\\{full_sub}".lower()
                if loc_key in seen_locations:
                    continue
                try:
                    key = winreg.OpenKey(hive, full_sub, 0, winreg.KEY_READ)
                except (FileNotFoundError, PermissionError, OSError):
                    continue

                subkey_count = 0
                value_count = 0
                try:
                    info = winreg.QueryInfoKey(key)
                    if isinstance(info, tuple) and len(info) >= 2:
                        subkey_count = int(info[0])
                        value_count = int(info[1])
                except (PermissionError, OSError, TypeError, ValueError):
                    pass
                finally:
                    try:
                        winreg.CloseKey(key)
                    except OSError:
                        pass

                seen_locations.add(loc_key)
                tool_meta[tname] = entry
                detail = f"Registry key present (subkeys={subkey_count}, values={value_count})"
                findings_by_tool.setdefault(tname, []).append(
                    {
                        "layer": "registry",
                        "location": f"{hive_label}\\{full_sub}",
                        "path": f"{hive_label}\\{full_sub}",
                        "binary_exists": None,
                        "orphaned": False,
                        "detail": detail,
                    }
                )


def _inspect_service_key(
    svc_name: str,
    matched: Dict[str, Any],
    findings_by_tool: Dict[str, List[Dict[str, Any]]],
    tool_meta: Dict[str, Dict[str, Any]],
) -> None:
    if winreg is None:
        return
    svc_path = f"SYSTEM\\CurrentControlSet\\Services\\{svc_name}"
    try:
        svc_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, svc_path, 0, winreg.KEY_READ)
    except (FileNotFoundError, PermissionError, OSError):
        return

    try:
        image_path = _read_reg_str(svc_key, "ImagePath")
        display_name = _read_reg_str(svc_key, "DisplayName")
    finally:
        try:
            winreg.CloseKey(svc_key)
        except OSError:
            pass

    exe_path = _extract_executable_path(image_path)
    binary_exists: Optional[bool] = None
    orphaned = False
    if exe_path:
        binary_exists = _safe_path_exists(exe_path)
        orphaned = not binary_exists
    else:
        # Service registry key exists without a valid ImagePath -> treat as orphaned remnant
        binary_exists = False
        orphaned = True

    tname = matched["tool_name"]
    tool_meta[tname] = matched
    masked_img = mask_user_path(image_path) if image_path else "(no ImagePath)"
    status_label = "ORPHANED SERVICE (binary missing)" if orphaned else "Active service binary present"
    detail_parts = [f"Service={svc_name}"]
    if display_name:
        detail_parts.append(f"DisplayName={display_name}")
    detail_parts.append(f"ImagePath={masked_img}")
    detail_parts.append(status_label)

    findings_by_tool.setdefault(tname, []).append(
        {
            "layer": "service",
            "location": f"HKLM\\{svc_path}",
            "path": mask_user_path(exe_path) if exe_path else masked_img,
            "binary_exists": binary_exists,
            "orphaned": orphaned,
            "detail": "; ".join(detail_parts),
        }
    )


def _scan_services_layer(
    findings_by_tool: Dict[str, List[Dict[str, Any]]],
    tool_meta: Dict[str, Dict[str, Any]],
) -> None:
    """Layer 3: Inspect HKLM\\SYSTEM\\CurrentControlSet\\Services for catalog tools & orphaned binaries."""
    if winreg is None:
        return

    checked_services: set[str] = set()
    services_root = r"SYSTEM\CurrentControlSet\Services"

    # First, enumerate Services to catch dynamic names (e.g. "ScreenConnect Client (xxxx)")
    try:
        root_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, services_root, 0, winreg.KEY_READ)
    except (FileNotFoundError, PermissionError, OSError):
        root_key = None

    if root_key is not None:
        try:
            svc_names = _enum_subkeys(root_key)
        finally:
            try:
                winreg.CloseKey(root_key)
            except OSError:
                pass

        for svc_name in svc_names:
            matched = _match_catalog_for_service(svc_name)
            if matched is None:
                continue
            low = svc_name.lower()
            if low in checked_services:
                continue
            checked_services.add(low)
            _inspect_service_key(svc_name, matched, findings_by_tool, tool_meta)

    # Direct fallback lookup for known exact service names (useful if root enum is restricted/mocked)
    for entry in RMM_TUNNEL_CATALOG:
        for svc_name in entry.get("services", ()):
            low = svc_name.lower()
            if low in checked_services:
                continue
            checked_services.add(low)
            _inspect_service_key(svc_name, entry, findings_by_tool, tool_meta)


def _scan_folders_layer(
    findings_by_tool: Dict[str, List[Dict[str, Any]]],
    tool_meta: Dict[str, Dict[str, Any]],
) -> None:
    """Layer 4: Check top-level ProgramData, AppData, and LocalAppData folders (non-recursive)."""
    base_dirs: List[Tuple[str, str]] = []
    for env_var in ("ProgramData", "APPDATA", "LOCALAPPDATA"):
        val = os.environ.get(env_var, "").strip()
        if val:
            base_dirs.append((env_var, val))

    seen_paths: set[str] = set()

    for entry in RMM_TUNNEL_CATALOG:
        tname = entry["tool_name"]
        for folder_name in entry.get("folders", ()):
            for env_label, base_path in base_dirs:
                candidate = os.path.join(base_path, folder_name)
                norm_key = os.path.normcase(os.path.normpath(candidate))
                if norm_key in seen_paths:
                    continue
                if not _safe_path_exists(candidate):
                    continue
                seen_paths.add(norm_key)

                # Non-recursive top-level inspection only
                file_count = 0
                log_count = 0
                latest_mtime: Optional[float] = None
                try:
                    with os.scandir(candidate) as it:
                        for idx, dirent in enumerate(it):
                            if idx >= 500:
                                break
                            file_count += 1
                            name_low = dirent.name.lower()
                            if name_low.endswith(_LOG_EXTENSIONS):
                                log_count += 1
                            try:
                                st = dirent.stat(follow_symlinks=False)
                                if latest_mtime is None or st.st_mtime > latest_mtime:
                                    latest_mtime = st.st_mtime
                            except (PermissionError, FileNotFoundError, OSError):
                                continue
                except (PermissionError, FileNotFoundError, OSError):
                    pass

                if latest_mtime is None:
                    try:
                        latest_mtime = os.path.getmtime(candidate)
                    except (PermissionError, FileNotFoundError, OSError):
                        latest_mtime = None

                last_modified_iso = (
                    datetime.fromtimestamp(latest_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                    if latest_mtime is not None
                    else ""
                )

                masked_candidate = mask_user_path(candidate)
                detail = f"Folder in %{env_label}% (top-level items={file_count}, config/log files={log_count}"
                if last_modified_iso:
                    detail += f", last_modified={last_modified_iso}"
                detail += ")"

                tool_meta[tname] = entry
                findings_by_tool.setdefault(tname, []).append(
                    {
                        "layer": "folder",
                        "location": masked_candidate,
                        "path": masked_candidate,
                        "binary_exists": None,
                        "orphaned": False,
                        "item_count": file_count,
                        "log_count": log_count,
                        "last_modified": last_modified_iso,
                        "detail": detail,
                    }
                )


# ---------------------------------------------------------------------------
# Main Public Scanner Entry Point
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}


def scan_rmm_remnants() -> Dict[str, Any]:
    """Run read-only 4-layer RMM & Tunneling remnants scan and return structured findings."""
    started = time.perf_counter()
    findings_by_tool: Dict[str, List[Dict[str, Any]]] = {}
    tool_meta: Dict[str, Dict[str, Any]] = {}

    _scan_uninstall_layer(findings_by_tool, tool_meta)
    _scan_registry_software_layer(findings_by_tool, tool_meta)
    _scan_services_layer(findings_by_tool, tool_meta)
    _scan_folders_layer(findings_by_tool, tool_meta)

    findings: List[Dict[str, Any]] = []
    active_count = 0
    remnant_count = 0
    rmm_count = 0
    tunnel_count = 0
    total_artifacts = 0

    for tname, artifacts in findings_by_tool.items():
        if not artifacts:
            continue
        meta = tool_meta[tname]
        category = str(meta.get("category", "rmm"))
        total_artifacts += len(artifacts)

        has_active_binary = any(
            art.get("layer") in ("uninstall", "service") and art.get("binary_exists") is True
            for art in artifacts
        )
        has_orphaned_service = any(
            art.get("layer") == "service" and art.get("orphaned") is True
            for art in artifacts
        )
        has_missing_uninstall_binary = any(
            art.get("layer") == "uninstall" and art.get("binary_exists") is False
            for art in artifacts
        )

        if has_active_binary:
            status = "active_installed"
            active_count += 1
            mitre_techniques = ["T1572"] if category == "tunnel" else ["T1219"]
            has_active_service = any(
                art.get("layer") == "service" and art.get("binary_exists") is True
                for art in artifacts
            )
            severity = "medium" if (category == "tunnel" or has_active_service) else "low"
        else:
            status = "remnant_uninstalled"
            remnant_count += 1
            mitre_techniques = ["T1572", "T1070.004"] if category == "tunnel" else ["T1219", "T1070.004"]
            severity = (
                "high"
                if (
                    category == "tunnel"
                    or has_orphaned_service
                    or has_missing_uninstall_binary
                    or len(artifacts) >= 2
                )
                else "medium"
            )

        if category == "tunnel":
            tunnel_count += 1
        else:
            rmm_count += 1

        layer_counts: Dict[str, int] = {}
        for art in artifacts:
            layer_name = str(art.get("layer", "other"))
            layer_counts[layer_name] = layer_counts.get(layer_name, 0) + 1

        layer_summary_parts = [f"{k}:{v}" for k, v in sorted(layer_counts.items())]
        if status == "remnant_uninstalled":
            state_desc = (
                "Uninstalled remnant with orphaned service"
                if has_orphaned_service
                else "Uninstalled remnant (binary missing/unregistered; leftovers persist)"
            )
        else:
            state_desc = "Installed / active binary or service detected"

        evidence_summary = f"{state_desc} [{', '.join(layer_summary_parts)}]"

        findings.append(
            {
                "tool_name": tname,
                "category": category,
                "status": status,
                "severity": severity,
                "mitre_techniques": mitre_techniques,
                "artifacts": mask_user_path(artifacts),
                "evidence_summary": evidence_summary,
            }
        )

    findings.sort(
        key=lambda item: (
            0 if item["status"] == "remnant_uninstalled" else 1,
            _SEVERITY_RANK.get(item["severity"], 9),
            0 if item["category"] == "tunnel" else 1,
            item["tool_name"].lower(),
        )
    )

    elapsed = round(time.perf_counter() - started, 3)

    return {
        "status": "ok",
        "scan_duration_sec": elapsed,
        "summary": {
            "total_tools_detected": len(findings),
            "active_installed": active_count,
            "remnant_uninstalled": remnant_count,
            "rmm_count": rmm_count,
            "tunnel_count": tunnel_count,
            "total_artifacts": total_artifacts,
        },
        "findings": findings,
    }
