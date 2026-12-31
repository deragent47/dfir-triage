import ctypes
import json
import platform
import socket
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import psutil

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore

from backend.schemas import (
    CredentialProtectionInfo,
    DefenderExclusionsInfo,
    DiskPartitionInfo,
    HardwareInfo,
    OSInfo,
    ProcessResourceEntry,
    SecurityStatus,
    SystemInventoryResponse,
    UserAccountSessionEntry,
)

FALLBACK_SECURITY_VALUE = "Privilege Required / Unknown"
POWERSHELL_TIMEOUT_SECONDS = 4
LIGHTWEIGHT_SYSTEM_TOOLS = {
    "cmd.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "notepad.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
}


def _format_uptime(seconds: int) -> str:
    days, rem = divmod(max(seconds, 0), 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)

    if days > 0:
        return f"{days}d {hours}h {minutes}m"
    if hours > 0:
        return f"{hours}h {minutes}m"
    if minutes > 0:
        return f"{minutes}m"
    return f"{secs}s"


def _get_windows_build() -> str:
    if hasattr(sys, "getwindowsversion"):
        try:
            return str(sys.getwindowsversion().build)
        except Exception:
            pass
    version_parts = platform.version().split(".")
    return version_parts[-1] if version_parts else "Unknown"


def _get_os_name(build: str) -> str:
    system = platform.system()
    release = platform.release()
    if system == "Windows":
        try:
            if int(build) >= 22000:
                return "Windows 11"
        except ValueError:
            pass
        return f"Windows {release}" if release else "Windows"
    return f"{system} {release}".strip() or "Unknown"


def _get_cpu_model() -> str:
    if platform.system() == "Windows":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                cpu_name, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                if cpu_name and str(cpu_name).strip():
                    return str(cpu_name).strip()
        except Exception:
            pass
    return platform.processor() or platform.machine() or "Unknown"


def _collect_os_info() -> OSInfo:
    build = _get_windows_build()
    boot_time = psutil.boot_time()
    uptime_seconds = max(int(time.time() - boot_time), 0)
    arch_bits = platform.architecture()[0]
    machine = platform.machine()
    architecture = f"{machine} ({arch_bits})" if machine else arch_bits

    return OSInfo(
        name=_get_os_name(build),
        version=platform.version() or "Unknown",
        build=build,
        architecture=architecture,
        hostname=socket.gethostname() or "Unknown",
        uptime=_format_uptime(uptime_seconds),
        uptime_seconds=uptime_seconds,
    )


def _collect_hardware_info() -> HardwareInfo:
    vm = psutil.virtual_memory()
    gb_div = 1024 ** 3

    disks: List[DiskPartitionInfo] = []
    for part in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue

        disks.append(
            DiskPartitionInfo(
                drive=part.device,
                mountpoint=part.mountpoint,
                filesystem=part.fstype or "Unknown",
                total_gb=round(usage.total / gb_div, 2),
                free_gb=round(usage.free / gb_div, 2),
                used_gb=round(usage.used / gb_div, 2),
                usage_percent=round(usage.percent, 1),
            )
        )

    return HardwareInfo(
        cpu_model=_get_cpu_model(),
        physical_cores=psutil.cpu_count(logical=False) or 0,
        logical_cores=psutil.cpu_count(logical=True) or 0,
        total_ram_gb=round(vm.total / gb_div, 2),
        available_ram_gb=round(vm.available / gb_div, 2),
        ram_usage_percent=round(vm.percent, 1),
        disks=disks,
    )


def _is_user_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_powershell(command: str) -> str | None:
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    utf8_cmd = f"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; {command}"
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", utf8_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=POWERSHELL_TIMEOUT_SECONDS,
            creationflags=creation_flags,
        )
        if result.returncode != 0:
            return None
        output = (result.stdout or "").strip()
        return output if output else None
    except Exception:
        return None


def _get_defender_status() -> str:
    output = _run_powershell("(Get-MpComputerStatus).RealTimeProtectionEnabled")
    if output is None:
        return FALLBACK_SECURITY_VALUE

    normalized = output.strip().lower()
    if normalized == "true":
        return "Active (Real-Time Protection Enabled)"
    if normalized == "false":
        return "Disabled"
    return FALLBACK_SECURITY_VALUE


def _get_firewall_status() -> str:
    output = _run_powershell(
        "Get-NetFirewallProfile | Select-Object Name, Enabled | ConvertTo-Json -Compress"
    )
    if output is None:
        return FALLBACK_SECURITY_VALUE

    try:
        data = json.loads(output)
        profiles = data if isinstance(data, list) else [data]
        enabled_profiles = []
        disabled_profiles = []

        for profile in profiles:
            if not isinstance(profile, dict):
                continue
            name = str(profile.get("Name", "")).strip()
            enabled = profile.get("Enabled")
            is_enabled = enabled is True or str(enabled).lower() in ("true", "1")
            if name:
                if is_enabled:
                    enabled_profiles.append(name)
                else:
                    disabled_profiles.append(name)

        if not enabled_profiles and not disabled_profiles:
            return FALLBACK_SECURITY_VALUE
        if enabled_profiles and not disabled_profiles:
            return f"Active ({', '.join(enabled_profiles)})"
        if enabled_profiles and disabled_profiles:
            return f"Partially Active (Enabled: {', '.join(enabled_profiles)} | Disabled: {', '.join(disabled_profiles)})"
        return f"Disabled ({', '.join(disabled_profiles)})"
    except Exception:
        return FALLBACK_SECURITY_VALUE


def _collect_security_status() -> SecurityStatus:
    return SecurityStatus(
        is_admin=_is_user_admin(),
        defender_status=_get_defender_status(),
        firewall_status=_get_firewall_status(),
    )


def _collect_top_resource_consumers(sample_interval: float = 0.8) -> List[ProcessResourceEntry]:
    """Sample live process CPU %, RAM, and Disk I/O MB/s over a brief interval."""
    primed: List[tuple[psutil.Process, tuple[int, int] | None]] = []

    for proc in psutil.process_iter():
        try:
            pid = proc.pid
            if pid == 0:
                continue
            proc.cpu_percent(interval=None)
            io_initial: tuple[int, int] | None = None
            try:
                io_counters = proc.io_counters()
                if io_counters is not None:
                    io_initial = (int(io_counters.read_bytes), int(io_counters.write_bytes))
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, AttributeError, OSError):
                io_initial = None
            primed.append((proc, io_initial))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue

    t0 = time.monotonic()
    if sample_interval > 0:
        time.sleep(sample_interval)
    raw_elapsed = time.monotonic() - t0
    if sample_interval > 0 and raw_elapsed < (sample_interval * 0.5):
        elapsed = sample_interval
    else:
        elapsed = max(raw_elapsed, 0.001)

    logical_cores = psutil.cpu_count(logical=True) or 1
    mb_div = 1024 * 1024
    entries: List[ProcessResourceEntry] = []

    for proc, io_initial in primed:
        try:
            pid = proc.pid
            if pid == 0:
                continue
            name = proc.name() or "Unknown"
            raw_cpu = proc.cpu_percent(interval=None) or 0.0
            cpu_percent = round(min(max(float(raw_cpu) / logical_cores, 0.0), 100.0), 1)

            mem_info = proc.memory_info()
            memory_mb = round((mem_info.rss if mem_info else 0) / mb_div, 1)
            memory_percent = round(float(proc.memory_percent() or 0.0), 1)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue

        exe_path = ""
        try:
            exe_path = proc.exe() or ""
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            exe_path = ""

        disk_read_mb_s = 0.0
        disk_write_mb_s = 0.0
        if io_initial is not None:
            try:
                io_after = proc.io_counters()
                if io_after is not None:
                    delta_read = max(int(io_after.read_bytes) - io_initial[0], 0)
                    delta_write = max(int(io_after.write_bytes) - io_initial[1], 0)
                    disk_read_mb_s = round((delta_read / mb_div) / elapsed, 2)
                    disk_write_mb_s = round((delta_write / mb_div) / elapsed, 2)
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, AttributeError, OSError):
                disk_read_mb_s = 0.0
                disk_write_mb_s = 0.0

        flags: List[str] = []
        if cpu_percent >= 25.0:
            flags.append("High CPU")
        if memory_mb >= 1024.0 or memory_percent >= 15.0:
            flags.append("High RAM")
        if (disk_read_mb_s + disk_write_mb_s) >= 20.0:
            flags.append("High Disk I/O")
        if name.lower() in LIGHTWEIGHT_SYSTEM_TOOLS and memory_mb >= 150.0:
            flags.append("Unusual Memory for System Tool")

        entries.append(
            ProcessResourceEntry(
                pid=pid,
                name=name,
                cpu_percent=cpu_percent,
                memory_mb=memory_mb,
                memory_percent=memory_percent,
                disk_read_mb_s=disk_read_mb_s,
                disk_write_mb_s=disk_write_mb_s,
                exe_path=exe_path,
                resource_flags=flags,
            )
        )

    top_cpu = sorted(entries, key=lambda e: (e.cpu_percent, e.memory_mb), reverse=True)[:10]
    top_ram = sorted(entries, key=lambda e: (e.memory_mb, e.cpu_percent), reverse=True)[:10]
    top_disk = sorted(
        entries,
        key=lambda e: (e.disk_read_mb_s + e.disk_write_mb_s, e.cpu_percent),
        reverse=True,
    )[:10]

    selected_by_pid: dict[int, ProcessResourceEntry] = {}
    for rank in range(10):
        for bucket in (top_cpu, top_ram, top_disk):
            if rank < len(bucket):
                entry = bucket[rank]
                if entry.pid not in selected_by_pid:
                    selected_by_pid[entry.pid] = entry
                    if len(selected_by_pid) >= 20:
                        break
        if len(selected_by_pid) >= 20:
            break

    return sorted(
        selected_by_pid.values(),
        key=lambda e: (e.cpu_percent, e.memory_mb, e.disk_read_mb_s + e.disk_write_mb_s),
        reverse=True,
    )


_SESSION_STATE_ORDER = {
    "Active": 0,
    "Locked": 1,
    "Disconnected": 2,
    "Offline": 3,
}


def _normalize_string_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, list):
        items = value
    else:
        return []
    seen: Set[str] = set()
    cleaned: List[str] = []
    for item in items:
        text = str(item or "").strip()
        if not text:
            continue
        key = text.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(text)
    return cleaned


def _parse_defender_exclusions_json(raw_json: str) -> DefenderExclusionsInfo:
    data = json.loads(raw_json)
    if isinstance(data, list):
        data = data[0] if data and isinstance(data[0], dict) else {}
    if not isinstance(data, dict):
        return DefenderExclusionsInfo()
    return DefenderExclusionsInfo(
        paths=_normalize_string_list(data.get("ExclusionPath")),
        processes=_normalize_string_list(data.get("ExclusionProcess")),
        extensions=_normalize_string_list(data.get("ExclusionExtension")),
        access_restricted=False,
    )


def _read_defender_exclusions_registry() -> DefenderExclusionsInfo:
    if platform.system() != "Windows":
        return DefenderExclusionsInfo()
    try:
        import winreg
    except Exception:
        return DefenderExclusionsInfo()

    base_path = r"SOFTWARE\Microsoft\Windows Defender\Exclusions"
    subkey_map = {
        "paths": f"{base_path}\\Paths",
        "processes": f"{base_path}\\Processes",
        "extensions": f"{base_path}\\Extensions",
    }
    collected: Dict[str, List[str]] = {"paths": [], "processes": [], "extensions": []}
    restricted = False

    for field_name, reg_path in subkey_map.items():
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as key:
                idx = 0
                values: List[str] = []
                while True:
                    try:
                        val_name, _, _ = winreg.EnumValue(key, idx)
                        if val_name and str(val_name).strip():
                            values.append(str(val_name).strip())
                        idx += 1
                    except OSError:
                        break
                collected[field_name] = _normalize_string_list(values)
        except PermissionError:
            restricted = True
        except FileNotFoundError:
            continue
        except OSError as exc:
            if getattr(exc, "winerror", None) == 5:
                restricted = True
            continue

    return DefenderExclusionsInfo(
        paths=collected["paths"],
        processes=collected["processes"],
        extensions=collected["extensions"],
        access_restricted=restricted,
    )


def _collect_defender_exclusions() -> DefenderExclusionsInfo:
    if platform.system() != "Windows":
        return DefenderExclusionsInfo()

    ps_output = _run_powershell(
        "Get-MpPreference | Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension | ConvertTo-Json -Compress"
    )
    if ps_output is not None:
        try:
            parsed = _parse_defender_exclusions_json(ps_output)
            has_any = bool(parsed.paths or parsed.processes or parsed.extensions)
            if has_any or _is_user_admin():
                return parsed
            # Non-admin Get-MpPreference hides exclusions as null; verify via Registry
            reg_result = _read_defender_exclusions_registry()
            if reg_result.access_restricted or reg_result.paths or reg_result.processes or reg_result.extensions:
                return reg_result
            return parsed
        except Exception:
            pass

    return _read_defender_exclusions_registry()


def _collect_local_accounts() -> Tuple[List[Dict[str, Any]], Set[str]]:
    """Enumerate local Windows user accounts and Administrators group members."""
    if platform.system() != "Windows":
        return [], set()

    ps_script = (
        "$users = @(Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name, Enabled); "
        "$admins = @(); "
        "try { $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.Name }) } "
        "catch { "
        "  try { "
        "    $g = [ADSI]\"WinNT://$env:COMPUTERNAME/Administrators,group\"; "
        "    $admins = @($g.psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) }) "
        "  } catch {} "
        "}; "
        "@{ users = $users; admins = $admins } | ConvertTo-Json -Depth 3 -Compress"
    )
    raw = _run_powershell(ps_script)
    if not raw:
        return [], set()

    try:
        payload = json.loads(raw)
    except Exception:
        return [], set()

    if not isinstance(payload, dict):
        return [], set()

    raw_users = payload.get("users")
    if isinstance(raw_users, dict):
        raw_users = [raw_users]
    elif not isinstance(raw_users, list):
        raw_users = []

    accounts: List[Dict[str, Any]] = []
    for item in raw_users:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or "").strip()
        if not name:
            continue
        enabled_val = item.get("Enabled")
        is_enabled = enabled_val is True or str(enabled_val).lower() in ("true", "1")
        accounts.append({"username": name, "is_enabled": is_enabled})

    raw_admins = payload.get("admins")
    if isinstance(raw_admins, str):
        raw_admins = [raw_admins]
    elif not isinstance(raw_admins, list):
        raw_admins = []

    admin_names: Set[str] = set()
    for admin in raw_admins:
        text = str(admin or "").strip()
        if not text:
            continue
        admin_names.add(text.lower())
        if "\\" in text:
            admin_names.add(text.split("\\", 1)[-1].lower())

    return accounts, admin_names


def _get_process_session_id(pid: int) -> Optional[int]:
    """Resolve the Windows session ID for a given PID via kernel32.ProcessIdToSessionId."""
    if platform.system() != "Windows":
        return None
    try:
        from ctypes import byref, c_uint

        sid = c_uint(0)
        if ctypes.windll.kernel32.ProcessIdToSessionId(int(pid), byref(sid)):
            return int(sid.value)
    except Exception:
        pass
    return None


def _get_locked_session_ids() -> Set[int]:
    """Return session IDs that currently have a running LogonUI.exe (lock screen active)."""
    locked_ids: Set[int] = set()
    try:
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                info = proc.info or {}
                name = str(info.get("name") or "").strip().lower()
                if name != "logonui.exe":
                    continue
                pid = info.get("pid")
                if pid is None:
                    continue
                sid = _get_process_session_id(int(pid))
                if sid is not None:
                    locked_ids.add(sid)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
    except Exception:
        pass
    return locked_ids


def _resolve_wts_session_state(
    state_code: int,
    session_id: int,
    locked_session_ids: Set[int],
) -> Optional[str]:
    """Map WTS_CONNECTSTATE_CLASS + LogonUI.exe session presence to Active/Locked/Disconnected."""
    WTS_ACTIVE = 0
    WTS_CONNECTED = 1
    WTS_DISCONNECTED = 4

    if state_code == WTS_ACTIVE:
        return "Locked" if session_id in locked_session_ids else "Active"
    if state_code == WTS_DISCONNECTED:
        return "Disconnected"
    if state_code == WTS_CONNECTED:
        return "Active"
    return None


def _query_wts_sessions() -> List[Dict[str, Any]]:
    """Query live Windows Terminal Services sessions via wtsapi32.dll."""
    if platform.system() != "Windows":
        return []

    from ctypes import POINTER, Structure, byref, c_int, c_ubyte, c_uint, c_void_p, c_wchar_p, cast, memmove, sizeof

    class WTS_SESSION_INFOW(Structure):
        _fields_ = [
            ("SessionId", c_uint),
            ("pWinStationName", c_wchar_p),
            ("State", c_int),
        ]

    class WTS_CLIENT_ADDRESS(Structure):
        _fields_ = [
            ("AddressFamily", c_uint),
            ("Address", c_ubyte * 20),
        ]

    WTS_CURRENT_SERVER_HANDLE = c_void_p(0)
    WTS_USER_NAME = 5
    WTS_DOMAIN_NAME = 7
    WTS_CLIENT_ADDRESS_CLASS = 14

    wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)

    wtsapi32.WTSEnumerateSessionsW.argtypes = [
        c_void_p,
        c_uint,
        c_uint,
        POINTER(POINTER(WTS_SESSION_INFOW)),
        POINTER(c_uint),
    ]
    wtsapi32.WTSEnumerateSessionsW.restype = c_int

    wtsapi32.WTSQuerySessionInformationW.argtypes = [
        c_void_p,
        c_uint,
        c_int,
        POINTER(c_void_p),
        POINTER(c_uint),
    ]
    wtsapi32.WTSQuerySessionInformationW.restype = c_int

    wtsapi32.WTSFreeMemory.argtypes = [c_void_p]
    wtsapi32.WTSFreeMemory.restype = None

    def _query_str(sid: int, info_class: int) -> str:
        buf = c_void_p()
        returned = c_uint(0)
        if not wtsapi32.WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE, sid, info_class, byref(buf), byref(returned)
        ):
            return ""
        try:
            if not buf.value:
                return ""
            return ctypes.wstring_at(buf.value).strip()
        finally:
            if buf.value:
                wtsapi32.WTSFreeMemory(buf)

    def _query_client_ip(sid: int) -> str:
        buf = c_void_p()
        returned = c_uint(0)
        if not wtsapi32.WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE, sid, WTS_CLIENT_ADDRESS_CLASS, byref(buf), byref(returned)
        ):
            return ""
        try:
            if not buf.value or returned.value < sizeof(WTS_CLIENT_ADDRESS):
                return ""
            addr = WTS_CLIENT_ADDRESS()
            memmove(byref(addr), buf.value, sizeof(WTS_CLIENT_ADDRESS))
            if addr.AddressFamily == socket.AF_INET:
                ip_str = ".".join(str(addr.Address[i]) for i in range(2, 6))
                return "" if ip_str == "0.0.0.0" else ip_str
            if addr.AddressFamily == socket.AF_INET6:
                raw_v6 = bytes(addr.Address[2:18])
                if any(raw_v6):
                    return socket.inet_ntop(socket.AF_INET6, raw_v6)
            return ""
        except Exception:
            return ""
        finally:
            if buf.value:
                wtsapi32.WTSFreeMemory(buf)

    p_sessions = POINTER(WTS_SESSION_INFOW)()
    count = c_uint(0)
    if not wtsapi32.WTSEnumerateSessionsW(
        WTS_CURRENT_SERVER_HANDLE, 0, 1, byref(p_sessions), byref(count)
    ):
        return []

    locked_session_ids = _get_locked_session_ids()
    sessions: List[Dict[str, Any]] = []
    try:
        for i in range(count.value):
            info = p_sessions[i]
            sid = int(info.SessionId)
            state_code = int(info.State)
            winstation = str(info.pWinStationName or "").strip()

            username = _query_str(sid, WTS_USER_NAME)
            if not username:
                continue
            domain = _query_str(sid, WTS_DOMAIN_NAME)
            remote_ip = _query_client_ip(sid)

            session_state = _resolve_wts_session_state(state_code, sid, locked_session_ids)
            if session_state is None:
                continue

            if winstation.upper().startswith("RDP-") or remote_ip:
                session_type = "RDP"
            elif winstation.lower() == "console":
                session_type = "Console"
            else:
                session_type = "Other"

            sessions.append(
                {
                    "username": username,
                    "domain": domain,
                    "session_state": session_state,
                    "session_type": session_type,
                    "remote_ip": remote_ip,
                    "session_id": sid,
                }
            )
    finally:
        if p_sessions:
            wtsapi32.WTSFreeMemory(cast(p_sessions, c_void_p))

    return sessions


def _collect_live_sessions() -> List[Dict[str, Any]]:
    """Collect active/locked/disconnected user sessions via WTS API with psutil fallback."""
    if platform.system() == "Windows":
        try:
            wts_sessions = _query_wts_sessions()
            if wts_sessions:
                return wts_sessions
        except Exception:
            pass

    fallback_sessions: List[Dict[str, Any]] = []
    try:
        for user in psutil.users():
            uname = str(getattr(user, "name", "") or "").strip()
            if not uname:
                continue
            host = str(getattr(user, "host", "") or "").strip()
            if host in ("localhost", "127.0.0.1", "::1"):
                host = ""
            terminal = str(getattr(user, "terminal", "") or "").strip()
            if host or terminal.upper().startswith("RDP-"):
                s_type = "RDP"
            elif terminal.lower() in ("console", "") and not host:
                s_type = "Console"
            else:
                s_type = "Other"
            fallback_sessions.append(
                {
                    "username": uname,
                    "domain": "",
                    "session_state": "Active",
                    "session_type": s_type,
                    "remote_ip": host,
                    "session_id": None,
                }
            )
    except Exception:
        pass
    return fallback_sessions


def _merge_user_accounts_and_sessions(
    local_accounts: List[Dict[str, Any]],
    admin_names: Set[str],
    live_sessions: List[Dict[str, Any]],
) -> List[UserAccountSessionEntry]:
    """Merge local accounts with live sessions (case-insensitive) and sort by session state."""
    normalized_admins = {name.strip().lower() for name in admin_names if str(name).strip()}

    local_by_key: Dict[str, Dict[str, Any]] = {}
    for acc in local_accounts:
        uname = str(acc.get("username") or "").strip()
        if not uname:
            continue
        key = uname.lower()
        local_by_key[key] = {
            "username": uname,
            "is_enabled": bool(acc.get("is_enabled", True)),
            "is_admin": key in normalized_admins,
        }

    entries: List[UserAccountSessionEntry] = []
    matched_local_keys: Set[str] = set()

    for sess in live_sessions:
        uname = str(sess.get("username") or "").strip()
        if not uname:
            continue
        domain = str(sess.get("domain") or "").strip()
        key = uname.lower()
        full_key = f"{domain}\\{uname}".lower() if domain else key

        local_info = local_by_key.get(key)
        if local_info is not None:
            matched_local_keys.add(key)
            is_enabled = local_info["is_enabled"]
            is_admin = local_info["is_admin"] or (full_key in normalized_admins)
            display_username = local_info["username"]
        else:
            is_enabled = True
            is_admin = (full_key in normalized_admins) or (key in normalized_admins)
            display_username = uname

        state = str(sess.get("session_state") or "Active")
        if state not in _SESSION_STATE_ORDER:
            state = "Active"

        entries.append(
            UserAccountSessionEntry(
                username=display_username,
                domain=domain,
                is_admin=is_admin,
                is_enabled=is_enabled,
                session_state=state,
                session_type=str(sess.get("session_type") or ""),
                remote_ip=str(sess.get("remote_ip") or ""),
                session_id=sess.get("session_id"),
            )
        )

    for key, local_info in local_by_key.items():
        if key in matched_local_keys:
            continue
        entries.append(
            UserAccountSessionEntry(
                username=local_info["username"],
                domain="",
                is_admin=local_info["is_admin"],
                is_enabled=local_info["is_enabled"],
                session_state="Offline",
                session_type="",
                remote_ip="",
                session_id=None,
            )
        )

    return sorted(
        entries,
        key=lambda e: (
            _SESSION_STATE_ORDER.get(e.session_state, 99),
            0 if e.is_enabled else 1,
            0 if e.is_admin else 1,
            e.username.lower(),
        ),
    )


def _collect_user_accounts_and_sessions() -> List[UserAccountSessionEntry]:
    local_accounts, admin_names = _collect_local_accounts()
    live_sessions = _collect_live_sessions()
    return _merge_user_accounts_and_sessions(local_accounts, admin_names, live_sessions)


def _collect_credential_protection() -> CredentialProtectionInfo:
    """Inspect Windows LSASS RunAsPPL, Credential Guard, and WDigest cleartext credential posture."""
    if platform.system() != "Windows" or winreg is None:
        return CredentialProtectionInfo()

    lsass_ppl_enabled = False
    credential_guard_enabled = False
    wdigest_cleartext_enabled = False
    access_restricted = False

    def _read_dword(subkey: str, value_name: str) -> Optional[int]:
        nonlocal access_restricted
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
                val, _ = winreg.QueryValueEx(key, value_name)
                return int(val)
        except PermissionError:
            access_restricted = True
            return None
        except FileNotFoundError:
            return None
        except (ValueError, TypeError):
            return None
        except OSError as exc:
            if getattr(exc, "winerror", None) == 5:
                access_restricted = True
            return None

    # 1. LSASS Protected Process Light (RunAsPPL in {1, 2})
    lsa_key = r"SYSTEM\CurrentControlSet\Control\Lsa"
    run_as_ppl = _read_dword(lsa_key, "RunAsPPL")
    if run_as_ppl in (1, 2):
        lsass_ppl_enabled = True

    # 2. Credential Guard (DeviceGuard VBS + LsaCfgFlags in {1, 2}, or CIM Win32_DeviceGuard)
    dg_key = r"SYSTEM\CurrentControlSet\Control\DeviceGuard"
    vbs_enabled = _read_dword(dg_key, "EnableVirtualizationBasedSecurity")
    lsa_cfg_flags = _read_dword(dg_key, "LsaCfgFlags")
    if lsa_cfg_flags is None:
        lsa_cfg_flags = _read_dword(lsa_key, "LsaCfgFlags")

    if vbs_enabled == 1 and lsa_cfg_flags in (1, 2):
        credential_guard_enabled = True
    else:
        ps_out = _run_powershell(
            "(Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard "
            "-ErrorAction SilentlyContinue).SecurityServicesRunning | ConvertTo-Json -Compress"
        )
        if ps_out:
            try:
                parsed = json.loads(ps_out)
                services = parsed if isinstance(parsed, list) else [parsed]
                if any(int(s) == 1 for s in services if str(s).strip().isdigit()):
                    credential_guard_enabled = True
            except Exception:
                pass

    # 3. WDigest cleartext credential caching (UseLogonCredential == 1 -> high-risk exposure)
    wdigest_key = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
    use_logon_cred = _read_dword(wdigest_key, "UseLogonCredential")
    if use_logon_cred == 1:
        wdigest_cleartext_enabled = True

    return CredentialProtectionInfo(
        lsass_ppl_enabled=lsass_ppl_enabled,
        credential_guard_enabled=credential_guard_enabled,
        wdigest_cleartext_enabled=wdigest_cleartext_enabled,
        access_restricted=access_restricted,
    )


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


def get_system_inventory(
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
) -> SystemInventoryResponse:
    _emit_progress(
        progress_callback,
        15,
        "sys_os_hw",
        "Collecting OS, CPU & RAM hardware telemetry...",
    )
    os_info = _collect_os_info()

    _emit_progress(
        progress_callback,
        40,
        "sys_disks",
        "Inspecting disk volumes & storage layout...",
    )
    hardware_info = _collect_hardware_info()

    _emit_progress(
        progress_callback,
        65,
        "sys_net_adapters",
        "Enumerating network interfaces, sessions & active process telemetry...",
    )
    top_resource_consumers = _collect_top_resource_consumers()
    user_accounts = _collect_user_accounts_and_sessions()

    _emit_progress(
        progress_callback,
        85,
        "sys_security_posture",
        "Auditing LSASS PPL, Credential Guard, WDigest & security posture...",
    )
    security_status = _collect_security_status()
    defender_exclusions = _collect_defender_exclusions()
    credential_protection = _collect_credential_protection()

    result = SystemInventoryResponse(
        os_info=os_info,
        hardware_info=hardware_info,
        security_status=security_status,
        top_resource_consumers=top_resource_consumers,
        user_accounts=user_accounts,
        defender_exclusions=defender_exclusions,
        credential_protection=credential_protection,
    )
    _emit_progress(
        progress_callback,
        100,
        "complete",
        f"System & hardware audit complete ({len(hardware_info.disks)} disks, {len(user_accounts)} accounts)",
    )
    return result
