"""v2.6.4 — Removable Media, USB/Device Connection History & Attached/Ejected Hardware Audit.

MITRE ATT&CK Coverage:
- T1091: Replication Through Removable Media
- T1200: Hardware Additions
- T1052.001: Exfiltration Over Physical Medium: Exfiltration over USB

Design Invariants:
- Strictly read-only (zero disk writes, zero registry writes, zero hardware ejection/mutation).
- Pure Python + built-in Windows APIs (winreg, psutil, wevtutil via subprocess shell=False).
- OS locale-independent: parses structured registry keys, FILETIME timestamps, psutil partition
  metadata, and Windows Event XML fields without relying on localized OS text.
- Masks Windows usernames (C:\\Users\\<REDACTED>\\) in agent tool outputs.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import re
import subprocess
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
import xml.etree.ElementTree as ET

import psutil

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

from backend.schemas import AnomalyFinding, ExecutionArtifactEntry

# ---------------------------------------------------------------------------
# Constants & Patterns
# ---------------------------------------------------------------------------

_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]Users[\\/])(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))([^\\/\r\n\"'<>|]+)"
)

# Windows FILETIME epoch: 1601-01-01 00:00:00 UTC (100-nanosecond intervals)
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# High-risk executable/script extensions when launched from removable media (T1091)
HIGH_RISK_REMOVABLE_EXTENSIONS: Set[str] = {
    ".exe",
    ".dll",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".hta",
    ".scr",
    ".msi",
    ".com",
    ".pif",
    ".wsf",
    ".cpl",
}

MEDIUM_RISK_REMOVABLE_EXTENSIONS: Set[str] = {
    ".lnk",
    ".iso",
    ".img",
    ".vhd",
    ".vhdx",
    ".zip",
    ".rar",
    ".7z",
    ".docm",
    ".xlsm",
    ".pptm",
    ".py",
}

# Regex matching Windows drive-letter paths (quoted or unquoted, e.g., E:\payload.exe or "E:\My Tools\run.ps1")
_DRIVE_PATH_RE = re.compile(
    r'(?i)(?:"([A-Z]):[\\/]([^"\r\n<>|*?]{1,260})"|\b([A-Z]):[\\/]([^\s"\'<>|*?;,]{1,260}))'
)

# Regex matching Windows GUID volume identifiers like {12345678-1234-1234-1234-1234567890ab}
_VOLUME_GUID_RE = re.compile(
    r"\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}"
)

# Regex matching USB VID/PID pairs like VID_0781&PID_5581
_VID_PID_RE = re.compile(r"(?i)VID_([0-9A-F]{4})&PID_([0-9A-F]{4})")

# PnP & DriverFrameworks-UserMode event action map
_PNP_EVENT_ACTIONS: Dict[int, str] = {
    400: "device_configured",
    410: "device_started",
    420: "device_deleted",
    430: "device_requires_further_install",
    2003: "umdf_host_loaded",
    2004: "umdf_driver_loaded",
    2010: "umdf_device_started",
    2100: "pnp_start_received",
    2101: "pnp_start_completed",
    2102: "pnp_stop_or_remove",
    2900: "device_surprise_removal",
    2901: "device_removal_completed",
    20001: "driver_install_finished",
    20003: "service_install_finished",
    24576: "driver_load_policy",
    24577: "device_arrival",
    24579: "device_removal",
}

_PNP_CONNECT_EVENT_IDS: Set[int] = {400, 410, 2003, 2004, 2010, 2100, 2101, 20001, 20003, 24577}
_PNP_DISCONNECT_EVENT_IDS: Set[int] = {420, 2102, 2900, 2901, 24579}

WEVTUTIL_TIMEOUT_SECONDS = 8
MAX_PNP_EVENTS = 80
MAX_USB_HISTORY = 80
MAX_ATTACHED_USB_ENUM = 60
MAX_USB_SESSIONS = 80
_SESSION_BURST_WINDOW_SECONDS = 90


# ---------------------------------------------------------------------------
# Helpers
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


def filetime_to_iso_utc(filetime_100ns: int) -> str:
    """Convert Windows FILETIME (100-ns ticks since 1601-01-01 UTC) to ISO-8601 UTC string."""
    try:
        ticks = int(filetime_100ns)
        if ticks <= 0:
            return ""
        dt = _FILETIME_EPOCH + timedelta(microseconds=ticks / 10.0)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError):
        return ""


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _clean_serial(instance_id: str) -> str:
    """Normalize a USBSTOR/USB instance ID into a clean serial identifier."""
    raw = str(instance_id or "").strip()
    if not raw:
        return ""
    # Strip trailing &0 / &1 suffix added by Windows PnP manager when present
    return raw.split("&")[0] if "&" in raw and not raw.upper().startswith("VID_") else raw


def _parse_usbstor_class_name(class_name: str) -> Dict[str, str]:
    """Parse Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00 into vendor/product/revision."""
    vendor = ""
    product = ""
    revision = ""
    for part in str(class_name or "").split("&"):
        low = part.lower()
        if low.startswith("ven_"):
            vendor = part[4:].replace("_", " ").strip()
        elif low.startswith("prod_"):
            product = part[5:].replace("_", " ").strip()
        elif low.startswith("rev_"):
            revision = part[4:].replace("_", " ").strip()
    return {"vendor": vendor, "product": product, "revision": revision}


def _extract_vid_pid(text: str) -> Tuple[str, str]:
    """Extract (VID, PID) 4-hex-digit identifiers from a USB device/instance path."""
    m = _VID_PID_RE.search(str(text or ""))
    if not m:
        return "", ""
    return m.group(1).upper(), m.group(2).upper()


def _extract_instance_segment(device_instance_id: str) -> str:
    """Extract the trailing instance/serial segment from a PnP DeviceInstanceId."""
    raw = str(device_instance_id or "").strip()
    if not raw:
        return ""
    # Handle SWD\WPDBUSENUM\_??_USBSTOR#Disk&Ven_...#SERIAL&0#{guid}
    if "#" in raw:
        parts = [p for p in raw.split("#") if p and not p.startswith("{")]
        if len(parts) >= 3:
            return parts[2].strip()
    if "\\" in raw:
        return raw.rsplit("\\", 1)[-1].strip()
    return raw


def _is_port_generated_instance(instance_id: str) -> bool:
    """Return True if an instance ID looks like a Windows-generated port hash (e.g. '6&1a2b3c4d&0')."""
    return bool(re.match(r"^[0-9a-fA-F]&[0-9a-fA-F]+", str(instance_id or "").strip()))


def _normalize_usb_device_key(device_instance_id: str = "", serial_id: str = "") -> str:
    """Normalize a USB/USBSTOR/WPD device identifier into a stable correlation key."""
    raw_id = str(device_instance_id or "").strip()
    raw_inst = _extract_instance_segment(raw_id)
    cleaned_serial = _clean_serial(serial_id or raw_inst)
    vid, pid = _extract_vid_pid(raw_id)

    if cleaned_serial and len(cleaned_serial) >= 4 and not _is_port_generated_instance(raw_inst or serial_id):
        return f"SERIAL:{cleaned_serial.upper()}"
    if vid and pid:
        suffix = (raw_inst or cleaned_serial or "UNKNOWN").upper()
        return f"VID_{vid}&PID_{pid}\\{suffix}"
    if raw_id:
        return raw_id.upper()
    if cleaned_serial:
        return f"SERIAL:{cleaned_serial.upper()}"
    return ""


def _parse_iso_utc_timestamp(ts_str: str) -> Optional[datetime]:
    """Parse ISO-8601 or 'YYYY-MM-DD HH:MM:SS' timestamp string into UTC datetime."""
    raw = str(ts_str or "").strip()
    if not raw:
        return None
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", raw)
    if not m:
        return None
    try:
        return datetime.strptime(f"{m.group(1)} {m.group(2)}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _to_iso_utc_string(ts_str: str) -> str:
    """Normalize a timestamp string to 'YYYY-MM-DDTHH:MM:SSZ'."""
    dt = _parse_iso_utc_timestamp(ts_str)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else str(ts_str or "").strip()


def _format_duration_human(duration_seconds: Optional[int]) -> str:
    """Format duration in seconds into a concise human-readable string (e.g. '15m 0s', '2h 10m')."""
    if duration_seconds is None or duration_seconds < 0:
        return ""
    secs = int(duration_seconds)
    hours, rem = divmod(secs, 3600)
    mins, s = divmod(rem, 60)
    if hours > 0:
        return f"{hours}h {mins}m {s}s"
    if mins > 0:
        return f"{mins}m {s}s"
    return f"{s}s"


def _decode_mounted_device_blob(raw_bytes: bytes) -> str:
    """Decode HKLM\\SYSTEM\\MountedDevices REG_BINARY value into searchable text."""
    if not isinstance(raw_bytes, (bytes, bytearray)) or not raw_bytes:
        return ""
    # MountedDevices entries for USBSTOR/volumes are UTF-16LE strings like:
    # \??\STORAGE#RemovableMedia#7&12345&0&RM#{53f5630d-...}
    # or _??_USBSTOR#Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00#4C5300012345&0#{53f56307-...}
    try:
        text = raw_bytes.decode("utf-16le", errors="ignore")
        cleaned = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in text)
        return " ".join(cleaned.split())
    except Exception:
        return ""


def _read_active_usbstor_instances() -> Set[str]:
    """Read currently active USBSTOR instance paths from Services\\USBSTOR\\Enum (read-only)."""
    active: Set[str] = set()
    if winreg is None:
        return active
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\USBSTOR\Enum",
            0,
            winreg.KEY_READ,
        ) as key:
            _, num_vals, _ = winreg.QueryInfoKey(key)
            for idx in range(num_vals):
                try:
                    val_name, val_data, _ = winreg.EnumValue(key, idx)
                except OSError:
                    continue
                if str(val_name).isdigit() and isinstance(val_data, str) and val_data.strip():
                    active.add(val_data.strip().upper())
    except OSError:
        pass
    return active


def _read_active_usb_instances() -> Set[str]:
    """Read currently active USB hub/device instance paths from Services\\USBHUB3\\Enum & usbhub\\Enum."""
    active: Set[str] = set()
    if winreg is None:
        return active
    for subkey in (
        r"SYSTEM\CurrentControlSet\Services\USBSTOR\Enum",
        r"SYSTEM\CurrentControlSet\Services\usbhub\Enum",
        r"SYSTEM\CurrentControlSet\Services\USBHUB3\Enum",
        r"SYSTEM\CurrentControlSet\Services\usbccgp\Enum",
    ):
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                subkey,
                0,
                winreg.KEY_READ,
            ) as key:
                _, num_vals, _ = winreg.QueryInfoKey(key)
                for idx in range(num_vals):
                    try:
                        val_name, val_data, _ = winreg.EnumValue(key, idx)
                    except OSError:
                        continue
                    if str(val_name).isdigit() and isinstance(val_data, str) and val_data.strip():
                        active.add(val_data.strip().upper())
        except OSError:
            continue
    return active


def _read_mounted_devices_registry() -> Dict[str, Any]:
    """Read HKLM\\SYSTEM\\MountedDevices returning drive-letter mappings and volume GUID blobs."""
    dos_devices: Dict[str, str] = {}
    volume_guids: Dict[str, str] = {}
    if winreg is None:
        return {"dos_devices": dos_devices, "volume_guids": volume_guids}

    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\MountedDevices",
            0,
            winreg.KEY_READ,
        ) as key:
            _, num_vals, _ = winreg.QueryInfoKey(key)
            for idx in range(num_vals):
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                except OSError:
                    continue
                decoded = _decode_mounted_device_blob(val) if isinstance(val, (bytes, bytearray)) else str(val or "")
                low_name = str(name or "").lower()
                if low_name.startswith(r"\dosdevices\\") and len(name) >= 14:
                    drive_letter = name[12:14].upper()  # e.g., "E:"
                    dos_devices[drive_letter] = decoded
                elif low_name.startswith(r"\??\volume{"):
                    m_guid = _VOLUME_GUID_RE.search(name)
                    if m_guid:
                        volume_guids[m_guid.group(0).lower()] = decoded
    except OSError:
        pass
    return {"dos_devices": dos_devices, "volume_guids": volume_guids}


def _read_mountpoints2_registry() -> List[Dict[str, str]]:
    """Read HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2 volume GUIDs."""
    entries: List[Dict[str, str]] = []
    if winreg is None:
        return entries
    base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, base, 0, winreg.KEY_READ) as key:
            num_sub, _, _ = winreg.QueryInfoKey(key)
            for idx in range(min(num_sub, 150)):
                try:
                    sub = winreg.EnumKey(key, idx)
                except OSError:
                    continue
                if not _VOLUME_GUID_RE.fullmatch(sub.strip()):
                    continue
                last_write = ""
                try:
                    with winreg.OpenKey(key, sub, 0, winreg.KEY_READ) as sk:
                        _, _, ft = winreg.QueryInfoKey(sk)
                        last_write = filetime_to_iso_utc(ft)
                except OSError:
                    pass
                entries.append(
                    {
                        "volume_guid": sub.strip().lower(),
                        "last_write_utc": last_write,
                    }
                )
    except OSError:
        pass
    return entries


def _enumerate_registry_usb_branch(
    branch_subkey: str,
    active_instances: Set[str],
    max_items: int = 80,
) -> List[Dict[str, Any]]:
    """Enumerate HKLM\\SYSTEM\\CurrentControlSet\\Enum\\<USB|USBSTOR> device classes & instances."""
    items: List[Dict[str, Any]] = []
    if winreg is None:
        return items

    branch_prefix = branch_subkey.rsplit("\\", 1)[-1].upper()  # "USB" or "USBSTOR"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, branch_subkey, 0, winreg.KEY_READ) as root_key:
            num_classes, _, _ = winreg.QueryInfoKey(root_key)
            for c_idx in range(min(num_classes, 120)):
                try:
                    dev_class = winreg.EnumKey(root_key, c_idx)
                except OSError:
                    continue
                try:
                    with winreg.OpenKey(root_key, dev_class, 0, winreg.KEY_READ) as class_key:
                        num_inst, _, _ = winreg.QueryInfoKey(class_key)
                        for i_idx in range(min(num_inst, 40)):
                            if len(items) >= max_items:
                                return items
                            try:
                                inst_id = winreg.EnumKey(class_key, i_idx)
                            except OSError:
                                continue
                            full_inst = f"{branch_prefix}\\{dev_class}\\{inst_id}".upper()
                            friendly_name = ""
                            device_desc = ""
                            service = ""
                            mfg = ""
                            last_write_utc = ""
                            has_control_subkey = False
                            try:
                                with winreg.OpenKey(class_key, inst_id, 0, winreg.KEY_READ) as inst_key:
                                    _, _, ft = winreg.QueryInfoKey(inst_key)
                                    last_write_utc = filetime_to_iso_utc(ft)
                                    for val_key, target_attr in (
                                        ("FriendlyName", "friendly"),
                                        ("DeviceDesc", "desc"),
                                        ("Service", "service"),
                                        ("Mfg", "mfg"),
                                    ):
                                        try:
                                            v, _ = winreg.QueryValueEx(inst_key, val_key)
                                            sval = str(v or "").strip()
                                            # Strip @inf,%id%; prefix if present in DeviceDesc/Mfg
                                            if ";" in sval and sval.startswith("@"):
                                                sval = sval.rsplit(";", 1)[-1].strip()
                                            if target_attr == "friendly":
                                                friendly_name = sval
                                            elif target_attr == "desc":
                                                device_desc = sval
                                            elif target_attr == "service":
                                                service = sval
                                            elif target_attr == "mfg":
                                                mfg = sval
                                        except OSError:
                                            pass
                                    # Check for active Control subkey (present when device is started/connected)
                                    try:
                                        with winreg.OpenKey(inst_key, "Control", 0, winreg.KEY_READ):
                                            has_control_subkey = True
                                    except OSError:
                                        has_control_subkey = False
                            except OSError:
                                continue

                            is_attached = (full_inst in active_instances) or has_control_subkey
                            parsed_meta = (
                                _parse_usbstor_class_name(dev_class)
                                if branch_prefix == "USBSTOR"
                                else {"vendor": mfg, "product": friendly_name or device_desc, "revision": ""}
                            )
                            vid, pid = _extract_vid_pid(f"{dev_class}\\{inst_id}")
                            brand = parsed_meta["vendor"] or mfg
                            model = parsed_meta["product"] or friendly_name or device_desc
                            items.append(
                                {
                                    "bus": branch_prefix,
                                    "device_class": dev_class,
                                    "instance_id": inst_id,
                                    "serial_id": _clean_serial(inst_id),
                                    "full_instance_path": f"{branch_prefix}\\{dev_class}\\{inst_id}",
                                    "friendly_name": friendly_name or device_desc or dev_class,
                                    "device_desc": device_desc,
                                    "service": service,
                                    "vendor": parsed_meta["vendor"],
                                    "product": parsed_meta["product"],
                                    "brand": brand,
                                    "model": model,
                                    "vid": vid,
                                    "pid": pid,
                                    "revision": parsed_meta["revision"],
                                    "last_write_utc": last_write_utc,
                                    "currently_attached": is_attached,
                                }
                            )
                except OSError:
                    continue
    except OSError:
        pass
    return items


# ---------------------------------------------------------------------------
# Area 1: Currently Attached / Un-ejected Removable Drives & Devices
# ---------------------------------------------------------------------------


def get_attached_removable_devices(
    partitions: Optional[Sequence[Any]] = None,
    disk_usage_fn: Optional[Callable[[str], Any]] = None,
    usb_enum_entries: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Detect currently attached / un-ejected removable drives and active USB/USBSTOR devices."""
    attached: List[Dict[str, Any]] = []

    # 1a. Mounted removable disk partitions via psutil
    if partitions is None:
        try:
            partitions = psutil.disk_partitions(all=False)
        except Exception:
            partitions = []

    usage_reader = disk_usage_fn or psutil.disk_usage
    for part in partitions:
        opts = str(getattr(part, "opts", "") or "").lower()
        if "removable" not in opts:
            continue
        device = str(getattr(part, "device", "") or "").strip()
        mountpoint = str(getattr(part, "mountpoint", "") or "").strip()
        fstype = str(getattr(part, "fstype", "") or "").strip()

        total_bytes: Optional[int] = None
        free_bytes: Optional[int] = None
        total_gb: Optional[float] = None
        free_gb: Optional[float] = None
        access_error = ""
        if mountpoint:
            try:
                usage = usage_reader(mountpoint)
                total_bytes = int(getattr(usage, "total", 0))
                free_bytes = int(getattr(usage, "free", 0))
                total_gb = round(total_bytes / (1024 ** 3), 2)
                free_gb = round(free_bytes / (1024 ** 3), 2)
            except (PermissionError, OSError) as exc:
                access_error = str(exc)

        drive_letter = ""
        m_drv = re.match(r"^([A-Za-z]:)", mountpoint or device)
        if m_drv:
            drive_letter = m_drv.group(1).upper()

        entry: Dict[str, Any] = {
            "source": "disk_partition",
            "device": device,
            "drive_letter": drive_letter,
            "mountpoint": mountpoint,
            "fstype": fstype,
            "opts": opts,
            "total_bytes": total_bytes,
            "free_bytes": free_bytes,
            "total_gb": total_gb,
            "free_gb": free_gb,
            "currently_attached": True,
        }
        if access_error:
            entry["access_error"] = access_error
        attached.append(entry)

    # 1b. Active/present USB & USBSTOR device instances from registry
    if usb_enum_entries is None:
        active_set = _read_active_usb_instances()
        usbstor_items = _enumerate_registry_usb_branch(
            r"SYSTEM\CurrentControlSet\Enum\USBSTOR",
            active_instances=active_set,
            max_items=MAX_ATTACHED_USB_ENUM,
        )
        usb_items = _enumerate_registry_usb_branch(
            r"SYSTEM\CurrentControlSet\Enum\USB",
            active_instances=active_set,
            max_items=MAX_ATTACHED_USB_ENUM,
        )
        usb_enum_entries = usbstor_items + usb_items

    seen_inst: Set[str] = set()
    for dev in usb_enum_entries:
        if not isinstance(dev, dict) or not dev.get("currently_attached"):
            continue
        inst_key = str(dev.get("full_instance_path") or dev.get("instance_id") or "").upper()
        if not inst_key or inst_key in seen_inst:
            continue
        seen_inst.add(inst_key)
        attached.append(
            {
                "source": "registry_enum",
                "bus": str(dev.get("bus") or "USB"),
                "device_class": str(dev.get("device_class") or ""),
                "instance_id": str(dev.get("instance_id") or ""),
                "serial_id": str(dev.get("serial_id") or _clean_serial(str(dev.get("instance_id") or ""))),
                "friendly_name": str(dev.get("friendly_name") or ""),
                "service": str(dev.get("service") or ""),
                "last_write_utc": str(dev.get("last_write_utc") or ""),
                "currently_attached": True,
            }
        )

    return attached


# ---------------------------------------------------------------------------
# Area 2: Historical USB Storage & Volume Mount Correlation (T1091, T1052.001)
# ---------------------------------------------------------------------------


def get_usb_storage_history(
    usbstor_entries: Optional[List[Dict[str, Any]]] = None,
    mounted_devices: Optional[Dict[str, Any]] = None,
    mountpoints2: Optional[List[Dict[str, str]]] = None,
) -> List[Dict[str, Any]]:
    """Enumerate USBSTOR history and correlate drive letters / volume GUIDs via MountedDevices & MountPoints2."""
    if usbstor_entries is None:
        active_set = _read_active_usbstor_instances()
        usbstor_entries = _enumerate_registry_usb_branch(
            r"SYSTEM\CurrentControlSet\Enum\USBSTOR",
            active_instances=active_set,
            max_items=MAX_USB_HISTORY,
        )

    if mounted_devices is None:
        mounted_devices = _read_mounted_devices_registry()
    if mountpoints2 is None:
        mountpoints2 = _read_mountpoints2_registry()

    dos_devices: Dict[str, str] = mounted_devices.get("dos_devices") or {}
    volume_guids: Dict[str, str] = mounted_devices.get("volume_guids") or {}
    mp2_by_guid: Dict[str, str] = {
        str(m.get("volume_guid") or "").lower(): str(m.get("last_write_utc") or "")
        for m in mountpoints2
        if isinstance(m, dict) and m.get("volume_guid")
    }

    # Build reverse map from decoded MountedDevices blob -> drive letters & volume GUIDs
    history: List[Dict[str, Any]] = []
    for item in usbstor_entries:
        if not isinstance(item, dict):
            continue
        dev_class = str(item.get("device_class") or "").strip()
        inst_id = str(item.get("instance_id") or "").strip()
        serial_id = str(item.get("serial_id") or _clean_serial(inst_id)).strip()
        friendly_name = str(item.get("friendly_name") or dev_class).strip()
        service = str(item.get("service") or "").strip()
        last_write_utc = str(item.get("last_write_utc") or "").strip()
        currently_attached = bool(item.get("currently_attached", False))

        # Match tokens against MountedDevices decoded blobs (serial_id or inst_id)
        match_tokens = [tok.lower() for tok in (inst_id, serial_id) if tok and len(tok) >= 4]
        matched_letters: List[str] = []
        matched_guids: List[str] = []
        mp2_timestamps: List[str] = []

        for letter, blob in dos_devices.items():
            blob_low = str(blob or "").lower()
            if any(tok in blob_low for tok in match_tokens):
                norm_letter = letter.upper() if letter.endswith(":") else f"{letter.upper()}:"
                if norm_letter not in matched_letters:
                    matched_letters.append(norm_letter)

        for vguid, blob in volume_guids.items():
            blob_low = str(blob or "").lower()
            if any(tok in blob_low for tok in match_tokens):
                norm_guid = vguid.lower()
                if norm_guid not in matched_guids:
                    matched_guids.append(norm_guid)
                if norm_guid in mp2_by_guid and mp2_by_guid[norm_guid]:
                    mp2_timestamps.append(mp2_by_guid[norm_guid])

        parsed_meta = _parse_usbstor_class_name(dev_class)
        vid, pid = _extract_vid_pid(f"{dev_class}\\{inst_id}")
        vid = str(item.get("vid") or vid)
        pid = str(item.get("pid") or pid)
        vendor_val = str(item.get("vendor") or parsed_meta["vendor"])
        product_val = str(item.get("product") or parsed_meta["product"])
        brand_val = str(item.get("brand") or vendor_val)
        model_val = str(item.get("model") or product_val or friendly_name)
        history.append(
            {
                "device_class": dev_class,
                "instance_id": inst_id,
                "serial_id": serial_id,
                "friendly_name": friendly_name,
                "service": service,
                "vendor": vendor_val,
                "product": product_val,
                "brand": brand_val,
                "model": model_val,
                "vid": vid,
                "pid": pid,
                "revision": str(item.get("revision") or parsed_meta["revision"]),
                "last_write_utc": last_write_utc,
                "currently_attached": currently_attached,
                "drive_letters": sorted(matched_letters),
                "volume_guids": sorted(matched_guids),
                "mountpoints2_last_seen_utc": max(mp2_timestamps) if mp2_timestamps else "",
            }
        )

    history.sort(key=lambda x: (not x["currently_attached"], x["last_write_utc"]), reverse=False)
    return history[:MAX_USB_HISTORY]


# ---------------------------------------------------------------------------
# Area 3: Recent Hardware Plug/Unplug & PnP Event Logs (Locale-Independent XML)
# ---------------------------------------------------------------------------


def parse_pnp_event_xml_records(raw_xml: str, default_channel: str = "Microsoft-Windows-Kernel-PnP/Configuration") -> List[Dict[str, Any]]:
    """Parse one or more Windows Event XML <Event> blocks into structured PnP device event dicts."""
    if not raw_xml or not isinstance(raw_xml, str):
        return []

    wrapped = raw_xml.strip()
    if not wrapped:
        return []
    # wevtutil /f:xml emits concatenated <Event>...</Event> elements without a single root
    if not wrapped.startswith("<Events"):
        wrapped = f"<Events>{wrapped}</Events>"

    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError:
        return []

    events: List[Dict[str, Any]] = []
    for ev_el in root:
        if _local_tag(ev_el.tag) != "Event":
            continue
        event_id = 0
        provider = ""
        channel = default_channel
        timestamp = ""
        timestamp_utc = ""
        event_data: Dict[str, str] = {}
        user_data: Dict[str, str] = {}
        data_list: List[str] = []

        for child in ev_el:
            tag = _local_tag(child.tag)
            if tag == "System":
                for sys_el in child:
                    s_tag = _local_tag(sys_el.tag)
                    if s_tag == "EventID" and sys_el.text:
                        try:
                            event_id = int(sys_el.text.strip())
                        except ValueError:
                            pass
                    elif s_tag == "Provider":
                        provider = sys_el.attrib.get("Name", "").strip()
                    elif s_tag == "Channel" and sys_el.text:
                        channel = sys_el.text.strip()
                    elif s_tag == "TimeCreated":
                        sys_time = sys_el.attrib.get("SystemTime", "").strip()
                        if sys_time:
                            m_ts = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", sys_time)
                            if m_ts:
                                timestamp = f"{m_ts.group(1)} {m_ts.group(2)}"
                                timestamp_utc = f"{m_ts.group(1)}T{m_ts.group(2)}Z"
                            else:
                                timestamp = sys_time
                                timestamp_utc = sys_time
            elif tag == "EventData":
                for d_el in child:
                    if _local_tag(d_el.tag) != "Data":
                        continue
                    val = (d_el.text or "").strip()
                    data_list.append(val)
                    d_name = d_el.attrib.get("Name", "").strip()
                    if d_name:
                        event_data[d_name] = val
            elif tag == "UserData":
                for elem in child.iter():
                    if elem is child:
                        continue
                    e_tag = _local_tag(elem.tag)
                    text_val = (elem.text or "").strip()
                    if text_val and e_tag not in user_data:
                        user_data[e_tag] = text_val
                    for attr_k, attr_v in elem.attrib.items():
                        av = str(attr_v or "").strip()
                        if av and attr_k not in user_data:
                            user_data[attr_k] = av

        if event_id <= 0:
            continue

        device_id = (
            event_data.get("DeviceInstanceId")
            or event_data.get("DeviceInstanceID")
            or event_data.get("DeviceId")
            or event_data.get("InstanceId")
            or user_data.get("InstanceId")
            or user_data.get("DeviceInstanceId")
            or user_data.get("DeviceId")
            or (data_list[0] if data_list else "")
        ).strip()
        driver_name = (
            event_data.get("DriverName")
            or event_data.get("DriverFileName")
            or event_data.get("ServiceName")
            or user_data.get("DriverName")
            or ""
        ).strip()
        class_guid = (event_data.get("ClassGuid") or user_data.get("ClassGuid") or "").strip()
        is_usb = bool(
            re.search(r"(?i)(^|\\|#)(USB|USBSTOR|WPD|STORAGE\\VOLUME.*USB)", device_id)
            or "usbstor" in driver_name.lower()
            or "usb" in device_id.lower()
        )
        action = _PNP_EVENT_ACTIONS.get(event_id, f"pnp_event_{event_id}")
        if event_id in _PNP_CONNECT_EVENT_IDS:
            direction = "connect"
        elif event_id in _PNP_DISCONNECT_EVENT_IDS:
            direction = "disconnect"
        else:
            direction = "other"

        vid, pid = _extract_vid_pid(device_id)
        inst_seg = _extract_instance_segment(device_id)
        serial_id = _clean_serial(inst_seg) if inst_seg else ""
        device_key = _normalize_usb_device_key(device_id, serial_id)
        usbstor_meta = _parse_usbstor_class_name(device_id) if "ven_" in device_id.lower() or "prod_" in device_id.lower() else {"vendor": "", "product": "", "revision": ""}

        events.append(
            {
                "timestamp": timestamp,
                "timestamp_utc": timestamp_utc,
                "event_id": event_id,
                "provider": provider or "Microsoft-Windows-Kernel-PnP",
                "channel": channel,
                "action": action,
                "event_direction": direction,
                "device_instance_id": device_id,
                "device_key": device_key,
                "serial_id": serial_id,
                "vid": vid,
                "pid": pid,
                "brand": usbstor_meta["vendor"],
                "model": usbstor_meta["product"],
                "driver_name": driver_name,
                "class_guid": class_guid,
                "is_usb_related": is_usb,
            }
        )

    return events


def get_pnp_device_events(
    hours: Optional[int] = 72,
    raw_xml_by_channel: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Query Kernel-PnP/Configuration (400, 410, 420, 430) with safe fallback to System device events."""
    unbounded = False
    clamped_hours = 72
    if hours is None:
        unbounded = True
    else:
        try:
            parsed_hours = int(hours)
            if parsed_hours <= 0:
                unbounded = True
            else:
                clamped_hours = max(1, min(168, parsed_hours))
        except (TypeError, ValueError):
            clamped_hours = 72

    if raw_xml_by_channel is not None:
        collected: List[Dict[str, Any]] = []
        for ch, xml_str in raw_xml_by_channel.items():
            collected.extend(parse_pnp_event_xml_records(xml_str, default_channel=ch))
        collected.sort(key=lambda e: str(e.get("timestamp") or ""), reverse=True)
        return collected[:MAX_PNP_EVENTS]

    if unbounded:
        channels_and_queries: List[Tuple[str, str]] = [
            (
                "Microsoft-Windows-Kernel-PnP/Configuration",
                "*[System[(EventID=400 or EventID=410 or EventID=420 or EventID=430)]]",
            ),
            (
                "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
                "*[System[(EventID=2003 or EventID=2004 or EventID=2010 or EventID=2100 or EventID=2101 or EventID=2102 or EventID=2900 or EventID=2901)]]",
            ),
            (
                "System",
                "*[System[(EventID=20001 or EventID=20003 or EventID=24577 or EventID=24579)]]",
            ),
        ]
    else:
        ms_window = clamped_hours * 3600 * 1000
        channels_and_queries = [
            (
                "Microsoft-Windows-Kernel-PnP/Configuration",
                f"*[System[(EventID=400 or EventID=410 or EventID=420 or EventID=430) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]",
            ),
            (
                "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
                f"*[System[(EventID=2003 or EventID=2004 or EventID=2010 or EventID=2100 or EventID=2101 or EventID=2102 or EventID=2900 or EventID=2901) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]",
            ),
            (
                "System",
                f"*[System[(EventID=20001 or EventID=20003 or EventID=24577 or EventID=24579) and TimeCreated[timediff(@SystemTime) <= {ms_window}]]]",
            ),
        ]

    events: List[Dict[str, Any]] = []
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    for channel, xpath in channels_and_queries:
        try:
            proc = subprocess.run(
                [
                    "wevtutil",
                    "qe",
                    channel,
                    f"/q:{xpath}",
                    "/f:xml",
                    "/rd:true",
                    f"/c:{MAX_PNP_EVENTS}",
                ],
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=WEVTUTIL_TIMEOUT_SECONDS,
                creationflags=creationflags,
            )
            if proc.returncode == 0 and (proc.stdout or "").strip():
                events.extend(parse_pnp_event_xml_records(proc.stdout, default_channel=channel))
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            continue

    # Prioritize USB-related events first if capping, then newest timestamp
    events.sort(
        key=lambda e: (1 if e.get("is_usb_related") else 0, str(e.get("timestamp") or "")),
        reverse=True,
    )
    return events[:MAX_PNP_EVENTS]


# ---------------------------------------------------------------------------
# Area 3b: Chronological USB Brand/Model & Plug-In / Unplug Correlation
# ---------------------------------------------------------------------------


def _build_session_summary_text(
    device_label: str,
    serial_id: str,
    vid: str,
    pid: str,
    drive_letters: List[str],
    plugged_in_at: str,
    unplugged_at: str,
    duration_seconds: Optional[int],
    status: str,
) -> str:
    """Format a concise human-readable summary string for a correlated USB session."""
    meta_parts: List[str] = []
    if vid and pid:
        meta_parts.append(f"VID:{vid} PID:{pid}")
    if serial_id:
        meta_parts.append(f"Serial: {serial_id}")
    if drive_letters:
        meta_parts.append(f"Drive: {', '.join(drive_letters)}")
    header = f"{device_label} ({', '.join(meta_parts)})" if meta_parts else device_label

    if status == "connected_and_removed":
        dur_str = _format_duration_human(duration_seconds)
        dur_suffix = f" ({dur_str})" if dur_str else ""
        return f"{header} | Plugged in: {plugged_in_at} | Unplugged: {unplugged_at}{dur_suffix}"
    if status == "still_attached":
        plug_part = f"Plugged in: {plugged_in_at}" if plugged_in_at else "Plug-in prior to window"
        return f"{header} | {plug_part} | Still attached"
    if status == "removed_prior_to_window":
        return f"{header} | Plug-in prior to window | Unplugged: {unplugged_at}"
    return f"{header} | Plugged in: {plugged_in_at or 'Unknown'} | Unplug not recorded"


def correlate_usb_device_sessions(
    pnp_events: Optional[Sequence[Dict[str, Any]]] = None,
    usb_storage_history: Optional[Sequence[Dict[str, Any]]] = None,
    attached_devices: Optional[Sequence[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Correlate USB device metadata (brand/model/VID/PID/serial/drive) with plug-in & unplug timestamps."""
    device_meta: Dict[str, Dict[str, Any]] = {}

    def _merge_meta(key: str, data: Dict[str, Any]) -> None:
        if not key:
            return
        cur = device_meta.setdefault(
            key,
            {
                "device_key": key,
                "brand": "",
                "model": "",
                "friendly_name": "",
                "serial_id": "",
                "vid": "",
                "pid": "",
                "drive_letters": [],
                "mountpoint": "",
                "currently_attached": False,
                "last_write_utc": "",
                "device_instance_ids": [],
            },
        )
        for field in ("brand", "model", "friendly_name", "serial_id", "vid", "pid", "mountpoint", "last_write_utc"):
            val = str(data.get(field) or "").strip()
            if val and not cur[field]:
                cur[field] = val
        if data.get("currently_attached"):
            cur["currently_attached"] = True
        for drv in data.get("drive_letters") or []:
            norm_drv = str(drv).upper()
            if norm_drv and not norm_drv.endswith(":"):
                norm_drv += ":"
            if norm_drv and norm_drv not in cur["drive_letters"]:
                cur["drive_letters"].append(norm_drv)
        inst = str(data.get("device_instance_id") or "").strip()
        if inst and inst not in cur["device_instance_ids"]:
            cur["device_instance_ids"].append(inst)

    # 1. Seed metadata from USBSTOR history (brand/model/serial/drive letters)
    for hist in usb_storage_history or []:
        if not isinstance(hist, dict):
            continue
        inst_id = str(hist.get("instance_id") or "")
        dev_class = str(hist.get("device_class") or "")
        serial_id = str(hist.get("serial_id") or _clean_serial(inst_id))
        full_path = f"USBSTOR\\{dev_class}\\{inst_id}" if dev_class and inst_id else inst_id
        key = _normalize_usb_device_key(full_path, serial_id)
        vid, pid = _extract_vid_pid(full_path)
        parsed = _parse_usbstor_class_name(dev_class)
        brand = str(hist.get("brand") or hist.get("vendor") or parsed["vendor"]).strip()
        model = str(hist.get("model") or hist.get("product") or parsed["product"] or hist.get("friendly_name") or "").strip()
        drive_letters = list(hist.get("drive_letters") or [])
        _merge_meta(
            key,
            {
                "brand": brand,
                "model": model,
                "friendly_name": str(hist.get("friendly_name") or "").strip(),
                "serial_id": serial_id,
                "vid": str(hist.get("vid") or vid),
                "pid": str(hist.get("pid") or pid),
                "drive_letters": drive_letters,
                "mountpoint": f"{drive_letters[0]}\\" if drive_letters else "",
                "currently_attached": bool(hist.get("currently_attached", False)),
                "last_write_utc": str(hist.get("last_write_utc") or ""),
                "device_instance_id": full_path,
            },
        )

    # 2. Seed metadata from currently attached registry_enum / disk_partition entries
    attached_mounts_by_letter: Dict[str, str] = {}
    for dev in attached_devices or []:
        if not isinstance(dev, dict):
            continue
        if dev.get("source") == "disk_partition":
            drv = str(dev.get("drive_letter") or "").upper()
            mp = str(dev.get("mountpoint") or "")
            if drv:
                attached_mounts_by_letter[drv] = mp or f"{drv}\\"
            continue
        inst_id = str(dev.get("instance_id") or "")
        dev_class = str(dev.get("device_class") or "")
        bus = str(dev.get("bus") or "USB")
        full_path = str(dev.get("full_instance_path") or (f"{bus}\\{dev_class}\\{inst_id}" if dev_class and inst_id else inst_id))
        serial_id = str(dev.get("serial_id") or _clean_serial(inst_id))
        key = _normalize_usb_device_key(full_path, serial_id)
        vid, pid = _extract_vid_pid(full_path)
        parsed = _parse_usbstor_class_name(dev_class) if "ven_" in dev_class.lower() else {"vendor": "", "product": "", "revision": ""}
        _merge_meta(
            key,
            {
                "brand": str(dev.get("brand") or dev.get("vendor") or parsed["vendor"]).strip(),
                "model": str(dev.get("model") or dev.get("product") or parsed["product"] or dev.get("friendly_name") or "").strip(),
                "friendly_name": str(dev.get("friendly_name") or "").strip(),
                "serial_id": serial_id,
                "vid": str(dev.get("vid") or vid),
                "pid": str(dev.get("pid") or pid),
                "currently_attached": bool(dev.get("currently_attached", True)),
                "last_write_utc": str(dev.get("last_write_utc") or ""),
                "device_instance_id": full_path,
            },
        )

    # Enrich mountpoint if drive letter is currently mounted
    for meta in device_meta.values():
        for drv in meta["drive_letters"]:
            if drv in attached_mounts_by_letter:
                meta["mountpoint"] = attached_mounts_by_letter[drv]
                meta["currently_attached"] = True
                break

    # 3. Group USB-related PnP events by normalized device_key
    events_by_key: Dict[str, List[Dict[str, Any]]] = {}
    for ev in pnp_events or []:
        if not isinstance(ev, dict):
            continue
        dev_id = str(ev.get("device_instance_id") or "").strip()
        serial_id = str(ev.get("serial_id") or _clean_serial(_extract_instance_segment(dev_id)))
        key = str(ev.get("device_key") or _normalize_usb_device_key(dev_id, serial_id))
        if not key:
            continue
        is_usb = bool(ev.get("is_usb_related")) or (key in device_meta)
        if not is_usb:
            continue

        ev_id = int(ev.get("event_id") or 0)
        direction = str(ev.get("event_direction") or "").strip()
        if not direction:
            if ev_id in _PNP_CONNECT_EVENT_IDS:
                direction = "connect"
            elif ev_id in _PNP_DISCONNECT_EVENT_IDS:
                direction = "disconnect"
            else:
                direction = "other"
        if direction not in ("connect", "disconnect"):
            continue

        ts_utc = _to_iso_utc_string(str(ev.get("timestamp_utc") or ev.get("timestamp") or ""))
        dt = _parse_iso_utc_timestamp(ts_utc)
        if dt is None:
            continue

        vid, pid = _extract_vid_pid(dev_id)
        usbstor_meta = _parse_usbstor_class_name(dev_id) if "ven_" in dev_id.lower() or "prod_" in dev_id.lower() else {"vendor": "", "product": "", "revision": ""}
        _merge_meta(
            key,
            {
                "brand": str(ev.get("brand") or usbstor_meta["vendor"]),
                "model": str(ev.get("model") or usbstor_meta["product"]),
                "serial_id": serial_id,
                "vid": str(ev.get("vid") or vid),
                "pid": str(ev.get("pid") or pid),
                "device_instance_id": dev_id,
            },
        )
        events_by_key.setdefault(key, []).append(
            {
                "dt": dt,
                "timestamp_utc": ts_utc,
                "direction": direction,
                "event_id": ev_id,
                "action": str(ev.get("action") or ""),
                "channel": str(ev.get("channel") or ""),
                "device_instance_id": dev_id,
            }
        )

    # 4. Pair chronological connect & disconnect events per device_key
    sessions: List[Dict[str, Any]] = []
    keys_with_events: Set[str] = set()

    def _device_label(meta: Dict[str, Any]) -> str:
        brand = meta.get("brand") or ""
        model = meta.get("model") or ""
        friendly = meta.get("friendly_name") or ""
        if brand and model and brand.lower() not in model.lower():
            return f"{brand} {model}"
        if model:
            return model
        if friendly:
            return friendly
        if brand:
            return brand
        if meta.get("vid") and meta.get("pid"):
            return f"USB Device (VID_{meta['vid']}&PID_{meta['pid']})"
        return meta.get("serial_id") or meta.get("device_key") or "Unknown USB Device"

    for key, ev_list in events_by_key.items():
        keys_with_events.add(key)
        meta = device_meta[key]
        # Sort ascending by timestamp; connects before disconnects if exact same second
        ev_list.sort(key=lambda x: (x["dt"], 0 if x["direction"] == "connect" else 1))

        # Collapse rapid-fire same-direction bursts (e.g. 400 + 410 + 2101 within 90s)
        collapsed: List[Dict[str, Any]] = []
        for item in ev_list:
            if (
                collapsed
                and collapsed[-1]["direction"] == item["direction"]
                and (item["dt"] - collapsed[-1]["dt"]).total_seconds() <= _SESSION_BURST_WINDOW_SECONDS
            ):
                collapsed[-1]["event_ids"].append(item["event_id"])
                continue
            collapsed.append(
                {
                    "dt": item["dt"],
                    "timestamp_utc": item["timestamp_utc"],
                    "direction": item["direction"],
                    "event_ids": [item["event_id"]],
                    "channels": [item["channel"]],
                }
            )

        open_connect: Optional[Dict[str, Any]] = None
        label = _device_label(meta)

        for idx_c, item in enumerate(collapsed):
            if item["direction"] == "connect":
                if open_connect is not None:
                    # Previous connect had no recorded disconnect before a new connect
                    status = "unplug_not_recorded"
                    sessions.append(
                        {
                            "device_key": key,
                            "brand": meta["brand"],
                            "model": meta["model"],
                            "friendly_name": meta["friendly_name"] or label,
                            "device_label": label,
                            "vid": meta["vid"],
                            "pid": meta["pid"],
                            "serial_id": meta["serial_id"],
                            "drive_letters": sorted(meta["drive_letters"]),
                            "mountpoint": meta["mountpoint"],
                            "currently_attached": False,
                            "plugged_in_at": open_connect["timestamp_utc"],
                            "unplugged_at": "",
                            "duration_seconds": None,
                            "status": status,
                            "connect_event_ids": sorted(set(open_connect["event_ids"])),
                            "disconnect_event_ids": [],
                            "summary": _build_session_summary_text(
                                label, meta["serial_id"], meta["vid"], meta["pid"],
                                sorted(meta["drive_letters"]), open_connect["timestamp_utc"], "", None, status,
                            ),
                        }
                    )
                open_connect = item
            elif item["direction"] == "disconnect":
                if open_connect is not None:
                    dur = max(0, int((item["dt"] - open_connect["dt"]).total_seconds()))
                    status = "connected_and_removed"
                    sessions.append(
                        {
                            "device_key": key,
                            "brand": meta["brand"],
                            "model": meta["model"],
                            "friendly_name": meta["friendly_name"] or label,
                            "device_label": label,
                            "vid": meta["vid"],
                            "pid": meta["pid"],
                            "serial_id": meta["serial_id"],
                            "drive_letters": sorted(meta["drive_letters"]),
                            "mountpoint": meta["mountpoint"],
                            "currently_attached": False,
                            "plugged_in_at": open_connect["timestamp_utc"],
                            "unplugged_at": item["timestamp_utc"],
                            "duration_seconds": dur,
                            "status": status,
                            "connect_event_ids": sorted(set(open_connect["event_ids"])),
                            "disconnect_event_ids": sorted(set(item["event_ids"])),
                            "summary": _build_session_summary_text(
                                label, meta["serial_id"], meta["vid"], meta["pid"],
                                sorted(meta["drive_letters"]), open_connect["timestamp_utc"], item["timestamp_utc"], dur, status,
                            ),
                        }
                    )
                    open_connect = None
                else:
                    status = "removed_prior_to_window"
                    sessions.append(
                        {
                            "device_key": key,
                            "brand": meta["brand"],
                            "model": meta["model"],
                            "friendly_name": meta["friendly_name"] or label,
                            "device_label": label,
                            "vid": meta["vid"],
                            "pid": meta["pid"],
                            "serial_id": meta["serial_id"],
                            "drive_letters": sorted(meta["drive_letters"]),
                            "mountpoint": meta["mountpoint"],
                            "currently_attached": False,
                            "plugged_in_at": "",
                            "unplugged_at": item["timestamp_utc"],
                            "duration_seconds": None,
                            "status": status,
                            "connect_event_ids": [],
                            "disconnect_event_ids": sorted(set(item["event_ids"])),
                            "summary": _build_session_summary_text(
                                label, meta["serial_id"], meta["vid"], meta["pid"],
                                sorted(meta["drive_letters"]), "", item["timestamp_utc"], None, status,
                            ),
                        }
                    )

        if open_connect is not None:
            status = "still_attached" if meta["currently_attached"] else "unplug_not_recorded"
            sessions.append(
                {
                    "device_key": key,
                    "brand": meta["brand"],
                    "model": meta["model"],
                    "friendly_name": meta["friendly_name"] or label,
                    "device_label": label,
                    "vid": meta["vid"],
                    "pid": meta["pid"],
                    "serial_id": meta["serial_id"],
                    "drive_letters": sorted(meta["drive_letters"]),
                    "mountpoint": meta["mountpoint"],
                    "currently_attached": bool(meta["currently_attached"]),
                    "plugged_in_at": open_connect["timestamp_utc"],
                    "unplugged_at": "",
                    "duration_seconds": None,
                    "status": status,
                    "connect_event_ids": sorted(set(open_connect["event_ids"])),
                    "disconnect_event_ids": [],
                    "summary": _build_session_summary_text(
                        label, meta["serial_id"], meta["vid"], meta["pid"],
                        sorted(meta["drive_letters"]), open_connect["timestamp_utc"], "", None, status,
                    ),
                }
            )

    # 5. Include currently attached USB devices that had no PnP events inside the lookback window
    for key, meta in device_meta.items():
        if key in keys_with_events or not meta["currently_attached"]:
            continue
        label = _device_label(meta)
        plug_ts = meta.get("last_write_utc") or ""
        status = "still_attached"
        sessions.append(
            {
                "device_key": key,
                "brand": meta["brand"],
                "model": meta["model"],
                "friendly_name": meta["friendly_name"] or label,
                "device_label": label,
                "vid": meta["vid"],
                "pid": meta["pid"],
                "serial_id": meta["serial_id"],
                "drive_letters": sorted(meta["drive_letters"]),
                "mountpoint": meta["mountpoint"],
                "currently_attached": True,
                "plugged_in_at": plug_ts,
                "unplugged_at": "",
                "duration_seconds": None,
                "status": status,
                "connect_event_ids": [],
                "disconnect_event_ids": [],
                "summary": _build_session_summary_text(
                    label, meta["serial_id"], meta["vid"], meta["pid"],
                    sorted(meta["drive_letters"]), plug_ts, "", None, status,
                ),
            }
        )

    sessions.sort(
        key=lambda s: (
            s.get("unplugged_at") or s.get("plugged_in_at") or "",
            1 if s.get("currently_attached") else 0,
        ),
        reverse=True,
    )
    return sessions[:MAX_USB_SESSIONS]


# ---------------------------------------------------------------------------
# Area 4: Removable-Media Execution & Staging Correlation (T1091, T1052.001)
# ---------------------------------------------------------------------------


def _extract_drive_paths(text: str) -> List[Tuple[str, str]]:
    """Extract (drive_letter_with_colon, full_path) tuples from an artifact/cmdline string."""
    results: List[Tuple[str, str]] = []
    if not text:
        return results
    for m in _DRIVE_PATH_RE.finditer(text):
        drv_char = m.group(1) or m.group(3)
        rel_path = m.group(2) if m.group(1) else m.group(4)
        if not drv_char or not rel_path:
            continue
        drv = f"{drv_char.upper()}:"
        full_p = f"{drv}\\{rel_path.strip().rstrip('.,;)')}"
        results.append((drv, full_p))
    return results


def _get_fixed_system_drives() -> Set[str]:
    """Identify local fixed/non-removable drive letters (always includes C:)."""
    fixed: Set[str] = {"C:"}
    try:
        for part in psutil.disk_partitions(all=False):
            opts = str(getattr(part, "opts", "") or "").lower()
            mp = str(getattr(part, "mountpoint", "") or "")
            m = re.match(r"^([A-Za-z]:)", mp)
            if m and "removable" not in opts and "cdrom" not in opts:
                fixed.add(m.group(1).upper())
    except Exception:
        pass
    return fixed


def correlate_removable_execution(
    execution_artifacts: Optional[Sequence[Any]] = None,
    attached_devices: Optional[Sequence[Dict[str, Any]]] = None,
    usb_storage_history: Optional[Sequence[Dict[str, Any]]] = None,
    running_processes: Optional[Dict[int, Dict[str, Any]]] = None,
    fixed_drives: Optional[Set[str]] = None,
) -> List[Dict[str, Any]]:
    """Correlate execution artifacts & running processes against removable/external drive letters (T1091)."""
    known_removable_drives: Set[str] = set()
    drive_context: Dict[str, str] = {}

    for dev in attached_devices or []:
        if not isinstance(dev, dict):
            continue
        drv = str(dev.get("drive_letter") or "").upper()
        if drv and drv != "C:":
            known_removable_drives.add(drv)
            drive_context[drv] = f"Attached removable volume ({dev.get('fstype') or 'Unknown FS'})"

    for hist in usb_storage_history or []:
        if not isinstance(hist, dict):
            continue
        fname = str(hist.get("friendly_name") or hist.get("device_class") or "USB Storage")
        serial = str(hist.get("serial_id") or "")
        for drv in hist.get("drive_letters") or []:
            norm_drv = str(drv).upper()
            if norm_drv and not norm_drv.endswith(":"):
                norm_drv += ":"
            if norm_drv and norm_drv != "C:":
                known_removable_drives.add(norm_drv)
                drive_context.setdefault(
                    norm_drv,
                    f"Historical USBSTOR '{fname}'" + (f" (Serial: {serial})" if serial else ""),
                )

    local_fixed = fixed_drives if fixed_drives is not None else _get_fixed_system_drives()
    # Any drive explicitly confirmed as removable overrides fixed_drives
    local_fixed = local_fixed - known_removable_drives

    hits: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str]] = set()

    def _evaluate_candidate(
        source: str,
        target_text: str,
        details_text: str = "",
        timestamp: str = "",
        pid: Optional[int] = None,
        process_name: str = "",
    ) -> None:
        extracted = _extract_drive_paths(target_text) + _extract_drive_paths(details_text)
        if not extracted:
            return
        for drv, full_path in extracted:
            if drv == "C:":
                continue
            is_confirmed_removable = drv in known_removable_drives
            is_unknown_external = drv not in local_fixed
            if not is_confirmed_removable and not is_unknown_external:
                continue

            ext = os.path.splitext(full_path)[1].lower()
            is_high_ext = ext in HIGH_RISK_REMOVABLE_EXTENSIONS
            is_med_ext = ext in MEDIUM_RISK_REMOVABLE_EXTENSIONS

            if not is_high_ext and not is_med_ext and not is_confirmed_removable:
                continue

            dedup = (source.lower(), full_path.lower())
            if dedup in seen_keys:
                continue
            seen_keys.add(dedup)

            if is_high_ext and (is_confirmed_removable or pid is not None):
                severity = "High"
            elif is_high_ext or is_confirmed_removable:
                severity = "Medium"
            else:
                severity = "Medium"

            ctx_label = drive_context.get(drv, f"Non-system external drive {drv}")
            mitre = ["T1091"]
            if not is_high_ext and is_confirmed_removable:
                mitre.append("T1052.001")

            reason = (
                f"Executable/script launch or execution trace from removable/external volume {drv} ({ctx_label})."
                if is_high_ext
                else f"Shortcut/MRU or file staging reference on removable/external volume {drv} ({ctx_label})."
            )
            hits.append(
                {
                    "severity": severity,
                    "source": source,
                    "drive_letter": drv,
                    "path": full_path,
                    "extension": ext,
                    "confirmed_removable_drive": is_confirmed_removable,
                    "drive_context": ctx_label,
                    "timestamp": timestamp,
                    "pid": pid,
                    "process_name": process_name or os.path.basename(full_path) or source,
                    "reason": reason,
                    "mitre_techniques": mitre,
                }
            )

    # 4a. Check collected execution artifacts (BAM, Prefetch, Shimcache, LNK, RunMRU, PSReadLine, etc.)
    for art in execution_artifacts or []:
        if hasattr(art, "model_dump"):
            d = art.model_dump()
        elif isinstance(art, dict):
            d = art
        else:
            continue
        _evaluate_candidate(
            source=str(d.get("source") or "Execution Artifact"),
            target_text=str(d.get("target") or ""),
            details_text=str(d.get("details") or ""),
            timestamp=str(d.get("timestamp") or ""),
        )

    # 4b. Check live running processes executing from removable/external volumes
    for pid_key, info in (running_processes or {}).items():
        if not isinstance(info, dict):
            continue
        pname = str(info.get("name") or "")
        exe = str(info.get("exe") or "")
        cmdline = str(info.get("cmdline") or "")
        pid_val = info.get("pid") if isinstance(info.get("pid"), int) else (pid_key if isinstance(pid_key, int) else None)
        _evaluate_candidate(
            source="Running Process",
            target_text=exe,
            details_text=cmdline,
            pid=pid_val,
            process_name=pname,
        )

    hits.sort(key=lambda h: (0 if h["severity"] == "High" else 1, h["source"], h["path"].lower()))
    return hits


# ---------------------------------------------------------------------------
# Unified Audit Entrypoints (Module 3 + Agent Tool #18)
# ---------------------------------------------------------------------------


def run_usb_device_audit(
    hours: Optional[int] = 72,
    execution_artifacts: Optional[Sequence[Any]] = None,
    proc_map: Optional[Dict[int, Dict[str, Any]]] = None,
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
) -> Dict[str, Any]:
    """Run the 4-area read-only USB/Removable Media & Hardware audit for Module 3 & Agent Tool #18."""
    if progress_callback is not None:
        try:
            progress_callback(94, "usb_device_audit", "Auditing USB/Removable Media & PnP Hardware History")
        except Exception:
            pass

    attached_devices = get_attached_removable_devices()
    usb_storage_history = get_usb_storage_history()
    pnp_events = get_pnp_device_events(hours=hours)
    usb_sessions = correlate_usb_device_sessions(
        pnp_events=pnp_events,
        usb_storage_history=usb_storage_history,
        attached_devices=attached_devices,
    )
    removable_execution_hits = correlate_removable_execution(
        execution_artifacts=execution_artifacts,
        attached_devices=attached_devices,
        usb_storage_history=usb_storage_history,
        running_processes=proc_map,
    )

    findings: List[AnomalyFinding] = []
    new_exec_artifacts: List[ExecutionArtifactEntry] = []

    # Convert removable execution hits into AnomalyFindings + ExecutionArtifactEntry traces
    for hit in removable_execution_hits:
        findings.append(
            AnomalyFinding(
                severity=str(hit["severity"]),
                category="Removable Media Execution",
                process_name=str(hit.get("process_name") or "Removable Media"),
                pid=hit.get("pid"),
                reason=str(hit["reason"]),
                evidence=f"[{hit['source']}] {hit['path']}",
                mitre_techniques=list(hit.get("mitre_techniques") or ["T1091"]),
            )
        )
        new_exec_artifacts.append(
            ExecutionArtifactEntry(
                source="Removable Media Trace",
                timestamp=str(hit.get("timestamp") or ""),
                target=str(hit["path"]),
                details=f"{hit['source']} | {hit['drive_context']}",
                deleted_from_disk=False,
                is_suspicious=True,
                risk_reason=str(hit["reason"]),
            )
        )

    # Record currently attached removable disk partitions as ExecutionArtifactEntry mount traces
    attached_partitions = [d for d in attached_devices if d.get("source") == "disk_partition"]
    for part in attached_partitions:
        mp = str(part.get("mountpoint") or part.get("device") or "")
        size_lbl = (
            f"{part['total_gb']} GB total / {part['free_gb']} GB free"
            if part.get("total_gb") is not None
            else "capacity unreadable"
        )
        new_exec_artifacts.append(
            ExecutionArtifactEntry(
                source="Attached Removable Media",
                timestamp="",
                target=mp,
                details=f"FS: {part.get('fstype') or 'Unknown'} | {size_lbl} | currently_attached=True",
                deleted_from_disk=False,
                is_suspicious=False,
                risk_reason="",
            )
        )

    high_count = sum(1 for f in findings if f.severity in ("Critical", "High"))
    medium_count = sum(1 for f in findings if f.severity == "Medium")

    return {
        "attached_devices": attached_devices,
        "usb_storage_history": usb_storage_history,
        "pnp_events": pnp_events,
        "usb_sessions": usb_sessions,
        "device_timeline": usb_sessions,
        "removable_execution_hits": removable_execution_hits,
        "findings": findings,
        "execution_artifacts": new_exec_artifacts,
        "summary": {
            "attached_removable_drives": len(attached_partitions),
            "attached_usb_devices": len(attached_devices),
            "usb_storage_history_count": len(usb_storage_history),
            "pnp_events_count": len(pnp_events),
            "usb_pnp_events_count": sum(1 for e in pnp_events if e.get("is_usb_related")),
            "usb_sessions_count": len(usb_sessions),
            "still_attached_sessions_count": sum(1 for s in usb_sessions if s.get("status") == "still_attached"),
            "connected_and_removed_count": sum(1 for s in usb_sessions if s.get("status") == "connected_and_removed"),
            "removable_execution_hits_count": len(removable_execution_hits),
            "high_risk_count": high_count,
            "medium_risk_count": medium_count,
        },
    }


def inspect_usb_and_devices(hours: int = 72) -> Dict[str, Any]:
    """Read-only Agent Tool #18 returning structured USB/Removable Media & Hardware telemetry (masked paths)."""
    try:
        clamped_hours = max(1, min(168, int(hours)))
    except (TypeError, ValueError):
        clamped_hours = 72

    # Collect lightweight execution artifacts if available for correlation
    exec_artifacts: List[Any] = []
    try:
        from backend.modules.anomaly_scan import _collect_execution_artifacts

        exec_artifacts = _collect_execution_artifacts()
    except Exception:
        exec_artifacts = []

    audit = run_usb_device_audit(hours=clamped_hours, execution_artifacts=exec_artifacts)
    sessions = audit.get("usb_sessions") or audit.get("device_timeline") or []
    payload = {
        "hours_scanned": clamped_hours,
        "attached_devices": audit["attached_devices"],
        "usb_storage_history": audit["usb_storage_history"],
        "pnp_events": audit["pnp_events"],
        "usb_sessions": sessions,
        "device_timeline": sessions,
        "removable_execution_hits": audit["removable_execution_hits"],
        "summary": audit["summary"],
    }
    return mask_windows_usernames(payload)
