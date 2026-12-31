import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.modules import anomaly_scan, event_logs, usb_device_audit  # noqa: E402
from backend.schemas import ExecutionArtifactEntry  # noqa: E402


def test_get_attached_removable_devices_detects_partitions_and_active_usb():
    fake_partitions = [
        SimpleNamespace(device="C:\\", mountpoint="C:\\", fstype="NTFS", opts="rw,fixed"),
        SimpleNamespace(device="E:\\", mountpoint="E:\\", fstype="exFAT", opts="rw,removable"),
        SimpleNamespace(device="F:\\", mountpoint="F:\\", fstype="FAT32", opts="rw,removable"),
    ]

    def fake_usage(mountpoint: str):
        if mountpoint == "E:\\":
            return SimpleNamespace(total=32 * (1024 ** 3), free=12 * (1024 ** 3))
        raise PermissionError("Device not ready")

    fake_usb_enum = [
        {
            "bus": "USBSTOR",
            "device_class": "Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00",
            "instance_id": "4C53000123456789&0",
            "serial_id": "4C53000123456789",
            "full_instance_path": r"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C53000123456789&0",
            "friendly_name": "SanDisk Ultra USB Device",
            "service": "disk",
            "last_write_utc": "2026-11-25T10:00:00Z",
            "currently_attached": True,
        },
        {
            "bus": "USBSTOR",
            "device_class": "Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00",
            "instance_id": "AA0011223344&0",
            "serial_id": "AA0011223344",
            "full_instance_path": r"USBSTOR\Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00\AA0011223344&0",
            "friendly_name": "Kingston DataTraveler",
            "service": "disk",
            "last_write_utc": "2026-11-20T08:00:00Z",
            "currently_attached": False,
        },
    ]

    attached = usb_device_audit.get_attached_removable_devices(
        partitions=fake_partitions,
        disk_usage_fn=fake_usage,
        usb_enum_entries=fake_usb_enum,
    )

    part_entries = [d for d in attached if d["source"] == "disk_partition"]
    reg_entries = [d for d in attached if d["source"] == "registry_enum"]

    assert len(part_entries) == 2
    by_drv = {p["drive_letter"]: p for p in part_entries}
    assert "C:" not in by_drv
    assert by_drv["E:"]["currently_attached"] is True
    assert by_drv["E:"]["fstype"] == "exFAT"
    assert by_drv["E:"]["total_gb"] == 32.0
    assert by_drv["E:"]["free_gb"] == 12.0

    # F: raised PermissionError -> safely captured without crashing
    assert by_drv["F:"]["currently_attached"] is True
    assert by_drv["F:"]["total_gb"] is None
    assert "access_error" in by_drv["F:"]

    # Only the currently_attached=True USBSTOR device is included
    assert len(reg_entries) == 1
    assert reg_entries[0]["friendly_name"] == "SanDisk Ultra USB Device"
    assert reg_entries[0]["currently_attached"] is True


def test_get_usb_storage_history_correlates_mounted_devices_and_mountpoints2():
    # FILETIME for 2025-11-25T00:00:00Z
    iso_ts = usb_device_audit.filetime_to_iso_utc(134085024000000000)
    assert iso_ts == "2025-11-25T00:00:00Z"

    usbstor_entries = [
        {
            "device_class": "Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.27",
            "instance_id": "4C53000999888777&0",
            "serial_id": "4C53000999888777",
            "friendly_name": "SanDisk Cruzer Blade USB Device",
            "service": "disk",
            "last_write_utc": iso_ts,
            "currently_attached": True,
        },
        {
            "device_class": "Disk&Ven_Samsung&Prod_Flash_Drive&Rev_1100",
            "instance_id": "0375919040002211&0",
            "serial_id": "0375919040002211",
            "friendly_name": "Samsung Flash Drive",
            "service": "disk",
            "last_write_utc": "2026-11-21T14:30:00Z",
            "currently_attached": False,
        },
    ]

    mounted_devices = {
        "dos_devices": {
            "E:": r"_??_USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.27#4C53000999888777&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}",
            "G:": r"_??_USBSTOR#Disk&Ven_Samsung&Prod_Flash_Drive&Rev_1100#0375919040002211&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}",
        },
        "volume_guids": {
            "{11111111-2222-3333-4444-555555555555}": r"_??_USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.27#4C53000999888777&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}",
        },
    }

    mountpoints2 = [
        {
            "volume_guid": "{11111111-2222-3333-4444-555555555555}",
            "last_write_utc": "2026-11-25T11:45:00Z",
        }
    ]

    history = usb_device_audit.get_usb_storage_history(
        usbstor_entries=usbstor_entries,
        mounted_devices=mounted_devices,
        mountpoints2=mountpoints2,
    )

    assert len(history) == 2
    sandisk = next(h for h in history if h["serial_id"] == "4C53000999888777")
    samsung = next(h for h in history if h["serial_id"] == "0375919040002211")

    assert sandisk["vendor"] == "SanDisk"
    assert sandisk["product"] == "Cruzer Blade"
    assert sandisk["revision"] == "1.27"
    assert sandisk["drive_letters"] == ["E:"]
    assert sandisk["volume_guids"] == ["{11111111-2222-3333-4444-555555555555}"]
    assert sandisk["mountpoints2_last_seen_utc"] == "2026-11-25T11:45:00Z"
    assert sandisk["currently_attached"] is True

    assert samsung["drive_letters"] == ["G:"]
    assert samsung["currently_attached"] is False


def test_pnp_event_xml_parsing_and_event_logs_integration(monkeypatch):
    pnp_xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        "<Provider Name='Microsoft-Windows-Kernel-PnP'/>"
        "<EventID>400</EventID>"
        "<Channel>Microsoft-Windows-Kernel-PnP/Configuration</Channel>"
        "<TimeCreated SystemTime='2026-11-25T12:10:00.000Z'/>"
        "</System>"
        "<EventData>"
        "<Data Name='DeviceInstanceId'>USBSTOR\\Disk&amp;Ven_SanDisk&amp;Prod_Ultra&amp;Rev_1.00\\4C5300012345&amp;0</Data>"
        "<Data Name='DriverName'>usbstor.inf</Data>"
        "</EventData>"
        "</Event>"
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        "<Provider Name='Microsoft-Windows-Kernel-PnP'/>"
        "<EventID>420</EventID>"
        "<Channel>Microsoft-Windows-Kernel-PnP/Configuration</Channel>"
        "<TimeCreated SystemTime='2026-11-25T12:25:00.000Z'/>"
        "</System>"
        "<EventData>"
        "<Data Name='DeviceInstanceId'>USB\\VID_0781&amp;PID_5581\\4C5300012345</Data>"
        "<Data Name='DriverName'>usbstor.inf</Data>"
        "</EventData>"
        "</Event>"
    )

    parsed = usb_device_audit.get_pnp_device_events(
        hours=24,
        raw_xml_by_channel={"Microsoft-Windows-Kernel-PnP/Configuration": pnp_xml},
    )
    assert len(parsed) == 2
    assert parsed[0]["event_id"] == 420
    assert parsed[0]["action"] == "device_deleted"
    assert parsed[0]["is_usb_related"] is True
    assert parsed[1]["event_id"] == 400
    assert parsed[1]["action"] == "device_configured"
    assert "USBSTOR" in parsed[1]["device_instance_id"]

    # Also verify event_logs.py integrates Kernel-PnP cleanly without breaking existing event types
    def fake_fetch(hours: int) -> Dict[str, Any]:
        return {
            "system": [],
            "security": [],
            "security_restricted": False,
            "rdp": [],
            "defender": [],
            "taskscheduler": [],
            "winrm": [],
            "powershell": [],
            "pnp": [
                {"xml": pnp_xml.split("</Event>")[0] + "</Event>"},
            ],
        }

    monkeypatch.setattr(event_logs, "_fetch_raw_event_logs", fake_fetch)
    ev_resp = event_logs.collect_event_logs(hours=24)
    assert ev_resp.total_events == 1
    assert ev_resp.events[0].event_id == 400
    assert ev_resp.events[0].log_name == "Kernel-PnP"
    assert ev_resp.events[0].category == "Hardware / USB"
    assert ev_resp.events[0].severity == "Medium"
    assert "T1200" in ev_resp.events[0].mitre_techniques
    assert "T1091" in ev_resp.events[0].mitre_techniques


def test_correlate_removable_execution_flags_t1091_high_and_medium():
    attached = [
        {
            "source": "disk_partition",
            "drive_letter": "E:",
            "mountpoint": "E:\\",
            "fstype": "exFAT",
            "currently_attached": True,
        }
    ]
    history = [
        {
            "friendly_name": "SanDisk Ultra",
            "serial_id": "4C5300012345",
            "drive_letters": ["E:", "G:"],
        }
    ]
    artifacts = [
        ExecutionArtifactEntry(
            source="Prefetch",
            timestamp="2026-11-25 11:00:00",
            target=r"E:\tools\dropper.exe",
            details="RunCount: 2",
        ),
        ExecutionArtifactEntry(
            source="Recent LNK",
            timestamp="2026-11-25 11:05:00",
            target=r"G:\docs\invoice.lnk",
            details="Shortcut to external USB",
        ),
        ExecutionArtifactEntry(
            source="BAM",
            timestamp="2026-11-25 11:10:00",
            target=r"C:\Windows\System32\notepad.exe",
            details="System binary",
        ),
    ]
    running_procs = {
        4444: {
            "pid": 4444,
            "name": "powershell.exe",
            "exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "cmdline": r"powershell.exe -ExecutionPolicy Bypass -File E:\stage\payload.ps1",
        }
    }

    hits = usb_device_audit.correlate_removable_execution(
        execution_artifacts=artifacts,
        attached_devices=attached,
        usb_storage_history=history,
        running_processes=running_procs,
        fixed_drives={"C:"},
    )

    assert len(hits) == 3
    by_path = {h["path"].lower(): h for h in hits}
    assert by_path[r"e:\tools\dropper.exe"]["severity"] == "High"
    assert "T1091" in by_path[r"e:\tools\dropper.exe"]["mitre_techniques"]
    assert by_path[r"e:\stage\payload.ps1"]["severity"] == "High"
    assert by_path[r"e:\stage\payload.ps1"]["pid"] == 4444
    assert by_path[r"g:\docs\invoice.lnk"]["severity"] == "Medium"
    assert "T1091" in by_path[r"g:\docs\invoice.lnk"]["mitre_techniques"]
    assert "T1052.001" in by_path[r"g:\docs\invoice.lnk"]["mitre_techniques"]

    # Verify anomaly_scan MITRE mapper recognizes Removable Media Execution
    assert "T1091" in anomaly_scan.map_mitre_techniques("Removable Media Execution", reason="USBSTOR launch")


def test_inspect_usb_and_devices_masks_windows_usernames(monkeypatch):
    monkeypatch.setattr(
        usb_device_audit,
        "run_usb_device_audit",
        lambda hours=72, execution_artifacts=None: {
            "attached_devices": [
                {
                    "source": "disk_partition",
                    "drive_letter": "E:",
                    "mountpoint": "E:\\",
                    "fstype": "exFAT",
                    "currently_attached": True,
                }
            ],
            "usb_storage_history": [
                {
                    "friendly_name": "SanDisk Ultra",
                    "serial_id": "4C5300012345",
                    "drive_letters": ["E:"],
                    "currently_attached": True,
                }
            ],
            "pnp_events": [],
            "removable_execution_hits": [
                {
                    "severity": "High",
                    "source": "Recent LNK",
                    "drive_letter": "E:",
                    "path": r"E:\payload.exe",
                    "drive_context": r"Referenced by C:\Users\SecretInvestigator\AppData\Roaming\Microsoft\Windows\Recent\payload.lnk",
                    "mitre_techniques": ["T1091"],
                }
            ],
            "findings": [],
            "execution_artifacts": [],
            "summary": {
                "attached_removable_drives": 1,
                "attached_usb_devices": 1,
                "usb_storage_history_count": 1,
                "pnp_events_count": 0,
                "usb_pnp_events_count": 0,
                "removable_execution_hits_count": 1,
                "high_risk_count": 1,
                "medium_risk_count": 0,
            },
        },
    )

    res = usb_device_audit.inspect_usb_and_devices(hours=48)
    assert res["hours_scanned"] == 48
    assert "SecretInvestigator" not in str(res)
    assert r"C:\Users\<REDACTED>\AppData\Roaming\Microsoft\Windows\Recent\payload.lnk" in (
        res["removable_execution_hits"][0]["drive_context"]
    )


def test_correlate_usb_device_sessions_brand_model_plug_unplug_and_still_attached():
    pnp_xml_k = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        "<Provider Name='Microsoft-Windows-Kernel-PnP'/>"
        "<EventID>400</EventID>"
        "<Channel>Microsoft-Windows-Kernel-PnP/Configuration</Channel>"
        "<TimeCreated SystemTime='2026-11-25T10:00:00.000Z'/>"
        "</System>"
        "<EventData>"
        "<Data Name='DeviceInstanceId'>USBSTOR\\Disk&amp;Ven_SanDisk&amp;Prod_Cruzer_Blade&amp;Rev_1.27\\4C5300012345&amp;0</Data>"
        "<Data Name='DriverName'>usbstor.inf</Data>"
        "</EventData>"
        "</Event>"
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        "<Provider Name='Microsoft-Windows-Kernel-PnP'/>"
        "<EventID>410</EventID>"
        "<Channel>Microsoft-Windows-Kernel-PnP/Configuration</Channel>"
        "<TimeCreated SystemTime='2026-11-25T10:00:05.000Z'/>"
        "</System>"
        "<EventData>"
        "<Data Name='DeviceInstanceId'>USB\\VID_0781&amp;PID_5567\\4C5300012345</Data>"
        "<Data Name='DriverName'>usbstor.inf</Data>"
        "</EventData>"
        "</Event>"
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        "<Provider Name='Microsoft-Windows-Kernel-PnP'/>"
        "<EventID>420</EventID>"
        "<Channel>Microsoft-Windows-Kernel-PnP/Configuration</Channel>"
        "<TimeCreated SystemTime='2026-11-25T10:15:00.000Z'/>"
        "</System>"
        "<EventData>"
        "<Data Name='DeviceInstanceId'>USB\\VID_0781&amp;PID_5567\\4C5300012345</Data>"
        "<Data Name='DriverName'>usbstor.inf</Data>"
        "</EventData>"
        "</Event>"
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        "<Provider Name='Microsoft-Windows-Kernel-PnP'/>"
        "<EventID>410</EventID>"
        "<Channel>Microsoft-Windows-Kernel-PnP/Configuration</Channel>"
        "<TimeCreated SystemTime='2026-11-25T11:00:00.000Z'/>"
        "</System>"
        "<EventData>"
        "<Data Name='DeviceInstanceId'>USBSTOR\\Disk&amp;Ven_Kingston&amp;Prod_DataTraveler&amp;Rev_1.00\\AA0011223344&amp;0</Data>"
        "<Data Name='DriverName'>usbstor.inf</Data>"
        "</EventData>"
        "</Event>"
    )
    umdf_xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        "<Provider Name='Microsoft-Windows-DriverFrameworks-UserMode'/>"
        "<EventID>2900</EventID>"
        "<Channel>Microsoft-Windows-DriverFrameworks-UserMode/Operational</Channel>"
        "<TimeCreated SystemTime='2026-11-25T09:00:00.000Z'/>"
        "</System>"
        "<UserData>"
        "<UMDFDeviceRemoval><InstanceId>USB\\VID_090C&amp;PID_1000\\PRIOR998877</InstanceId></UMDFDeviceRemoval>"
        "</UserData>"
        "</Event>"
    )

    pnp_events = usb_device_audit.get_pnp_device_events(
        hours=24,
        raw_xml_by_channel={
            "Microsoft-Windows-Kernel-PnP/Configuration": pnp_xml_k,
            "Microsoft-Windows-DriverFrameworks-UserMode/Operational": umdf_xml,
        },
    )

    history = [
        {
            "device_class": "Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.27",
            "instance_id": "4C5300012345&0",
            "serial_id": "4C5300012345",
            "friendly_name": "SanDisk Cruzer Blade USB Device",
            "vendor": "SanDisk",
            "product": "Cruzer Blade",
            "drive_letters": ["E:"],
            "currently_attached": False,
        },
        {
            "device_class": "Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00",
            "instance_id": "AA0011223344&0",
            "serial_id": "AA0011223344",
            "friendly_name": "Kingston DataTraveler",
            "vendor": "Kingston",
            "product": "DataTraveler",
            "drive_letters": ["F:"],
            "currently_attached": True,
        },
    ]
    attached = [
        {
            "source": "disk_partition",
            "drive_letter": "F:",
            "mountpoint": "F:\\",
            "fstype": "exFAT",
            "currently_attached": True,
        }
    ]

    sessions = usb_device_audit.correlate_usb_device_sessions(
        pnp_events=pnp_events,
        usb_storage_history=history,
        attached_devices=attached,
    )

    by_serial = {s["serial_id"]: s for s in sessions}
    assert "4C5300012345" in by_serial
    assert "AA0011223344" in by_serial
    assert "PRIOR998877" in by_serial

    sandisk = by_serial["4C5300012345"]
    assert sandisk["status"] == "connected_and_removed"
    assert sandisk["brand"] == "SanDisk"
    assert sandisk["model"] == "Cruzer Blade"
    assert sandisk["vid"] == "0781"
    assert sandisk["pid"] == "5567"
    assert sandisk["drive_letters"] == ["E:"]
    assert sandisk["plugged_in_at"] == "2026-11-25T10:00:00Z"
    assert sandisk["unplugged_at"] == "2026-11-25T10:15:00Z"
    assert sandisk["duration_seconds"] == 900
    assert "SanDisk Cruzer Blade" in sandisk["summary"]
    assert "15m 0s" in sandisk["summary"]

    kingston = by_serial["AA0011223344"]
    assert kingston["status"] == "still_attached"
    assert kingston["currently_attached"] is True
    assert kingston["plugged_in_at"] == "2026-11-25T11:00:00Z"
    assert kingston["unplugged_at"] == ""
    assert kingston["duration_seconds"] is None
    assert kingston["mountpoint"] == "F:\\"
    assert "Still attached" in kingston["summary"]

    prior = by_serial["PRIOR998877"]
    assert prior["status"] == "removed_prior_to_window"
    assert prior["vid"] == "090C"
    assert prior["pid"] == "1000"
    assert prior["unplugged_at"] == "2026-11-25T09:00:00Z"


def test_ai_analyst_summarizes_correlated_usb_sessions():
    from backend.modules import ai_analyst

    status, summary_text = ai_analyst._summarize_tool_result(
        "inspect_usb_and_devices",
        {
            "attached_devices": [{"drive_letter": "F:"}],
            "usb_storage_history": [{"serial_id": "AA0011223344"}],
            "pnp_events": [{"event_id": 410}],
            "usb_sessions": [
                {
                    "device_label": "Kingston DataTraveler",
                    "status": "still_attached",
                },
                {
                    "device_label": "SanDisk Cruzer Blade",
                    "status": "connected_and_removed",
                },
            ],
            "removable_execution_hits": [],
            "summary": {
                "attached_removable_drives": 1,
                "attached_usb_devices": 1,
                "usb_storage_history_count": 1,
                "pnp_events_count": 1,
                "usb_sessions_count": 2,
                "still_attached_sessions_count": 1,
                "connected_and_removed_count": 1,
                "removable_execution_hits_count": 0,
            },
        },
    )
    assert status == "ok"
    assert "2 correlated sessions" in summary_text
    assert "1 still attached" in summary_text
    assert "1 removed" in summary_text
    assert "Kingston DataTraveler" in summary_text
