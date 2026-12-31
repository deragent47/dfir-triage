import sys
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.main import app  # noqa: E402

client = TestClient(app)


def test_index_returns_200():
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers.get("content-type", "")
    assert "Windows DFIR Triage" in response.text


def test_health_returns_200():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_system_info_returns_valid_inventory():
    response = client.get("/api/v1/system-info")
    assert response.status_code == 200

    data = response.json()
    assert "os_info" in data
    assert "hardware_info" in data
    assert "security_status" in data

    os_info = data["os_info"]
    assert isinstance(os_info["name"], str) and os_info["name"]
    assert isinstance(os_info["version"], str)
    assert isinstance(os_info["build"], str)
    assert isinstance(os_info["architecture"], str)
    assert isinstance(os_info["hostname"], str) and os_info["hostname"]
    assert isinstance(os_info["uptime"], str) and os_info["uptime"]
    assert isinstance(os_info["uptime_seconds"], int)
    assert os_info["uptime_seconds"] >= 0

    hw_info = data["hardware_info"]
    assert isinstance(hw_info["cpu_model"], str) and hw_info["cpu_model"]
    assert isinstance(hw_info["physical_cores"], int)
    assert isinstance(hw_info["logical_cores"], int)
    assert isinstance(hw_info["total_ram_gb"], (int, float))
    assert hw_info["total_ram_gb"] > 0
    assert isinstance(hw_info["available_ram_gb"], (int, float))
    assert isinstance(hw_info["ram_usage_percent"], (int, float))
    assert isinstance(hw_info["disks"], list)
    for disk in hw_info["disks"]:
        assert isinstance(disk["drive"], str)
        assert isinstance(disk["mountpoint"], str)
        assert isinstance(disk["filesystem"], str)
        assert isinstance(disk["total_gb"], (int, float))
        assert isinstance(disk["free_gb"], (int, float))
        assert isinstance(disk["used_gb"], (int, float))
        assert isinstance(disk["usage_percent"], (int, float))

    sec_status = data["security_status"]
    assert isinstance(sec_status["is_admin"], bool)
    assert isinstance(sec_status["defender_status"], str) and sec_status["defender_status"]
    assert isinstance(sec_status["firewall_status"], str) and sec_status["firewall_status"]

    assert "top_resource_consumers" in data
    assert isinstance(data["top_resource_consumers"], list)
    assert all(entry["pid"] != 0 for entry in data["top_resource_consumers"])


def test_collect_top_resource_consumers_excludes_pid0_normalizes_cpu_and_flags_system_tool(monkeypatch):
    from types import SimpleNamespace
    from backend.modules import system_info

    class _FakeProc:
        def __init__(self, pid, name, raw_cpu, rss_mb, mem_pct, io_start, io_end, exe_path):
            self.pid = pid
            self._name = name
            self._raw_cpu = raw_cpu
            self._rss_bytes = int(rss_mb * 1024 * 1024)
            self._mem_pct = mem_pct
            self._io_calls = [io_start, io_end]
            self._io_idx = 0
            self._cpu_primed = False
            self._exe_path = exe_path

        def name(self):
            return self._name

        def cpu_percent(self, interval=None):
            if not self._cpu_primed:
                self._cpu_primed = True
                return 0.0
            return self._raw_cpu

        def memory_info(self):
            return SimpleNamespace(rss=self._rss_bytes)

        def memory_percent(self):
            return self._mem_pct

        def io_counters(self):
            pair = self._io_calls[min(self._io_idx, len(self._io_calls) - 1)]
            self._io_idx += 1
            return SimpleNamespace(read_bytes=pair[0], write_bytes=pair[1])

        def exe(self):
            return self._exe_path

    mb = 1024 * 1024
    fake_procs = [
        # PID 0 must be excluded
        _FakeProc(0, "System Idle Process", 790.0, 0.1, 0.0, (0, 0), (0, 0), ""),
        # 400% raw CPU across 8 logical cores -> 50.0% normalized -> High CPU + High Disk I/O
        _FakeProc(
            101,
            "miner.exe",
            400.0,
            128.0,
            1.0,
            (0, 0),
            (10 * mb, 20 * mb),
            r"C:\Users\Alice\AppData\Local\Temp\miner.exe",
        ),
        # notepad.exe using 200 MB RAM -> Unusual Memory for System Tool
        _FakeProc(
            202,
            "notepad.exe",
            16.0,
            200.0,
            2.5,
            (0, 0),
            (0, 0),
            r"C:\Windows\System32\notepad.exe",
        ),
        # rundll32.exe using 210 MB RAM -> Unusual Memory for System Tool
        _FakeProc(
            303,
            "rundll32.exe",
            8.0,
            210.0,
            2.6,
            (0, 0),
            (0, 0),
            r"C:\Windows\System32\rundll32.exe",
        ),
    ]

    monkeypatch.setattr(system_info.psutil, "process_iter", lambda: iter(fake_procs))
    monkeypatch.setattr(system_info.psutil, "cpu_count", lambda logical=True: 8)
    monkeypatch.setattr(system_info.time, "sleep", lambda _s: None)

    results = system_info._collect_top_resource_consumers(sample_interval=0.8)
    pids = [entry.pid for entry in results]
    assert 0 not in pids
    assert pids == [101, 202, 303]

    miner = results[0]
    assert miner.cpu_percent == 50.0
    assert "High CPU" in miner.resource_flags
    assert "High Disk I/O" in miner.resource_flags
    assert miner.disk_read_mb_s == 12.5
    assert miner.disk_write_mb_s == 25.0

    notepad = results[1]
    assert notepad.cpu_percent == 2.0
    assert notepad.memory_mb == 200.0
    assert "Unusual Memory for System Tool" in notepad.resource_flags

    rundll = results[2]
    assert rundll.cpu_percent == 1.0
    assert rundll.memory_mb == 210.0
    assert "Unusual Memory for System Tool" in rundll.resource_flags


def test_merge_user_accounts_and_sessions_sort_order_and_rdp(monkeypatch):
    from backend.modules import system_info

    local_accounts = [
        {"username": "Guest", "is_enabled": False},
        {"username": "Administrator", "is_enabled": True},
        {"username": "Alice", "is_enabled": True},
        {"username": "Bob", "is_enabled": True},
        {"username": "DisabledAdmin", "is_enabled": False},
    ]
    admin_names = {"administrator", "corp\\rdpadmin", "disabledadmin"}
    live_sessions = [
        {
            "username": "bob",
            "domain": "WORKSTATION",
            "session_state": "Locked",
            "session_type": "Console",
            "remote_ip": "",
            "session_id": 2,
        },
        {
            "username": "RdpAdmin",
            "domain": "CORP",
            "session_state": "Disconnected",
            "session_type": "RDP",
            "remote_ip": "192.168.1.45",
            "session_id": 3,
        },
        {
            "username": "alice",
            "domain": "WORKSTATION",
            "session_state": "Active",
            "session_type": "RDP",
            "remote_ip": "10.0.0.22",
            "session_id": 1,
        },
    ]

    monkeypatch.setattr(system_info, "_collect_local_accounts", lambda: (local_accounts, admin_names))
    monkeypatch.setattr(system_info, "_collect_live_sessions", lambda: live_sessions)

    merged = system_info._collect_user_accounts_and_sessions()

    # Expected order: Active -> Locked -> Disconnected -> Offline (enabled before disabled)
    assert [(e.username, e.session_state, e.is_enabled) for e in merged] == [
        ("Alice", "Active", True),
        ("Bob", "Locked", True),
        ("RdpAdmin", "Disconnected", True),
        ("Administrator", "Offline", True),
        ("DisabledAdmin", "Offline", False),
        ("Guest", "Offline", False),
    ]

    alice = merged[0]
    assert alice.session_type == "RDP"
    assert alice.remote_ip == "10.0.0.22"
    assert alice.session_id == 1
    assert alice.is_admin is False

    bob = merged[1]
    assert bob.session_type == "Console"
    assert bob.remote_ip == ""

    rdp_admin = merged[2]
    assert rdp_admin.domain == "CORP"
    assert rdp_admin.is_admin is True
    assert rdp_admin.session_type == "RDP"
    assert rdp_admin.remote_ip == "192.168.1.45"

    local_admin = merged[3]
    assert local_admin.is_admin is True
    assert local_admin.session_type == ""


def test_collect_defender_exclusions_parsing_and_access_restricted(monkeypatch):
    import json
    from backend.modules import system_info
    from backend.schemas import DefenderExclusionsInfo

    # 1. PowerShell JSON output with paths, processes, and extensions
    mock_json = json.dumps(
        {
            "ExclusionPath": [r"C:\Temp", r"C:\Users\Alice\Staging"],
            "ExclusionProcess": "powershell.exe",
            "ExclusionExtension": [".exe", ".ps1", ".exe"],
        }
    )
    monkeypatch.setattr(system_info.platform, "system", lambda: "Windows")
    monkeypatch.setattr(system_info, "_run_powershell", lambda _cmd: mock_json)
    monkeypatch.setattr(system_info, "_is_user_admin", lambda: True)

    parsed = system_info._collect_defender_exclusions()
    assert parsed.access_restricted is False
    assert parsed.paths == [r"C:\Temp", r"C:\Users\Alice\Staging"]
    assert parsed.processes == ["powershell.exe"]
    assert parsed.extensions == [".exe", ".ps1"]

    # 2. Non-admin / restricted fallback sets access_restricted=True gracefully
    monkeypatch.setattr(system_info, "_run_powershell", lambda _cmd: None)
    monkeypatch.setattr(
        system_info,
        "_read_defender_exclusions_registry",
        lambda: DefenderExclusionsInfo(access_restricted=True),
    )

    restricted = system_info._collect_defender_exclusions()
    assert restricted.access_restricted is True
    assert restricted.paths == []
    assert restricted.processes == []
    assert restricted.extensions == []


def test_logonui_lock_detection_distinguishes_active_vs_locked(monkeypatch):
    from types import SimpleNamespace
    from backend.modules import system_info

    fake_procs = [
        SimpleNamespace(info={"pid": 1001, "name": "explorer.exe"}),
        SimpleNamespace(info={"pid": 2002, "name": "LogonUI.exe"}),
        SimpleNamespace(info={"pid": 3003, "name": "svchost.exe"}),
    ]
    pid_to_sid = {1001: 1, 2002: 2, 3003: 0}

    monkeypatch.setattr(system_info.psutil, "process_iter", lambda attrs=None: iter(fake_procs))
    monkeypatch.setattr(system_info, "_get_process_session_id", lambda pid: pid_to_sid.get(pid))

    locked_ids = system_info._get_locked_session_ids()
    assert locked_ids == {2}

    # Session 1 has no LogonUI.exe -> Active
    assert system_info._resolve_wts_session_state(0, 1, locked_ids) == "Active"
    # Session 2 has LogonUI.exe -> Locked
    assert system_info._resolve_wts_session_state(0, 2, locked_ids) == "Locked"
    # WTSDisconnected (4) -> Disconnected regardless of lock set
    assert system_info._resolve_wts_session_state(4, 1, locked_ids) == "Disconnected"


def test_collect_credential_protection_parsing(monkeypatch):
    from backend.modules import system_info

    def _make_fake_winreg(values_map, restricted_keys=None):
        restricted_keys = restricted_keys or set()

        class _FakeKey:
            def __init__(self, path):
                self.path = path

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        class _FakeWinreg:
            HKEY_LOCAL_MACHINE = 1

            @staticmethod
            def OpenKey(hive, subkey):
                if subkey in restricted_keys:
                    raise PermissionError("Access denied")
                return _FakeKey(subkey)

            @staticmethod
            def QueryValueEx(key, name):
                if (key.path, name) in values_map:
                    return values_map[(key.path, name)], 4
                raise FileNotFoundError(name)

        return _FakeWinreg

    monkeypatch.setattr(system_info.platform, "system", lambda: "Windows")
    monkeypatch.setattr(system_info, "_run_powershell", lambda _cmd: None)

    # 1. Hardened host: RunAsPPL=1, VBS=1 + LsaCfgFlags=2, WDigest=0
    hardened_values = {
        (r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL"): 1,
        (r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity"): 1,
        (r"SYSTEM\CurrentControlSet\Control\DeviceGuard", "LsaCfgFlags"): 2,
        (r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential"): 0,
    }
    monkeypatch.setattr(system_info, "winreg", _make_fake_winreg(hardened_values))
    res_hardened = system_info._collect_credential_protection()
    assert res_hardened.lsass_ppl_enabled is True
    assert res_hardened.credential_guard_enabled is True
    assert res_hardened.wdigest_cleartext_enabled is False
    assert res_hardened.access_restricted is False

    # 2. Exposed host: RunAsPPL=0, Credential Guard off, WDigest UseLogonCredential=1
    exposed_values = {
        (r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL"): 0,
        (r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential"): 1,
    }
    monkeypatch.setattr(system_info, "winreg", _make_fake_winreg(exposed_values))
    res_exposed = system_info._collect_credential_protection()
    assert res_exposed.lsass_ppl_enabled is False
    assert res_exposed.credential_guard_enabled is False
    assert res_exposed.wdigest_cleartext_enabled is True
    assert res_exposed.access_restricted is False

    # 3. Restricted registry access sets access_restricted=True gracefully
    monkeypatch.setattr(
        system_info,
        "winreg",
        _make_fake_winreg({}, restricted_keys={r"SYSTEM\CurrentControlSet\Control\Lsa"}),
    )
    res_restricted = system_info._collect_credential_protection()
    assert res_restricted.access_restricted is True


def _parse_sse_events(raw_text: str):
    import json

    events = []
    for block in raw_text.strip().split("\n\n"):
        ev_name = None
        data_lines = []
        for line in block.splitlines():
            if line.startswith("event:"):
                ev_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if ev_name and data_lines:
            events.append((ev_name, json.loads("\n".join(data_lines))))
    return events


def test_system_info_stream_emits_progress_and_complete_and_preserves_rest(monkeypatch):
    from backend.modules import system_info
    from backend.schemas import (
        CredentialProtectionInfo,
        DefenderExclusionsInfo,
        HardwareInfo,
        OSInfo,
        SecurityStatus,
        SystemInventoryResponse,
    )

    monkeypatch.setattr(
        system_info,
        "_collect_os_info",
        lambda: OSInfo(
            name="Windows 11",
            version="10.0.22631",
            build="22631",
            architecture="AMD64 (64bit)",
            hostname="TEST-HOST",
            uptime="1h 5m",
            uptime_seconds=3900,
        ),
    )
    monkeypatch.setattr(
        system_info,
        "_collect_hardware_info",
        lambda: HardwareInfo(
            cpu_model="Test CPU",
            physical_cores=4,
            logical_cores=8,
            total_ram_gb=16.0,
            available_ram_gb=8.0,
            ram_usage_percent=50.0,
            disks=[],
        ),
    )
    monkeypatch.setattr(system_info, "_collect_top_resource_consumers", lambda: [])
    monkeypatch.setattr(system_info, "_collect_user_accounts_and_sessions", lambda: [])
    monkeypatch.setattr(
        system_info,
        "_collect_security_status",
        lambda: SecurityStatus(is_admin=True, defender_status="Active", firewall_status="Active"),
    )
    monkeypatch.setattr(system_info, "_collect_defender_exclusions", lambda: DefenderExclusionsInfo())
    monkeypatch.setattr(system_info, "_collect_credential_protection", lambda: CredentialProtectionInfo())

    # 1. Verify SSE stream
    res_stream = client.get("/api/v1/system-info/stream")
    assert res_stream.status_code == 200
    assert "text/event-stream" in res_stream.headers.get("content-type", "")
    events = _parse_sse_events(res_stream.text)
    progress_events = [payload for name, payload in events if name == "progress"]
    complete_events = [payload for name, payload in events if name == "complete"]

    assert len(complete_events) == 1
    parsed = SystemInventoryResponse.model_validate(complete_events[0])
    assert parsed.os_info.hostname == "TEST-HOST"

    stages = [p["stage_key"] for p in progress_events]
    assert stages == [
        "sys_os_hw",
        "sys_disks",
        "sys_net_adapters",
        "sys_security_posture",
        "complete",
    ]
    percents = [p["percent"] for p in progress_events]
    assert percents == [15, 40, 65, 85, 100]

    # 2. Verify backwards-compatible REST endpoint
    res_rest = client.get("/api/v1/system-info")
    assert res_rest.status_code == 200
    assert SystemInventoryResponse.model_validate(res_rest.json()).os_info.hostname == "TEST-HOST"
