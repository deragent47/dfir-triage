import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from backend.main import app
from backend.modules.network_monitor import (
    is_excluded_ip,
    is_external_ip,
    network_monitor_service,
    parse_displaydns_output,
)

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_network_monitor_state():
    """Ensure clean, paused monitor state before and after every test."""
    network_monitor_service.pause()
    network_monitor_service.clear_history()
    with network_monitor_service._lock:
        network_monitor_service._dns_cache.clear()
        network_monitor_service._pending_dns.clear()
        network_monitor_service._failed_dns.clear()
    with network_monitor_service._service_lock:
        network_monitor_service._service_cache.clear()
        network_monitor_service._last_service_refresh = 0.0
    yield
    network_monitor_service.pause()
    network_monitor_service.clear_history()


def _make_conn(
    ip: str | None,
    port: int | None,
    pid: int | None = 1234,
    conn_type: int = socket.SOCK_STREAM,
    status: str = "ESTABLISHED",
):
    raddr = SimpleNamespace(ip=ip, port=port) if ip is not None and port is not None else ()
    return SimpleNamespace(raddr=raddr, pid=pid, type=conn_type, status=status)


def test_external_and_private_ip_classification():
    # RFC1918 private ranges
    assert is_external_ip("10.0.0.1") is False
    assert is_external_ip("10.255.255.254") is False
    assert is_external_ip("172.16.0.1") is False
    assert is_external_ip("172.31.255.254") is False
    assert is_external_ip("192.168.1.50") is False

    # Link-local
    assert is_external_ip("169.254.10.20") is False
    assert is_external_ip("fe80::1") is False

    # Loopback & unspecified
    assert is_excluded_ip("127.0.0.1") is True
    assert is_excluded_ip("::1") is True
    assert is_excluded_ip("0.0.0.0") is True
    assert is_excluded_ip("::") is True
    assert is_external_ip("127.0.0.1") is False

    # Public / external IPs (including boundary outside 172.16-31)
    assert is_external_ip("8.8.8.8") is True
    assert is_external_ip("1.1.1.1") is True
    assert is_external_ip("172.32.0.1") is True
    assert is_external_ip("93.184.216.34") is True
    assert is_external_ip("2606:4700:4700::1111") is True
    assert is_excluded_ip("8.8.8.8") is False


def test_parse_displaydns_output():
    sample_output = """
Windows IP Configuration

    example.com
    ----------------------------------------
    Record Name . . . . . : example.com
    Record Type . . . . . : 1
    Time To Live  . . . . : 300
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 93.184.216.34

    api.github.com
    ----------------------------------------
    Kayıt Adı . . . . . . : api.github.com
    A (Ana Bilgisayar)    : 140.82.121.6
"""
    parsed = parse_displaydns_output(sample_output)
    assert parsed["93.184.216.34"] == "example.com"
    assert parsed["140.82.121.6"] == "api.github.com"


def test_connection_deduplication_and_history_persistence():
    mock_proc = MagicMock()
    mock_proc.name.return_value = "chrome.exe"
    mock_proc.exe.return_value = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

    fake_conns_poll_1 = [
        _make_conn("8.8.8.8", 443, pid=4242, conn_type=socket.SOCK_STREAM, status="SYN_SENT"),
        _make_conn("192.168.1.1", 53, pid=4242, conn_type=socket.SOCK_DGRAM, status="NONE"),
        _make_conn("127.0.0.1", 8000, pid=4242),  # excluded loopback
        _make_conn("::1", 8000, pid=4242),  # excluded ipv6 loopback
        _make_conn("0.0.0.0", 0, pid=4242),  # excluded unspecified
        _make_conn(None, None, pid=4242),  # excluded no raddr
    ]
    fake_conns_poll_2 = [
        _make_conn("8.8.8.8", 443, pid=4242, conn_type=socket.SOCK_STREAM, status="ESTABLISHED"),
    ]

    with network_monitor_service._lock:
        network_monitor_service._dns_cache["8.8.8.8"] = "dns.google"

    with (
        patch("backend.modules.network_monitor.psutil.net_connections", return_value=fake_conns_poll_1),
        patch("backend.modules.network_monitor.psutil.Process", return_value=mock_proc),
        patch.object(network_monitor_service, "_schedule_reverse_dns"),
    ):
        with patch("backend.modules.network_monitor.datetime") as mock_dt:
            mock_dt.now.return_value.strftime.return_value = "10:00:01"
            network_monitor_service.poll_once()

    snap1 = network_monitor_service.get_snapshot()
    assert snap1.total_records == 2
    assert snap1.unique_external_ips == 1
    assert snap1.unique_processes == 1

    ext_rec = next(r for r in snap1.records if r.remote_ip == "8.8.8.8")
    priv_rec = next(r for r in snap1.records if r.remote_ip == "192.168.1.1")
    assert ext_rec.hit_count == 1
    assert ext_rec.first_seen == "10:00:01"
    assert ext_rec.last_seen == "10:00:01"
    assert ext_rec.status == "SYN_SENT"
    assert ext_rec.domain == "dns.google"
    assert ext_rec.is_external is True
    assert priv_rec.is_external is False
    assert priv_rec.protocol == "UDP"

    # Second poll: same 8.8.8.8:443 connection should deduplicate, increment hit_count, update last_seen & status;
    # 192.168.1.1:53 is no longer active but must persist in history.
    with (
        patch("backend.modules.network_monitor.psutil.net_connections", return_value=fake_conns_poll_2),
        patch("backend.modules.network_monitor.psutil.Process", return_value=mock_proc),
        patch.object(network_monitor_service, "_schedule_reverse_dns"),
    ):
        with patch("backend.modules.network_monitor.datetime") as mock_dt:
            mock_dt.now.return_value.strftime.return_value = "10:00:05"
            network_monitor_service.poll_once()

    snap2 = network_monitor_service.get_snapshot()
    assert snap2.total_records == 2  # No duplicate row created
    # Sorted by last_seen descending: 8.8.8.8 (10:00:05) must be first
    assert snap2.records[0].remote_ip == "8.8.8.8"
    assert snap2.records[0].hit_count == 2
    assert snap2.records[0].first_seen == "10:00:01"
    assert snap2.records[0].last_seen == "10:00:05"
    assert snap2.records[0].status == "ESTABLISHED"
    # Historical record still present even after connection closed
    assert snap2.records[1].remote_ip == "192.168.1.1"
    assert snap2.records[1].hit_count == 1


def test_network_monitor_api_endpoints():
    mock_proc = MagicMock()
    mock_proc.name.return_value = "powershell.exe"
    mock_proc.exe.return_value = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

    fake_conns = [
        _make_conn("1.1.1.1", 443, pid=7777, conn_type=socket.SOCK_STREAM, status="ESTABLISHED"),
    ]

    # Initial GET while paused
    resp = client.get("/api/v1/network-monitor")
    assert resp.status_code == 200
    data = resp.json()
    assert data["is_capturing"] is False
    assert data["total_records"] == 0
    assert data["records"] == []

    # POST /start
    with (
        patch("backend.modules.network_monitor.psutil.net_connections", return_value=fake_conns),
        patch("backend.modules.network_monitor.psutil.Process", return_value=mock_proc),
        patch.object(network_monitor_service, "_schedule_dns_cache_refresh"),
        patch.object(network_monitor_service, "_schedule_reverse_dns"),
    ):
        start_resp = client.post("/api/v1/network-monitor/start")
        assert start_resp.status_code == 200
        start_data = start_resp.json()
        assert start_data["is_capturing"] is True
        assert start_data["total_records"] == 1
        assert start_data["unique_external_ips"] == 1
        assert start_data["unique_processes"] == 1
        assert start_data["records"][0]["remote_ip"] == "1.1.1.1"
        assert start_data["records"][0]["process_name"] == "powershell.exe"

        # POST /pause — capture stops, history remains intact
        pause_resp = client.post("/api/v1/network-monitor/pause")
        assert pause_resp.status_code == 200
        pause_data = pause_resp.json()
        assert pause_data["is_capturing"] is False
        assert pause_data["total_records"] == 1

    # GET while paused still returns persisted history
    get_after_pause = client.get("/api/v1/network-monitor")
    assert get_after_pause.status_code == 200
    assert get_after_pause.json()["total_records"] == 1

    # POST /clear empties history
    clear_resp = client.post("/api/v1/network-monitor/clear")
    assert clear_resp.status_code == 200
    clear_data = clear_resp.json()
    assert clear_data["total_records"] == 0
    assert clear_data["unique_external_ips"] == 0
    assert clear_data["unique_processes"] == 0
    assert clear_data["records"] == []


def test_svchost_service_resolution_and_wrapper_args():
    mock_svc1 = MagicMock()
    mock_svc1.pid.return_value = 900
    mock_svc1.name.return_value = "Dnscache"
    mock_svc1.display_name.return_value = "DNS Client"

    mock_svc2 = MagicMock()
    mock_svc2.pid.return_value = 900
    mock_svc2.name.return_value = "Dhcp"
    mock_svc2.display_name.return_value = "DHCP Client"

    svchost_matched = MagicMock()
    svchost_matched.name.return_value = "svchost.exe"
    svchost_matched.exe.return_value = r"C:\Windows\System32\svchost.exe"
    svchost_matched.cmdline.return_value = ["svchost.exe", "-k", "NetworkService"]

    svchost_fallback = MagicMock()
    svchost_fallback.name.return_value = "svchost.exe"
    svchost_fallback.exe.return_value = r"C:\Windows\System32\svchost.exe"
    svchost_fallback.cmdline.return_value = ["svchost.exe", "-k", "netsvcs", "-p", "-s", "Schedule"]

    ps_wrapper = MagicMock()
    ps_wrapper.name.return_value = "powershell.exe"
    ps_wrapper.exe.return_value = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    ps_wrapper.cmdline.return_value = ["powershell.exe", "-NoProfile", "-EncodedCommand", "SQBFAFgA"]

    proc_map = {
        900: svchost_matched,
        901: svchost_fallback,
        902: ps_wrapper,
    }

    fake_conns = [
        _make_conn("8.8.8.8", 53, pid=900, conn_type=socket.SOCK_DGRAM, status="NONE"),
        _make_conn("1.1.1.1", 443, pid=901, conn_type=socket.SOCK_STREAM, status="ESTABLISHED"),
        _make_conn("93.184.216.34", 443, pid=902, conn_type=socket.SOCK_STREAM, status="ESTABLISHED"),
    ]

    with (
        patch("backend.modules.network_monitor.psutil.net_connections", return_value=fake_conns),
        patch("backend.modules.network_monitor.psutil.Process", side_effect=lambda pid: proc_map[pid]),
        patch("backend.modules.network_monitor.psutil.win_service_iter", return_value=[mock_svc1, mock_svc2]),
        patch.object(network_monitor_service, "_schedule_reverse_dns"),
    ):
        network_monitor_service.poll_once()
        snap = network_monitor_service.get_status()

    by_pid = {r.pid: r for r in snap.records}
    assert by_pid[900].process_context == "Service: Dnscache (DNS Client), Dhcp (DHCP Client)"
    assert by_pid[901].process_context == "-k netsvcs -p -s Schedule"
    assert by_pid[902].process_context == "Args: -NoProfile -EncodedCommand SQBFAFgA"


def test_listening_ports_excludes_loopback_and_captures_exposed_sockets():
    import psutil

    def _make_listen_conn(ip: str, port: int, pid: int, status: str = psutil.CONN_LISTEN):
        return SimpleNamespace(
            laddr=SimpleNamespace(ip=ip, port=port),
            raddr=(),
            pid=pid,
            type=socket.SOCK_STREAM,
            status=status,
        )

    mock_svc = MagicMock()
    mock_svc.pid.return_value = 400
    mock_svc.name.return_value = "TermService"
    mock_svc.display_name.return_value = "Remote Desktop Services"

    svchost_proc = MagicMock()
    svchost_proc.name.return_value = "svchost.exe"
    svchost_proc.exe.return_value = r"C:\Windows\System32\svchost.exe"

    app_proc = MagicMock()
    app_proc.name.return_value = "python.exe"
    app_proc.exe.return_value = r"C:\Python313\python.exe"

    proc_map = {400: svchost_proc, 500: app_proc}

    fake_conns = [
        _make_listen_conn("127.0.0.1", 8000, pid=500),       # loopback -> excluded
        _make_listen_conn("127.0.0.53", 53, pid=400),        # 127.x loopback -> excluded
        _make_listen_conn("::1", 5432, pid=500),             # IPv6 loopback -> excluded
        _make_listen_conn("0.0.0.0", 3389, pid=400),         # All Interfaces -> included
        _make_listen_conn("0.0.0.0", 3389, pid=400),         # duplicate -> deduplicated
        _make_listen_conn("192.168.1.25", 445, pid=500),     # LAN Interface -> included
        _make_listen_conn("::", 8080, pid=500),              # IPv6 All Interfaces -> included
        _make_listen_conn("0.0.0.0", 9999, pid=500, status="ESTABLISHED"),  # non-LISTEN -> excluded
    ]

    with (
        patch("backend.modules.network_monitor.psutil.net_connections", return_value=fake_conns),
        patch("backend.modules.network_monitor.psutil.Process", side_effect=lambda pid: proc_map[pid]),
        patch("backend.modules.network_monitor.psutil.win_service_iter", return_value=[mock_svc]),
    ):
        snap = network_monitor_service.get_status()

    ports = snap.listening_ports
    assert len(ports) == 3
    # Sorted by local_port ascending: 445, 3389, 8080
    assert [(p.local_port, p.bind_address, p.scope) for p in ports] == [
        (445, "192.168.1.25", "LAN Interface"),
        (3389, "0.0.0.0", "All Interfaces"),
        (8080, "::", "All Interfaces"),
    ]
    assert ports[1].process_name == "svchost.exe"
    assert ports[1].process_context == "Service: TermService (Remote Desktop Services)"


def test_suspicious_outbound_heuristics_tagging():
    ps_proc = MagicMock()
    ps_proc.name.return_value = "powershell.exe"
    ps_proc.exe.return_value = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    ps_proc.cmdline.return_value = ["powershell.exe", "-NoProfile"]

    cert_proc = MagicMock()
    cert_proc.name.return_value = "certutil.exe"
    cert_proc.exe.return_value = r"C:\Windows\System32\certutil.exe"

    public_agent = MagicMock()
    public_agent.name.return_value = "agent.exe"
    public_agent.exe.return_value = r"C:\Users\Public\agent.exe"

    temp_updater = MagicMock()
    temp_updater.name.return_value = "update.exe"
    temp_updater.exe.return_value = r"C:\Temp\update.exe"

    chrome_proc = MagicMock()
    chrome_proc.name.return_value = "chrome.exe"
    chrome_proc.exe.return_value = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

    proc_map = {
        1001: ps_proc,
        1002: cert_proc,
        1003: public_agent,
        1004: temp_updater,
        1005: chrome_proc,
    }

    fake_conns = [
        # LOLBin Outbound (powershell.exe)
        _make_conn("8.8.8.8", 443, pid=1001, status="ESTABLISHED"),
        # LOLBin Outbound (certutil.exe)
        _make_conn("1.1.1.1", 80, pid=1002, status="ESTABLISHED"),
        # Staging Path Binary (C:\Users\Public\agent.exe) + C2-Associated Port (4444)
        _make_conn("93.184.216.34", 4444, pid=1003, status="ESTABLISHED"),
        # Staging Path Binary (C:\Temp\update.exe)
        _make_conn("9.9.9.9", 8080, pid=1004, status="ESTABLISHED"),
        # Stalled SYN_SENT on normal browser binary
        _make_conn("45.33.32.156", 443, pid=1005, status="SYN_SENT"),
        # Internal RFC1918 IP from powershell.exe in SYN_SENT -> NOT external, NOT flagged
        _make_conn("192.168.1.50", 4444, pid=1001, status="SYN_SENT"),
    ]

    with (
        patch("backend.modules.network_monitor.psutil.net_connections", return_value=fake_conns),
        patch("backend.modules.network_monitor.psutil.Process", side_effect=lambda pid: proc_map[pid]),
        patch.object(network_monitor_service, "_schedule_reverse_dns"),
    ):
        network_monitor_service.poll_once()
        snap = network_monitor_service.get_status()

    by_ip = {r.remote_ip: r for r in snap.records}

    assert by_ip["8.8.8.8"].is_suspicious is True
    assert "LOLBin Outbound" in by_ip["8.8.8.8"].suspicious_reasons

    assert by_ip["1.1.1.1"].is_suspicious is True
    assert "LOLBin Outbound" in by_ip["1.1.1.1"].suspicious_reasons

    assert by_ip["93.184.216.34"].is_suspicious is True
    assert "Staging Path Binary" in by_ip["93.184.216.34"].suspicious_reasons
    assert "C2-Associated Port" in by_ip["93.184.216.34"].suspicious_reasons

    assert by_ip["9.9.9.9"].is_suspicious is True
    assert "Staging Path Binary" in by_ip["9.9.9.9"].suspicious_reasons

    assert by_ip["45.33.32.156"].is_suspicious is True
    assert by_ip["45.33.32.156"].suspicious_reasons == ["Stalled SYN_SENT"]

    assert by_ip["192.168.1.50"].is_external is False
    assert by_ip["192.168.1.50"].is_suspicious is False
    assert by_ip["192.168.1.50"].suspicious_reasons == []

    # Verify status transition from SYN_SENT -> ESTABLISHED clears Stalled SYN_SENT
    updated_conns = [_make_conn("45.33.32.156", 443, pid=1005, status="ESTABLISHED")]
    with (
        patch("backend.modules.network_monitor.psutil.net_connections", return_value=updated_conns),
        patch("backend.modules.network_monitor.psutil.Process", side_effect=lambda pid: proc_map[pid]),
        patch.object(network_monitor_service, "_schedule_reverse_dns"),
    ):
        network_monitor_service.poll_once()
        snap2 = network_monitor_service.get_status()

    updated_rec = next(r for r in snap2.records if r.remote_ip == "45.33.32.156")
    assert updated_rec.status == "ESTABLISHED"
    assert updated_rec.is_suspicious is False
    assert updated_rec.suspicious_reasons == []


def test_timed_auto_stop_capture_countdown_and_completion():
    fake_now = {"t": 1000.0}

    with (
        patch("backend.modules.network_monitor.time.monotonic", side_effect=lambda: fake_now["t"]),
        patch("backend.modules.network_monitor.psutil.net_connections", return_value=[]),
        patch.object(network_monitor_service, "_schedule_dns_cache_refresh"),
    ):
        # Start timed capture via API with 180s auto-stop
        start_resp = client.post("/api/v1/network-monitor/start?auto_stop_seconds=180")
        assert start_resp.status_code == 200
        start_data = start_resp.json()
        assert start_data["is_capturing"] is True
        assert start_data["remaining_seconds"] == 180
        assert start_data["auto_stop_completed"] is False

        # Advance 45 seconds -> remaining_seconds should drop to 135
        fake_now["t"] = 1045.0
        mid_status = network_monitor_service.get_status()
        assert mid_status.is_capturing is True
        assert mid_status.remaining_seconds == 135
        assert mid_status.auto_stop_completed is False

        # Advance past deadline -> capture auto-stops and sets auto_stop_completed=True
        fake_now["t"] = 1181.0
        done_status = network_monitor_service.get_status()
        assert done_status.is_capturing is False
        assert done_status.remaining_seconds is None
        assert done_status.auto_stop_completed is True

        # clear_history resets auto_stop_completed
        cleared = network_monitor_service.clear_history()
        assert cleared.auto_stop_completed is False

        # Clamping check: values below 10 clamp to 10, values above 600 clamp to 600
        clamped_low = network_monitor_service.start_capture(auto_stop_seconds=2)
        assert clamped_low.remaining_seconds == 10
        clamped_high = network_monitor_service.start_capture(auto_stop_seconds=9999)
        assert clamped_high.remaining_seconds == 600

        # Manual pause clears deadline and keeps auto_stop_completed=False
        paused = network_monitor_service.pause_capture()
        assert paused.is_capturing is False
        assert paused.remaining_seconds is None
        assert paused.auto_stop_completed is False


def test_proxy_dns_config_suspicious_flags():
    from backend.modules import network_monitor

    # 1. Direct (no proxy, no PAC) -> is_suspicious=False
    with (
        patch.object(network_monitor, "_read_proxy_settings", return_value=(False, "", "")),
        patch.object(network_monitor, "_read_active_dns_servers", return_value=["1.1.1.1", "8.8.8.8"]),
    ):
        cfg_direct = network_monitor.collect_proxy_dns_config()
    assert cfg_direct.proxy_enabled is False
    assert cfg_direct.proxy_server == ""
    assert cfg_direct.auto_config_url == ""
    assert cfg_direct.dns_servers == ["1.1.1.1", "8.8.8.8"]
    assert cfg_direct.is_suspicious is False

    # 2. ProxyEnable=1 -> is_suspicious=True
    with (
        patch.object(network_monitor, "_read_proxy_settings", return_value=(True, "127.0.0.1:8080", "")),
        patch.object(network_monitor, "_read_active_dns_servers", return_value=["192.168.1.1"]),
    ):
        cfg_proxy = network_monitor.collect_proxy_dns_config()
    assert cfg_proxy.proxy_enabled is True
    assert cfg_proxy.proxy_server == "127.0.0.1:8080"
    assert cfg_proxy.is_suspicious is True

    # 3. Non-empty AutoConfigURL (PAC) even with ProxyEnable=0 -> is_suspicious=True
    with (
        patch.object(network_monitor, "_read_proxy_settings", return_value=(False, "", "http://evil.example/proxy.pac")),
        patch.object(network_monitor, "_read_active_dns_servers", return_value=["8.8.4.4"]),
    ):
        cfg_pac = network_monitor.collect_proxy_dns_config()
    assert cfg_pac.proxy_enabled is False
    assert cfg_pac.auto_config_url == "http://evil.example/proxy.pac"
    assert cfg_pac.is_suspicious is True

    # 4. Snapshot exposes proxy_dns
    with patch.object(network_monitor, "collect_proxy_dns_config", return_value=cfg_pac):
        with network_monitor_service._proxy_dns_lock:
            network_monitor_service._proxy_dns_cache = None
            network_monitor_service._last_proxy_dns_refresh = 0.0
        snap = network_monitor_service.get_snapshot()
    assert snap.proxy_dns.auto_config_url == "http://evil.example/proxy.pac"
    assert snap.proxy_dns.is_suspicious is True


def test_network_surface_portproxy_tunnels_turkish_routes_arp_and_remote_listeners():
    import psutil
    from backend.modules import network_monitor

    # 1. Registry PortProxy rule detection (T1090.001 -> High)
    class _FakeRegKey:
        def __init__(self, entries):
            self._entries = entries

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    fake_winreg = MagicMock()
    fake_winreg.HKEY_LOCAL_MACHINE = 0x80000002
    fake_winreg.KEY_READ = 0x20019

    def fake_open_key(_hive, subkey, _reserved, _access):
        if subkey.endswith(r"v4tov4\tcp"):
            return _FakeRegKey([("0.0.0.0/8080", "10.0.0.5/3389", 1)])
        raise FileNotFoundError(subkey)

    fake_winreg.OpenKey.side_effect = fake_open_key
    fake_winreg.QueryInfoKey.side_effect = lambda k: (0, len(k._entries), 0)
    fake_winreg.EnumValue.side_effect = lambda k, idx: k._entries[idx]

    with patch.object(network_monitor, "winreg", fake_winreg):
        pp_rules = network_monitor._collect_portproxy_rules()
    assert len(pp_rules) == 1
    assert pp_rules[0]["severity"] == "High"
    assert pp_rules[0]["mitre_techniques"] == ["T1090.001"]
    assert pp_rules[0]["rule"] == "0.0.0.0:8080 -> 10.0.0.5:3389"

    # 2. Tunnel adapters (wintun / ligolo active, inactive ignored)
    fake_if_addrs = {
        "Ethernet": [SimpleNamespace(family=socket.AF_INET, address="192.168.1.10")],
        "Ligolo-Wintun0": [SimpleNamespace(family=socket.AF_INET, address="10.240.0.2")],
        "wg0-down": [SimpleNamespace(family=socket.AF_INET, address="10.9.0.2")],
    }
    fake_if_stats = {
        "Ethernet": SimpleNamespace(isup=True),
        "Ligolo-Wintun0": SimpleNamespace(isup=True),
        "wg0-down": SimpleNamespace(isup=False),
    }
    with (
        patch("backend.modules.network_monitor.psutil.net_if_addrs", return_value=fake_if_addrs),
        patch("backend.modules.network_monitor.psutil.net_if_stats", return_value=fake_if_stats),
    ):
        tunnels = network_monitor._collect_tunnel_adapters()
    assert len(tunnels) == 1
    assert tunnels[0]["name"] == "Ligolo-Wintun0"
    assert tunnels[0]["severity"] == "Medium"
    assert tunnels[0]["mitre_techniques"] == ["T1572"]
    assert tunnels[0]["ipv4_addresses"] == ["10.240.0.2"]

    # 3. Turkish-localized `route print -4` regex parsing
    tr_route_output = """
===========================================================================
IPv4 Yönlendirme Tablosu
===========================================================================
Etkin Yollar:
Ağ Hedefi         Ağ Maskesi          Ağ Geçidi        Arayüz          Metrik
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.25     25
        127.0.0.0        255.0.0.0   Bağlantı üzerinde     127.0.0.1    331
      192.168.1.0    255.255.255.0   Bağlantı üzerinde  192.168.1.25    281
        224.0.0.0        240.0.0.0   Bağlantı üzerinde  192.168.1.25    281
===========================================================================
"""
    routes = network_monitor._parse_route_print_ipv4(tr_route_output, limit=50)
    assert len(routes) == 4
    # Non-multicast / non-loopback prioritized first
    assert routes[0]["destination"] == "0.0.0.0"
    assert routes[0]["gateway"] == "192.168.1.1"
    assert routes[0]["metric"] == 25
    assert routes[1]["destination"] == "192.168.1.0"
    assert routes[1]["gateway"] == "On-link"

    # 4. Turkish-localized `arp -a` parsing + duplicate MAC detection (T1557.002)
    tr_arp_output = """
Arabirim: 192.168.1.25 --- 0x8
  İnternet Adresi       Fiziksel Adres        Tür
  192.168.1.1           aa-bb-cc-dd-ee-01     dinamik
  192.168.1.50          aa-bb-cc-dd-ee-01     dinamik
  192.168.1.99          11-22-33-44-55-66     statik
  192.168.1.255         ff-ff-ff-ff-ff-ff     statik
  224.0.0.22            01-00-5e-00-00-16     statik
"""
    neighbors, dup_alerts = network_monitor._parse_arp_table(tr_arp_output)
    assert len(neighbors) == 3  # broadcast & multicast excluded
    assert len(dup_alerts) == 1
    assert dup_alerts[0]["mac"] == "aa-bb-cc-dd-ee-01"
    assert dup_alerts[0]["ips"] == ["192.168.1.1", "192.168.1.50"]
    assert dup_alerts[0]["severity"] == "Medium"
    assert dup_alerts[0]["mitre_techniques"] == ["T1557.002"]

    # 5. Remote management listener detection (3389, 5985, 445)
    fake_listen_conns = [
        SimpleNamespace(laddr=SimpleNamespace(ip="0.0.0.0", port=3389), raddr=(), pid=400, status=psutil.CONN_LISTEN),
        SimpleNamespace(laddr=SimpleNamespace(ip="0.0.0.0", port=5985), raddr=(), pid=4, status=psutil.CONN_LISTEN),
        SimpleNamespace(laddr=SimpleNamespace(ip="127.0.0.1", port=445), raddr=(), pid=4, status=psutil.CONN_LISTEN),
        SimpleNamespace(laddr=SimpleNamespace(ip="0.0.0.0", port=8080), raddr=(), pid=500, status=psutil.CONN_LISTEN),
    ]
    fake_proc = MagicMock()
    fake_proc.name.return_value = "svchost.exe"
    with (
        patch("backend.modules.network_monitor.psutil.net_connections", return_value=fake_listen_conns),
        patch("backend.modules.network_monitor.psutil.Process", return_value=fake_proc),
    ):
        listeners = network_monitor._collect_remote_management_listeners()
    assert [(l["port"], l["service"], l["exposure"]) for l in listeners] == [
        (445, "SMB", "Localhost Only"),
        (3389, "RDP", "All Interfaces"),
        (5985, "WinRM (HTTP)", "All Interfaces"),
    ]

    # 6. Endpoint GET /api/v1/network/surface
    with patch("backend.main.collect_network_surface", return_value={
        "portproxy_rules": pp_rules,
        "tunnel_adapters": tunnels,
        "routes": routes,
        "arp_neighbors": neighbors,
        "duplicate_mac_alerts": dup_alerts,
        "remote_listeners": listeners,
        "summary": {
            "portproxy_count": 1,
            "tunnel_adapter_count": 1,
            "route_count": 4,
            "arp_neighbor_count": 3,
            "duplicate_mac_count": 1,
            "remote_listener_count": 3,
            "high_risk_count": 1,
            "medium_risk_count": 4,
        },
    }):
        resp = client.get("/api/v1/network/surface")
    assert resp.status_code == 200
    body = resp.json()
    assert body["summary"]["portproxy_count"] == 1
    assert body["summary"]["duplicate_mac_count"] == 1
    assert body["summary"]["remote_listener_count"] == 3


def test_schedule_dns_cache_refresh_ignores_shutdown_runtime_error():
    with network_monitor_service._lock:
        network_monitor_service._dns_refresh_in_progress = False
        network_monitor_service._last_dns_refresh = 0.0

    with patch.object(
        network_monitor_service._dns_executor,
        "submit",
        side_effect=RuntimeError("cannot schedule new futures after shutdown"),
    ) as mock_submit:
        network_monitor_service._schedule_dns_cache_refresh(force=True)

    mock_submit.assert_called_once_with(network_monitor_service._refresh_windows_dns_cache)
    with network_monitor_service._lock:
        assert network_monitor_service._dns_refresh_in_progress is False
