"""Isolated unit tests for the RAM-only Bulk Custom IOC Sweep engine, endpoint, and AI agent tool.

All tests are strictly mock-based (zero real psutil enumeration, zero disk writes, zero external API calls).
"""

from __future__ import annotations

import hashlib
import io
import json
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
import urllib.error

from fastapi.testclient import TestClient
import psutil
import pytest

from backend.main import app
from backend.modules import agent_tools, ioc_sweep


SAMPLE_SHA256 = "a" * 64
SAMPLE_SHA1 = "b" * 40
SAMPLE_MD5 = "c" * 32


# ---------------------------------------------------------------------------
# 1. TXT + Defang Normalization + Cap Tests
# ---------------------------------------------------------------------------


def test_parse_txt_defang_comments_and_dedup():
    raw = f"""
    # Threat intel feed comment
    // Another comment line
    192[.]168[.]1[.]5
    192(.)168(.)1(.)5
    hxxps://Evil[.]com/payload/stage2.bin
    hxxp[:]//c2[.]bad-domain[.]org[:]8443/beacon
    {SAMPLE_SHA256.upper()}
    {SAMPLE_SHA1}
    {SAMPLE_MD5}
    dropper.EXE
    C:\\Temp\\loader.dll
    not_an_ioc_random_text
    """
    parsed = ioc_sweep.parse_iocs(raw, format_hint="txt")

    assert parsed["ips"] == ["192.168.1.5"]
    assert "evil.com" in parsed["domains"]
    assert "c2.bad-domain.org" in parsed["domains"]
    assert parsed["hashes_by_type"]["sha256"] == [SAMPLE_SHA256]
    assert parsed["hashes_by_type"]["sha1"] == [SAMPLE_SHA1]
    assert parsed["hashes_by_type"]["md5"] == [SAMPLE_MD5]
    assert sorted(parsed["filenames"]) == ["dropper.exe", "loader.dll"]
    assert parsed["invalid_lines"] == 1
    assert parsed["truncated"] is False


def test_parse_iocs_100000_cap_sets_truncated(monkeypatch):
    assert ioc_sweep.MAX_IOCS == 100000

    # Monkeypatch MAX_IOCS to a small value so truncation test stays fast
    monkeypatch.setattr(ioc_sweep, "MAX_IOCS", 10)
    lines = [f"10.0.0.{i}" for i in range(1, 16)]
    parsed = ioc_sweep.parse_iocs("\n".join(lines), format_hint="txt")

    assert parsed["total_iocs"] == 10
    assert parsed["truncated"] is True


def test_domain_suffix_matcher_o1_subdomain_and_boundary_guards():
    domains = {"evil.com", "c2.bad.org", "example.net"}

    assert ioc_sweep._match_domain_exact_or_subdomain("evil.com", domains) == "evil.com"
    assert ioc_sweep._match_domain_exact_or_subdomain("sub.evil.com", domains) == "evil.com"
    assert ioc_sweep._match_domain_exact_or_subdomain("A.B.SUB.EVIL.COM.", domains) == "evil.com"
    assert ioc_sweep._match_domain_exact_or_subdomain("api.c2.bad.org", domains) == "c2.bad.org"

    # Strict boundary guards: must never match partial label suffixes or unrelated TLDs
    assert ioc_sweep._match_domain_exact_or_subdomain("notevil.com", domains) is None
    assert ioc_sweep._match_domain_exact_or_subdomain("evil.com.safe.org", domains) is None
    assert ioc_sweep._match_domain_exact_or_subdomain("bad.org", domains) is None


# ---------------------------------------------------------------------------
# 2. CSV & JSON (Flat, Grouped, MISP/OTX, STIX 2.1, Broken JSON Fallback)
# ---------------------------------------------------------------------------


def test_parse_csv_with_header_and_delimiters():
    csv_text = (
        "indicator,type,description\n"
        f"203[.]0[.]113[.]10,ip,C2 Server\n"
        f"hxxps://phish[.]example[.]net/login,url,Phishing\n"
        f"{SAMPLE_SHA256},sha256,Malware payload\n"
        "beacon.ps1,filename,Stage 1 script\n"
    )
    parsed = ioc_sweep.parse_iocs(csv_text, format_hint="auto")

    assert parsed["format_detected"] == "csv"
    assert parsed["ips"] == ["203.0.113.10"]
    assert parsed["domains"] == ["phish.example.net"]
    assert parsed["hashes"] == [SAMPLE_SHA256]
    assert parsed["filenames"] == ["beacon.ps1"]
    assert parsed["invalid_lines"] == 0


def test_parse_json_flat_grouped_misp_otx_and_stix():
    # Flat list
    flat = json.dumps(["198.51.100.2", "evil.example.org", SAMPLE_MD5, "stealer.exe"])
    p_flat = ioc_sweep.parse_iocs(flat)
    assert p_flat["ips"] == ["198.51.100.2"]
    assert p_flat["domains"] == ["evil.example.org"]
    assert p_flat["hashes"] == [SAMPLE_MD5]
    assert p_flat["filenames"] == ["stealer.exe"]

    # Grouped object
    grouped = json.dumps(
        {
            "hashes": [SAMPLE_SHA256],
            "ips": ["192[.]0[.]2[.]55"],
            "domains": ["c2.example.com"],
            "filenames": ["implant.dll"],
        }
    )
    p_grouped = ioc_sweep.parse_iocs(grouped)
    assert p_grouped["hashes"] == [SAMPLE_SHA256]
    assert p_grouped["ips"] == ["192.0.2.55"]
    assert p_grouped["domains"] == ["c2.example.com"]
    assert p_grouped["filenames"] == ["implant.dll"]

    # MISP / OTX / ThreatFox list of objects
    misp_otx = json.dumps(
        {
            "indicators": [
                {"indicator": "198.51.100.77", "type": "IPv4"},
                {"value": "hxxps://malicious[.]org/drop", "type": "URL"},
                {"ioc": "backdoor.hta", "threat": "AsyncRAT"},
            ]
        }
    )
    p_misp = ioc_sweep.parse_iocs(misp_otx)
    assert p_misp["ips"] == ["198.51.100.77"]
    assert p_misp["domains"] == ["malicious.org"]
    assert p_misp["filenames"] == ["backdoor.hta"]

    # STIX 2.1 bundle with pattern field
    stix = json.dumps(
        {
            "type": "bundle",
            "spec_version": "2.1",
            "objects": [
                {
                    "type": "indicator",
                    "pattern": f"[file:hashes.'SHA-256' = '{SAMPLE_SHA256}' OR domain-name:value = 'stix-c2.net']",
                },
                {
                    "type": "indicator",
                    "pattern": "[ipv4-addr:value = '198.51.100.99']",
                },
            ],
        }
    )
    p_stix = ioc_sweep.parse_iocs(stix)
    assert p_stix["hashes"] == [SAMPLE_SHA256]
    assert p_stix["domains"] == ["stix-c2.net"]
    assert p_stix["ips"] == ["198.51.100.99"]


def test_parse_broken_json_and_ndjson_fallback_no_crash():
    broken_json = '{"indicator": "broken\n192.168.50.10\nmalicious-fallback.com\n'
    parsed_broken = ioc_sweep.parse_iocs(broken_json, format_hint="auto")
    assert "192.168.50.10" in parsed_broken["ips"]
    assert "malicious-fallback.com" in parsed_broken["domains"]

    ndjson = (
        '{"indicator": "203.0.113.44", "version": "2.7.0.1"}\n'
        '{"domain": "ndjson-c2.io", "timestamp": "2026-01-01T00:00:00Z"}\n'
    )
    parsed_nd = ioc_sweep.parse_iocs(ndjson, format_hint="auto")
    assert parsed_nd["ips"] == ["203.0.113.44"]
    assert parsed_nd["domains"] == ["ndjson-c2.io"]


# ---------------------------------------------------------------------------
# 3. JSON False-Positive Protection
# ---------------------------------------------------------------------------


def test_json_false_positive_protection_ignores_metadata_keys():
    payload = json.dumps(
        {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "version": "2.7.0.1",
            "timestamp": "2026-12-01T10:00:00Z",
            "author": "analyst.example.com",
            "tags": ["1.2.3.4", "evil.exe", "fake.domain.com"],
            "items": [
                {
                    "id": "1.1.1.1",
                    "version": "10.0.19045.1",
                    "indicator": "203.0.113.88",
                }
            ],
        }
    )
    parsed = ioc_sweep.parse_iocs(payload)

    assert parsed["ips"] == ["203.0.113.88"]
    assert parsed["domains"] == []
    assert parsed["filenames"] == []
    assert parsed["hashes"] == []
    assert parsed["total_iocs"] == 1


# ---------------------------------------------------------------------------
# 4. False-Positive Boundary Tests (Domain, IP, Filename)
# ---------------------------------------------------------------------------


def test_boundary_protections_domain_ip_filename():
    iocs = "evil.com\n1.2.3.4\nbeacon.exe\n"
    scan_context = {
        "network": {
            "records": [
                {"process_name": "app.exe", "remote_ip": "11.2.3.4", "domain": "notevil.com"},
                {"process_name": "app2.exe", "remote_ip": "1.2.3.45", "domain": "evil.com.safe.org"},
                {"process_name": "not_beacon.exe", "remote_ip": "1.2.3.4", "domain": "sub.evil.com"},
            ]
        },
        "signatures": {
            "files": [
                {"path": "C:\\Temp\\not_beacon.exe"},
                {"path": "C:\\Temp\\beacon.exe"},
            ]
        },
    }

    res = ioc_sweep.run_ioc_sweep(
        raw_text=iocs,
        scan_context=scan_context,
        include_live=False,
    )

    matched_values = {(m["ioc_type"], m["ioc_value"], m["artifact"]) for m in res["matches"]}
    assert ("ip", "1.2.3.4", "not_beacon.exe -> 1.2.3.4") in matched_values
    assert ("domain", "evil.com", "not_beacon.exe -> 1.2.3.4") in matched_values
    assert ("filename", "beacon.exe", "C:\\Temp\\beacon.exe") in matched_values

    # Ensure zero false positives from 11.2.3.4, 1.2.3.45, notevil.com, not_beacon.exe
    for m in res["matches"]:
        assert "11.2.3.4" not in m["detail"]
        assert "1.2.3.45" not in m["detail"]
        assert "notevil.com" not in m["detail"]
        assert "evil.com.safe.org" not in m["detail"]
        if m["ioc_type"] == "filename":
            assert m["artifact"] == "C:\\Temp\\beacon.exe"


# ---------------------------------------------------------------------------
# 5. scan_context + Mock psutil Live Processes / Connections / Hash Matching
# ---------------------------------------------------------------------------


def test_scan_context_and_mock_live_sweep_with_in_memory_hash():
    fake_binary = b"MZ-mock-payload-for-ram-only-hash-test"
    expected_sha256 = hashlib.sha256(fake_binary).hexdigest()

    iocs = "\n".join(
        [
            expected_sha256,
            "198.51.100.200",
            "c2.evil.net",
            "implant.exe",
        ]
    )

    scan_context = {
        "signatures": {
            "files": [
                {"path": "C:\\Users\\alice\\AppData\\Local\\Temp\\implant.exe", "sha256": expected_sha256}
            ]
        },
        "network": {
            "records": [
                {"process_name": "implant.exe", "pid": 4321, "remote_ip": "198.51.100.200", "remote_port": 443}
            ]
        },
        "webHistory": {
            "dns_cache": [{"entry": "api.c2.evil.net", "data": "198.51.100.200"}],
            "browser_history": [{"url": "https://c2.evil.net/login", "domain": "c2.evil.net"}],
        },
        "persistence": {
            "persistence_entries": [
                {"name": "Updater", "command": "C:\\Users\\alice\\implant.exe --connect c2.evil.net"}
            ]
        },
        "processTree": {
            "roots": [
                {
                    "pid": 100,
                    "name": "explorer.exe",
                    "exe": "C:\\Windows\\explorer.exe",
                    "cmdline": "",
                    "children": [
                        {
                            "pid": 4321,
                            "name": "implant.exe",
                            "exe": "C:\\Users\\alice\\implant.exe",
                            "cmdline": "implant.exe http://c2.evil.net",
                            "children": [],
                        }
                    ],
                }
            ]
        },
    }

    fake_proc = SimpleNamespace(
        info={
            "pid": 4321,
            "name": "implant.exe",
            "exe": "C:\\Users\\alice\\implant.exe",
            "cmdline": ["implant.exe", "--server", "198.51.100.200"],
        }
    )
    fake_conn = SimpleNamespace(
        pid=4321,
        raddr=SimpleNamespace(ip="198.51.100.200", port=443),
        status="ESTABLISHED",
    )

    def _fake_open(path, mode="r", *args, **kwargs):
        assert mode == "rb"  # Verify strictly read-only open
        return io.BytesIO(fake_binary)

    with (
        patch.object(ioc_sweep.psutil, "process_iter", return_value=iter([fake_proc])),
        patch.object(ioc_sweep.psutil, "net_connections", return_value=[fake_conn]),
        patch.object(ioc_sweep.os.path, "getsize", return_value=len(fake_binary)),
        patch("builtins.open", side_effect=_fake_open),
    ):
        result = ioc_sweep.run_ioc_sweep(
            raw_text=iocs,
            scan_context=scan_context,
            include_live=True,
        )

    assert result["risk_level"] == "critical"
    assert result["parsed_summary"]["total_iocs"] == 4
    assert result["summary"]["critical_count"] >= 3
    assert result["summary"]["high_count"] >= 3
    assert "live:processes" in result["sources_scanned"]
    assert "live:process_hashes" in result["sources_scanned"]
    assert "live:network" in result["sources_scanned"]
    assert "scan_context:signatures" in result["sources_scanned"]
    assert "scan_context:webHistory" in result["sources_scanned"]
    assert "scan_context:persistence" in result["sources_scanned"]

    sources_hit = {m["source"] for m in result["matches"]}
    assert "live:process_hashes" in sources_hit
    assert "live:network" in sources_hit
    assert "live:processes" in sources_hit
    assert "scan_context:webHistory:dns" in sources_hit
    assert "scan_context:webHistory:browser" in sources_hit

    mitres = {m["mitre_technique"] for m in result["matches"]}
    assert "T1204" in mitres
    assert "T1071" in mitres
    assert "T1071.004" in mitres
    assert "T1071.001" in mitres


def test_performance_lock_skips_hashing_when_no_hash_iocs():
    fake_proc = SimpleNamespace(
        info={
            "pid": 200,
            "name": "notepad.exe",
            "exe": "C:\\Windows\\System32\\notepad.exe",
            "cmdline": [],
        }
    )
    with (
        patch.object(ioc_sweep.psutil, "process_iter", return_value=iter([fake_proc])),
        patch.object(ioc_sweep.psutil, "net_connections", return_value=[]),
        patch("builtins.open", side_effect=AssertionError("open() must not be called when hashes list is empty")),
    ):
        result = ioc_sweep.run_ioc_sweep(raw_text="evil.example.com", include_live=True)

    assert "live:process_hashes" not in result["sources_scanned"]
    assert "live:network" not in result["sources_scanned"]
    assert result["risk_level"] == "clean"


# ---------------------------------------------------------------------------
# 6. AccessDenied / NoSuchProcess Resilience
# ---------------------------------------------------------------------------


def test_live_sweep_survives_access_denied_and_no_such_process():
    class _BrokenProc:
        @property
        def pid(self):
            raise psutil.NoSuchProcess(pid=999)

    class _DeniedProc:
        pid = 1000

        def name(self):
            raise psutil.AccessDenied(pid=1000)

        def exe(self):
            raise psutil.AccessDenied(pid=1000)

        def cmdline(self):
            raise psutil.AccessDenied(pid=1000)

    good_proc = SimpleNamespace(
        info={
            "pid": 1001,
            "name": "badtool.exe",
            "exe": "C:\\Temp\\badtool.exe",
            "cmdline": [],
        }
    )

    with (
        patch.object(
            ioc_sweep.psutil,
            "process_iter",
            return_value=iter([_BrokenProc(), _DeniedProc(), good_proc]),
        ),
        patch.object(
            ioc_sweep.psutil,
            "net_connections",
            side_effect=psutil.AccessDenied(pid=0),
        ),
    ):
        res = ioc_sweep.run_ioc_sweep(
            raw_text="badtool.exe\n203.0.113.5\n",
            include_live=True,
        )

    assert res["summary"]["total_matches"] == 1
    assert res["matches"][0]["ioc_value"] == "badtool.exe"
    assert res["matches"][0]["severity"] == "high"


# ---------------------------------------------------------------------------
# 7. FastAPI Endpoint + AI Agent Tool (READ_ONLY_TOOL_REGISTRY + <REDACTED>)
# ---------------------------------------------------------------------------


def test_post_ioc_sweep_endpoint_and_empty_input():
    client = TestClient(app)

    # Empty input returns clean 200 response
    empty_resp = client.post("/api/v1/ioc/sweep", json={"raw_text": "   ", "include_live": False})
    assert empty_resp.status_code == 200
    empty_data = empty_resp.json()
    assert empty_data["risk_level"] == "clean"
    assert empty_data["parsed_summary"]["total_iocs"] == 0
    assert empty_data["summary"]["total_matches"] == 0

    # Populated sweep against scan_context
    resp = client.post(
        "/api/v1/ioc/sweep",
        json={
            "raw_text": "hxxps://evil[.]test/payload\n203[.]0[.]113[.]99",
            "format_hint": "auto",
            "include_live": False,
            "scan_context": {
                "network": {
                    "records": [
                        {"process_name": "curl.exe", "pid": 55, "remote_ip": "203.0.113.99", "remote_port": 80}
                    ]
                }
            },
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_level"] == "critical"
    assert body["summary"]["total_matches"] == 1
    assert body["matches"][0]["ioc_value"] == "203.0.113.99"
    assert body["matches"][0]["mitre_technique"] == "T1071"


def test_sweep_custom_iocs_agent_tool_registered_and_masks_paths():
    assert "sweep_custom_iocs" in agent_tools.READ_ONLY_TOOL_REGISTRY
    assert agent_tools.SWEEP_CUSTOM_IOCS_SCHEMA["name"] == "sweep_custom_iocs"
    assert "iocs" in agent_tools.SWEEP_CUSTOM_IOCS_SCHEMA["parameters"]["properties"]

    fake_proc = SimpleNamespace(
        info={
            "pid": 777,
            "name": "dropper.exe",
            "exe": r"C:\Users\jdoe\AppData\Local\Temp\dropper.exe",
            "cmdline": [r"C:\Users\jdoe\AppData\Local\Temp\dropper.exe", "--run"],
        }
    )

    with (
        patch.object(ioc_sweep.psutil, "process_iter", return_value=iter([fake_proc])),
        patch.object(ioc_sweep.psutil, "net_connections", return_value=[]),
    ):
        out = agent_tools.execute_read_only_tool(
            "sweep_custom_iocs",
            {"iocs": "dropper.exe", "include_live": True},
        )

    assert "error" not in out
    assert out["summary"]["total_matches"] == 1
    assert out["returned_matches"] == 1
    match = out["matches"][0]
    assert "jdoe" not in match["artifact"]
    assert "jdoe" not in match["detail"]
    assert "<REDACTED>" in match["artifact"]
    assert "<REDACTED>" in match["detail"]


# ---------------------------------------------------------------------------
# 8. Phase 3C: SSRF-Protected, 20 MB Streaming, RAM-Only URL IOC Fetcher
# ---------------------------------------------------------------------------


class _FakeHTTPResponse:
    """In-memory streaming HTTP response mock (zero network, zero disk)."""

    def __init__(
        self,
        body: bytes,
        *,
        status: int = 200,
        headers: dict | None = None,
    ) -> None:
        self._stream = io.BytesIO(body)
        self.status = status
        self.headers = headers or {"Content-Type": "text/plain; charset=utf-8"}
        self.closed = False

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def getcode(self) -> int:
        return self.status

    def close(self) -> None:
        self.closed = True


def _public_addrinfo(ip: str = "93.184.216.34", port: int = 443):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]


@pytest.mark.parametrize(
    "blocked_url",
    [
        "file:///etc/passwd",
        "ftp://feeds.example.org/iocs.txt",
        "gopher://feeds.example.org/1",
        "http://127.0.0.1/feed.txt",
        "http://localhost/feed.txt",
        "http://169.254.169.254/latest/meta-data",
        "http://192.168.1.1/list.txt",
        "http://10.0.0.5/iocs.txt",
        "http://172.16.0.10/iocs.txt",
        "http://[::1]/feed.txt",
    ],
)
def test_url_fetcher_ssrf_blocks_forbidden_schemes_and_ips(blocked_url: str):
    ioc_sweep.clear_ioc_url_cache()
    with (
        patch.object(
            ioc_sweep.socket,
            "getaddrinfo",
            side_effect=AssertionError("getaddrinfo should not be needed for blocked scheme/IP/localhost"),
        ),
        patch.object(
            ioc_sweep.urllib.request,
            "urlopen",
            side_effect=AssertionError("urlopen must never be called for SSRF-blocked URLs"),
        ),
    ):
        with pytest.raises(ValueError):
            ioc_sweep.fetch_ioc_feed_from_url(blocked_url)


def test_url_fetcher_ssrf_blocks_dns_resolving_to_private_ip():
    ioc_sweep.clear_ioc_url_cache()
    # Even if one resolved IP is public, any private/loopback IP in the answer must block the request
    mixed_dns = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
    ]
    with (
        patch.object(ioc_sweep.socket, "getaddrinfo", return_value=mixed_dns),
        patch.object(
            ioc_sweep.urllib.request,
            "urlopen",
            side_effect=AssertionError("urlopen must not be called when DNS resolves to loopback"),
        ),
    ):
        with pytest.raises(ValueError, match="SSRF blocked"):
            ioc_sweep.fetch_ioc_feed_from_url("https://rebind.example.org/feed.txt")


def test_url_fetcher_ssrf_blocks_302_redirect_to_loopback_and_excessive_redirects():
    ioc_sweep.clear_ioc_url_cache()

    def _redirect_to_loopback(req, timeout=10):
        raise urllib.error.HTTPError(
            req.full_url,
            302,
            "Found",
            {"Location": "http://127.0.0.1/internal-secret.txt"},
            None,
        )

    with (
        patch.object(ioc_sweep.socket, "getaddrinfo", return_value=_public_addrinfo()),
        patch.object(ioc_sweep.urllib.request, "urlopen", side_effect=_redirect_to_loopback),
    ):
        with pytest.raises(ValueError, match="SSRF blocked"):
            ioc_sweep.fetch_ioc_feed_from_url("https://feeds.example.org/start.txt")

    # Exceeding max 3 redirects must also be rejected
    hop_counter = {"n": 0}

    def _endless_redirect(req, timeout=10):
        hop_counter["n"] += 1
        raise urllib.error.HTTPError(
            req.full_url,
            302,
            "Found",
            {"Location": f"https://feeds.example.org/hop{hop_counter['n']}.txt"},
            None,
        )

    with (
        patch.object(ioc_sweep.socket, "getaddrinfo", return_value=_public_addrinfo()),
        patch.object(ioc_sweep.urllib.request, "urlopen", side_effect=_endless_redirect),
    ):
        with pytest.raises(ValueError, match="Too many redirects"):
            ioc_sweep.fetch_ioc_feed_from_url("https://feeds.example.org/hop0.txt")
        assert hop_counter["n"] == ioc_sweep.IOC_URL_MAX_REDIRECTS + 1


def test_url_fetcher_streaming_success_and_20mb_truncation(monkeypatch):
    ioc_sweep.clear_ioc_url_cache()
    captured_requests = []

    def _mock_urlopen_ok(req, timeout=None):
        captured_requests.append((req, timeout))
        return _FakeHTTPResponse(
            b"203.0.113.10\nevil-feed.example.org\n",
            headers={"Content-Type": "text/plain"},
        )

    with (
        patch.object(ioc_sweep.socket, "getaddrinfo", return_value=_public_addrinfo()),
        patch.object(ioc_sweep.urllib.request, "urlopen", side_effect=_mock_urlopen_ok),
    ):
        res = ioc_sweep.fetch_ioc_feed_from_url("https://feeds.example.org/list.txt")

    assert res["url"] == "https://feeds.example.org/list.txt"
    assert res["cached"] is False
    assert res["fetch_truncated"] is False
    assert res["format_detected"] == "txt"
    assert res["bytes_read"] == len(b"203.0.113.10\nevil-feed.example.org\n")
    assert "203.0.113.10" in res["text"]
    assert len(captured_requests) == 1
    req_obj, req_timeout = captured_requests[0]
    assert req_timeout == 10
    assert req_obj.get_header("User-agent") == "DFIR-Triage-IOC-Fetcher/1.0"

    # Verify 20 MB streaming cap sets fetch_truncated=True and closes stream
    assert ioc_sweep.IOC_URL_MAX_BYTES == 20 * 1024 * 1024
    ioc_sweep.clear_ioc_url_cache()
    monkeypatch.setattr(ioc_sweep, "IOC_URL_MAX_BYTES", 128)
    monkeypatch.setattr(ioc_sweep, "IOC_URL_CHUNK_BYTES", 32)
    oversized_resp = _FakeHTTPResponse(b"A" * 300, headers={"Content-Type": "text/plain"})

    with (
        patch.object(ioc_sweep.socket, "getaddrinfo", return_value=_public_addrinfo()),
        patch.object(ioc_sweep.urllib.request, "urlopen", return_value=oversized_resp),
    ):
        trunc_res = ioc_sweep.fetch_ioc_feed_from_url("https://feeds.example.org/huge.txt")

    assert trunc_res["fetch_truncated"] is True
    assert trunc_res["bytes_read"] == 128
    assert len(trunc_res["text"]) == 128
    assert oversized_resp.closed is True


def test_url_fetcher_10_minute_ram_cache_avoids_second_network_call():
    ioc_sweep.clear_ioc_url_cache()
    urlopen_mock = MagicMock(
        side_effect=lambda req, timeout=10: _FakeHTTPResponse(
            b"198.51.100.77\n",
            headers={"Content-Type": "text/plain"},
        )
    )
    fake_clock = {"t": 1000.0}

    with (
        patch.object(ioc_sweep.socket, "getaddrinfo", return_value=_public_addrinfo()),
        patch.object(ioc_sweep.urllib.request, "urlopen", urlopen_mock),
        patch.object(ioc_sweep.time, "monotonic", side_effect=lambda: fake_clock["t"]),
    ):
        first = ioc_sweep.fetch_ioc_feed_from_url("https://feeds.example.org/cached.txt")
        assert first["cached"] is False
        assert urlopen_mock.call_count == 1

        # Within 10 minutes (600s): served from RAM cache, urlopen NOT called again
        fake_clock["t"] = 1300.0
        second = ioc_sweep.fetch_ioc_feed_from_url("https://feeds.example.org/cached.txt")
        assert second["cached"] is True
        assert second["text"] == "198.51.100.77\n"
        assert urlopen_mock.call_count == 1

        # After TTL (> 600s): cache expires and fetches fresh copy
        fake_clock["t"] = 1605.0
        third = ioc_sweep.fetch_ioc_feed_from_url("https://feeds.example.org/cached.txt")
        assert third["cached"] is False
        assert urlopen_mock.call_count == 2


def test_post_ioc_sweep_url_endpoint_success_ssrf_400_and_network_502():
    ioc_sweep.clear_ioc_url_cache()
    client = TestClient(app)

    # 1. Successful remote feed fetch + sweep against scan_context
    feed_payload = b"203.0.113.55\nc2-remote.example.net\n"
    with (
        patch.object(ioc_sweep.socket, "getaddrinfo", return_value=_public_addrinfo()),
        patch.object(
            ioc_sweep.urllib.request,
            "urlopen",
            return_value=_FakeHTTPResponse(feed_payload, headers={"Content-Type": "text/plain"}),
        ),
    ):
        ok_resp = client.post(
            "/api/v1/ioc/sweep-url",
            json={
                "url": "https://feeds.example.org/live-iocs.txt",
                "format_hint": "auto",
                "include_live": False,
                "scan_context": {
                    "network": {
                        "records": [
                            {
                                "process_name": "beacon.exe",
                                "pid": 808,
                                "remote_ip": "203.0.113.55",
                                "remote_port": 443,
                            }
                        ]
                    }
                },
            },
        )

    assert ok_resp.status_code == 200
    body = ok_resp.json()
    assert body["risk_level"] == "critical"
    assert body["summary"]["total_matches"] == 1
    assert body["matches"][0]["ioc_value"] == "203.0.113.55"
    assert body["fetch_meta"]["url"] == "https://feeds.example.org/live-iocs.txt"
    assert body["fetch_meta"]["bytes_read"] == len(feed_payload)
    assert body["fetch_meta"]["cached"] is False
    assert body["fetch_meta"]["fetch_truncated"] is False
    assert body["fetch_meta"]["format_detected"] == "txt"

    # 2. SSRF attempt returns HTTP 400
    ssrf_resp = client.post(
        "/api/v1/ioc/sweep-url",
        json={"url": "http://169.254.169.254/latest/meta-data", "include_live": False},
    )
    assert ssrf_resp.status_code == 400
    assert "SSRF" in ssrf_resp.json()["detail"]

    # 3. Network / air-gap unreachable error returns HTTP 502 (never 500)
    ioc_sweep.clear_ioc_url_cache()
    with (
        patch.object(ioc_sweep.socket, "getaddrinfo", return_value=_public_addrinfo()),
        patch.object(
            ioc_sweep.urllib.request,
            "urlopen",
            side_effect=urllib.error.URLError("Network unreachable (air-gapped host)"),
        ),
    ):
        net_err_resp = client.post(
            "/api/v1/ioc/sweep-url",
            json={"url": "https://feeds.example.org/offline.txt", "include_live": False},
        )
    assert net_err_resp.status_code == 502
    assert "detail" in net_err_resp.json()
    assert "unreachable" in net_err_resp.json()["detail"].lower()


# ---------------------------------------------------------------------------
# 9. Phase 3C.1: Combined URL + Local IOC Sweep (Separate Parse, Dedup, 1x Live)
# ---------------------------------------------------------------------------


def test_combined_url_csv_and_local_txt_dedup_and_single_live_scan():
    ioc_sweep.clear_ioc_url_cache()
    csv_feed = (
        b"indicator,type,description\n"
        b"203.0.113.55,ip,C2 Server\n"
        b"c2-csv.example.org,domain,CSV Feed Domain\n"
    )
    # Local TXT includes a duplicate IP (defanged) + explorer.exe + 1 invalid line
    local_txt = "203[.]0[.]113[.]55\nexplorer.exe\nnot_a_valid_ioc_token\n"

    fake_proc = SimpleNamespace(
        info={
            "pid": 404,
            "name": "explorer.exe",
            "exe": r"C:\Windows\explorer.exe",
            "cmdline": [],
        }
    )
    fake_conn = SimpleNamespace(
        pid=404,
        raddr=SimpleNamespace(ip="203.0.113.55", port=443),
        status="ESTABLISHED",
    )

    proc_iter_mock = MagicMock(side_effect=lambda *a, **kw: iter([fake_proc]))
    net_conns_mock = MagicMock(return_value=[fake_conn])

    with (
        patch.object(ioc_sweep.socket, "getaddrinfo", return_value=_public_addrinfo()),
        patch.object(
            ioc_sweep.urllib.request,
            "urlopen",
            return_value=_FakeHTTPResponse(csv_feed, headers={"Content-Type": "text/csv"}),
        ),
        patch.object(ioc_sweep.psutil, "process_iter", proc_iter_mock),
        patch.object(ioc_sweep.psutil, "net_connections", net_conns_mock),
    ):
        result = ioc_sweep.run_ioc_sweep_from_url(
            url="https://feeds.example.org/indicators.csv",
            format_hint="auto",
            scan_context={
                "webHistory": {
                    "dns_cache": [{"entry": "sub.c2-csv.example.org", "data": "93.184.216.34"}]
                }
            },
            include_live=True,
            extra_raw_text=local_txt,
            extra_format_hint="txt",
        )

    # Deduplicated: 1 IP (203.0.113.55) + 1 domain (c2-csv.example.org) + 1 filename (explorer.exe) = 3
    assert result["parsed_summary"]["total_iocs"] == 3
    assert result["parsed_summary"]["ips"] == 1
    assert result["parsed_summary"]["domains"] == 1
    assert result["parsed_summary"]["filenames"] == 1
    assert result["parsed_summary"]["invalid_lines"] == 1
    assert result["parsed_summary"]["truncated"] is False
    assert result["fetch_meta"]["combined_with_local"] is True
    assert result["fetch_meta"]["format_detected"] == "csv"

    # Live scan MUST execute strictly once
    assert proc_iter_mock.call_count == 1
    assert net_conns_mock.call_count == 1

    matched_values = {(m["ioc_type"], m["ioc_value"]) for m in result["matches"]}
    assert ("ip", "203.0.113.55") in matched_values
    assert ("domain", "c2-csv.example.org") in matched_values
    assert ("filename", "explorer.exe") in matched_values


def test_combined_url_and_local_sweep_respects_max_iocs_cap(monkeypatch):
    ioc_sweep.clear_ioc_url_cache()
    monkeypatch.setattr(ioc_sweep, "MAX_IOCS", 5)

    json_feed = json.dumps(["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"]).encode("utf-8")
    # 1 duplicate + 3 new -> 7 unique total, must cap at 5 with truncated=True
    local_txt = "198.51.100.4\n198.51.100.5\n198.51.100.6\n198.51.100.7\n"

    with (
        patch.object(ioc_sweep.socket, "getaddrinfo", return_value=_public_addrinfo()),
        patch.object(
            ioc_sweep.urllib.request,
            "urlopen",
            return_value=_FakeHTTPResponse(json_feed, headers={"Content-Type": "application/json"}),
        ),
    ):
        result = ioc_sweep.run_ioc_sweep_from_url(
            url="https://feeds.example.org/feed.json",
            format_hint="auto",
            include_live=False,
            extra_raw_text=local_txt,
            extra_format_hint="txt",
        )

    assert result["parsed_summary"]["total_iocs"] == 5
    assert result["parsed_summary"]["truncated"] is True
    assert result["fetch_meta"]["combined_with_local"] is True


def test_post_ioc_sweep_url_endpoint_combined_and_backward_compatible():
    ioc_sweep.clear_ioc_url_cache()
    client = TestClient(app)

    json_feed = json.dumps({"ips": ["203.0.113.77"]}).encode("utf-8")
    scan_ctx = {
        "network": {
            "records": [
                {"process_name": "implant.exe", "pid": 909, "remote_ip": "203.0.113.77", "remote_port": 443}
            ]
        },
        "signatures": {
            "files": [
                {"path": r"C:\Temp\dropper.exe"}
            ]
        },
    }

    with (
        patch.object(ioc_sweep.socket, "getaddrinfo", return_value=_public_addrinfo()),
        patch.object(
            ioc_sweep.urllib.request,
            "urlopen",
            return_value=_FakeHTTPResponse(json_feed, headers={"Content-Type": "application/json"}),
        ),
    ):
        # 1. Combined request with extra_raw_text
        combined_resp = client.post(
            "/api/v1/ioc/sweep-url",
            json={
                "url": "https://feeds.example.org/combined.json",
                "format_hint": "auto",
                "include_live": False,
                "scan_context": scan_ctx,
                "extra_raw_text": "dropper.exe\n203.0.113.77\n",
                "extra_format_hint": "txt",
            },
        )
        assert combined_resp.status_code == 200
        c_body = combined_resp.json()
        assert c_body["fetch_meta"]["combined_with_local"] is True
        assert c_body["parsed_summary"]["total_iocs"] == 2
        matched_vals = {m["ioc_value"] for m in c_body["matches"]}
        assert matched_vals == {"203.0.113.77", "dropper.exe"}

        # 2. Backward-compatible request without extra_raw_text (hits RAM cache)
        legacy_resp = client.post(
            "/api/v1/ioc/sweep-url",
            json={
                "url": "https://feeds.example.org/combined.json",
                "include_live": False,
                "scan_context": scan_ctx,
            },
        )
        assert legacy_resp.status_code == 200
        l_body = legacy_resp.json()
        assert l_body["fetch_meta"]["combined_with_local"] is False
        assert l_body["fetch_meta"]["cached"] is True
        assert l_body["parsed_summary"]["total_iocs"] == 1
        assert {m["ioc_value"] for m in l_body["matches"]} == {"203.0.113.77"}
