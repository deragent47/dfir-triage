import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.main import app  # noqa: E402
from backend.modules import ioc_enrichment  # noqa: E402
from backend.schemas import IOCEnrichResponse, IOCTestKeyResponse  # noqa: E402

client = TestClient(app)

VALID_SHA256 = "a" * 64
CLEAN_SHA256 = "0123456789abcdef" * 4


class _DummyResponse:
    def __init__(self, status_code: int, payload: Dict[str, Any], headers: Dict[str, str] | None = None) -> None:
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}
        self.text = json.dumps(payload)

    def json(self) -> Dict[str, Any]:
        return self._payload


def _patch_ioc_httpx(monkeypatch, handler):
    """Patch backend.modules.ioc_enrichment.httpx.Client so all TI lookups run offline."""
    captured: List[Dict[str, Any]] = []

    class _FakeHttpxClient:
        def __init__(self, *args, **kwargs):
            self.timeout = kwargs.get("timeout")

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def get(self, url, *args, **kwargs):
            captured.append(
                {
                    "method": "GET",
                    "url": url,
                    "params": kwargs.get("params") or {},
                    "headers": kwargs.get("headers") or {},
                }
            )
            return handler("GET", url, kwargs)

        def post(self, url, *args, **kwargs):
            captured.append(
                {
                    "method": "POST",
                    "url": url,
                    "data": kwargs.get("data"),
                    "json": kwargs.get("json"),
                    "headers": kwargs.get("headers") or {},
                }
            )
            return handler("POST", url, kwargs)

    monkeypatch.setattr(ioc_enrichment.httpx, "Client", _FakeHttpxClient)
    return captured


def test_hash_enrichment_malicious_virustotal(monkeypatch):
    vt_secret = "vt-super-secret-key-999"

    def handler(method: str, url: str, kwargs: Dict[str, Any]):
        if "virustotal.com/api/v3/files/" in url:
            assert kwargs["headers"]["x-apikey"] == vt_secret
            return _DummyResponse(
                200,
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 45,
                                "suspicious": 2,
                                "harmless": 0,
                                "undetected": 25,
                            },
                            "popular_threat_classification": {
                                "suggested_threat_label": "trojan.cobaltstrike/beacon"
                            },
                        }
                    }
                },
            )
        raise AssertionError(f"Unexpected outbound URL: {url}")

    captured = _patch_ioc_httpx(monkeypatch, handler)

    result = ioc_enrichment.enrich_ioc("hash", VALID_SHA256, vt_api_key=vt_secret)
    assert result.overall_verdict == "Malicious"
    assert len(result.sources) == 1
    assert len(captured) == 1
    assert "virustotal.com/api/v3/files/" in captured[0]["url"]

    by_source = {s.source: s for s in result.sources}
    assert by_source["VirusTotal"].verdict == "Malicious"
    assert by_source["VirusTotal"].details["malicious"] == 45
    assert by_source["VirusTotal"].details["total_engines"] == 72
    assert "trojan.cobaltstrike/beacon" in by_source["VirusTotal"].summary

    # Verify secret key never appears in serialized output
    serialized = json.dumps(result.model_dump())
    assert vt_secret not in serialized


def test_hash_enrichment_clean_virustotal(monkeypatch):
    def handler(method: str, url: str, kwargs: Dict[str, Any]):
        if "virustotal.com/api/v3/files/" in url:
            return _DummyResponse(
                200,
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 0,
                                "suspicious": 0,
                                "harmless": 60,
                                "undetected": 12,
                            }
                        }
                    }
                },
            )
        raise AssertionError(f"Unexpected outbound URL: {url}")

    captured = _patch_ioc_httpx(monkeypatch, handler)

    result = ioc_enrichment.enrich_ioc("hash", CLEAN_SHA256, vt_api_key="vt-clean-key")
    assert result.overall_verdict == "Clean"
    assert len(result.sources) == 1
    assert len(captured) == 1
    by_source = {s.source: s for s in result.sources}
    assert by_source["VirusTotal"].verdict == "Clean"


def test_public_ip_enrichment_abuseipdb_and_virustotal(monkeypatch):
    vt_secret = "vt-ip-secret-111"
    abuse_secret = "abuse-ip-secret-222"

    def handler(method: str, url: str, kwargs: Dict[str, Any]):
        if "api.abuseipdb.com/api/v2/check" in url:
            assert kwargs["headers"]["Key"] == abuse_secret
            assert kwargs["params"]["ipAddress"] == "45.33.32.156"
            return _DummyResponse(
                200,
                {
                    "data": {
                        "abuseConfidenceScore": 87,
                        "totalReports": 41,
                        "countryCode": "NL",
                        "isp": "Bulletproof Hosting BV",
                        "usageType": "Data Center/Web Hosting/Transit",
                        "domain": "badhost.example",
                    }
                },
            )
        if "virustotal.com/api/v3/ip_addresses/" in url:
            assert kwargs["headers"]["x-apikey"] == vt_secret
            return _DummyResponse(
                200,
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 2,
                                "suspicious": 1,
                                "harmless": 70,
                                "undetected": 15,
                            },
                            "as_owner": "Bulletproof AS",
                            "country": "NL",
                        }
                    }
                },
            )
        raise AssertionError(f"Unexpected outbound URL: {url}")

    captured = _patch_ioc_httpx(monkeypatch, handler)

    result = ioc_enrichment.enrich_ioc(
        "ip",
        "45.33.32.156",
        vt_api_key=vt_secret,
        abuseipdb_api_key=abuse_secret,
    )
    assert result.overall_verdict == "Malicious"
    assert len(result.sources) == 2
    assert len(captured) == 2
    by_source = {s.source: s for s in result.sources}
    assert set(by_source.keys()) == {"AbuseIPDB", "VirusTotal"}
    assert by_source["AbuseIPDB"].verdict == "Malicious"
    assert by_source["AbuseIPDB"].details["abuse_confidence_score"] == 87
    assert by_source["AbuseIPDB"].details["isp"] == "Bulletproof Hosting BV"
    assert by_source["AbuseIPDB"].details["country_code"] == "NL"
    assert by_source["VirusTotal"].verdict == "Suspicious"
    assert by_source["VirusTotal"].details["as_owner"] == "Bulletproof AS"

    serialized = json.dumps(result.model_dump())
    assert vt_secret not in serialized
    assert abuse_secret not in serialized


@pytest.mark.parametrize("private_ip", ["192.168.1.5", "127.0.0.1", "10.0.0.1", "172.16.0.10", "::1"])
def test_private_and_loopback_ips_skipped_with_zero_outbound_requests(monkeypatch, private_ip):
    def fail_handler(method: str, url: str, kwargs: Dict[str, Any]):
        raise AssertionError(f"Outbound HTTP request MUST NOT be made for private IP {private_ip}: {url}")

    captured = _patch_ioc_httpx(monkeypatch, fail_handler)

    result = ioc_enrichment.enrich_ioc(
        "ip",
        private_ip,
        vt_api_key="vt-should-not-be-used",
        abuseipdb_api_key="abuse-should-not-be-used",
    )
    assert captured == []
    assert result.overall_verdict == "Private IP"
    assert any("Local / Private IP" in s.summary for s in result.sources)


@pytest.mark.parametrize("bad_hash", ["abc123", "z" * 64, "a" * 63, "a" * 65, ""])
def test_invalid_sha256_rejected_before_outbound_requests(monkeypatch, bad_hash):
    def fail_handler(method: str, url: str, kwargs: Dict[str, Any]):
        raise AssertionError("Outbound HTTP request MUST NOT be made for invalid SHA-256")

    captured = _patch_ioc_httpx(monkeypatch, fail_handler)

    with pytest.raises(ValueError):
        ioc_enrichment.enrich_ioc("hash", bad_hash)
    assert captured == []


def test_api_keys_never_leaked_in_error_messages(monkeypatch):
    vt_secret = "vt-leak-check-secret-xyz"
    abuse_secret = "abuse-leak-check-secret-abc"

    def error_handler(method: str, url: str, kwargs: Dict[str, Any]):
        if "virustotal.com" in url:
            raise httpx.ConnectError(f"Connection failed while using {vt_secret}")
        if "abuseipdb.com" in url:
            raise httpx.ConnectError(f"Connection failed while using {abuse_secret}")
        return _DummyResponse(401, {"error": "unauthorized"})

    _patch_ioc_httpx(monkeypatch, error_handler)

    result = ioc_enrichment.enrich_ioc(
        "ip",
        "8.8.8.8",
        vt_api_key=vt_secret,
        abuseipdb_api_key=abuse_secret,
    )
    serialized = json.dumps(result.model_dump())
    assert vt_secret not in serialized
    assert abuse_secret not in serialized
    assert "<REDACTED>" in serialized


def test_post_ioc_enrich_endpoint_integration(monkeypatch):
    def fail_handler(method: str, url: str, kwargs: Dict[str, Any]):
        raise AssertionError(f"Unexpected outbound request without configured keys: {url}")

    captured = _patch_ioc_httpx(monkeypatch, fail_handler)

    # 1. Valid hash without keys -> VT skipped_no_key, zero outbound calls
    res = client.post(
        "/api/v1/ioc/enrich",
        json={"ioc_type": "hash", "value": VALID_SHA256},
    )
    assert res.status_code == 200
    assert captured == []
    parsed = IOCEnrichResponse.model_validate(res.json())
    assert parsed.ioc_type == "hash"
    assert parsed.overall_verdict == "Unknown"
    assert len(parsed.sources) == 1
    by_src = {s.source: s for s in parsed.sources}
    assert by_src["VirusTotal"].status == "skipped_no_key"

    # 2. Invalid hash -> HTTP 400
    res_bad = client.post(
        "/api/v1/ioc/enrich",
        json={"ioc_type": "hash", "value": "not-a-valid-sha256"},
    )
    assert res_bad.status_code == 400


def test_ti_api_key_virustotal_200_401_429(monkeypatch):
    vt_secret = "vt-live-test-secret-001"
    mode = {"status": 200}

    def handler(method: str, url: str, kwargs: Dict[str, Any]):
        assert url == "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8"
        assert kwargs["headers"]["x-apikey"] == vt_secret
        return _DummyResponse(mode["status"], {"data": {"id": "8.8.8.8"}})

    _patch_ioc_httpx(monkeypatch, handler)

    # 200 OK
    res_ok = ioc_enrichment.test_ti_api_key("virustotal", vt_secret)
    assert res_ok.ok is True
    assert res_ok.status_code == 200
    assert "valid" in res_ok.message.lower()
    assert vt_secret not in json.dumps(res_ok.model_dump())

    # 401 Unauthorized
    mode["status"] = 401
    res_401 = ioc_enrichment.test_ti_api_key("virustotal", vt_secret)
    assert res_401.ok is False
    assert res_401.status_code == 401
    assert "invalid" in res_401.message.lower()
    assert vt_secret not in json.dumps(res_401.model_dump())

    # 429 Rate Limit
    mode["status"] = 429
    res_429 = ioc_enrichment.test_ti_api_key("virustotal", vt_secret)
    assert res_429.ok is False
    assert res_429.status_code == 429
    assert "rate limit" in res_429.message.lower()
    assert vt_secret not in json.dumps(res_429.model_dump())


def test_ti_api_key_abuseipdb_200_401_and_network_error_no_leak(monkeypatch):
    abuse_secret = "abuse-live-test-secret-002"
    mode = {"kind": "200"}

    def handler(method: str, url: str, kwargs: Dict[str, Any]):
        assert url == "https://api.abuseipdb.com/api/v2/check"
        assert kwargs["params"] == {"ipAddress": "8.8.8.8", "maxAgeInDays": "1"}
        assert kwargs["headers"]["Key"] == abuse_secret
        if mode["kind"] == "200":
            return _DummyResponse(
                200,
                {"data": {"ipAddress": "8.8.8.8"}},
                headers={"X-RateLimit-Remaining": "997"},
            )
        if mode["kind"] == "401":
            return _DummyResponse(401, {"errors": [{"detail": "Authentication failed"}]})
        raise httpx.ConnectError(f"TLS handshake failed with key={abuse_secret}")

    _patch_ioc_httpx(monkeypatch, handler)

    # 200 OK with quota_remaining header
    res_ok = ioc_enrichment.test_ti_api_key("abuseipdb", abuse_secret)
    assert res_ok.ok is True
    assert res_ok.status_code == 200
    assert res_ok.quota_remaining == "997"
    assert abuse_secret not in json.dumps(res_ok.model_dump())

    # 401 Unauthorized
    mode["kind"] = "401"
    res_401 = ioc_enrichment.test_ti_api_key("abuseipdb", abuse_secret)
    assert res_401.ok is False
    assert res_401.status_code == 401
    assert "invalid" in res_401.message.lower()
    assert abuse_secret not in json.dumps(res_401.model_dump())

    # Network error — raw key MUST be redacted
    mode["kind"] = "err"
    res_err = ioc_enrichment.test_ti_api_key("abuseipdb", abuse_secret)
    assert res_err.ok is False
    assert res_err.status_code == 0
    serialized_err = json.dumps(res_err.model_dump())
    assert abuse_secret not in serialized_err
    assert "<REDACTED>" in serialized_err


def test_post_ioc_test_key_endpoint_integration(monkeypatch):
    vt_secret = "vt-endpoint-secret-xyz"
    abuse_secret = "abuse-endpoint-secret-abc"

    def handler(method: str, url: str, kwargs: Dict[str, Any]):
        if "virustotal.com" in url:
            return _DummyResponse(200, {"data": {"id": "8.8.8.8"}})
        if "abuseipdb.com" in url:
            return _DummyResponse(
                200,
                {"data": {"ipAddress": "8.8.8.8"}},
                headers={"X-RateLimit-Remaining": "842"},
            )
        return _DummyResponse(404, {})

    _patch_ioc_httpx(monkeypatch, handler)

    res_vt = client.post(
        "/api/v1/ioc/test-key",
        json={"provider": "virustotal", "api_key": vt_secret},
    )
    assert res_vt.status_code == 200
    parsed_vt = IOCTestKeyResponse.model_validate(res_vt.json())
    assert parsed_vt.ok is True
    assert parsed_vt.provider == "virustotal"
    assert vt_secret not in json.dumps(res_vt.json())

    res_abuse = client.post(
        "/api/v1/ioc/test-key",
        json={"provider": "abuseipdb", "api_key": abuse_secret},
    )
    assert res_abuse.status_code == 200
    parsed_abuse = IOCTestKeyResponse.model_validate(res_abuse.json())
    assert parsed_abuse.ok is True
    assert parsed_abuse.provider == "abuseipdb"
    assert parsed_abuse.quota_remaining == "842"
    assert abuse_secret not in json.dumps(res_abuse.json())
