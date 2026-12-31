"""Isolated mock-based unit tests for Phase 2A Deep Windows Security Posture Audit."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from backend.main import app
from backend.modules import agent_tools, posture_audit


def _make_completed(stdout: str = "", stderr: str = "", returncode: int = 0) -> SimpleNamespace:
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)


# ---------------------------------------------------------------------------
# 1. Rogue / MITM Proxy Root CA Detection (T1553.004)
# ---------------------------------------------------------------------------


def test_root_ca_detects_mitm_proxy_and_recent_self_signed():
    now = datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc)
    recent_date = (now - timedelta(days=10)).isoformat()
    old_date = (now - timedelta(days=400)).isoformat()

    mock_certs = [
        {
            "store": r"Cert:\LocalMachine\Root",
            "subject": "CN=Microsoft Root Certificate Authority 2011, O=Microsoft Corporation",
            "issuer": "CN=Microsoft Root Certificate Authority 2011, O=Microsoft Corporation",
            "friendly_name": "Microsoft Root",
            "thumbprint": "AAAA1111",
            "not_before": old_date,
            "not_after": "2036-03-22T00:00:00+00:00",
        },
        {
            "store": r"Cert:\CurrentUser\Root",
            "subject": "CN=PortSwigger CA, OU=PortSwigger CA, O=PortSwigger",
            "issuer": "CN=PortSwigger CA, OU=PortSwigger CA, O=PortSwigger",
            "friendly_name": "Burp Suite Proxy",
            "thumbprint": "BBBB2222",
            "not_before": old_date,
            "not_after": "2035-01-01T00:00:00+00:00",
        },
        {
            "store": r"Cert:\LocalMachine\Root",
            "subject": "CN=mitmproxy, O=mitmproxy",
            "issuer": "CN=mitmproxy, O=mitmproxy",
            "friendly_name": "mitmproxy",
            "thumbprint": "CCCC3333",
            "not_before": recent_date,
            "not_after": "2029-01-01T00:00:00+00:00",
        },
        {
            "store": r"Cert:\CurrentUser\Root",
            "subject": "CN=ShadowCorp Internal Root",
            "issuer": "CN=ShadowCorp Internal Root",
            "friendly_name": "ShadowCorp",
            "thumbprint": "DDDD4444",
            "not_before": recent_date,
            "not_after": "2028-01-01T00:00:00+00:00",
        },
    ]

    suspicious, findings = posture_audit._analyze_root_certificates(mock_certs, now_utc=now)

    assert len(suspicious) == 3
    thumbprints = {c["thumbprint"] for c in suspicious}
    assert thumbprints == {"BBBB2222", "CCCC3333", "DDDD4444"}
    assert "AAAA1111" not in thumbprints

    assert len(findings) == 3
    for f in findings:
        assert f["category"] == "root_ca"
        assert f["mitre_technique"] == "T1553.004"
    high_findings = [f for f in findings if f["severity"] == "high"]
    assert len(high_findings) == 2


# ---------------------------------------------------------------------------
# 2. VSS / bcdedit Ransomware Recovery Tampering Detection (T1490)
# ---------------------------------------------------------------------------


def test_vss_recovery_detects_bcdedit_ransomware_indicators():
    bcdedit_stdout = (
        "\nWindows Boot Loader\n"
        "-------------------\n"
        "identifier              {current}\n"
        "device                  partition=C:\n"
        "path                    \\WINDOWS\\system32\\winload.efi\n"
        "recoveryenabled         No\n"
        "bootstatuspolicy        IgnoreAllFailures\n"
    )
    shadow_json = json.dumps({"count": 0, "dates": []})

    fake_svc = MagicMock()
    fake_svc.status.return_value = "stopped"
    fake_svc.start_type.return_value = "manual"

    def _fake_run(cmd, **kwargs):
        assert kwargs.get("shell") is False
        assert kwargs.get("timeout", 99) <= 15
        if cmd[0].lower() == "bcdedit":
            return _make_completed(stdout=bcdedit_stdout, returncode=0)
        return _make_completed(stdout=shadow_json, returncode=0)

    with (
        patch("backend.modules.posture_audit.subprocess.run", side_effect=_fake_run),
        patch("backend.modules.posture_audit.psutil.win_service_get", return_value=fake_svc, create=True),
    ):
        vss_block, findings = posture_audit._audit_vss_recovery()

    assert vss_block["status"] == "ok"
    assert vss_block["recovery_enabled"] == "No"
    assert vss_block["boot_status_policy"] == "IgnoreAllFailures"
    assert vss_block["ransomware_tampering_detected"] is True
    assert vss_block["shadow_copy_count"] == 0

    t1490_findings = [f for f in findings if f["mitre_technique"] == "T1490"]
    assert len(t1490_findings) >= 1
    assert any(f["severity"] == "critical" for f in t1490_findings)


# ---------------------------------------------------------------------------
# 3. Non-Admin / AccessDenied / TimeoutExpired Graceful Degradation
# ---------------------------------------------------------------------------


def test_non_admin_access_denied_and_timeout_do_not_crash():
    # Case A: AccessDenied on bcdedit and Win32_ShadowCopy -> status == "restricted"
    def _access_denied_run(cmd, **kwargs):
        assert kwargs.get("shell") is False
        return _make_completed(
            stdout="",
            stderr="The boot configuration data store could not be opened. Access is denied.",
            returncode=1,
        )

    with (
        patch("backend.modules.posture_audit.subprocess.run", side_effect=_access_denied_run),
        patch("backend.modules.posture_audit.psutil.win_service_get", side_effect=PermissionError("Access denied"), create=True),
    ):
        vss_block, _ = posture_audit._audit_vss_recovery()
        root_block, _ = posture_audit._audit_root_ca()

    assert vss_block["status"] == "restricted"
    assert root_block["status"] == "restricted"

    # Case B: TimeoutExpired -> status == "error"
    def _timeout_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)

    with (
        patch("backend.modules.posture_audit.subprocess.run", side_effect=_timeout_run),
        patch("backend.modules.posture_audit.psutil.win_service_get", side_effect=OSError("fail"), create=True),
    ):
        vss_timeout_block, _ = posture_audit._audit_vss_recovery()
        root_timeout_block, _ = posture_audit._audit_root_ca()

    assert vss_timeout_block["status"] == "error"
    assert "timed out" in vss_timeout_block["error"].lower()
    assert root_timeout_block["status"] == "error"
    assert "timed out" in root_timeout_block["error"].lower()


# ---------------------------------------------------------------------------
# 4. PowerShell Logging Policies via Mocked winreg (Enabled vs Disabled)
# ---------------------------------------------------------------------------


def _make_fake_winreg(values_map: dict[tuple[str, str], object]):
    class _FakeKey:
        def __init__(self, subkey: str):
            self.subkey = subkey

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    fake_mod = MagicMock()
    fake_mod.HKEY_LOCAL_MACHINE = 0x80000002
    fake_mod.KEY_READ = 0x20019

    def _open_key(hive, subkey, reserved=0, access=0):
        # Allow open if any key in values_map matches subkey
        if any(k[0].lower() == subkey.lower() for k in values_map):
            return _FakeKey(subkey)
        raise FileNotFoundError(subkey)

    def _query_value(key_obj, val_name):
        for (sk, vn), val in values_map.items():
            if sk.lower() == key_obj.subkey.lower() and vn.lower() == val_name.lower():
                return (val, 4)
        raise FileNotFoundError(val_name)

    fake_mod.OpenKey.side_effect = _open_key
    fake_mod.QueryValueEx.side_effect = _query_value
    return fake_mod


def test_powershell_posture_winreg_enabled_and_disabled():
    ps_stdout_constrained = json.dumps(
        {"language_mode": "ConstrainedLanguage", "ps_v2_feature": "Disabled"}
    )

    # All logging enabled, PS v2 disabled -> zero findings
    enabled_reg = _make_fake_winreg(
        {
            (r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging"): 1,
            (r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging", "EnableModuleLogging"): 1,
            (r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "EnableTranscripting"): 1,
        }
    )
    with (
        patch.object(posture_audit, "winreg", enabled_reg),
        patch(
            "backend.modules.posture_audit.subprocess.run",
            return_value=_make_completed(stdout=ps_stdout_constrained, returncode=0),
        ),
    ):
        ps_block_on, findings_on = posture_audit._audit_powershell_posture()

    assert ps_block_on["status"] == "ok"
    assert ps_block_on["script_block_logging"] is True
    assert ps_block_on["module_logging"] is True
    assert ps_block_on["transcription"] is True
    assert ps_block_on["language_mode"] == "ConstrainedLanguage"
    assert ps_block_on["ps_v2_enabled"] is False
    assert findings_on == []

    # Logging disabled + PS v2 enabled -> T1059.001 findings
    ps_stdout_full = json.dumps({"language_mode": "FullLanguage", "ps_v2_feature": "Enabled"})
    disabled_reg = _make_fake_winreg(
        {
            (r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging"): 0,
            (r"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine", "PowerShellVersion"): "2.0",
        }
    )
    with (
        patch.object(posture_audit, "winreg", disabled_reg),
        patch(
            "backend.modules.posture_audit.subprocess.run",
            return_value=_make_completed(stdout=ps_stdout_full, returncode=0),
        ),
    ):
        ps_block_off, findings_off = posture_audit._audit_powershell_posture()

    assert ps_block_off["status"] == "ok"
    assert ps_block_off["script_block_logging"] is False
    assert ps_block_off["module_logging"] is False
    assert ps_block_off["transcription"] is False
    assert ps_block_off["language_mode"] == "FullLanguage"
    assert ps_block_off["ps_v2_enabled"] is True
    assert len(findings_off) == 4
    assert all(f["mitre_technique"] == "T1059.001" for f in findings_off)


# ---------------------------------------------------------------------------
# 5. FastAPI Endpoint Test: GET /api/v1/posture-audit
# ---------------------------------------------------------------------------


def test_posture_audit_endpoint_returns_expected_schema():
    mock_payload = {
        "timestamp": "2026-11-30T12:00:00+00:00",
        "risk_level": "high",
        "summary": {
            "total_findings": 1,
            "critical_count": 0,
            "high_count": 1,
            "medium_count": 0,
            "low_count": 0,
        },
        "root_ca": {
            "status": "ok",
            "stores_checked": [r"Cert:\LocalMachine\Root", r"Cert:\CurrentUser\Root"],
            "total_certs": 42,
            "local_machine_count": 41,
            "current_user_count": 1,
            "suspicious_count": 1,
            "suspicious_certs": [
                {
                    "store": r"Cert:\CurrentUser\Root",
                    "subject": "CN=PortSwigger CA",
                    "thumbprint": "BBBB2222",
                    "severity": "high",
                    "mitre_technique": "T1553.004",
                }
            ],
            "error": "",
        },
        "vss_recovery": {
            "status": "ok",
            "vss_service_status": "stopped",
            "vss_service_start_type": "manual",
            "shadow_copy_count": 2,
            "latest_shadow_copy": "2026-11-29T08:00:00+00:00",
            "recovery_enabled": "Yes",
            "boot_status_policy": "DisplayAllFailures",
            "ransomware_tampering_detected": False,
            "error": "",
        },
        "powershell_posture": {
            "status": "ok",
            "script_block_logging": True,
            "module_logging": True,
            "transcription": True,
            "language_mode": "ConstrainedLanguage",
            "ps_v2_enabled": False,
            "ps_v2_detail": "Disabled",
            "error": "",
        },
        "findings": [
            {
                "id": "root_ca_1",
                "category": "root_ca",
                "severity": "high",
                "title": "Rogue/Proxy Root CA detected: PortSwigger / Burp Suite",
                "detail": "Detected in Cert:\\CurrentUser\\Root",
                "mitre_technique": "T1553.004",
            }
        ],
    }

    client = TestClient(app)
    with patch("backend.main.scan_posture_audit", return_value=mock_payload):
        resp = client.get("/api/v1/posture-audit")

    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_level"] == "high"
    assert body["summary"]["total_findings"] == 1
    assert body["root_ca"]["suspicious_count"] == 1
    assert body["vss_recovery"]["ransomware_tampering_detected"] is False
    assert body["powershell_posture"]["language_mode"] == "ConstrainedLanguage"
    assert len(body["findings"]) == 1


# ---------------------------------------------------------------------------
# 6. AI Agent Tool Registration & Compact Execution (26th Read-Only Tool)
# ---------------------------------------------------------------------------


def test_agent_tool_inspect_security_posture_deep_registered_and_masked():
    assert "inspect_security_posture_deep" in agent_tools.READ_ONLY_TOOL_REGISTRY
    assert len(agent_tools.READ_ONLY_TOOL_REGISTRY) >= 26
    assert list(agent_tools.READ_ONLY_TOOL_REGISTRY.keys())[25] == "inspect_security_posture_deep"

    mock_scan_output = {
        "timestamp": "2026-11-30T12:00:00+00:00",
        "risk_level": "critical",
        "summary": {
            "total_findings": 1,
            "critical_count": 1,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
        },
        "root_ca": {
            "status": "ok",
            "total_certs": 10,
            "suspicious_count": 0,
            "suspicious_certs": [],
            "error": "",
        },
        "vss_recovery": {
            "status": "ok",
            "vss_service_status": "stopped",
            "vss_service_start_type": "disabled",
            "shadow_copy_count": 0,
            "latest_shadow_copy": None,
            "recovery_enabled": "No",
            "boot_status_policy": "IgnoreAllFailures",
            "ransomware_tampering_detected": True,
            "error": "",
        },
        "powershell_posture": {
            "status": "ok",
            "script_block_logging": False,
            "module_logging": False,
            "transcription": False,
            "language_mode": "FullLanguage",
            "ps_v2_enabled": False,
            "error": "",
        },
        "findings": [
            {
                "id": "vss_recovery_1",
                "category": "vss_recovery",
                "severity": "critical",
                "title": "Boot recovery disabled",
                "detail": r"Suspicious script under C:\Users\alice\AppData\Local\Temp\locker.ps1",
                "mitre_technique": "T1490",
            }
        ],
    }

    with patch("backend.modules.posture_audit.scan_posture_audit", return_value=mock_scan_output):
        result = agent_tools.execute_read_only_tool("inspect_security_posture_deep", {})

    assert "error" not in result
    assert result["risk_level"] == "critical"
    assert result["vss_recovery"]["ransomware_tampering_detected"] is True
    assert result["powershell_posture"]["script_block_logging"] is False
    assert "<REDACTED>" in result["findings"][0]["detail"]
    assert "alice" not in result["findings"][0]["detail"]
