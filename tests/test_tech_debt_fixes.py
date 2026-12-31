"""Isolated unit tests for the 4 technical debt fixes and start_dfir.bat hardening."""

from pathlib import Path
from unittest.mock import MagicMock

import psutil
import pytest

from backend.main import _count_refreshed_items, app
from backend.modules import agent_tools


# ---------------------------------------------------------------------------
# 1. signature_check refresh counter
# ---------------------------------------------------------------------------


def test_count_refreshed_items_signature_check_counts_files_and_handles_edge_cases():
    payload = {
        "files": [{"path": "a.exe"}, {"path": "b.exe"}, {"path": "c.exe"}],
        "drivers": [{"path": "drv1.sys"}],
    }
    assert _count_refreshed_items("signature_check", payload) == 3

    # Backward-compatible fallback to legacy "processes" key when "files" is absent
    assert (
        _count_refreshed_items(
            "signature_check", {"processes": [{"pid": 100}, {"pid": 200}]}
        )
        == 2
    )

    # Explicit empty "files" list returns 0 (does not raise)
    assert _count_refreshed_items("signature_check", {"files": [], "drivers": [{}]}) == 0

    # Malformed / None / non-list payloads safely return 0 without raising
    for bad_payload in (
        {},
        None,
        "not-a-dict",
        {"files": None},
        {"files": "invalid-string"},
        {"files": 42},
        {"files": {"nested": 1}, "processes": "also-invalid"},
        {"processes": None},
    ):
        assert _count_refreshed_items("signature_check", bad_payload) == 0


# ---------------------------------------------------------------------------
# 2. terminate_process remediation consistency (mocked psutil, zero OS side effects)
# ---------------------------------------------------------------------------


def test_execute_remediation_terminate_process_success(monkeypatch):
    mock_proc = MagicMock()
    mock_proc.name.return_value = "beacon_sim.exe"

    monkeypatch.setattr(agent_tools.psutil, "Process", lambda pid: mock_proc)

    res = agent_tools.execute_remediation_action(
        "terminate_process", {"pid": 42424, "process_name": "beacon_sim.exe"}
    )
    assert res["success"] is True
    assert res["action_type"] == "terminate_process"
    assert "42424" in res["message"]
    mock_proc.terminate.assert_called_once()


def test_execute_remediation_terminate_process_refuses_protected_and_invalid_pids(monkeypatch):
    def _should_not_be_called(pid):
        raise AssertionError(f"psutil.Process({pid}) should not be called for refused PIDs")

    monkeypatch.setattr(agent_tools.psutil, "Process", _should_not_be_called)

    # pid <= 4 must be refused
    for protected_pid in (-5, 0, 1, 4):
        res = agent_tools.execute_remediation_action(
            "terminate_process", {"pid": protected_pid, "process_name": "evil.exe"}
        )
        assert res["success"] is False
        assert res["action_type"] == "terminate_process"
        assert "pid <= 4" in res["message"].lower()

    # Invalid / missing / boolean PIDs must be refused cleanly
    for bad_pid in (None, "", "not-an-int", True, False):
        res = agent_tools.execute_remediation_action(
            "terminate_process", {"pid": bad_pid, "process_name": "evil.exe"}
        )
        assert res["success"] is False
        assert res["action_type"] == "terminate_process"
        assert "invalid pid" in res["message"].lower()


def test_execute_remediation_terminate_process_handles_access_denied_and_no_such_process(
    monkeypatch,
):
    # Case 1: AccessDenied when inspecting process
    def _raise_access_denied_inspect(pid):
        raise psutil.AccessDenied(pid)

    monkeypatch.setattr(agent_tools.psutil, "Process", _raise_access_denied_inspect)
    res_inspect_denied = agent_tools.execute_remediation_action(
        "terminate_process", {"pid": 55555, "process_name": "protected_app.exe"}
    )
    assert res_inspect_denied["success"] is False
    assert res_inspect_denied["action_type"] == "terminate_process"
    assert "access denied" in res_inspect_denied["message"].lower()

    # Case 2: AccessDenied when calling terminate()
    mock_proc_denied = MagicMock()
    mock_proc_denied.name.return_value = "elevated_app.exe"
    mock_proc_denied.terminate.side_effect = psutil.AccessDenied(55556)
    monkeypatch.setattr(agent_tools.psutil, "Process", lambda pid: mock_proc_denied)

    res_term_denied = agent_tools.execute_remediation_action(
        "terminate_process", {"pid": 55556, "process_name": "elevated_app.exe"}
    )
    assert res_term_denied["success"] is False
    assert res_term_denied["action_type"] == "terminate_process"
    assert "access denied" in res_term_denied["message"].lower()

    # Case 3: NoSuchProcess
    def _raise_no_such_process(pid):
        raise psutil.NoSuchProcess(pid)

    monkeypatch.setattr(agent_tools.psutil, "Process", _raise_no_such_process)
    res_missing = agent_tools.execute_remediation_action(
        "terminate_process", {"pid": 55557, "process_name": "gone.exe"}
    )
    assert res_missing["success"] is False
    assert res_missing["action_type"] == "terminate_process"
    assert "no longer running" in res_missing["message"].lower()


# ---------------------------------------------------------------------------
# 3. FastAPI version synchronization
# ---------------------------------------------------------------------------


def test_fastapi_app_version_is_2_7_0():
    assert app.version == "2.7.0"


# ---------------------------------------------------------------------------
# 4. start_dfir.bat zero-disk-footprint and dynamic port banner checks
# ---------------------------------------------------------------------------


def test_start_dfir_bat_disables_bytecode_and_uses_dynamic_port_banner():
    bat_path = Path(__file__).resolve().parent.parent / "start_dfir.bat"
    content = bat_path.read_text(encoding="utf-8")

    assert "set PYTHONDONTWRITEBYTECODE=1" in content
    assert "%PYTHON_CMD% -B run.py" in content
    assert "http://127.0.0.1:%PORT%" in content
    assert "http://127.0.0.1:8000" not in content
