"""Isolated mock-based unit tests for Phase 2C hierarchical process tree, endpoint, and agent tool."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional
from unittest.mock import patch

from fastapi.testclient import TestClient
import psutil

from backend.main import app
from backend.modules.agent_tools import (
    GET_PROCESS_TREE_SCHEMA,
    READ_ONLY_TOOL_REGISTRY,
    execute_read_only_tool,
    get_process_tree,
)
from backend.modules.process_tree import build_process_tree


class _MockProc:
    """Lightweight psutil.Process stand-in using .info dict."""

    def __init__(
        self,
        pid: int,
        ppid: int,
        name: str,
        exe: str = "",
        cmdline: Optional[List[str]] = None,
        username: str = "NT AUTHORITY\\SYSTEM",
        create_time: Optional[float] = 1700000000.0,
    ) -> None:
        self.info: Dict[str, Any] = {
            "pid": pid,
            "ppid": ppid,
            "name": name,
            "exe": exe,
            "cmdline": cmdline if cmdline is not None else [],
            "username": username,
            "create_time": create_time,
        }


def _find_node(nodes: List[Dict[str, Any]], pid: int) -> Optional[Dict[str, Any]]:
    for node in nodes:
        if node["pid"] == pid:
            return node
        found = _find_node(node.get("children") or [], pid)
        if found is not None:
            return found
    return None


def test_normal_tree_and_has_suspicious_descendant_propagation() -> None:
    """Normal parent-child hierarchy builds cleanly and propagates has_suspicious_descendant upward."""
    mock_procs = [
        _MockProc(100, 0, "explorer.exe", r"C:\Windows\explorer.exe", create_time=1000.0),
        _MockProc(200, 100, "notepad.exe", r"C:\Windows\System32\notepad.exe", create_time=1010.0),
        _MockProc(
            300,
            200,
            "dropper.exe",
            r"C:\Users\alice\AppData\Local\Temp\dropper.exe",
            cmdline=["dropper.exe", "--run"],
            username=r"DESKTOP-LAB\alice",
            create_time=1020.0,
        ),
        _MockProc(400, 0, "services.exe", r"C:\Windows\System32\services.exe", create_time=900.0),
        _MockProc(410, 400, "svchost.exe", r"C:\Windows\System32\svchost.exe", create_time=905.0),
    ]

    with patch("backend.modules.process_tree.psutil.process_iter", return_value=iter(mock_procs)):
        tree = build_process_tree()

    assert tree["timestamp"]
    summary = tree["summary"]
    assert summary["total_processes"] == 5
    assert summary["root_count"] == 2
    assert summary["suspicious_count"] == 1
    assert summary["max_depth"] == 3

    explorer = _find_node(tree["roots"], 100)
    notepad = _find_node(tree["roots"], 200)
    dropper = _find_node(tree["roots"], 300)
    services = _find_node(tree["roots"], 400)
    svchost = _find_node(tree["roots"], 410)

    assert explorer is not None and notepad is not None and dropper is not None
    assert explorer["suspicious"] is False
    assert explorer["has_suspicious_descendant"] is True
    assert explorer["risk_level"] == "clean"

    assert notepad["suspicious"] is False
    assert notepad["has_suspicious_descendant"] is True

    assert dropper["suspicious"] is True
    assert dropper["has_suspicious_descendant"] is False
    assert dropper["risk_level"] == "medium"
    assert any(f["mitre_technique"] == "T1204" for f in dropper["flags"])

    # Legitimate services.exe -> svchost.exe must remain clean
    assert services is not None and svchost is not None
    assert services["suspicious"] is False
    assert services["has_suspicious_descendant"] is False
    assert svchost["suspicious"] is False
    assert svchost["risk_level"] == "clean"


def test_office_to_encoded_powershell_flagged_high_t1059_001() -> None:
    """Office (winword.exe) -> powershell.exe -enc is flagged as high risk with T1059.001."""
    mock_procs = [
        _MockProc(
            1000,
            0,
            "WINWORD.EXE",
            r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            username=r"CORP\jdoe",
            create_time=2000.0,
        ),
        _MockProc(
            1050,
            1000,
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            cmdline=["powershell.exe", "-NoP", "-WindowStyle", "Hidden", "-enc", "SQBFAFgA"],
            username=r"CORP\jdoe",
            create_time=2005.0,
        ),
    ]

    with patch("backend.modules.process_tree.psutil.process_iter", return_value=iter(mock_procs)):
        tree = build_process_tree()

    assert tree["summary"]["suspicious_count"] == 1
    winword = _find_node(tree["roots"], 1000)
    ps = _find_node(tree["roots"], 1050)

    assert winword is not None and ps is not None
    assert winword["has_suspicious_descendant"] is True
    assert ps["suspicious"] is True
    assert ps["risk_level"] == "high"
    mitre_codes = {f["mitre_technique"] for f in ps["flags"]}
    assert "T1059.001" in mitre_codes
    assert all(f["severity"] == "high" for f in ps["flags"])


def test_wrong_parent_svchost_detected_t1036() -> None:
    """explorer.exe -> svchost.exe triggers high-risk T1036 masquerading flag."""
    mock_procs = [
        _MockProc(500, 0, "explorer.exe", r"C:\Windows\explorer.exe", create_time=3000.0),
        _MockProc(
            555,
            500,
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            cmdline=["svchost.exe", "-k", "netsvcs"],
            create_time=3010.0,
        ),
    ]

    with patch("backend.modules.process_tree.psutil.process_iter", return_value=iter(mock_procs)):
        tree = build_process_tree()

    svchost = _find_node(tree["roots"], 555)
    assert svchost is not None
    assert svchost["suspicious"] is True
    assert svchost["risk_level"] == "high"
    assert any(f["mitre_technique"] == "T1036" and f["severity"] == "high" for f in svchost["flags"])


def test_pid_reuse_self_parent_and_cycle_safe_without_recursion_error() -> None:
    """PID reuse (parent newer than child by >1s), pid==ppid, and A<->B cycle separate safely."""
    mock_procs = [
        # PID reuse: parent PID 10 created at t=5000, child PID 20 created earlier at t=1000
        # Because PID 10 is NOT the real parent of PID 20, svchost.exe (PID 20) must become an orphan root
        # and must NOT be falsely flagged as explorer.exe -> svchost.exe.
        _MockProc(10, 0, "explorer.exe", r"C:\Windows\explorer.exe", create_time=5000.0),
        _MockProc(20, 10, "svchost.exe", r"C:\Windows\System32\svchost.exe", create_time=1000.0),
        # Self-parent: pid == ppid
        _MockProc(30, 30, "selfie.exe", r"C:\Tools\selfie.exe", create_time=2000.0),
        # 2-node cycle: 40 -> 41 -> 40 (same create_time so PID reuse doesn't break it)
        _MockProc(40, 41, "cycle_a.exe", r"C:\Tools\cycle_a.exe", create_time=2500.0),
        _MockProc(41, 40, "cycle_b.exe", r"C:\Tools\cycle_b.exe", create_time=2500.0),
    ]

    with patch("backend.modules.process_tree.psutil.process_iter", return_value=iter(mock_procs)):
        tree = build_process_tree()

    assert tree["summary"]["total_processes"] == 5
    root_pids = {r["pid"] for r in tree["roots"]}
    # PID 10 (root), PID 20 (orphaned by PID reuse), PID 30 (self-parent), PID 40 (cycle breaker)
    assert {10, 20, 30, 40}.issubset(root_pids)

    # Orphaned svchost.exe must NOT be flagged with false parent explorer.exe
    svchost = _find_node(tree["roots"], 20)
    assert svchost is not None
    assert svchost["suspicious"] is False

    # Cycle child 41 is attached cleanly under 40 without infinite recursion
    cycle_a = _find_node(tree["roots"], 40)
    assert cycle_a is not None
    assert [c["pid"] for c in cycle_a["children"]] == [41]


def test_access_denied_and_no_such_process_handled_gracefully() -> None:
    """AccessDenied, NoSuchProcess, and ZombieProcess errors during enumeration never crash."""

    class _RestrictedProc:
        def __init__(self, pid: int, fail_pid: bool = False) -> None:
            self._pid = pid
            self._fail_pid = fail_pid

        @property
        def pid(self) -> int:
            if self._fail_pid:
                raise psutil.NoSuchProcess(self._pid)
            return self._pid

        def ppid(self) -> int:
            raise psutil.AccessDenied(self._pid)

        def name(self) -> str:
            return "protected.exe"

        def exe(self) -> str:
            raise psutil.AccessDenied(self._pid)

        def cmdline(self) -> List[str]:
            raise psutil.AccessDenied(self._pid)

        def username(self) -> str:
            raise psutil.AccessDenied(self._pid)

        def create_time(self) -> float:
            raise psutil.ZombieProcess(self._pid)

    def _flaky_iter(_attrs: Any = None):
        yield _MockProc(1, 0, "System", create_time=100.0)
        yield _RestrictedProc(2, fail_pid=True)
        yield _RestrictedProc(3, fail_pid=False)
        raise psutil.NoSuchProcess(999)

    with patch("backend.modules.process_tree.psutil.process_iter", side_effect=_flaky_iter):
        tree = build_process_tree()

    assert tree["summary"]["total_processes"] == 2
    proc3 = _find_node(tree["roots"], 3)
    assert proc3 is not None
    assert proc3["name"] == "protected.exe"
    assert proc3["exe"] == ""
    assert proc3["cmdline"] == ""
    assert proc3["create_time"] is None


def test_api_endpoint_and_agent_tool_redaction() -> None:
    """GET /api/v1/process-tree works via TestClient and get_process_tree tool redacts user paths/names."""
    mock_procs = [
        _MockProc(
            10,
            0,
            "services.exe",
            r"C:\Windows\System32\services.exe",
            username=r"NT AUTHORITY\SYSTEM",
            create_time=1000.0,
        ),
        _MockProc(
            20,
            0,
            "WINWORD.EXE",
            r"C:\Users\secretuser\Downloads\WINWORD.EXE",
            cmdline=[r"C:\Users\secretuser\Downloads\WINWORD.EXE", r"C:\Users\secretuser\Desktop\invoice.docx"],
            username=r"WORKSTATION\secretuser",
            create_time=1100.0,
        ),
        _MockProc(
            21,
            20,
            "powershell.exe",
            r"C:\Users\secretuser\AppData\Local\Temp\powershell.exe",
            cmdline=[
                "powershell.exe",
                "-enc",
                "QQBC",
                r"C:\Users\secretuser\Documents\payload.ps1",
            ],
            username=r"WORKSTATION\secretuser",
            create_time=1105.0,
        ),
    ]

    # 1. FastAPI GET /api/v1/process-tree
    client = TestClient(app)
    with patch("backend.modules.process_tree.psutil.process_iter", return_value=iter(mock_procs)):
        resp = client.get("/api/v1/process-tree")

    assert resp.status_code == 200
    body = resp.json()
    assert body["summary"]["total_processes"] == 3
    assert body["summary"]["suspicious_count"] == 1
    assert len(body["roots"]) == 2

    # 2. Agent tool registration (27th read-only tool) and schema
    assert len(READ_ONLY_TOOL_REGISTRY) == 27
    assert "get_process_tree" in READ_ONLY_TOOL_REGISTRY
    assert GET_PROCESS_TREE_SCHEMA["name"] == "get_process_tree"
    assert GET_PROCESS_TREE_SCHEMA["parameters"]["type"] == "object"

    # 3. Agent tool execution via execute_read_only_tool with <REDACTED> masking & clean branch pruning
    with patch("backend.modules.process_tree.psutil.process_iter", return_value=iter(mock_procs)):
        tool_out = execute_read_only_tool("get_process_tree", {})

    assert tool_out["summary"]["total_processes"] == 3
    assert tool_out["summary"]["suspicious_count"] == 1
    # Clean root (services.exe PID 10) must be pruned from compact AI output
    assert len(tool_out["suspicious_roots"]) == 1
    assert tool_out["suspicious_roots"][0]["pid"] == 20

    serialized = json.dumps(tool_out)
    assert "secretuser" not in serialized
    assert "<REDACTED>" in tool_out["suspicious_roots"][0]["exe"]
    assert "<REDACTED>" in tool_out["suspicious_roots"][0]["cmdline"]
    assert "<REDACTED>" in tool_out["suspicious_roots"][0]["username"]

    ps_node = tool_out["suspicious_roots"][0]["children"][0]
    assert ps_node["pid"] == 21
    assert "<REDACTED>" in ps_node["exe"]
    assert "<REDACTED>" in ps_node["cmdline"]
    assert "<REDACTED>" in ps_node["username"]
