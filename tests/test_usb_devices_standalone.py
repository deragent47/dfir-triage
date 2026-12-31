"""Isolated tests for Phase 4C: Standalone USB Devices scan endpoint & UI/scrollbar standardization."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest

import backend.main as main_mod
from backend.modules import usb_device_audit

ROOT_DIR = Path(__file__).resolve().parent.parent
INDEX_HTML_PATH = ROOT_DIR / "frontend" / "index.html"

SAMPLE_USB_SESSIONS: List[Dict[str, Any]] = [
    {
        "device_key": "SERIAL:4C5300012345",
        "brand": "SanDisk",
        "model": "Ultra USB 3.0",
        "friendly_name": "SanDisk Ultra USB 3.0",
        "device_label": "SanDisk Ultra USB 3.0",
        "vid": "0781",
        "pid": "5581",
        "serial_id": "4C5300012345",
        "drive_letters": ["E:"],
        "mountpoint": "E:\\",
        "currently_attached": True,
        "plugged_in_at": "2026-12-01T10:15:00Z",
        "unplugged_at": "",
        "duration_seconds": None,
        "status": "still_attached",
        "summary": "SanDisk Ultra USB 3.0 (C:\\Users\\alice\\Downloads\\tool.exe)",
    },
    {
        "device_key": "SERIAL:AA0011223344",
        "brand": "Kingston",
        "model": "DataTraveler 3.0",
        "friendly_name": "Kingston DataTraveler 3.0",
        "device_label": "Kingston DataTraveler 3.0",
        "vid": "0951",
        "pid": "1666",
        "serial_id": "AA0011223344",
        "drive_letters": ["F:"],
        "mountpoint": "F:\\",
        "currently_attached": False,
        "plugged_in_at": "2026-11-20T08:00:00Z",
        "unplugged_at": "2026-11-20T08:25:00Z",
        "duration_seconds": 1500,
        "status": "connected_and_removed",
        "summary": "Kingston DataTraveler 3.0 | Plugged in: 2026-11-20T08:00:00Z | Unplugged: 2026-11-20T08:25:00Z",
    },
]


def _make_fake_audit_result(sessions: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "attached_devices": [],
        "usb_storage_history": [],
        "pnp_events": [],
        "usb_sessions": sessions,
        "device_timeline": sessions,
        "removable_execution_hits": [],
        "findings": [],
        "execution_artifacts": [],
        "summary": {
            "usb_sessions_count": len(sessions),
            "still_attached_sessions_count": sum(1 for s in sessions if s.get("status") == "still_attached"),
        },
    }


def test_usb_devices_endpoint_72h(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: List[Any] = []

    def fake_audit(hours: Any = 72, **_kwargs: Any) -> Dict[str, Any]:
        calls.append(hours)
        return _make_fake_audit_result([SAMPLE_USB_SESSIONS[0]])

    monkeypatch.setattr(main_mod, "run_usb_device_audit", fake_audit)
    client = TestClient(main_mod.app)

    res = client.get("/api/v1/usb-devices?hours=72")
    assert res.status_code == 200
    data = res.json()

    assert calls == [72]
    assert data["status"] == "ok"
    assert data["hours"] == 72
    assert data["total"] == 1
    assert len(data["usb_devices"]) == 1
    assert len(data["sessions"]) == 1
    assert len(data["usb_sessions"]) == 1
    assert isinstance(data["scan_duration_sec"], (int, float))
    assert "<REDACTED>" in data["usb_devices"][0]["summary"]
    assert "alice" not in data["usb_devices"][0]["summary"]


def test_usb_devices_endpoint_all_zero_hours(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: List[Any] = []

    def fake_audit(hours: Any = 72, **_kwargs: Any) -> Dict[str, Any]:
        calls.append(hours)
        # All (hours=0) returns all historical sessions without time cutoff
        return _make_fake_audit_result(list(SAMPLE_USB_SESSIONS))

    monkeypatch.setattr(main_mod, "run_usb_device_audit", fake_audit)
    client = TestClient(main_mod.app)

    res = client.get("/api/v1/usb-devices?hours=0")
    assert res.status_code == 200
    data = res.json()

    assert calls == [0]
    assert data["status"] == "ok"
    assert data["hours"] == 0
    assert data["total"] == 2
    assert len(data["usb_devices"]) == 2
    assert {s["serial_id"] for s in data["usb_devices"]} == {"4C5300012345", "AA0011223344"}


@pytest.mark.parametrize("hours_val", [24, 168])
def test_usb_devices_endpoint_24h_and_168h(monkeypatch: pytest.MonkeyPatch, hours_val: int) -> None:
    calls: List[Any] = []

    def fake_audit(hours: Any = 72, **_kwargs: Any) -> Dict[str, Any]:
        calls.append(hours)
        return _make_fake_audit_result([SAMPLE_USB_SESSIONS[0]])

    monkeypatch.setattr(main_mod, "run_usb_device_audit", fake_audit)
    client = TestClient(main_mod.app)

    res = client.get(f"/api/v1/usb-devices?hours={hours_val}")
    assert res.status_code == 200
    data = res.json()

    assert calls == [hours_val]
    assert data["status"] == "ok"
    assert data["hours"] == hours_val
    assert data["total"] == 1


def test_usb_devices_endpoint_invalid_hours_returns_400() -> None:
    client = TestClient(main_mod.app)
    res = client.get("/api/v1/usb-devices?hours=999")
    assert res.status_code == 400


def test_get_pnp_device_events_unbounded_vs_bounded_xpath(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_cmds: List[List[str]] = []

    def fake_run(cmd: List[str], **_kwargs: Any) -> MagicMock:
        captured_cmds.append(cmd)
        proc = MagicMock()
        proc.returncode = 0
        proc.stdout = ""
        return proc

    monkeypatch.setattr(usb_device_audit.subprocess, "run", fake_run)

    # hours=0 -> All (no timediff filter in XPath)
    usb_device_audit.get_pnp_device_events(hours=0)
    assert len(captured_cmds) == 3
    for cmd in captured_cmds:
        q_arg = next(arg for arg in cmd if arg.startswith("/q:"))
        assert "timediff(@SystemTime)" not in q_arg

    # hours=None -> All (no timediff filter in XPath)
    captured_cmds.clear()
    usb_device_audit.get_pnp_device_events(hours=None)
    assert len(captured_cmds) == 3
    for cmd in captured_cmds:
        q_arg = next(arg for arg in cmd if arg.startswith("/q:"))
        assert "timediff(@SystemTime)" not in q_arg

    # hours=72 -> bounded timediff filter preserved
    captured_cmds.clear()
    usb_device_audit.get_pnp_device_events(hours=72)
    assert len(captured_cmds) == 3
    for cmd in captured_cmds:
        q_arg = next(arg for arg in cmd if arg.startswith("/q:"))
        assert f"timediff(@SystemTime) <= {72 * 3600 * 1000}" in q_arg


def test_frontend_usb_controls_scrollbars_and_js_syntax() -> None:
    html = INDEX_HTML_PATH.read_text(encoding="utf-8")

    # 1. USB Devices sub-tab time window selector (24h | 72h | 7d | All)
    assert 'data-usb-hours="24"' in html
    assert 'data-usb-hours="72"' in html
    assert 'data-usb-hours="168"' in html
    assert 'data-usb-hours="0"' in html
    assert 'class="usb-range-btn' in html

    # 2. Standalone Scan USB Devices button & endpoint call
    assert 'id="ev-usb-scan-btn"' in html
    assert "Scan USB Devices" in html
    assert "USB Cihazlarını Tara" in html
    assert "/api/v1/usb-devices?hours=" in html

    # 3. EN & TR i18n keys
    i18n_start = html.index("const I18N = {")
    en_start = html.index("en: {", i18n_start)
    tr_start = html.index("tr: {", en_start)
    i18n_end = html.index("};", tr_start)
    en_block = html[en_start:tr_start]
    tr_block = html[tr_start:i18n_end]
    for key in ("evUsbWindowAria", "evUsbScanBtn", "evUsbScanningBtn", "evUsbScanError"):
        assert f"{key}:" in en_block, f"Missing EN i18n key: {key}"
        assert f"{key}:" in tr_block, f"Missing TR i18n key: {key}"

    # 4. Global thin dark scrollbar standard (Chromium + Firefox)
    assert "scrollbar-width: thin;" in html
    assert "scrollbar-color: rgba(100, 116, 139, 0.55) rgba(15, 23, 42, 0.35);" in html
    assert "::-webkit-scrollbar {" in html
    assert "::-webkit-scrollbar-track {" in html
    assert "::-webkit-scrollbar-thumb {" in html
    assert "::-webkit-scrollbar-thumb:hover {" in html
    assert "::-webkit-scrollbar-corner {" in html

    # 5. JS syntax verification for ALL inline <script> blocks
    inline_scripts: List[str] = []
    for match in re.finditer(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", html, re.DOTALL | re.IGNORECASE):
        attrs = match.group("attrs") or ""
        if re.search(r"\bsrc\s*=", attrs, re.IGNORECASE):
            continue
        body = match.group("body") or ""
        if body.strip():
            inline_scripts.append(body)
    assert len(inline_scripts) >= 1

    node_bin = shutil.which("node")
    if node_bin:
        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, script_body in enumerate(inline_scripts):
                script_path = Path(tmpdir) / f"inline_script_{idx}.js"
                script_path.write_text(script_body, encoding="utf-8")
                proc = subprocess.run(
                    [node_bin, "--check", str(script_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert proc.returncode == 0, f"JS syntax error in script #{idx}:\n{proc.stderr}"
    else:
        from tests.test_ioc_sweep_ui import _validate_js_structure_python

        for script_body in inline_scripts:
            _validate_js_structure_python(script_body)
