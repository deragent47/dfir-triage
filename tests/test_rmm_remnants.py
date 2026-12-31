"""Isolated unit, FastAPI endpoint, UI, i18n, and JS syntax tests for Phase 3D RMM & Tunnel Remnants."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.main import app
from backend.modules import rmm_remnants


FRONTEND_HTML_PATH = Path(__file__).resolve().parent.parent / "frontend" / "index.html"

REQUIRED_RMM_I18N_KEYS = (
    "anomSubtabRmm",
    "anomSubtabRmmRemnantBadge",
    "rmmRemnantsTitle",
    "rmmCountLabel",
    "rmmShowingCountLabel",
    "rmmRemnantsAskAiBtn",
    "rmmRemnantsAskAiTooltip",
    "rmmKpiDetected",
    "rmmKpiRemnants",
    "rmmKpiInstalled",
    "rmmKpiTunnels",
    "rmmFilterAll",
    "rmmFilterRemnants",
    "rmmFilterInstalled",
    "rmmFilterRmm",
    "rmmFilterTunnel",
    "rmmSearchPlaceholder",
    "rmmColToolCategory",
    "rmmColStatus",
    "rmmColMitre",
    "rmmColArtifacts",
    "rmmCatRmm",
    "rmmCatTunnel",
    "rmmStatusRemnant",
    "rmmStatusInstalled",
    "rmmLayerUninstall",
    "rmmLayerRegistry",
    "rmmLayerService",
    "rmmLayerFolder",
    "rmmOrphanedTag",
    "rmmEmptyInitial",
    "rmmEmptyClean",
    "rmmEmptyFiltered",
    "rmmScanError",
    "rmmAskAiPrompt",
    "rmmAskAiNoDataPrompt",
)


# ---------------------------------------------------------------------------
# In-Memory Fake Registry & Filesystem Helpers (Zero Real Disk/Regedit Access)
# ---------------------------------------------------------------------------


class _FakeRegKey:
    def __init__(self, hive: int, path: str, subkeys: Optional[List[str]] = None, values: Optional[Dict[str, Any]] = None):
        self.hive = hive
        self.path = path
        self.subkeys = list(subkeys or [])
        self.values = dict(values or {})


class _FakeWinreg:
    HKEY_LOCAL_MACHINE = 0x80000002
    HKEY_CURRENT_USER = 0x80000001
    KEY_READ = 0x20019

    def __init__(
        self,
        keys: Optional[Dict[Tuple[int, str], _FakeRegKey]] = None,
        permission_denied_paths: Optional[set[Tuple[int, str]]] = None,
    ):
        self._keys: Dict[Tuple[int, str], _FakeRegKey] = {}
        for (h, p), val in (keys or {}).items():
            self._keys[(h, p.lower())] = val
        self._denied = {(h, p.lower()) for (h, p) in (permission_denied_paths or set())}

    def OpenKey(self, hive: int, sub_key: str, reserved: int = 0, access: int = 0) -> _FakeRegKey:
        lookup = (hive, sub_key.lower())
        if lookup in self._denied:
            raise PermissionError(f"Access denied: {sub_key}")
        if lookup not in self._keys:
            raise FileNotFoundError(f"Registry key not found: {sub_key}")
        return self._keys[lookup]

    def CloseKey(self, key: _FakeRegKey) -> None:
        return None

    def EnumKey(self, key: _FakeRegKey, index: int) -> str:
        if index < 0 or index >= len(key.subkeys):
            raise OSError("No more data is available")
        return key.subkeys[index]

    def QueryValueEx(self, key: _FakeRegKey, name: str) -> Tuple[Any, int]:
        if name not in key.values:
            raise FileNotFoundError(f"Value not found: {name}")
        return key.values[name], 1

    def QueryInfoKey(self, key: _FakeRegKey) -> Tuple[int, int, int]:
        return (len(key.subkeys), len(key.values), 0)


class _FakeDirEntry:
    def __init__(self, name: str, mtime: float = 1733000000.0):
        self.name = name
        self._mtime = mtime

    def stat(self, *, follow_symlinks: bool = False) -> Any:
        return SimpleNamespace(st_mtime=self._mtime)


class _FakeScandirCtx:
    def __init__(self, entries: List[_FakeDirEntry]):
        self._entries = entries

    def __enter__(self):
        return iter(self._entries)

    def __exit__(self, exc_type, exc, tb):
        return False


def _run_isolated_scan(
    fake_reg: _FakeWinreg,
    existing_paths: set[str],
    folder_entries: Optional[Dict[str, List[_FakeDirEntry]]] = None,
    env_override: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    norm_existing = {p.lower() for p in existing_paths}
    norm_folders = {k.lower(): v for k, v in (folder_entries or {}).items()}
    env_map = env_override or {
        "ProgramData": r"C:\ProgramData",
        "APPDATA": r"C:\Users\analyst\AppData\Roaming",
        "LOCALAPPDATA": r"C:\Users\analyst\AppData\Local",
        "SystemRoot": r"C:\Windows",
    }

    def _fake_exists(path: str) -> bool:
        return str(path).lower() in norm_existing

    def _fake_scandir(path: str):
        key = str(path).lower()
        if key not in norm_folders:
            raise FileNotFoundError(path)
        return _FakeScandirCtx(norm_folders[key])

    with (
        patch.object(rmm_remnants, "winreg", fake_reg),
        patch.object(rmm_remnants.os.path, "exists", side_effect=_fake_exists),
        patch.object(rmm_remnants.os, "scandir", side_effect=_fake_scandir),
        patch.object(rmm_remnants.os.path, "getmtime", return_value=1733000000.0),
        patch.dict(rmm_remnants.os.environ, env_map, clear=True),
    ):
        return rmm_remnants.scan_rmm_remnants()


# ---------------------------------------------------------------------------
# 1. Installed RMM Tool -> active_installed + T1219
# ---------------------------------------------------------------------------


def test_installed_rmm_tool_detected_as_active_installed():
    hklm = _FakeWinreg.HKEY_LOCAL_MACHINE
    uninstall_base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    fake_reg = _FakeWinreg(
        keys={
            (hklm, uninstall_base): _FakeRegKey(hklm, uninstall_base, subkeys=["AnyDesk", "GoogleChrome"]),
            (hklm, f"{uninstall_base}\\AnyDesk"): _FakeRegKey(
                hklm,
                f"{uninstall_base}\\AnyDesk",
                values={
                    "DisplayName": "AnyDesk",
                    "InstallLocation": r"C:\Program Files (x86)\AnyDesk",
                    "UninstallString": r'"C:\Program Files (x86)\AnyDesk\AnyDesk.exe" --uninstall',
                    "DisplayIcon": r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe,0",
                },
            ),
            # Noise entry: non-RMM software must be completely ignored
            (hklm, f"{uninstall_base}\\GoogleChrome"): _FakeRegKey(
                hklm,
                f"{uninstall_base}\\GoogleChrome",
                values={"DisplayName": "Google Chrome", "InstallLocation": r"C:\Program Files\Google\Chrome"},
            ),
        }
    )

    result = _run_isolated_scan(
        fake_reg=fake_reg,
        existing_paths={r"C:\Program Files (x86)\AnyDesk", r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe"},
    )

    assert result["status"] == "ok"
    assert result["summary"]["total_tools_detected"] == 1
    assert result["summary"]["active_installed"] == 1
    assert result["summary"]["remnant_uninstalled"] == 0
    assert result["summary"]["rmm_count"] == 1
    assert result["summary"]["tunnel_count"] == 0

    finding = result["findings"][0]
    assert finding["tool_name"] == "AnyDesk"
    assert finding["category"] == "rmm"
    assert finding["status"] == "active_installed"
    assert finding["mitre_techniques"] == ["T1219"]
    assert finding["severity"] in ("medium", "low")
    assert any(a["layer"] == "uninstall" and a["binary_exists"] is True for a in finding["artifacts"])


# ---------------------------------------------------------------------------
# 2. Uninstalled RMM Remnant (Regedit + AppData + Orphaned Service) -> T1219, T1070.004
# ---------------------------------------------------------------------------


def test_uninstalled_rmm_remnant_with_orphaned_service_and_folder():
    hklm = _FakeWinreg.HKEY_LOCAL_MACHINE
    hkcu = _FakeWinreg.HKEY_CURRENT_USER
    svc_root = r"SYSTEM\CurrentControlSet\Services"

    fake_reg = _FakeWinreg(
        keys={
            (hkcu, r"SOFTWARE\AnyDesk"): _FakeRegKey(hkcu, r"SOFTWARE\AnyDesk", values={"id": "123456"}),
            (hklm, svc_root): _FakeRegKey(hklm, svc_root, subkeys=["AnyDesk"]),
            (hklm, f"{svc_root}\\AnyDesk"): _FakeRegKey(
                hklm,
                f"{svc_root}\\AnyDesk",
                values={
                    "DisplayName": "AnyDesk Service",
                    "ImagePath": r'"C:\Program Files (x86)\AnyDesk\AnyDesk.exe" --service',
                },
            ),
        }
    )

    appdata_anydesk = r"C:\Users\analyst\AppData\Roaming\AnyDesk"
    result = _run_isolated_scan(
        fake_reg=fake_reg,
        # Binary on disk is DELETED (not in existing_paths), only profile folder exists
        existing_paths={appdata_anydesk},
        folder_entries={
            appdata_anydesk: [_FakeDirEntry("ad.trace.log"), _FakeDirEntry("service.conf")],
        },
    )

    assert result["summary"]["total_tools_detected"] == 1
    assert result["summary"]["remnant_uninstalled"] == 1
    assert result["summary"]["active_installed"] == 0

    finding = result["findings"][0]
    assert finding["tool_name"] == "AnyDesk"
    assert finding["category"] == "rmm"
    assert finding["status"] == "remnant_uninstalled"
    assert finding["severity"] == "high"
    assert finding["mitre_techniques"] == ["T1219", "T1070.004"]

    layers = {a["layer"] for a in finding["artifacts"]}
    assert {"registry", "service", "folder"}.issubset(layers)
    svc_art = next(a for a in finding["artifacts"] if a["layer"] == "service")
    assert svc_art["orphaned"] is True
    assert svc_art["binary_exists"] is False


# ---------------------------------------------------------------------------
# 3. Tunneling Tool Remnant -> category == "tunnel" + T1572 (+ T1070.004)
# ---------------------------------------------------------------------------


def test_tunnel_tool_remnant_detected_with_t1572():
    hkcu = _FakeWinreg.HKEY_CURRENT_USER
    fake_reg = _FakeWinreg(
        keys={
            (hkcu, r"SOFTWARE\ngrok"): _FakeRegKey(hkcu, r"SOFTWARE\ngrok", values={"authtoken": "redacted"}),
        }
    )
    local_ngrok = r"C:\Users\analyst\AppData\Local\ngrok"

    result = _run_isolated_scan(
        fake_reg=fake_reg,
        existing_paths={local_ngrok},
        folder_entries={local_ngrok: [_FakeDirEntry("ngrok.yml")]},
    )

    assert result["summary"]["total_tools_detected"] == 1
    assert result["summary"]["tunnel_count"] == 1
    assert result["summary"]["rmm_count"] == 0
    assert result["summary"]["remnant_uninstalled"] == 1

    finding = result["findings"][0]
    assert finding["tool_name"] == "Ngrok"
    assert finding["category"] == "tunnel"
    assert finding["status"] == "remnant_uninstalled"
    assert "T1572" in finding["mitre_techniques"]
    assert "T1070.004" in finding["mitre_techniques"]


# ---------------------------------------------------------------------------
# 4. User Profile Path Masking (<REDACTED>)
# ---------------------------------------------------------------------------


def test_user_profile_paths_are_redacted():
    raw = r"C:\Users\analyst\AppData\Roaming\AnyDesk"
    assert rmm_remnants.mask_user_path(raw) == r"C:\Users\<REDACTED>\AppData\Roaming\AnyDesk"

    fake_reg = _FakeWinreg(keys={})
    result = _run_isolated_scan(
        fake_reg=fake_reg,
        existing_paths={raw},
        folder_entries={raw: [_FakeDirEntry("connection_trace.txt")]},
    )

    assert len(result["findings"]) == 1
    art = result["findings"][0]["artifacts"][0]
    assert art["location"] == r"C:\Users\<REDACTED>\AppData\Roaming\AnyDesk"
    assert "analyst" not in str(result).lower()


# ---------------------------------------------------------------------------
# 5. PermissionError / FileNotFoundError Resilience
# ---------------------------------------------------------------------------


def test_permission_and_file_not_found_errors_handled_gracefully():
    hklm = _FakeWinreg.HKEY_LOCAL_MACHINE
    hkcu = _FakeWinreg.HKEY_CURRENT_USER
    fake_reg = _FakeWinreg(
        keys={},
        permission_denied_paths={
            (hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (hklm, r"SYSTEM\CurrentControlSet\Services"),
            (hkcu, r"SOFTWARE\AnyDesk"),
            (hklm, r"SOFTWARE\TeamViewer"),
        },
    )

    def _raise_perm(_path: str):
        raise PermissionError("Access denied to directory")

    with (
        patch.object(rmm_remnants, "winreg", fake_reg),
        patch.object(rmm_remnants.os.path, "exists", side_effect=_raise_perm),
        patch.object(rmm_remnants.os, "scandir", side_effect=_raise_perm),
        patch.dict(
            rmm_remnants.os.environ,
            {
                "ProgramData": r"C:\ProgramData",
                "APPDATA": r"C:\Users\analyst\AppData\Roaming",
                "LOCALAPPDATA": r"C:\Users\analyst\AppData\Local",
            },
            clear=True,
        ),
    ):
        result = rmm_remnants.scan_rmm_remnants()

    assert result["status"] == "ok"
    assert result["summary"]["total_tools_detected"] == 0
    assert result["findings"] == []


# ---------------------------------------------------------------------------
# 6. GET /api/v1/rmm-remnants FastAPI TestClient Test
# ---------------------------------------------------------------------------


def test_rmm_remnants_fastapi_endpoint():
    mock_payload = {
        "status": "ok",
        "scan_duration_sec": 0.012,
        "summary": {
            "total_tools_detected": 1,
            "active_installed": 0,
            "remnant_uninstalled": 1,
            "rmm_count": 0,
            "tunnel_count": 1,
            "total_artifacts": 1,
        },
        "findings": [
            {
                "tool_name": "Cloudflared (Argo Tunnel)",
                "category": "tunnel",
                "status": "remnant_uninstalled",
                "severity": "high",
                "mitre_techniques": ["T1572", "T1070.004"],
                "artifacts": [
                    {
                        "layer": "folder",
                        "location": r"C:\Users\<REDACTED>\AppData\Local\cloudflared",
                        "path": r"C:\Users\<REDACTED>\AppData\Local\cloudflared",
                        "binary_exists": None,
                        "orphaned": False,
                        "detail": "Folder in %LOCALAPPDATA%",
                    }
                ],
                "evidence_summary": "Uninstalled remnant [folder:1]",
            }
        ],
    }

    with patch("backend.main.scan_rmm_remnants", return_value=mock_payload) as mock_scan:
        client = TestClient(app)
        resp = client.get("/api/v1/rmm-remnants")

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["summary"]["remnant_uninstalled"] == 1
    assert body["findings"][0]["tool_name"] == "Cloudflared (Argo Tunnel)"
    mock_scan.assert_called_once()


# ---------------------------------------------------------------------------
# 7. UI Structural, i18n, and All Inline <script> JS Syntax Validation Tests
# ---------------------------------------------------------------------------


def _read_frontend_html() -> str:
    return FRONTEND_HTML_PATH.read_text(encoding="utf-8")


def _extract_inline_scripts(html: str) -> List[str]:
    scripts: List[str] = []
    for match in re.finditer(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", html, re.DOTALL | re.IGNORECASE):
        attrs = match.group("attrs") or ""
        if re.search(r"\bsrc\s*=", attrs, re.IGNORECASE):
            continue
        scripts.append(match.group("body") or "")
    return scripts


def test_frontend_tab_process_has_4th_rmm_subtab_and_wiring():
    html = _read_frontend_html()

    # Top-level tab count must remain 6
    tab_panels = re.findall(r'<section\s+id="tab-[^"]+"\s+class="tab-panel', html)
    assert len(tab_panels) == 6

    tab_proc_match = re.search(r'<section\s+id="tab-process"[^>]*>(.*?)</section>', html, re.DOTALL)
    assert tab_proc_match is not None
    tab_proc_html = tab_proc_match.group(1)

    # 4 subtabs in tab-process: findings, persist, exec, rmm
    subtabs = re.findall(r'data-anom-subtab="([^"]+)"', tab_proc_html)
    assert subtabs == ["findings", "persist", "exec", "rmm"]

    for required_fragment in (
        'id="anom-subtab-btn-rmm"',
        'id="anom-subtab-rmm-count"',
        'id="anom-subtab-rmm-remnants"',
        'id="anom-subpanel-rmm"',
        'id="rmm-remnants-count-label"',
        'id="rmm-remnants-ask-ai-btn"',
        'id="rmm-remnants-kpi-total"',
        'id="rmm-remnants-kpi-remnants"',
        'id="rmm-remnants-kpi-active"',
        'id="rmm-remnants-kpi-tunnels"',
        'id="rmm-remnants-search-input"',
        'id="rmm-remnants-table"',
        'id="rmm-remnants-tbody"',
        'id="rmm-remnants-pagination"',
    ):
        assert required_fragment in tab_proc_html, f"Missing {required_fragment} in tab-process"

    # Separate "Scan RMM & Tunnels" button must be removed from the sub-tab
    assert 'id="rmm-remnants-scan-btn"' not in tab_proc_html
    assert "Scan RMM &amp; Tunnels" not in tab_proc_html

    assert "/api/v1/rmm-remnants" in html
    assert "window.dfirScanState.rmmRemnants" in html
    assert "window.dfirScanState.module_freshness.rmm_remnants" in html

    # Verify Run Anomaly Scan automatically triggers error-isolated RMM scan
    anom_scan_start = html.index("async function runAnomalyScan()")
    anom_scan_end = html.index("catch (err)", anom_scan_start)
    anom_scan_block = html[anom_scan_start:anom_scan_end]
    assert "runRmmRemnantsScan()" in anom_scan_block
    assert "resetTablePage('anomRmm')" in anom_scan_block

    # Verify standard pagination (25/50/100/200, direct page input, anomRmm state)
    assert "const TABLE_PAGINATION_SIZES = [25, 50, 100, 200];" in html
    assert "const TABLE_PAGINATION_DEFAULT_SIZE = 25;" in html
    assert "anomRmm: { page: 1, pageSize: TABLE_PAGINATION_DEFAULT_SIZE }" in html
    assert "pageInput.type = 'number'" in html

    # Verify renderRmmRemnants uses formatMitreTooltip, escapeHtml, and standard pagination
    render_start = html.index("function renderRmmRemnants()")
    render_end = html.index("function buildRmmRemnantsAskAiPrompt()", render_start)
    render_block = html[render_start:render_end]
    assert "formatMitreTooltip(" in render_block
    assert "escapeHtml(" in render_block
    assert "paginateRows('anomRmm'" in render_block
    assert "renderPaginationBar('rmm-remnants-pagination', 'anomRmm'" in render_block

    # Verify runRmmRemnantsScan fetches /api/v1/rmm-remnants and resets loading in finally
    scan_start = html.index("async function runRmmRemnantsScan()")
    scan_end = html.index("if (rmmAskAiBtn)", scan_start)
    scan_block = html[scan_start:scan_end]
    assert "/api/v1/rmm-remnants" in scan_block
    assert "resetTablePage('anomRmm')" in scan_block
    assert "finally {" in scan_block
    assert "setRmmRemnantsLoading(false)" in scan_block

    # Verify filter, search, and sort handlers reset pagination to page 1
    handlers_end = html.index("renderRmmRemnants();\n\n    // =========================================================================\n    // Module 5:", scan_end)
    handlers_block = html[scan_end:handlers_end]
    assert handlers_block.count("resetTablePage('anomRmm')") >= 3


def test_frontend_rmm_i18n_keys_complete_for_en_and_tr():
    html = _read_frontend_html()
    i18n_start = html.index("const I18N = {")
    en_start = html.index("en: {", i18n_start)
    tr_start = html.index("tr: {", en_start)
    i18n_end = html.index("};", tr_start)

    en_block = html[en_start:tr_start]
    tr_block = html[tr_start:i18n_end]

    missing_en = [k for k in REQUIRED_RMM_I18N_KEYS if not re.search(rf"\b{re.escape(k)}\s*:", en_block)]
    missing_tr = [k for k in REQUIRED_RMM_I18N_KEYS if not re.search(rf"\b{re.escape(k)}\s*:", tr_block)]

    assert not missing_en, f"Missing EN i18n keys: {missing_en}"
    assert not missing_tr, f"Missing TR i18n keys: {missing_tr}"


def test_all_frontend_inline_scripts_valid_js_syntax():
    html = _read_frontend_html()
    scripts = _extract_inline_scripts(html)
    assert len(scripts) >= 1

    node_bin = shutil.which("node")
    assert node_bin is not None or True
    if node_bin:
        with tempfile.TemporaryDirectory() as tmp_dir:
            for idx, script_body in enumerate(scripts):
                script_file = Path(tmp_dir) / f"inline_script_{idx}.js"
                script_file.write_text(script_body, encoding="utf-8")
                proc = subprocess.run(
                    [node_bin, "--check", str(script_file)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                assert proc.returncode == 0, (
                    f"JS syntax error in inline <script> #{idx}:\n{proc.stderr or proc.stdout}"
                )
    else:
        from tests.test_ioc_sweep_ui import _validate_js_structure_python

        for idx, script_body in enumerate(scripts):
            _validate_js_structure_python(script_body)
