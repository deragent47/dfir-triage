"""Isolated structural UI verification tests for Actions menu grouping and Offline Help Modal."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile


PROJECT_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_HTML_PATH = PROJECT_ROOT / "frontend" / "index.html"


def _read_frontend_html() -> str:
    return FRONTEND_HTML_PATH.read_text(encoding="utf-8")


def _extract_actions_panel_html(html: str) -> str:
    match = re.search(
        r'<div\s+id="header-actions-menu-panel"[^>]*>(.*?)</div>\s*</div>',
        html,
        re.DOTALL,
    )
    assert match is not None, "Could not locate #header-actions-menu-panel in frontend/index.html"
    return match.group(1)


def _extract_i18n_block(html: str, lang: str) -> str:
    if lang == "en":
        match = re.search(r"const I18N = \{\s*en:\s*\{(.*?)\n\s*\},\s*\n\s*tr:\s*\{", html, re.DOTALL)
    else:
        match = re.search(r"\n\s*tr:\s*\{(.*?)\n\s*\},\s*\n\s*\};", html, re.DOTALL)
    assert match is not None, f"Could not extract I18N.{lang} block from frontend/index.html"
    return match.group(1)


def _extract_inline_scripts(html: str) -> list[str]:
    scripts: list[str] = []
    for match in re.finditer(
        r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>",
        html,
        re.DOTALL | re.IGNORECASE,
    ):
        attrs = match.group("attrs") or ""
        if re.search(r"\bsrc\s*=", attrs, re.IGNORECASE):
            continue
        scripts.append(match.group("body") or "")
    return scripts


def test_actions_menu_exact_order_groups_and_dividers():
    """Verify Actions dropdown has the 4 grouped items in exact order with dividers and no numbered prefixes."""
    html = _read_frontend_html()
    panel_html = _extract_actions_panel_html(html)

    # Extract ordered tokens: menu items by id and dividers by class
    token_pattern = re.compile(
        r'id="(header-sigma-lite-btn|header-import-ioc-btn|export-html-btn|export-evidence-btn|'
        r'export-mask-paths-wrap|ti-settings-header-btn|header-help-btn)"'
        r'|class="(dfir-header-menu-divider)"'
    )
    tokens = [m.group(1) or m.group(2) for m in token_pattern.finditer(panel_html)]

    expected_sequence = [
        "header-sigma-lite-btn",
        "header-import-ioc-btn",
        "dfir-header-menu-divider",
        "export-html-btn",
        "export-evidence-btn",
        "export-mask-paths-wrap",
        "dfir-header-menu-divider",
        "ti-settings-header-btn",
        "dfir-header-menu-divider",
        "header-help-btn",
    ]
    assert tokens == expected_sequence, (
        f"Actions menu order/dividers mismatch.\nExpected: {expected_sequence}\nActual:   {tokens}"
    )

    # Ensure checkbox remains intact inside Mask Paths item
    assert 'id="export-mask-paths-cb"' in panel_html
    assert 'type="checkbox"' in panel_html

    # Ensure no menu item label starts with a numeric prefix (e.g. "1. ")
    label_spans = re.findall(r'<span[^>]*data-i18n="[^"]+"[^>]*>([^<]+)</span>', panel_html)
    assert len(label_spans) == 7, f"Expected 7 labeled menu items in Actions panel, found {label_spans}"
    for label in label_spans:
        assert not re.match(r"^\s*\d+\.", label), f"Menu item label must not have numeric prefix: {label!r}"


def test_help_modal_structure_six_modules_and_close_logic():
    """Verify Offline Help Modal exists, covers all 6 modules with quick-open buttons, and supports ESC/close."""
    html = _read_frontend_html()

    modal_match = re.search(
        r'<div\s+id="help-guide-modal"[^>]*>(.*?)<!-- Hidden False Positives Drawer/Modal',
        html,
        re.DOTALL,
    )
    assert modal_match is not None, "Could not locate #help-guide-modal in frontend/index.html"
    modal_html = modal_match.group(1)

    # Modal shell & accessibility attributes
    assert 'id="help-modal-title"' in modal_html
    assert 'id="help-modal-x-btn"' in modal_html
    assert 'id="help-modal-close-btn"' in modal_html
    assert 'id="help-modal-body"' in modal_html
    assert "overflow-y-auto" in modal_html

    # All 6 core module quick-open buttons
    for tab_id in (
        "tab-system",
        "tab-signature",
        "tab-process",
        "tab-network",
        "tab-event-logs",
        "tab-ai",
    ):
        assert f'data-help-open-tab="{tab_id}"' in modal_html, (
            f"Missing quick-open button for {tab_id} inside Help modal"
        )

    # Ensure zero external URLs or CDNs inside Help modal
    assert "http://" not in modal_html.lower()
    assert "https://" not in modal_html.lower()

    # JS handlers: open, close, backdrop click, Escape key, and tab navigation
    assert "function openHelpModal()" in html
    assert "function closeHelpModal()" in html
    assert "e.target === helpGuideModal" in html
    assert "e.key === 'Escape' && helpGuideModal && !helpGuideModal.classList.contains('hidden')" in html
    assert "activateTab(targetTab)" in html


def test_help_modal_i18n_keys_complete_en_and_tr():
    """Verify all new Help menu & modal i18n keys exist and are non-empty in both EN and TR dictionaries."""
    html = _read_frontend_html()
    en_block = _extract_i18n_block(html, "en")
    tr_block = _extract_i18n_block(html, "tr")

    required_keys = [
        "headerHelp",
        "headerHelpTooltip",
        "helpModalEyebrow",
        "helpModalTitle",
        "helpSecQuickStartTitle",
        "helpQsStep1Label",
        "helpQsStep1Title",
        "helpQsStep1Desc",
        "helpQsStep2Label",
        "helpQsStep2Title",
        "helpQsStep2Desc",
        "helpQsStep3Label",
        "helpQsStep3Title",
        "helpQsStep3Desc",
        "helpSecModulesTitle",
        "helpOpenModuleBtn",
        "helpMod1Title",
        "helpMod1Desc",
        "helpMod2Title",
        "helpMod2Desc",
        "helpMod3Title",
        "helpMod3Desc",
        "helpMod4Title",
        "helpMod4Desc",
        "helpMod5Title",
        "helpMod5Desc",
        "helpMod6Title",
        "helpMod6Desc",
        "helpSecActionsTitle",
        "helpActSigmaDesc",
        "helpActIocDesc",
        "helpActHtmlDesc",
        "helpActZipDesc",
        "helpActMaskDesc",
        "helpActApiDesc",
        "helpSecSecurityTitle",
        "helpSecRamTitle",
        "helpSecRamDesc",
        "helpSecMaskTitle",
        "helpSecMaskDesc",
        "helpSecAirgapTitle",
        "helpSecAirgapDesc",
        "helpSecUsbTitle",
        "helpSecUsbDesc",
        "helpModalFooterHint",
    ]

    for key in required_keys:
        pattern = rf"\b{re.escape(key)}\s*:\s*(['\"])(.+?)\1"
        assert re.search(pattern, en_block), f"Missing or empty EN i18n key: {key}"
        assert re.search(pattern, tr_block), f"Missing or empty TR i18n key: {key}"


def test_all_frontend_inline_scripts_pass_js_syntax_check():
    """Verify all inline <script> blocks in frontend/index.html pass JS syntax verification with 0 errors."""
    html = _read_frontend_html()
    scripts = _extract_inline_scripts(html)
    assert len(scripts) >= 1, "Expected at least one inline <script> block in frontend/index.html"

    node_bin = shutil.which("node")
    if node_bin:
        for idx, script_body in enumerate(scripts):
            with tempfile.NamedTemporaryFile(
                mode="w",
                suffix=f"_actions_help_block_{idx}.js",
                encoding="utf-8",
                delete=False,
            ) as tmp:
                tmp.write(script_body)
                tmp_path = Path(tmp.name)
            try:
                proc = subprocess.run(
                    [node_bin, "--check", str(tmp_path)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                assert proc.returncode == 0, (
                    f"JS syntax error in inline <script> block #{idx}:\n"
                    f"STDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
                )
            finally:
                tmp_path.unlink(missing_ok=True)
    else:
        from tests.test_ioc_sweep_ui import _validate_js_structure_python

        for script_body in scripts:
            _validate_js_structure_python(script_body)
