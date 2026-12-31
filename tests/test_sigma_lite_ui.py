"""Isolated UI, i18n, and JS syntax tests for Phase 4B Sigma-Lite Detections integration."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile


FRONTEND_HTML_PATH = Path(__file__).resolve().parent.parent / "frontend" / "index.html"

REQUIRED_SIGMA_I18N_KEYS = (
    "headerSigmaLite",
    "headerSigmaLiteTooltip",
    "evSubtabSigma",
    "sigmaTitle",
    "sigmaRamBadge",
    "sigmaSubtitle",
    "sigmaIncludeBuiltin",
    "sigmaIncludeLive",
    "sigmaRunBtn",
    "sigmaRunningBtn",
    "sigmaExportCsv",
    "sigmaExportCsvTooltip",
    "sigmaExportJson",
    "sigmaExportJsonTooltip",
    "sigmaAskAiBtn",
    "sigmaAskAiTooltip",
    "sigmaCustomToggleTitle",
    "sigmaCustomMaxNote",
    "sigmaCustomLoadFile",
    "sigmaCustomClearBtn",
    "sigmaCustomPlaceholder",
    "sigmaCustomFileTooLarge",
    "sigmaCustomFileReadError",
    "sigmaCustomSizeExceeded",
    "sigmaRuleErrorsTitle",
    "sigmaBuiltinToggleTitle",
    "sigmaBuiltinToggleHint",
    "sigmaBuiltinLoading",
    "sigmaBuiltinError",
    "sigmaBuiltinEmpty",
    "sigmaAttackChainTitle",
    "sigmaAttackChainStages",
    "sigmaCoverageBlindTitle",
    "sigmaCoverageBlindSubtitle",
    "sigmaCoverageGapItem",
    "sigmaCoverageFullTitle",
    "sigmaStatTotal",
    "sigmaStatCritHigh",
    "sigmaStatRules",
    "sigmaStatRecords",
    "sigmaIdleTitle",
    "sigmaIdleSubtitle",
    "sigmaFilterAll",
    "sigmaFilterCritical",
    "sigmaFilterHigh",
    "sigmaFilterMedium",
    "sigmaFilterLow",
    "sigmaFilterCustom",
    "sigmaSearchPlaceholder",
    "sigmaShowingCount",
    "sigmaColSeverity",
    "sigmaColRuleSource",
    "sigmaColMitre",
    "sigmaColEvidence",
    "sigmaBadgeBuiltin",
    "sigmaBadgeCustom",
    "sigmaDecodedLabel",
    "sigmaEmptyFiltered",
    "sigmaNoDetectionsClean",
    "sigmaRequestError",
    "sigmaAskAiNoData",
    "sigmaAskAiPrompt",
)


def _read_frontend_html() -> str:
    return FRONTEND_HTML_PATH.read_text(encoding="utf-8")


def _extract_inline_scripts(html: str) -> list[str]:
    """Return contents of all inline <script>...</script> blocks (excluding external src scripts)."""
    scripts: list[str] = []
    for match in re.finditer(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", html, re.DOTALL | re.IGNORECASE):
        attrs = match.group("attrs") or ""
        if re.search(r"\bsrc\s*=", attrs, re.IGNORECASE):
            continue
        scripts.append(match.group("body") or "")
    return scripts


def test_sigma_subtab_in_module5_and_actions_shortcut_present():
    html = _read_frontend_html()

    # Top-level tab count must remain 6
    tab_panels = re.findall(r'<section\s+id="tab-[^"]+"\s+class="tab-panel', html)
    assert len(tab_panels) == 6

    # Actions dropdown menu must contain Sigma-Lite shortcut
    actions_match = re.search(
        r'<div\s+id="header-actions-menu-panel"[^>]*>(.*?)</div>\s*</div>',
        html,
        re.DOTALL,
    )
    assert actions_match is not None
    actions_html = actions_match.group(1)
    assert 'id="header-sigma-lite-btn"' in actions_html
    assert 'data-i18n="headerSigmaLite"' in actions_html

    # Sigma-Lite sub-tab and sub-panel must live inside Module 5 (#tab-event-logs)
    tab_ev_match = re.search(
        r'<section\s+id="tab-event-logs"[^>]*>(.*?)</section>',
        html,
        re.DOTALL,
    )
    assert tab_ev_match is not None
    tab_ev_html = tab_ev_match.group(1)
    assert "activateTab('tab-event-logs')" in html
    assert "activateEvSubtab('sigma')" in html

    for fragment in (
        'id="ev-subtab-btn-sigma"',
        'data-ev-subtab="sigma"',
        'data-i18n="evSubtabSigma"',
        'id="ev-subtab-sigma-count"',
        'id="ev-subpanel-sigma"',
        'id="sigma-run-btn"',
        'id="sigma-include-builtin"',
        'id="sigma-include-live"',
        'id="sigma-export-csv-btn"',
        'id="sigma-export-json-btn"',
        'id="sigma-ask-ai-btn"',
        'id="sigma-custom-toggle-btn"',
        'id="sigma-custom-panel"',
        'id="sigma-custom-file-input"',
        'accept=".yml,.yaml,.json"',
        'id="sigma-custom-textarea"',
        'id="sigma-custom-clear-btn"',
        'id="sigma-rule-errors-banner"',
        'id="sigma-builtin-toggle-btn"',
        'id="sigma-builtin-panel"',
        'id="sigma-attack-chain-banner"',
        'id="sigma-coverage-banner"',
        'id="sigma-stat-total"',
        'id="sigma-stat-crit-high"',
        'id="sigma-stat-rules"',
        'id="sigma-stat-records"',
        'id="sigma-search-input"',
        'id="sigma-table-body"',
        'id="sigma-pagination"',
    ):
        assert fragment in tab_ev_html, f"Missing {fragment} inside #tab-events"


def test_sigma_api_endpoints_state_and_security_helpers_present():
    html = _read_frontend_html()

    assert "/api/v1/sigma/evaluate" in html
    assert "/api/v1/sigma/rules" in html
    assert "window.dfirScanState.sigmaDetections" in html
    assert "window.dfirScanState.module_freshness.sigma_lite" in html

    # Verify Sigma-Lite JS block uses formatMitreTooltip, escapeHtml, and finally cleanup
    start_idx = html.index("Module 5D: Sigma-Lite Rule Engine Detections")
    sigma_js = html[start_idx:]

    assert "formatMitreTooltip(" in sigma_js
    assert "escapeHtml(" in sigma_js
    assert "finally {" in sigma_js
    assert "setSigmaLoading(false)" in sigma_js
    assert "sigmaBuiltinLoading = false" in sigma_js
    assert "askAiAboutArtifact(" in sigma_js


def test_sigma_phase4a1_enrichment_custom_rules_exports_and_pagination():
    html = _read_frontend_html()

    start_idx = html.index("Module 5D: Sigma-Lite Rule Engine Detections")
    sigma_js = html[start_idx:]

    # Phase 4A.1 enriched response fields
    for field in (
        "attack_chain",
        "chain_summary",
        "stage_count",
        "coverage",
        "rules_blind_count",
        "rules_with_telemetry",
        "module_hint",
        "unaudited_rules",
        "decoded_payload",
        "rule_errors",
    ):
        assert field in sigma_js, f"Expected Phase 4A.1 field '{field}' in Sigma-Lite JS"

    # Custom rule RAM-only FileReader and 1 MB bound
    assert "1024 * 1024" in sigma_js
    assert "reader.readAsText(file)" in sigma_js

    # RAM-only CSV / JSON Blob exports and CSV columns
    assert "text/csv;charset=utf-8" in sigma_js
    assert "application/json;charset=utf-8" in sigma_js
    assert "JSON.stringify(latestSigmaData, null, 2)" in sigma_js
    for csv_col in (
        "'timestamp'",
        "'level'",
        "'rule_id'",
        "'title'",
        "'source_module'",
        "'mitre_techniques'",
        "'evidence'",
        "'decoded_payload'",
    ):
        assert csv_col in sigma_js, f"Missing CSV export column {csv_col}"

    # Standard 25/50/100/200 pagination integration
    assert "TABLE_PAGINATION_SIZES = [25, 50, 100, 200]" in html
    assert "sigmaDetections: { page: 1, pageSize: TABLE_PAGINATION_DEFAULT_SIZE }" in html
    assert "paginateRows('sigmaDetections'" in sigma_js
    assert "renderPaginationBar('sigma-pagination', 'sigmaDetections'" in sigma_js
    assert "resetTablePage('sigmaDetections')" in sigma_js


def test_sigma_i18n_complete_for_en_and_tr():
    html = _read_frontend_html()

    i18n_start = html.index("const I18N = {")
    en_start = html.index("en: {", i18n_start)
    tr_start = html.index("tr: {", en_start)
    i18n_end = html.index("};", tr_start)

    en_block = html[en_start:tr_start]
    tr_block = html[tr_start:i18n_end]

    missing_en = [k for k in REQUIRED_SIGMA_I18N_KEYS if not re.search(rf"\b{re.escape(k)}\s*:", en_block)]
    missing_tr = [k for k in REQUIRED_SIGMA_I18N_KEYS if not re.search(rf"\b{re.escape(k)}\s*:", tr_block)]

    assert not missing_en, f"Missing EN i18n keys: {missing_en}"
    assert not missing_tr, f"Missing TR i18n keys: {missing_tr}"

    # Verify exact EN / TR sub-tab labels
    assert "evSubtabSigma: 'Sigma-Lite Detections'" in en_block
    assert "evSubtabSigma: 'Sigma-Lite Tespitleri'" in tr_block


def test_all_inline_scripts_pass_js_syntax_check():
    html = _read_frontend_html()
    scripts = _extract_inline_scripts(html)
    assert len(scripts) > 0

    node_bin = shutil.which("node")
    if node_bin:
        for idx, script_body in enumerate(scripts):
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tmp:
                tmp.write(script_body)
                tmp_path = Path(tmp.name)
            try:
                proc = subprocess.run(
                    [node_bin, "--check", str(tmp_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert proc.returncode == 0, (
                    f"Inline <script> #{idx} failed JS syntax check:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
                )
            finally:
                tmp_path.unlink(missing_ok=True)
    else:
        from tests.test_ioc_sweep_ui import _validate_js_structure_python

        for idx, script_body in enumerate(scripts):
            _validate_js_structure_python(script_body)
