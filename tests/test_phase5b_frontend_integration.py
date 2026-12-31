"""Isolated structural, i18n, and JS syntax tests for Phase 5B frontend integration."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile


FRONTEND_HTML_PATH = Path(__file__).resolve().parent.parent / "frontend" / "index.html"

REQUIRED_PHASE5B_I18N_KEYS = (
    "aiFullScanStep1",
    "aiFullScanStep2",
    "aiFullScanStep3",
    "aiFullScanStep4",
    "aiFullScanStep5",
    "aiFullScanStep6",
    "aiFullScanStepSigma",
    "aiFullScanStep7",
    "reportSectionPostureAudit",
    "reportPostureSummary",
    "reportPostureNoFindings",
    "reportSectionRmmRemnants",
    "reportRmmSummary",
    "reportRmmNoFindings",
    "reportRmmStatusInstalled",
    "reportRmmStatusRemnant",
    "reportSectionSigmaDetections",
    "reportSigmaSummary",
    "reportSigmaAttackChainLabel",
    "reportSigmaCoverageBlindLabel",
    "reportSigmaCoverageBlindDetail",
    "reportSigmaDecodedLabel",
    "reportSigmaNoDetections",
    "reportSectionIocSweep",
    "reportIocSummary",
    "reportIocNoMatches",
    "reportColSeverity",
    "reportColControl",
    "reportColDetail",
    "reportColTool",
    "reportColStatus",
    "reportColArtifacts",
    "reportColMitre",
    "reportColRuleSource",
    "reportColIocValue",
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


def _extract_function_body(html: str, signature: str, end_marker: str) -> str:
    start = html.find(signature)
    assert start != -1, f"Could not find {signature!r} in frontend/index.html"
    end = html.find(end_marker, start + len(signature))
    assert end != -1, f"Could not find end marker {end_marker!r} after {signature!r}"
    return html[start:end]


def test_full_scan_orchestration_includes_phase1_to_4_and_sigma_last_isolated():
    html = _read_frontend_html()
    fn_body = _extract_function_body(
        html,
        "async function runFullAiAnalysis(options = {}) {",
        "function cancelFullAiAnalysis()",
    )

    # All Phase 1-4 endpoints present in Full Scan
    idx_posture = fn_body.find("/api/v1/posture-audit")
    idx_ptree = fn_body.find("/api/v1/process-tree")
    idx_rmm = fn_body.find("/api/v1/rmm-remnants")
    idx_timeline = fn_body.find("/api/v1/super-timeline")
    idx_sigma = fn_body.find("/api/v1/sigma/evaluate")
    idx_ai_stream = fn_body.find("/api/v1/ai/analyze/stream")

    assert idx_posture != -1, "Full Scan must fetch /api/v1/posture-audit"
    assert idx_ptree != -1, "Full Scan must fetch /api/v1/process-tree"
    assert idx_rmm != -1, "Full Scan must fetch /api/v1/rmm-remnants"
    assert idx_timeline != -1, "Full Scan must fetch /api/v1/super-timeline"
    assert idx_sigma != -1, "Full Scan must evaluate /api/v1/sigma/evaluate"
    assert idx_ai_stream != -1, "Full Scan must call AI analyze stream"

    # Deterministic order: Posture -> Process Tree -> RMM -> Super Timeline -> Sigma-Lite (last telemetry) -> AI
    assert idx_posture < idx_ptree < idx_rmm < idx_timeline < idx_sigma < idx_ai_stream

    # Sigma step error isolation, payload flags, state & UI refresh
    sigma_section = fn_body[idx_timeline:idx_ai_stream]
    assert "try {" in sigma_section and "catch (stepErr)" in sigma_section
    assert "include_builtin: true" in sigma_section
    assert "include_live: true" in sigma_section
    assert "collectSigmaScanContext" in sigma_section
    assert "recordSigmaState(sigmaData)" in sigma_section
    assert "renderSigmaAllViews()" in sigma_section
    assert "aiFullScanStepSigma" in sigma_section

    # Custom IOC Sweep rule: never send an empty IOC sweep request, preserve existing state
    assert "/api/v1/ioc-sweep" not in fn_body
    assert "latestIocSweepData" in fn_body

    # Finally block unlocks buttons and progress bar
    assert "finally {" in fn_body
    assert "aiRunAnalysisBtn.disabled = false;" in fn_body


def test_ai_scan_context_builder_includes_all_five_phase5a_keys():
    html = _read_frontend_html()
    fn_body = _extract_function_body(
        html,
        "function buildCurrentTriageContext() {",
        "async function syncAllTelemetry()",
    )

    for key in ("postureAudit", "processTree", "iocSweep", "rmmRemnants", "sigmaDetections"):
        assert f"ctx.{key}" in fn_body, f"buildCurrentTriageContext missing ctx.{key}"

    # Verify AI chat sends buildCurrentTriageContext()
    chat_body = _extract_function_body(
        html,
        "async function sendAiChatMessage(messageText) {",
        "aiChatForm.addEventListener(",
    )
    assert "buildCurrentTriageContext()" in chat_body


def test_report_exports_cover_new_modules_with_escaping_and_path_masking():
    html = _read_frontend_html()

    # 1. JSON / Evidence export payload includes new module keys and path masking
    payload_body = _extract_function_body(
        html,
        "function buildExportPayload() {",
        "async function ensureCoreModulesLoadedForExport()",
    )
    for key in (
        "posture_audit",
        "postureAudit",
        "process_tree",
        "processTree",
        "rmm_remnants",
        "rmmRemnants",
        "sigma_detections",
        "sigmaDetections",
        "ioc_sweep",
        "iocSweep",
    ):
        assert f"{key}:" in payload_body or f"payload.{key}" in payload_body, (
            f"buildExportPayload missing {key}"
        )
    assert "maskExportDeep(" in payload_body

    # 2. Markdown report builder covers Posture Audit, RMM, Sigma-Lite (attack_chain, coverage, decoded_payload), IOC Sweep
    md_body = _extract_function_body(
        html,
        "function buildPhase5bMarkdownSections(",
        "function buildPhase5bHtmlReportSections(",
    )
    for token in (
        "postureAudit",
        "rmmRemnants",
        "sigmaDetections",
        "attack_chain",
        "chain_summary",
        "coverage",
        "decoded_payload",
        "iocSweep",
        "maskExportPathString",
    ):
        assert token in md_body, f"buildPhase5bMarkdownSections missing {token}"

    # 3. HTML report builder covers all modules with escapeHtml + maskExportPathString
    html_sec_body = _extract_function_body(
        html,
        "function buildPhase5bHtmlReportSections(",
        "aiExportReportBtn.addEventListener(",
    )
    for token in (
        "escapeHtml(maskExportPathString(",
        "postureAudit",
        "rmmRemnants",
        "sigmaDetections",
        "attack_chain",
        "chain_summary",
        "coverage",
        "decoded_payload",
        "iocSweep",
        "dfir-phase5b-report-sections",
    ):
        assert token in html_sec_body, f"buildPhase5bHtmlReportSections missing {token}"

    # 4. exportHtmlReport injects Phase 5B HTML sections while exportEvidencePackage stays binary ZIP
    export_html_body = _extract_function_body(
        html,
        "async function exportHtmlReport() {",
        "// Header Actions Dropdown Menu",
    )
    assert "buildPhase5bHtmlReportSections(" in export_html_body
    export_zip_body = _extract_function_body(
        html,
        "async function exportEvidencePackage() {",
        "async function exportHtmlReport() {",
    )
    assert "await response.blob()" in export_zip_body
    assert "buildPhase5bHtmlReportSections(" not in export_zip_body

    # 5. Masking helper replaces Windows user profile paths with <REDACTED>
    assert "<REDACTED>" in html
    assert "function maskExportPathString(" in html


def test_phase5b_en_and_tr_i18n_keys_complete():
    html = _read_frontend_html()

    en_start = html.find("const I18N = {")
    tr_start = html.find("      tr: {", en_start)
    i18n_end = html.find("    function t(", tr_start)
    assert en_start != -1 and tr_start != -1 and i18n_end != -1

    en_block = html[en_start:tr_start]
    tr_block = html[tr_start:i18n_end]

    for key in REQUIRED_PHASE5B_I18N_KEYS:
        assert re.search(rf"\b{re.escape(key)}\s*:\s*'[^']+'", en_block), f"Missing EN i18n key: {key}"
        assert re.search(rf"\b{re.escape(key)}\s*:\s*'[^']+'", tr_block), f"Missing TR i18n key: {key}"


def test_all_inline_scripts_pass_js_syntax_check():
    html = _read_frontend_html()
    scripts = _extract_inline_scripts(html)
    assert len(scripts) >= 1, "Expected at least one inline <script> block in frontend/index.html"

    node_bin = shutil.which("node")
    if node_bin:
        for idx, script_body in enumerate(scripts):
            with tempfile.NamedTemporaryFile(
                mode="w",
                suffix=f"_block_{idx}.js",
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
