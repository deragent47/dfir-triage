"""Isolated UI, i18n, and JS syntax tests for Phase 3B Custom IOC Sweep integration."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile


FRONTEND_HTML_PATH = Path(__file__).resolve().parent.parent / "frontend" / "index.html"

REQUIRED_IOC_SWEEP_I18N_KEYS = (
    "headerImportIocFeed",
    "headerImportIocFeedTooltip",
    "iocSweepTitle",
    "iocSweepSubtitle",
    "iocSweepAskAiTooltip",
    "iocSweepLoadFile",
    "iocSweepFileLoadedBadge",
    "iocSweepFileMeta",
    "iocSweepPreviewFooter",
    "iocSweepIncludeLive",
    "iocSweepIncludeLiveTooltip",
    "iocSweepInputPlaceholder",
    "iocSweepRunBtn",
    "iocSweepRunningBtn",
    "iocSweepClearBtn",
    "iocSweepRamNote",
    "iocSweepReadinessWarning",
    "iocSweepReadinessReady",
    "iocSweepReadinessNetActive",
    "iocSweepReadinessNetCaptured",
    "iocSweepReadinessNetIdle",
    "iocSweepReadinessWebScanning",
    "iocSweepReadinessWebScanned",
    "iocSweepReadinessWebPending",
    "iocSweepStartTelemetryBtn",
    "iocSweepEmptyInputWarning",
    "iocSweepFileTooLarge",
    "iocSweepFileReadError",
    "iocSweepRequestError",
    "iocSweepTruncatedWarning",
    "iocSweepNoMatches",
    "iocSweepNoValidIocs",
    "iocSweepParsedTotal",
    "iocSweepParsedHashes",
    "iocSweepParsedIps",
    "iocSweepParsedDomains",
    "iocSweepParsedFilenames",
    "iocSweepParsedInvalid",
    "iocSweepSourcesLabel",
    "iocSweepSourcesNone",
    "iocSweepMatchesCount",
    "iocSweepSeverityCritical",
    "iocSweepSeverityHigh",
    "iocSweepSeverityMedium",
    "iocSweepSeverityLow",
    "iocSweepRiskClean",
    "iocSweepRiskLow",
    "iocSweepRiskMedium",
    "iocSweepRiskHigh",
    "iocSweepRiskCritical",
    "iocSweepColSeverity",
    "iocSweepColType",
    "iocSweepColValue",
    "iocSweepColSource",
    "iocSweepColDetail",
    "iocSweepColMitre",
    "iocSweepColAction",
    "iocSweepRowAskAiTooltip",
    "iocSweepRowAskAiPrompt",
    "iocSweepSummaryAskAiPrompt",
    "iocSweepSummaryAskAiNoData",
    "iocSweepUrlPlaceholder",
    "iocSweepUrlLabel",
    "iocSweepFetchUrlBtn",
    "iocSweepFetchingUrlBtn",
    "iocSweepUrlEmptyWarning",
    "iocSweepUrlInvalidScheme",
    "iocSweepUrlRequestError",
    "iocSweepFetchMetaSource",
    "iocSweepFetchMetaCached",
    "iocSweepFetchMetaTruncated",
    "iocSweepFetchMetaCombinedLocal",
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


def test_actions_menu_import_ioc_shortcut_and_ioc_sweep_card_present():
    html = _read_frontend_html()

    # Top-level tab count must remain 6
    tab_panels = re.findall(r'<section\s+id="tab-[^"]+"\s+class="tab-panel', html)
    assert len(tab_panels) == 6

    # Actions dropdown menu must contain Import IOC Feed between Mask paths and API Settings divider
    actions_match = re.search(
        r'<div\s+id="header-actions-menu-panel"[^>]*>(.*?)</div>\s*</div>',
        html,
        re.DOTALL,
    )
    assert actions_match is not None
    actions_html = actions_match.group(1)
    assert 'id="header-import-ioc-btn"' in actions_html
    assert 'data-i18n="headerImportIocFeed"' in actions_html
    assert actions_html.index('id="export-mask-paths-wrap"') < actions_html.index('id="header-import-ioc-btn"')
    assert actions_html.index('id="header-import-ioc-btn"') < actions_html.index('class="dfir-header-menu-divider"')
    assert actions_html.index('class="dfir-header-menu-divider"') < actions_html.index('id="ti-settings-header-btn"')

    # Custom IOC Sweep card must reside inside tab-signature
    tab_sig_match = re.search(
        r'<section\s+id="tab-signature"[^>]*>(.*?)</section>',
        html,
        re.DOTALL,
    )
    assert tab_sig_match is not None
    tab_sig_html = tab_sig_match.group(1)

    for required_fragment in (
        'id="ioc-sweep-card"',
        'id="ioc-sweep-input"',
        'id="ioc-sweep-file-input"',
        'accept=".txt,.csv,.json"',
        'id="ioc-sweep-load-file-btn"',
        'id="ioc-sweep-file-badge"',
        'id="ioc-sweep-file-meta"',
        'id="ioc-sweep-include-live"',
        'class="ioc-toggle-track',
        'id="ioc-sweep-run-btn"',
        'id="ioc-sweep-clear-btn"',
        'id="ioc-sweep-ask-ai-btn"',
        'id="ioc-sweep-risk-badge"',
        'id="ioc-sweep-truncated-banner"',
        'id="ioc-sweep-results-wrap"',
        'id="ioc-sweep-matches-tbody"',
        'ioc-sweep-scroll',
    ):
        assert required_fragment in tab_sig_html, f"Missing {required_fragment} inside tab-signature"

    # API endpoint, RAM-only file reader, 20 MB limit, DOM freeze guard, state & freshness keys, and exact schema fields
    assert "/api/v1/ioc/sweep" in html
    assert "reader.readAsText(file)" in html
    assert "20 * 1024 * 1024" in html
    assert "IOC_SWEEP_PREVIEW_MAX_BYTES" in html
    assert "IOC_SWEEP_PREVIEW_MAX_LINES" in html
    assert "iocLoadedFileRawText" in html
    assert "Max 20 MB file / 100,000 IOCs" in html
    assert "Maks. 20 MB dosya / 100.000 IOC" in html
    assert "window.dfirScanState.iocSweep" in html
    assert "window.dfirScanState.module_freshness.ioc_sweep" in html

    for schema_field in (
        "raw_text",
        "format_hint",
        "include_live",
        "scan_context",
        "parsed_summary",
        "sources_scanned",
        "total_matches",
        "critical_count",
        "high_count",
        "medium_count",
        "low_count",
        "ioc_type",
        "ioc_value",
        "mitre_technique",
    ):
        assert schema_field in html, f"Expected backend schema field '{schema_field}' in frontend/index.html"


def test_ioc_sweep_mitre_badges_use_format_mitre_tooltip_and_escape_html():
    html = _read_frontend_html()

    ioc_start = html.index("function renderIocSweepResults(")
    ioc_end = html.index("function setIocSweepLoading(", ioc_start)
    ioc_block = html[ioc_start:ioc_end]

    assert "formatMitreTooltip(" in ioc_block, "Custom IOC Sweep MITRE badges must pass through formatMitreTooltip()"
    assert "escapeHtml(" in ioc_block, "Custom IOC Sweep dynamic fields must pass through escapeHtml()"
    assert "data-ioc-ask-ai" in ioc_block, "Custom IOC Sweep rows must include per-row Ask AI trigger"


def test_ioc_sweep_i18n_complete_for_en_and_tr():
    html = _read_frontend_html()

    i18n_start = html.index("const I18N = {")
    en_start = html.index("en: {", i18n_start)
    tr_start = html.index("tr: {", en_start)
    i18n_end = html.index("};", tr_start)

    en_block = html[en_start:tr_start]
    tr_block = html[tr_start:i18n_end]

    missing_en = [k for k in REQUIRED_IOC_SWEEP_I18N_KEYS if not re.search(rf"\b{re.escape(k)}\s*:", en_block)]
    missing_tr = [k for k in REQUIRED_IOC_SWEEP_I18N_KEYS if not re.search(rf"\b{re.escape(k)}\s*:", tr_block)]

    assert not missing_en, f"Missing EN i18n keys: {missing_en}"
    assert not missing_tr, f"Missing TR i18n keys: {missing_tr}"


def test_ioc_sweep_readiness_banner_and_one_click_telemetry_button_present():
    html = _read_frontend_html()

    tab_sig_match = re.search(
        r'<section\s+id="tab-signature"[^>]*>(.*?)</section>',
        html,
        re.DOTALL,
    )
    assert tab_sig_match is not None
    tab_sig_html = tab_sig_match.group(1)

    for required_fragment in (
        'id="ioc-sweep-readiness-banner"',
        'id="ioc-sweep-readiness-text"',
        'id="ioc-sweep-readiness-net-badge"',
        'id="ioc-sweep-readiness-web-badge"',
        'id="ioc-sweep-start-telemetry-btn"',
        'data-i18n="iocSweepReadinessWarning"',
        'data-i18n="iocSweepStartTelemetryBtn"',
    ):
        assert required_fragment in tab_sig_html, f"Missing {required_fragment} inside tab-signature"

    # Readiness banner must appear directly above the Run IOC Sweep button
    assert tab_sig_html.index('id="ioc-sweep-readiness-banner"') < tab_sig_html.index('id="ioc-sweep-run-btn"')

    # One-click button must invoke startNetworkCapture({ autoScanWebHistory: true }) without switching tabs
    assert "function renderIocSweepReadinessBanner(" in html
    btn_wire_start = html.index("iocSweepStartTelemetryBtn.addEventListener('click'")
    btn_wire_end = html.index("renderIocSweepReadinessBanner();", btn_wire_start)
    btn_wire_block = html[btn_wire_start:btn_wire_end]
    assert "startNetworkCapture({ autoScanWebHistory: true })" in btn_wire_block
    assert "activateTab(" not in btn_wire_block

    # scan_context must map network records and webHistory entries + dns_logs -> dns_entries
    ctx_start = html.index("function collectIocSweepScanContext(")
    ctx_end = html.index("function buildIocMatchAskAiPrompt(", ctx_start)
    ctx_block = html[ctx_start:ctx_end]
    assert "ctx.network" in ctx_block
    assert "ctx.webHistory" in ctx_block
    assert "dns_entries" in ctx_block
    assert "rawWeb.dns_logs" in ctx_block
    assert "query_name" in ctx_block
    assert "query_results" in ctx_block


def test_start_capture_triggers_web_history_one_way_only():
    html = _read_frontend_html()

    # Start Capture helper must call /api/v1/network-monitor/start and conditionally trigger fetchWebDnsHistory
    start_fn_idx = html.index("async function startNetworkCapture(")
    start_fn_end = html.index("function sendFullNetworkCaptureToAi(", start_fn_idx)
    start_fn_block = html[start_fn_idx:start_fn_end]

    assert "/api/v1/network-monitor/start" in start_fn_block
    assert "autoScanWebHistory = true" in start_fn_block
    assert "fetchWebDnsHistory(" in start_fn_block
    assert "!webHistScanning" in start_fn_block
    assert "try {" in start_fn_block and "catch (" in start_fn_block

    # netStartBtn must use startNetworkCapture({ autoScanWebHistory: true })
    net_btn_idx = html.index("netStartBtn.addEventListener('click'")
    net_btn_block = html[net_btn_idx : net_btn_idx + 220]
    assert "startNetworkCapture({ autoScanWebHistory: true })" in net_btn_block

    # Full Scan must pass autoScanWebHistory: false to prevent double Web & DNS History calls
    assert "startNetworkCapture({ autoScanWebHistory: false })" in html

    # Reverse direction MUST NEVER occur: fetchWebDnsHistory must NOT start Live Connections capture
    web_fn_idx = html.index("async function fetchWebDnsHistory(")
    web_fn_end = html.index("if (webHistScanBtn)", web_fn_idx)
    web_fn_block = html[web_fn_idx:web_fn_end]

    assert "startNetworkCapture(" not in web_fn_block
    assert "callNetworkControl(" not in web_fn_block
    assert "/api/v1/network-monitor/start" not in web_fn_block


def test_ioc_sweep_no_legacy_5mb_or_5000_limit_strings():
    html = _read_frontend_html()

    assert "5,000 IOCs" not in html
    assert "5.000 IOC" not in html
    assert "5 MB" not in html
    assert "20 MB" in html
    assert "100,000 IOCs" in html
    assert "100.000 IOC" in html


def test_ioc_sweep_url_fetch_ui_and_wiring_present():
    html = _read_frontend_html()

    tab_sig_match = re.search(
        r'<section\s+id="tab-signature"[^>]*>(.*?)</section>',
        html,
        re.DOTALL,
    )
    assert tab_sig_match is not None
    tab_sig_html = tab_sig_match.group(1)

    for required_fragment in (
        'id="ioc-sweep-url-input"',
        'type="url"',
        'data-i18n-placeholder="iocSweepUrlPlaceholder"',
        'id="ioc-sweep-fetch-url-btn"',
        'data-i18n="iocSweepFetchUrlBtn"',
        'id="ioc-sweep-fetch-meta-row"',
    ):
        assert required_fragment in tab_sig_html, f"Missing {required_fragment} inside tab-signature"

    # Compact URL input row must appear directly below Load File and above the IOC textarea
    assert tab_sig_html.index('id="ioc-sweep-load-file-btn"') < tab_sig_html.index('id="ioc-sweep-url-input"')
    assert tab_sig_html.index('id="ioc-sweep-url-input"') < tab_sig_html.index('id="ioc-sweep-input"')

    # JS flow must call POST /api/v1/ioc/sweep-url, collect scan_context, render results, and reset loading in finally
    fn_start = html.index("async function sweepIocsFromUrl(")
    fn_end = html.index("async function runCustomIocSweep(", fn_start)
    fn_block = html[fn_start:fn_end]
    assert "/api/v1/ioc/sweep-url" in fn_block
    assert "collectIocSweepScanContext()" in fn_block
    assert "recordIocSweepState(data)" in fn_block
    assert "renderIocSweepResults(data)" in fn_block
    assert "finally {" in fn_block
    assert "setIocSweepUrlLoading(false)" in fn_block

    # renderIocSweepResults must display fetch_meta badges safely via escapeHtml
    render_start = html.index("function renderIocSweepResults(")
    render_end = html.index("function setIocSweepLoading(", render_start)
    render_block = html[render_start:render_end]
    assert "data.fetch_meta" in render_block
    assert "iocSweepFetchMetaSource" in render_block
    assert "iocSweepFetchMetaCached" in render_block
    assert "iocSweepFetchMetaTruncated" in render_block

    # OPSEC / air-gap check: sweepIocsFromUrl must only be invoked from click or Enter key listeners
    occurrences = [m.start() for m in re.finditer(r"\bsweepIocsFromUrl\s*\(", html)]
    # 1 definition + 1 button click + 1 Enter keydown = 3 occurrences
    assert len(occurrences) == 3, f"Expected 3 occurrences of sweepIocsFromUrl(, found {len(occurrences)}"


def test_ioc_sweep_smart_run_routing_combined_badge_clear_and_i18n():
    html = _read_frontend_html()

    # 1. Smart routing in runCustomIocSweep(): supports URL-only, local-only, combined (extra_raw_text), and empty check
    run_start = html.index("async function runCustomIocSweep(")
    run_end = html.index("if (headerImportIocBtn)", run_start)
    run_block = html[run_start:run_end]

    assert "iocSweepUrlInputEl" in run_block
    assert "/api/v1/ioc/sweep-url" in run_block
    assert "/api/v1/ioc/sweep" in run_block
    assert "extra_raw_text" in run_block
    assert "extra_format_hint" in run_block
    assert "iocSweepEmptyInputWarning" in run_block
    assert "finally {" in run_block
    assert "setIocSweepLoading(false)" in run_block

    # 2. Combined badge in renderIocSweepResults() uses escapeHtml and iocSweepFetchMetaCombinedLocal
    render_start = html.index("function renderIocSweepResults(")
    render_end = html.index("function setIocSweepLoading(", render_start)
    render_block = html[render_start:render_end]
    assert "meta.combined_with_local === true" in render_block
    assert "iocSweepFetchMetaCombinedLocal" in render_block
    assert "escapeHtml(t('iocSweepFetchMetaCombinedLocal'))" in render_block

    # 3. Clear button clears URL input as well as local input/file state
    clear_start = html.index("if (iocSweepClearBtn)")
    clear_end = html.index("if (iocSweepAskAiBtn)", clear_start)
    clear_block = html[clear_start:clear_end]
    assert "if (iocSweepUrlInputEl) iocSweepUrlInputEl.value = '';" in clear_block
    assert "iocLoadedFileRawText = null;" in clear_block

    # 4. Exact updated EN/TR empty warning texts and + Local Input / + Yerel Girdi translations
    assert (
        "Please paste IOC indicators, load a file, or enter a feed URL before running a sweep."
        in html
    )
    assert (
        "Tarama başlatmadan önce lütfen IOC göstergesi yapıştırın, dosya yükleyin veya bir besleme URL\\'si girin."
        in html
    )
    assert "iocSweepFetchMetaCombinedLocal: '+ Local Input'" in html
    assert "iocSweepFetchMetaCombinedLocal: '+ Yerel Girdi'" in html


def _validate_js_structure_python(source: str) -> None:
    """Pure-Python JS lexical/delimiter syntax validator (fallback when node is unavailable)."""
    n = len(source)
    i = 0
    line = 1
    stack: list[tuple[str, int]] = []
    template_brace_depths: list[int] = []
    prev_sig_char = ""
    prev_word = ""
    regex_preceding_keywords = {
        "return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "else", "do",
    }

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if ch == "\n":
            line += 1
            i += 1
            continue

        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch == "/" and nxt == "*":
            start_line = line
            i += 2
            closed = False
            while i < n - 1:
                if source[i] == "\n":
                    line += 1
                if source[i] == "*" and source[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                i += 1
            if not closed:
                raise AssertionError(f"Unterminated block comment starting at line {start_line}")
            continue

        if ch in ("'", '"'):
            quote = ch
            start_line = line
            i += 1
            closed = False
            while i < n:
                c = source[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "\n":
                    raise AssertionError(f"Unterminated string literal ({quote}) at line {start_line}")
                if c == quote:
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise AssertionError(f"Unterminated string literal ({quote}) at line {start_line}")
            prev_sig_char = quote
            prev_word = ""
            continue

        if ch == "`":
            start_line = line
            i += 1
            while i < n:
                c = source[i]
                if c == "\\":
                    if i + 1 < n and source[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if c == "\n":
                    line += 1
                    i += 1
                    continue
                if c == "$" and i + 1 < n and source[i + 1] == "{":
                    template_brace_depths.append(len(stack))
                    stack.append(("${", line))
                    i += 2
                    prev_sig_char = "{"
                    prev_word = ""
                    break
                if c == "`":
                    i += 1
                    prev_sig_char = "`"
                    prev_word = ""
                    break
                i += 1
            else:
                raise AssertionError(f"Unterminated template literal starting at line {start_line}")
            continue

        if ch == "/" and nxt not in ("/", "*"):
            is_regex = (
                prev_sig_char in ("", "(", "[", "{", ",", ";", ":", "=", "!", "&", "|", "?", "+", "-", "*", "%", "^", "~", "<", ">")
                or prev_word in regex_preceding_keywords
            )
            if is_regex:
                start_line = line
                i += 1
                in_char_class = False
                closed = False
                while i < n:
                    c = source[i]
                    if c == "\\":
                        i += 2
                        continue
                    if c == "\n":
                        break
                    if c == "[":
                        in_char_class = True
                    elif c == "]":
                        in_char_class = False
                    elif c == "/" and not in_char_class:
                        i += 1
                        while i < n and source[i].isalpha():
                            i += 1
                        closed = True
                        break
                    i += 1
                if not closed:
                    raise AssertionError(f"Unterminated regex literal starting at line {start_line}")
                prev_sig_char = "/"
                prev_word = ""
                continue

        if ch in ("(", "[", "{"):
            stack.append((ch, line))
            prev_sig_char = ch
            prev_word = ""
            i += 1
            continue

        if ch in (")", "]", "}"):
            if not stack:
                raise AssertionError(f"Unmatched closing '{ch}' at line {line}")
            open_tok, open_line = stack.pop()
            expected = {"(": ")", "[": "]", "{": "}", "${": "}"}[open_tok]
            if ch != expected:
                raise AssertionError(
                    f"Mismatched delimiter: opened '{open_tok}' at line {open_line}, closed with '{ch}' at line {line}"
                )
            if open_tok == "${":
                if template_brace_depths:
                    template_brace_depths.pop()
                i += 1
                while i < n:
                    c = source[i]
                    if c == "\\":
                        if i + 1 < n and source[i + 1] == "\n":
                            line += 1
                        i += 2
                        continue
                    if c == "\n":
                        line += 1
                        i += 1
                        continue
                    if c == "$" and i + 1 < n and source[i + 1] == "{":
                        template_brace_depths.append(len(stack))
                        stack.append(("${", line))
                        i += 2
                        prev_sig_char = "{"
                        prev_word = ""
                        break
                    if c == "`":
                        i += 1
                        prev_sig_char = "`"
                        prev_word = ""
                        break
                    i += 1
                else:
                    raise AssertionError(f"Unterminated template literal resumed at line {line}")
                continue

            prev_sig_char = ch
            prev_word = ""
            i += 1
            continue

        if ch.isalpha() or ch in ("_", "$"):
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] in ("_", "$")):
                j += 1
            prev_word = source[i:j]
            prev_sig_char = prev_word[-1]
            i = j
            continue

        if not ch.isspace():
            prev_sig_char = ch
            prev_word = ""
        i += 1

    if stack:
        open_tok, open_line = stack[-1]
        raise AssertionError(f"Unclosed delimiter '{open_tok}' opened at line {open_line}")


def test_all_frontend_inline_scripts_have_valid_js_syntax():
    html = _read_frontend_html()
    scripts = _extract_inline_scripts(html)
    assert len(scripts) >= 1, "Expected at least one inline <script> block in frontend/index.html"

    node_bin = shutil.which("node")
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
        for idx, script_body in enumerate(scripts):
            try:
                _validate_js_structure_python(script_body)
            except AssertionError as exc:
                raise AssertionError(f"JS syntax error in inline <script> #{idx}: {exc}") from exc
