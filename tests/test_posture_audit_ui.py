"""Isolated UI, i18n, and JS syntax tests for Phase 2B Deep Posture Audit integration."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile


FRONTEND_HTML_PATH = Path(__file__).resolve().parent.parent / "frontend" / "index.html"

REQUIRED_POSTURE_I18N_KEYS = (
    "postureAuditTitle",
    "postureAuditSubtitle",
    "postureAuditRefresh",
    "postureAuditLoading",
    "postureAuditLoadError",
    "postureAuditFindingsCount",
    "postureAuditFindingSingle",
    "postureAuditFindingsZero",
    "postureAuditRiskClean",
    "postureAuditRiskLow",
    "postureAuditRiskMedium",
    "postureAuditRiskHigh",
    "postureAuditRiskCritical",
    "postureAuditStatusOk",
    "postureAuditStatusRestricted",
    "postureAuditStatusError",
    "postureAuditStatusUnknown",
    "postureAuditRestrictedHint",
    "postureAuditRootCaTitle",
    "postureAuditTotalCerts",
    "postureAuditStoreSplit",
    "postureAuditSuspiciousCerts",
    "postureAuditSuspiciousListTitle",
    "postureAuditVssTitle",
    "postureAuditVssService",
    "postureAuditShadowCopies",
    "postureAuditLatestShadow",
    "postureAuditRecoveryEnabled",
    "postureAuditBootPolicy",
    "postureAuditRansomwareAlert",
    "postureAuditPsTitle",
    "postureAuditPsScriptBlock",
    "postureAuditPsModuleLog",
    "postureAuditPsTranscription",
    "postureAuditPsLanguageMode",
    "postureAuditPsV2",
    "postureAuditEnabled",
    "postureAuditDisabled",
    "postureAuditNotAvailable",
    "postureAuditFindingsTitle",
    "postureAuditNoFindings",
    "postureAuditSevCritical",
    "postureAuditSevHigh",
    "postureAuditSevMedium",
    "postureAuditSevLow",
    "postureAuditAskAiTooltip",
    "postureAuditAskAiPrompt",
    "postureAuditFindingAskAiTooltip",
    "postureAuditFindingAskAiPrompt",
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


def test_posture_audit_ui_elements_and_endpoint_present():
    html = _read_frontend_html()

    # Tab count must remain 6 (no new top-level tab added)
    tab_panels = re.findall(r'<section\s+id="tab-[^"]+"\s+class="tab-panel', html)
    assert len(tab_panels) == 6

    # Deep Posture Audit container must reside inside tab-system
    tab_sys_match = re.search(
        r'<section\s+id="tab-system"[^>]*>(.*?)</section>',
        html,
        re.DOTALL,
    )
    assert tab_sys_match is not None
    tab_sys_html = tab_sys_match.group(1)

    for required_id in (
        'id="posture-audit-card"',
        'id="posture-audit-risk-badge"',
        'id="posture-audit-findings-badge"',
        'id="posture-audit-refresh-btn"',
        'id="posture-audit-ask-ai-btn"',
        'id="posture-rootca-card"',
        'id="posture-vss-card"',
        'id="posture-ps-card"',
        'id="posture-audit-findings-list"',
        'id="posture-audit-findings-empty"',
    ):
        assert required_id in tab_sys_html, f"Missing {required_id} inside tab-system"

    # API endpoint, state storage, freshness tracking, and exact backend schema keys
    assert "/api/v1/posture-audit" in html
    assert "postureAudit" in html
    assert "module_freshness" in html

    for field_name in (
        "root_ca",
        "total_certs",
        "local_machine_count",
        "current_user_count",
        "suspicious_count",
        "suspicious_certs",
        "vss_recovery",
        "vss_service_status",
        "shadow_copy_count",
        "latest_shadow_copy",
        "recovery_enabled",
        "boot_status_policy",
        "ransomware_tampering_detected",
        "powershell_posture",
        "script_block_logging",
        "module_logging",
        "transcription",
        "language_mode",
        "ps_v2_enabled",
        "mitre_technique",
        "risk_level",
        "total_findings",
    ):
        assert field_name in html, f"Expected backend field '{field_name}' in frontend/index.html"


def test_posture_audit_i18n_complete_for_en_and_tr():
    html = _read_frontend_html()

    i18n_start = html.index("const I18N = {")
    en_start = html.index("en: {", i18n_start)
    tr_start = html.index("tr: {", en_start)
    i18n_end = html.index("};", tr_start)

    en_block = html[en_start:tr_start]
    tr_block = html[tr_start:i18n_end]

    missing_en = [k for k in REQUIRED_POSTURE_I18N_KEYS if not re.search(rf"\b{re.escape(k)}\s*:", en_block)]
    missing_tr = [k for k in REQUIRED_POSTURE_I18N_KEYS if not re.search(rf"\b{re.escape(k)}\s*:", tr_block)]

    assert not missing_en, f"Missing EN i18n keys: {missing_en}"
    assert not missing_tr, f"Missing TR i18n keys: {missing_tr}"


def _validate_js_structure_python(source: str) -> None:
    """Pure-Python JS lexical/delimiter syntax validator (fallback when node is unavailable).

    Verifies:
    - No unterminated single-quoted, double-quoted, or template literal strings
    - No unterminated block comments (/* ... */)
    - Balanced (), [], {} delimiters across code and nested ${...} template expressions
    """
    n = len(source)
    i = 0
    line = 1
    stack: list[tuple[str, int]] = []
    # Track template literal nesting: when inside ${...}, remember brace depth
    template_brace_depths: list[int] = []
    # Heuristic for whether '/' starts a regex literal vs division operator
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

        # Line comment
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Block comment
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

        # Single or double quoted string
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

        # Template literal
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

        # Regex literal heuristic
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

        # Delimiters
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
                # Resume scanning the enclosing template literal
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

        # Identifier / keyword tracking for regex disambiguation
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
