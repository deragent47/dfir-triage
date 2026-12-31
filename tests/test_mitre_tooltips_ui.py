"""Isolated UI tests for MITRE ATT&CK hover tooltips in frontend/index.html."""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import tempfile

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
FRONTEND_HTML = PROJECT_ROOT / "frontend" / "index.html"
BACKEND_MODULES_DIR = PROJECT_ROOT / "backend" / "modules"


def _read_frontend() -> str:
    return FRONTEND_HTML.read_text(encoding="utf-8")


def _extract_inline_scripts(html: str) -> list[str]:
    """Return contents of all inline <script> blocks (excluding external src scripts)."""
    scripts: list[str] = []
    pattern = re.compile(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", re.IGNORECASE | re.DOTALL)
    for match in pattern.finditer(html):
        attrs = match.group("attrs") or ""
        if re.search(r"\bsrc\s*=", attrs, re.IGNORECASE):
            continue
        body = match.group("body") or ""
        if body.strip():
            scripts.append(body)
    return scripts


def _extract_mitre_catalog_entries(html: str) -> dict[str, dict[str, str]]:
    """Parse MITRE_ATTACK_CATALOG object entries from frontend/index.html."""
    block_match = re.search(
        r"const\s+MITRE_ATTACK_CATALOG\s*=\s*\{(?P<body>.*?)\n\s*\};",
        html,
        re.DOTALL,
    )
    assert block_match is not None, "MITRE_ATTACK_CATALOG definition not found in frontend/index.html"
    body = block_match.group("body")

    entry_pattern = re.compile(
        r"'(?P<code>T\d{4}(?:\.\d{3})?)'\s*:\s*\{\s*"
        r"en\s*:\s*'(?P<en>[^']*)'\s*,\s*"
        r"tr\s*:\s*'(?P<tr>[^']*)'\s*,\s*"
        r"tactic\s*:\s*'(?P<tactic>[^']*)'\s*,?\s*\}",
    )
    entries: dict[str, dict[str, str]] = {}
    for m in entry_pattern.finditer(body):
        entries[m.group("code")] = {
            "en": m.group("en"),
            "tr": m.group("tr"),
            "tactic": m.group("tactic"),
        }
    return entries


def _validate_js_syntax_pure_python(code: str) -> list[str]:
    """Validate JS lexical termination and delimiter balance across a script block."""
    errors: list[str] = []
    n = len(code)
    i = 0
    line = 1
    stack: list[tuple[str, int]] = []
    # Track nested template literal states: each entry is the brace depth of its `${`
    template_expr_depths: list[int] = []

    def prev_non_ws_char(idx: int) -> str:
        j = idx - 1
        while j >= 0 and code[j] in " \t\r\n":
            j -= 1
        return code[j] if j >= 0 else ""

    def prev_word(idx: int) -> str:
        j = idx - 1
        while j >= 0 and code[j] in " \t\r\n":
            j -= 1
        end = j + 1
        while j >= 0 and (code[j].isalnum() or code[j] in "_$"):
            j -= 1
        return code[j + 1 : end]

    regex_prefix_chars = set("=([{:;,!?&|+-*~^%<>")
    regex_prefix_words = {
        "return",
        "case",
        "throw",
        "in",
        "of",
        "typeof",
        "void",
        "delete",
        "new",
        "else",
        "do",
        "await",
        "yield",
    }

    def scan_template_literal(start_idx: int, start_line: int) -> tuple[int, int]:
        idx = start_idx
        ln = start_line
        while idx < n:
            ch = code[idx]
            if ch == "\\":
                if idx + 1 < n and code[idx + 1] == "\n":
                    ln += 1
                idx += 2
                continue
            if ch == "\n":
                ln += 1
                idx += 1
                continue
            if ch == "`":
                return idx + 1, ln
            if ch == "$" and idx + 1 < n and code[idx + 1] == "{":
                stack.append(("{", ln))
                template_expr_depths.append(len(stack))
                return idx + 2, ln
            idx += 1
        errors.append(f"Line {start_line}: Unterminated template literal")
        return n, ln

    while i < n:
        ch = code[i]

        if ch == "\n":
            line += 1
            i += 1
            continue

        # Single-line comment
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            i += 2
            while i < n and code[i] != "\n":
                i += 1
            continue

        # Multi-line comment
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            start_line = line
            i += 2
            closed = False
            while i < n - 1:
                if code[i] == "\n":
                    line += 1
                if code[i] == "*" and code[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                i += 1
            if not closed:
                errors.append(f"Line {start_line}: Unterminated block comment")
                break
            continue

        # Single or double quoted string
        if ch in ("'", '"'):
            quote = ch
            start_line = line
            i += 1
            closed = False
            while i < n:
                c = code[i]
                if c == "\\":
                    if i + 1 < n and code[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if c == "\n":
                    errors.append(f"Line {start_line}: Unterminated string literal")
                    break
                if c == quote:
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed and i >= n:
                errors.append(f"Line {start_line}: Unterminated string literal at EOF")
            continue

        # Template literal
        if ch == "`":
            i, line = scan_template_literal(i + 1, line)
            continue

        # Regex literal heuristic
        if ch == "/":
            pchar = prev_non_ws_char(i)
            pword = prev_word(i)
            if pchar == "" or pchar in regex_prefix_chars or pword in regex_prefix_words:
                start_line = line
                i += 1
                in_class = False
                closed = False
                while i < n:
                    c = code[i]
                    if c == "\\":
                        i += 2
                        continue
                    if c == "\n":
                        errors.append(f"Line {start_line}: Unterminated regex literal")
                        break
                    if c == "[":
                        in_class = True
                    elif c == "]":
                        in_class = False
                    elif c == "/" and not in_class:
                        i += 1
                        while i < n and code[i].isalpha():
                            i += 1
                        closed = True
                        break
                    i += 1
                if not closed and i >= n:
                    errors.append(f"Line {start_line}: Unterminated regex literal at EOF")
                continue

        # Opening delimiters
        if ch in "({[":
            stack.append((ch, line))
            i += 1
            continue

        # Closing delimiters
        if ch in ")}]":
            expected = {")": "(", "}": "{", "]": "["}[ch]
            if not stack:
                errors.append(f"Line {line}: Unexpected closing '{ch}'")
                i += 1
                continue
            top_ch, top_line = stack[-1]
            if top_ch != expected:
                errors.append(
                    f"Line {line}: Mismatched closing '{ch}' (expected match for '{top_ch}' from line {top_line})"
                )
                i += 1
                continue
            current_depth = len(stack)
            stack.pop()
            if ch == "}" and template_expr_depths and template_expr_depths[-1] == current_depth:
                template_expr_depths.pop()
                i, line = scan_template_literal(i + 1, line)
                continue
            i += 1
            continue

        i += 1

    for unclosed_ch, unclosed_line in stack:
        errors.append(f"Line {unclosed_line}: Unclosed '{unclosed_ch}'")

    return errors


def test_mitre_catalog_and_formatter_defined() -> None:
    """1. MITRE_ATTACK_CATALOG and formatMitreTooltip are defined in frontend/index.html."""
    html = _read_frontend()
    assert "const MITRE_ATTACK_CATALOG = {" in html
    assert "function formatMitreTooltip(code)" in html

    catalog = _extract_mitre_catalog_entries(html)
    assert len(catalog) >= 60, f"Expected comprehensive MITRE catalog, got {len(catalog)} entries"

    # Verify single-line concise entries with EN, TR, and tactic
    for code, entry in catalog.items():
        assert entry["en"] and "\n" not in entry["en"] and "\r" not in entry["en"], f"Invalid EN for {code}"
        assert entry["tr"] and "\n" not in entry["tr"] and "\r" not in entry["tr"], f"Invalid TR for {code}"
        assert entry["tactic"] and "\n" not in entry["tactic"] and "\r" not in entry["tactic"], f"Invalid tactic for {code}"

    # Verify edge-case guards exist in formatMitreTooltip
    fn_match = re.search(
        r"function\s+formatMitreTooltip\(code\)\s*\{(?P<body>.*?)\n    \}",
        html,
        re.DOTALL,
    )
    assert fn_match is not None
    fn_body = fn_match.group("body")
    assert ".trim().toUpperCase()" in fn_body, "formatMitreTooltip must normalize code with trim().toUpperCase()"
    assert ".split('.')[0]" in fn_body, "formatMitreTooltip must fall back to parent technique Txxxx"
    assert "MITRE ATT&CK Technique ${normalized}" in fn_body, "formatMitreTooltip must return fallback for unknown codes"


def test_all_backend_mitre_codes_covered_in_catalog() -> None:
    """2. Every Txxxx / Txxxx.xxx code in backend/modules/ resolves directly or via parent in MITRE_ATTACK_CATALOG."""
    html = _read_frontend()
    catalog = _extract_mitre_catalog_entries(html)

    backend_codes: set[str] = set()
    code_re = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
    for py_file in BACKEND_MODULES_DIR.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8", errors="ignore")
        backend_codes.update(code_re.findall(text))

    assert backend_codes, "Expected MITRE codes in backend/modules/"

    missing: list[str] = []
    for code in sorted(backend_codes):
        parent = code.split(".")[0]
        if code not in catalog and parent not in catalog:
            missing.append(code)

    assert not missing, f"MITRE codes missing from MITRE_ATTACK_CATALOG: {missing}"


def test_no_legacy_static_mitre_tooltip_and_all_badges_use_formatter() -> None:
    """3. No raw static 'MITRE ATT&CK Technique ${...}' left on badges; all MITRE badge renderers use formatMitreTooltip."""
    html = _read_frontend()

    # No raw title="MITRE ATT&CK Technique ..." attributes in HTML/JS templates
    assert not re.search(r'title="MITRE\s+ATT&CK\s+Technique\s+\$\{', html), (
        "Legacy raw static MITRE title attribute found in frontend/index.html"
    )
    assert "MITRE_TECHNIQUE_DESCRIPTIONS" not in html, (
        "Legacy MITRE_TECHNIQUE_DESCRIPTIONS should be replaced by MITRE_ATTACK_CATALOG"
    )

    # All key badge rendering points must route through formatMitreTooltip
    # 1) Deep Posture Audit badge (HTML-escaped attribute)
    assert 'title="${escapeHtml(formatMitreTooltip(mitre))}"' in html
    # 2) createMitreBadgesRow (Module 3 Anomalies, Event Logs, AI Report)
    assert "pill.title = formatMitreTooltip(tid);" in html
    # 3) Super Timeline badge
    assert "mitreDiv.title = formatMitreTooltip(ev.mitre_id);" in html
    # 4) Static data-mitre-code badges hydrated on load & language switch
    assert 'document.querySelectorAll(\'[data-mitre-code]\')' in html
    assert "formatMitreTooltip(c)" in html


def test_all_frontend_script_blocks_valid_js_syntax() -> None:
    """4. All <script> blocks in frontend/index.html pass JS syntax validation with 0 errors."""
    html = _read_frontend()
    scripts = _extract_inline_scripts(html)
    assert len(scripts) >= 1, "Expected at least one inline <script> block in frontend/index.html"

    node_bin = shutil.which("node")
    for idx, script in enumerate(scripts):
        py_errors = _validate_js_syntax_pure_python(script)
        assert not py_errors, f"Script block #{idx + 1} failed JS lexical/structural validation: {py_errors[:5]}"

        if node_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tmp:
                tmp.write(script)
                tmp_path = pathlib.Path(tmp.name)
            try:
                proc = subprocess.run(
                    [node_bin, "--check", str(tmp_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                assert proc.returncode == 0, f"Script block #{idx + 1} failed node --check: {proc.stderr}"
            finally:
                tmp_path.unlink(missing_ok=True)
