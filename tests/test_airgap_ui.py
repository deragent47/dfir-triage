"""Isolated Phase 6A Air-Gapped UI verification tests.

Ensures frontend/index.html loads zero external CDN scripts, stylesheets,
or fonts at page load, that all local /vendor/ or /static/ assets exist on
disk and are served with HTTP 200 by FastAPI, and that all inline <script>
blocks pass JS syntax verification.
"""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from fastapi.testclient import TestClient

from backend.main import app


PROJECT_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"
FRONTEND_HTML_PATH = FRONTEND_DIR / "index.html"


def _read_frontend_html() -> str:
    return FRONTEND_HTML_PATH.read_text(encoding="utf-8")


def _extract_style_blocks(html: str) -> list[str]:
    return [
        m.group(1) or ""
        for m in re.finditer(r"<style\b[^>]*>(.*?)</style>", html, re.DOTALL | re.IGNORECASE)
    ]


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


def test_airgap_zero_external_scripts_stylesheets_and_fonts():
    """Verify frontend/index.html has zero external script, link, @import, or CSS url() loads."""
    html = _read_frontend_html()

    # 1. Zero external <script ... src="http(s)://..."> or protocol-relative //
    external_scripts = re.findall(
        r"<script\b[^>]*\bsrc\s*=\s*[\"']\s*(?:https?:)?//[^\"']+[\"'][^>]*>",
        html,
        re.IGNORECASE,
    )
    assert not external_scripts, f"External <script src> found in index.html: {external_scripts}"

    # 2. Zero external <link ... href="http(s)://..."> (stylesheet, preconnect, icon, preload, etc.)
    external_links = re.findall(
        r"<link\b[^>]*\bhref\s*=\s*[\"']\s*(?:https?:)?//[^\"']+[\"'][^>]*>",
        html,
        re.IGNORECASE,
    )
    assert not external_links, f"External <link href> found in index.html: {external_links}"

    # 3. Zero CSS @import with http://, https://, or // and zero CSS url(http(s)://...)
    style_blocks = _extract_style_blocks(html)
    for idx, css in enumerate(style_blocks):
        external_imports = re.findall(
            r"@import\s+(?:url\(\s*)?[\"']?\s*(?:https?:)?//[^)\"';\s]+",
            css,
            re.IGNORECASE,
        )
        assert not external_imports, (
            f"External CSS @import found in <style> block #{idx}: {external_imports}"
        )

        external_urls = re.findall(
            r"url\(\s*[\"']?\s*(?:https?:)?//[^)\"'\s]+",
            css,
            re.IGNORECASE,
        )
        assert not external_urls, (
            f"External CSS url() found in <style> block #{idx}: {external_urls}"
        )


def test_airgap_local_vendor_assets_exist_and_serve_200():
    """Verify every /vendor/ or /static/ asset referenced by index.html exists and returns HTTP 200."""
    html = _read_frontend_html()

    local_refs: list[str] = []
    for match in re.finditer(
        r"<(?:script|link)\b[^>]*\b(?:src|href)\s*=\s*[\"'](/(?:vendor|static)/[^\"'?#]+)",
        html,
        re.IGNORECASE,
    ):
        ref = match.group(1)
        if ref not in local_refs:
            local_refs.append(ref)

    assert "/vendor/tailwindcss.min.js" in local_refs, (
        "Expected localized /vendor/tailwindcss.min.js reference in frontend/index.html"
    )

    client = TestClient(app)
    for ref in local_refs:
        disk_path = FRONTEND_DIR / ref.lstrip("/")
        assert disk_path.is_file(), f"Referenced local asset missing on disk: {disk_path}"
        assert disk_path.stat().st_size > 0, f"Referenced local asset is empty: {disk_path}"

        resp = client.get(ref)
        assert resp.status_code == 200, (
            f"Expected HTTP 200 for local asset {ref}, got {resp.status_code}"
        )
        assert len(resp.content) == disk_path.stat().st_size, (
            f"Served byte length mismatch for {ref}"
        )


def test_airgap_index_serves_200_and_all_scripts_valid_js():
    """Verify GET / returns 200 and all <script> blocks in index.html pass JS syntax checks."""
    client = TestClient(app)
    resp = client.get("/")
    assert resp.status_code == 200, f"GET / returned {resp.status_code}"
    assert "<!DOCTYPE html>" in resp.text

    html = _read_frontend_html()
    scripts = _extract_inline_scripts(html)
    assert len(scripts) >= 1, "Expected at least one inline <script> block in frontend/index.html"

    node_bin = shutil.which("node")
    if node_bin:
        for idx, script_body in enumerate(scripts):
            with tempfile.NamedTemporaryFile(
                mode="w",
                suffix=f"_airgap_block_{idx}.js",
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
