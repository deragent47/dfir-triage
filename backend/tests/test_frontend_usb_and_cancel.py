"""Frontend regression & feature verification tests for:
1) Module 5 USB Devices (USB Cihazları) sub-tab
2) Module 2 cancellable search (AbortController + Cancel / İptal)
3) Module 6 cancellable Run Full AI Triage Analysis (AbortController + Cancel / İptal)
4) Zero-new-tabs rule, untouched Module 4, and 100% bilingual EN/TR I18N parity
"""

from pathlib import Path
import re


PROJECT_ROOT = Path(__file__).resolve().parents[2]
INDEX_HTML = PROJECT_ROOT / "frontend" / "index.html"


def _extract_i18n_keys(html: str, lang: str) -> set[str]:
    marker = f"      {lang}: {{"
    start = html.index(marker) + len(marker)
    end = html.index("\n      },", start)
    block = html[start:end]
    return set(re.findall(r"^\s{8}([A-Za-z0-9_]+)\s*:", block, flags=re.MULTILINE))


def test_zero_new_top_level_tabs_and_module4_no_progress_bar():
    content = INDEX_HTML.read_text(encoding="utf-8")
    top_level_panels = re.findall(r'<section id="(tab-[^"]+)" class="tab-panel', content)
    assert top_level_panels == [
        "tab-system",
        "tab-signature",
        "tab-process",
        "tab-network",
        "tab-event-logs",
        "tab-ai",
    ]
    assert 'id="net-progress-wrap"' not in content


def test_module5_usb_devices_subtab_and_bilingual_i18n():
    content = INDEX_HTML.read_text(encoding="utf-8")

    # Sub-tab structure: Event Log Timeline default active + USB Devices sub-tab
    assert 'id="ev-subtab-btn-timeline"' in content
    assert 'aria-selected="true"' in content
    assert 'id="ev-subtab-btn-usb"' in content
    assert 'id="ev-subpanel-timeline"' in content
    assert 'id="ev-subpanel-usb"' in content
    assert 'id="ev-usb-table-body"' in content
    assert 'id="ev-usb-empty-state"' in content

    # Correlation helpers & fields
    assert "function extractCorrelatedUsbSessions()" in content
    assert "function renderUsbDevicesTable()" in content
    assert "usb_sessions" in content
    assert "device_timeline" in content
    assert "plugged_in_at" in content
    assert "unplugged_at" in content

    # Bilingual EN & TR strings
    assert "evSubtabUsb: 'USB Devices'" in content
    assert "evSubtabUsb: 'USB Cihazları'" in content
    assert "evUsbStillAttachedActive: 'Still Attached / Active'" in content
    assert "evUsbStillAttachedActive: 'Halen Takılı / Aktif'" in content
    assert "evUsbEmpty: 'No USB plug/unplug events recorded.'" in content
    assert "evUsbEmpty: 'Kayıtlı USB takılma/çıkarılma olayı bulunamadı.'" in content


def test_module2_cancellable_search_and_bilingual_i18n():
    content = INDEX_HTML.read_text(encoding="utf-8")

    assert 'id="sig-cancel-btn"' in content
    assert 'data-i18n="sigCancelBtn"' in content
    assert 'id="sig-cancel-notice"' in content
    assert 'data-i18n="sigCancelledNotice"' in content

    assert "sigCancelBtn: 'Cancel'" in content
    assert "sigCancelledNotice: 'Search cancelled.'" in content
    assert "sigCancelBtn: 'İptal'" in content
    assert "sigCancelledNotice: 'Arama iptal edildi.'" in content

    assert "let sigAbortController = null;" in content
    assert "function resetSigProgressBarImmediate()" in content
    assert "sigAbortController.abort();" in content


def test_module6_cancellable_ai_triage_and_bilingual_i18n():
    content = INDEX_HTML.read_text(encoding="utf-8")

    assert 'id="ai-cancel-analysis-btn"' in content
    assert 'data-i18n="aiCancelBtn"' in content
    assert 'id="ai-cancel-notice"' in content
    assert 'data-i18n="aiCancelledNotice"' in content

    assert "aiCancelBtn: 'Cancel'" in content
    assert "aiCancelledNotice: 'AI triage analysis cancelled.'" in content
    assert "aiCancelBtn: 'İptal'" in content
    assert "aiCancelledNotice: 'Yapay zeka triyaj analizi iptal edildi.'" in content

    assert "let aiAnalysisAbortController = null;" in content
    assert "function resetAiProgressBarImmediate()" in content
    assert "aiAnalysisAbortController.abort();" in content


def test_i18n_en_and_tr_key_parity():
    content = INDEX_HTML.read_text(encoding="utf-8")
    en_keys = _extract_i18n_keys(content, "en")
    tr_keys = _extract_i18n_keys(content, "tr")
    assert en_keys, "Failed to parse EN I18N keys"
    assert en_keys == tr_keys, f"I18N mismatch: en-tr={en_keys - tr_keys}, tr-en={tr_keys - en_keys}"
