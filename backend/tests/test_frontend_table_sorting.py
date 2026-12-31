"""Frontend regression & feature tests for clickable column sorting across
Module 2, Module 3, and Module 5 tables in frontend/index.html.
"""

from pathlib import Path
import re
import shutil
import subprocess


PROJECT_ROOT = Path(__file__).resolve().parents[2]
INDEX_HTML = PROJECT_ROOT / "frontend" / "index.html"


def test_sorting_helpers_and_css_present():
    content = INDEX_HTML.read_text(encoding="utf-8")

    # CSS classes for clickable headers and visual indicators
    assert "th.sortable-th {" in content
    assert "cursor: pointer;" in content
    assert ".sort-indicator {" in content

    # Reusable comparator & state helpers
    assert "const SEVERITY_SORT_RANK = {" in content
    assert "function isSortValueEmpty(val)" in content
    assert "function parseTimestampForSort(val)" in content
    assert "function compareSortValues(aVal, bVal, type = 'string', direction = 'asc')" in content
    assert "function sortRowsByState(rows, sortState, valueExtractors" in content
    assert "function initSortableTableHeaders()" in content
    assert "function updateSortHeaderIndicators(tableId)" in content


def test_sortable_headers_wired_for_modules_2_3_5_only():
    content = INDEX_HTML.read_text(encoding="utf-8")

    expected_tables = {
        "sigFiles": {"application", "signature_status", "signer", "file_path", "sha256"},
        "sigDrivers": {"name", "path", "signature", "status"},
        "anomFindings": {"severity", "category", "process", "reason", "evidence"},
        "anomPersist": {"name", "location", "command", "status"},
        "anomExec": {"source", "timestamp", "target", "details"},
        "evLogs": {"timestamp", "severity", "event_id", "category", "summary", "user_ip"},
        "evUsb": {"device", "plugged_in_at", "unplugged_at", "status"},
        "superTimeline": {"timestamp", "source", "severity", "type_mitre", "actor", "summary"},
        "webHistory": {"browser", "timestamp", "title_url", "type_visits"},
    }

    found_headers = re.findall(
        r'data-sort-table="([^"]+)"\s+data-sort-key="([^"]+)"\s+data-sort-type="([^"]+)"',
        content,
    )
    by_table: dict[str, dict[str, str]] = {}
    for table_id, key, sort_type in found_headers:
        by_table.setdefault(table_id, {})[key] = sort_type

    assert set(by_table.keys()) == set(expected_tables.keys())
    for table_id, expected_keys in expected_tables.items():
        assert set(by_table[table_id].keys()) == expected_keys, f"Mismatch for {table_id}"

    # Verify semantic sort types on key columns
    assert by_table["anomFindings"]["severity"] == "severity"
    assert by_table["evLogs"]["timestamp"] == "timestamp"
    assert by_table["evLogs"]["severity"] == "severity"
    assert by_table["evLogs"]["event_id"] == "number"
    assert by_table["evUsb"]["plugged_in_at"] == "timestamp"
    assert by_table["evUsb"]["unplugged_at"] == "timestamp"
    assert by_table["evUsb"]["status"] == "string"
    assert by_table["superTimeline"]["timestamp"] == "timestamp"
    assert by_table["superTimeline"]["severity"] == "severity"
    assert by_table["superTimeline"]["source"] == "string"
    assert by_table["webHistory"]["browser"] == "string"
    assert by_table["webHistory"]["timestamp"] == "timestamp"
    assert by_table["webHistory"]["title_url"] == "string"
    assert by_table["webHistory"]["type_visits"] == "number"

    # Verify Module 4 live network sub-tab (#net-subtab-live) was NOT modified with sortable headers,
    # while #net-subtab-history only wires the webHistory sortable table.
    net_start = content.index('<section id="tab-network"')
    net_history_start = content.index('<div id="net-subtab-history"')
    net_end = content.index('<section id="tab-event-logs"')
    net_live_section = content[net_start:net_history_start]
    assert "data-sort-table=" not in net_live_section
    assert "sortable-th" not in net_live_section
    net_history_section = content[net_history_start:net_end]
    assert set(re.findall(r'data-sort-table="([^"]+)"', net_history_section)) == {"webHistory"}


def test_bilingual_sort_tooltips_and_status_strings():
    content = INDEX_HTML.read_text(encoding="utf-8")

    assert "sortClickTooltip: 'Click to sort'" in content
    assert "sortClickTooltip: 'Sıralamak için tıklayın'" in content
    assert "sortAscTooltip: 'Sorted ascending" in content
    assert "sortAscTooltip: 'Artan sıralı" in content
    assert "sortDescTooltip: 'Sorted descending" in content
    assert "sortDescTooltip: 'Azalan sıralı" in content
    assert "evUsbStatusUnplugged: 'Unplugged'" in content
    assert "evUsbStatusUnplugged: 'Çıkarıldı'" in content


def test_js_comparator_behavior_if_node_available():
    node_bin = shutil.which("node")
    if not node_bin:
        return

    content = INDEX_HTML.read_text(encoding="utf-8")
    start = content.index("const SEVERITY_SORT_RANK = {")
    end = content.index("function updateSortHeaderIndicators(tableId)")
    helper_js = content[start:end]

    test_script = helper_js + r"""
const assert = require('assert');

// 1. Severity semantic order (never alphabetical), empty at bottom
const sevs = ['Low', null, 'Critical', '-', 'Info', 'High', 'Medium', '—'];
const sevDesc = sortRowsByState(
  sevs.map((s) => ({ s })),
  { key: 's', dir: 'desc', type: 'severity' },
  { s: (x) => x.s }
).map((x) => x.s);
assert.deepStrictEqual(sevDesc.slice(0, 5), ['Critical', 'High', 'Medium', 'Low', 'Info']);
assert.deepStrictEqual(sevDesc.slice(5), [null, '-', '—']);

const sevAsc = sortRowsByState(
  sevs.map((s) => ({ s })),
  { key: 's', dir: 'asc', type: 'severity' },
  { s: (x) => x.s }
).map((x) => x.s);
assert.deepStrictEqual(sevAsc.slice(0, 5), ['Info', 'Low', 'Medium', 'High', 'Critical']);
assert.deepStrictEqual(sevAsc.slice(5), [null, '-', '—']);

// 2. Timestamp chronological order, empty at bottom
const times = ['2026-01-01T10:00:00Z', '—', '2026-05-02T08:30:00Z', null, '2025-12-31 23:59:59 UTC'];
const tsDesc = sortRowsByState(
  times.map((t) => ({ t })),
  { key: 't', dir: 'desc', type: 'timestamp' },
  { t: (x) => x.t }
).map((x) => x.t);
assert.deepStrictEqual(tsDesc.slice(0, 3), ['2026-05-02T08:30:00Z', '2026-01-01T10:00:00Z', '2025-12-31 23:59:59 UTC']);
assert.deepStrictEqual(tsDesc.slice(3), ['—', null]);

// 3. Number order (4624 < 4625 < 7045 < 1102 is wrong alphabetically, right numerically)
const nums = [4625, null, 1102, 7045, '-', 4624];
const numAsc = sortRowsByState(
  nums.map((n) => ({ n })),
  { key: 'n', dir: 'asc', type: 'number' },
  { n: (x) => x.n }
).map((x) => x.n);
assert.deepStrictEqual(numAsc.slice(0, 4), [1102, 4624, 4625, 7045]);
assert.deepStrictEqual(numAsc.slice(4), [null, '-']);

// 4. Case-insensitive string order, empty at bottom
const strs = ['zeta.exe', '', 'Alpha.exe', '-', 'beta.exe'];
const strAsc = sortRowsByState(
  strs.map((v) => ({ v })),
  { key: 'v', dir: 'asc', type: 'string' },
  { v: (x) => x.v }
).map((x) => x.v);
assert.deepStrictEqual(strAsc.slice(0, 3), ['Alpha.exe', 'beta.exe', 'zeta.exe']);
assert.deepStrictEqual(strAsc.slice(3), ['', '-']);

console.log('ALL_JS_COMPARATOR_ASSERTIONS_PASSED');
"""
    proc = subprocess.run(
        [node_bin, "-e", test_script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node comparator test failed:\n{proc.stderr}"
    assert "ALL_JS_COMPARATOR_ASSERTIONS_PASSED" in proc.stdout
