import datetime
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.main import app  # noqa: E402
from backend.modules import browser_history  # noqa: E402
from backend.schemas import WebDnsHistoryResponse  # noqa: E402

client = TestClient(app)


def _to_webkit_us(dt: datetime.datetime) -> int:
    return int((dt.timestamp() + browser_history.WEBKIT_EPOCH_OFFSET_SECONDS) * 1_000_000)


def _to_prtime_us(dt: datetime.datetime) -> int:
    return int(dt.timestamp() * 1_000_000)


def _create_chromium_history_db(db_path: Path, now_utc: datetime.datetime) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE urls (
            id INTEGER PRIMARY KEY,
            url LONGVARCHAR,
            title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0,
            last_visit_time INTEGER NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE downloads (
            id INTEGER PRIMARY KEY,
            current_path LONGVARCHAR,
            target_path LONGVARCHAR,
            start_time INTEGER NOT NULL,
            tab_url LONGVARCHAR,
            referrer LONGVARCHAR
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE downloads_url_chains (
            id INTEGER NOT NULL,
            chain_index INTEGER NOT NULL,
            url LONGVARCHAR NOT NULL
        )
        """
    )

    recent_visit_ts = _to_webkit_us(now_utc - datetime.timedelta(hours=2))
    old_visit_ts = _to_webkit_us(now_utc - datetime.timedelta(days=30))
    dl_ts = _to_webkit_us(now_utc - datetime.timedelta(hours=1))

    cur.execute(
        "INSERT INTO urls (id, url, title, visit_count, last_visit_time) VALUES (?, ?, ?, ?, ?)",
        (1, "https://suspicious-portal.example/login", "Invoice Portal Login", 4, recent_visit_ts),
    )
    cur.execute(
        "INSERT INTO urls (id, url, title, visit_count, last_visit_time) VALUES (?, ?, ?, ?, ?)",
        (2, "https://ancient.example/old", "Old Page", 1, old_visit_ts),
    )
    cur.execute(
        "INSERT INTO downloads (id, current_path, target_path, start_time, tab_url, referrer) VALUES (?, ?, ?, ?, ?, ?)",
        (
            10,
            r"C:\Users\Alice\Downloads\invoice_setup.exe.crdownload",
            r"C:\Users\Alice\Downloads\invoice_setup.exe",
            dl_ts,
            "https://suspicious-portal.example/download",
            "https://suspicious-portal.example/login",
        ),
    )
    cur.execute(
        "INSERT INTO downloads_url_chains (id, chain_index, url) VALUES (?, ?, ?)",
        (10, 0, "https://cdn.suspicious-portal.example/payload/invoice_setup.exe"),
    )
    conn.commit()
    conn.close()


def _create_gecko_places_db(db_path: Path, now_utc: datetime.datetime) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE moz_places (
            id INTEGER PRIMARY KEY,
            url LONGVARCHAR,
            title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE moz_historyvisits (
            id INTEGER PRIMARY KEY,
            place_id INTEGER,
            visit_date INTEGER
        )
        """
    )
    recent_visit_ts = _to_prtime_us(now_utc - datetime.timedelta(hours=3))
    cur.execute(
        "INSERT INTO moz_places (id, url, title, visit_count) VALUES (?, ?, ?, ?)",
        (1, "https://docs.zen-browser.app/security", "Zen Security Docs", 7),
    )
    cur.execute(
        "INSERT INTO moz_historyvisits (id, place_id, visit_date) VALUES (?, ?, ?)",
        (100, 1, recent_visit_ts),
    )
    conn.commit()
    conn.close()


def test_timestamp_conversions():
    # 2026-01-15 12:30:45 UTC
    target = datetime.datetime(2026, 1, 15, 12, 30, 45, tzinfo=datetime.timezone.utc)
    assert browser_history.webkit_to_iso(_to_webkit_us(target)) == "2026-01-15 12:30:45"
    assert browser_history.prtime_to_iso(_to_prtime_us(target)) == "2026-01-15 12:30:45"
    assert browser_history.webkit_to_iso(0) == ""
    assert browser_history.prtime_to_iso(-1) == ""
    assert browser_history.webkit_to_iso(None) == ""


def test_chromium_and_gecko_extraction_and_shallow_discovery(tmp_path):
    now_utc = datetime.datetime.now(tz=datetime.timezone.utc).replace(microsecond=0)
    local_root = tmp_path / "AppData" / "Local"
    roaming_root = tmp_path / "AppData" / "Roaming"

    # Valid Chromium (Chrome) at depth 4
    chrome_db = local_root / "Google" / "Chrome" / "User Data" / "Default" / "History"
    _create_chromium_history_db(chrome_db, now_utc)

    # Valid Gecko (Zen Browser) at depth 3
    zen_db = roaming_root / "zen" / "Profiles" / "abcd1234.default" / "places.sqlite"
    _create_gecko_places_db(zen_db, now_utc)

    # Should be SKIPPED: inside Cache and Temp directories
    cache_db = local_root / "Google" / "Cache" / "History"
    _create_chromium_history_db(cache_db, now_utc)
    temp_db = local_root / "Temp" / "Chrome" / "History"
    _create_chromium_history_db(temp_db, now_utc)

    # Should be SKIPPED: non-SQLite fake History file (fails 16-byte magic header check)
    fake_history = local_root / "SomeApp" / "Default" / "History"
    fake_history.parent.mkdir(parents=True, exist_ok=True)
    fake_history.write_bytes(b"NOT A SQLITE DATABASE FILE HEADER")

    # Should be SKIPPED: exceeds max_depth=4
    deep_db = local_root / "A" / "B" / "C" / "D" / "E" / "History"
    _create_chromium_history_db(deep_db, now_utc)

    discovered = browser_history.discover_browser_databases(
        roots=[str(local_root), str(roaming_root)],
        max_depth=4,
    )
    assert len(discovered) == 2
    engines = {d["browser_name"]: d["engine"] for d in discovered}
    assert engines == {"Chrome": "chromium", "Zen Browser": "gecko"}

    result = browser_history.collect_browser_history(
        days=7,
        limit=200,
        roots=[str(local_root), str(roaming_root)],
    )
    assert set(result["detected_browsers"]) == {"Chrome", "Zen Browser"}
    assert result["skipped_profiles"] == []

    entries = result["entries"]
    # Expect 1 Chrome visit (old 30d visit excluded), 1 Chrome download, 1 Zen visit
    assert len(entries) == 3

    by_type = {(e.browser_name, e.entry_type): e for e in entries}
    chrome_visit = by_type[("Chrome", "visit")]
    assert chrome_visit.title == "Invoice Portal Login"
    assert chrome_visit.url == "https://suspicious-portal.example/login"
    assert chrome_visit.domain == "suspicious-portal.example"
    assert chrome_visit.visit_count == 4
    assert chrome_visit.profile_name == "Default"

    chrome_dl = by_type[("Chrome", "download")]
    assert chrome_dl.title == "invoice_setup.exe"
    assert chrome_dl.url == "https://cdn.suspicious-portal.example/payload/invoice_setup.exe"
    assert chrome_dl.domain == "cdn.suspicious-portal.example"

    zen_visit = by_type[("Zen Browser", "visit")]
    assert zen_visit.title == "Zen Security Docs"
    assert zen_visit.url == "https://docs.zen-browser.app/security"
    assert zen_visit.visit_count == 7
    assert zen_visit.profile_name == "abcd1234.default"


def test_locked_profile_recorded_in_skipped_profiles(tmp_path, monkeypatch):
    now_utc = datetime.datetime.now(tz=datetime.timezone.utc).replace(microsecond=0)
    local_root = tmp_path / "AppData" / "Local"
    edge_db = local_root / "Microsoft" / "Edge" / "User Data" / "Default" / "History"
    _create_chromium_history_db(edge_db, now_utc)

    def raise_locked(db_path: str, tmp_dir: str) -> str:
        raise PermissionError("[WinError 32] The process cannot access the file because it is being used")

    monkeypatch.setattr(browser_history, "_copy_db_with_sidecars", raise_locked)

    result = browser_history.collect_browser_history(days=7, limit=200, roots=[str(local_root)])
    assert result["detected_browsers"] == ["Edge"]
    assert result["entries"] == []
    assert len(result["skipped_profiles"]) == 1
    assert "Edge" in result["skipped_profiles"][0]
    assert "WinError 32" in result["skipped_profiles"][0]


def test_os_dns_logs_unavailable_and_enabled_parsing(monkeypatch):
    # 1. Unavailable / disabled logs
    def fake_run_disabled(cmd, **kwargs):
        assert kwargs.get("shell") is False
        assert kwargs.get("timeout") == 8
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"os_dns_logging_enabled": False, "dns_logs": []}),
            stderr="",
        )

    monkeypatch.setattr(browser_history.subprocess, "run", fake_run_disabled)
    enabled, logs = browser_history.collect_os_dns_logs(days=7)
    assert enabled is False
    assert logs == []

    # 2. Timeout graceful fallback
    def fake_run_timeout(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=8)

    monkeypatch.setattr(browser_history.subprocess, "run", fake_run_timeout)
    enabled_t, logs_t = browser_history.collect_os_dns_logs(days=7)
    assert enabled_t is False
    assert logs_t == []

    # 3. Sysmon EID 22 enabled with entries
    def fake_run_enabled(cmd, **kwargs):
        payload = {
            "os_dns_logging_enabled": True,
            "dns_logs": [
                {
                    "timestamp": "2026-11-25 10:15:00",
                    "process_name": "powershell.exe",
                    "query_name": "c2-dropper.xyz",
                    "query_results": "type: 1 198.51.100.77;",
                    "source": "Sysmon EID 22",
                }
            ],
        }
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr(browser_history.subprocess, "run", fake_run_enabled)
    enabled_ok, logs_ok = browser_history.collect_os_dns_logs(days=7)
    assert enabled_ok is True
    assert len(logs_ok) == 1
    assert logs_ok[0].query_name == "c2-dropper.xyz"
    assert logs_ok[0].process_name == "powershell.exe"
    assert logs_ok[0].source == "Sysmon EID 22"


def test_web_dns_history_api_endpoint(tmp_path, monkeypatch):
    now_utc = datetime.datetime.now(tz=datetime.timezone.utc).replace(microsecond=0)
    local_root = tmp_path / "AppData" / "Local"
    chrome_db = local_root / "Google" / "Chrome" / "User Data" / "Default" / "History"
    _create_chromium_history_db(chrome_db, now_utc)

    monkeypatch.setattr(browser_history, "get_default_appdata_roots", lambda: [str(local_root)])
    monkeypatch.setattr(browser_history, "collect_os_dns_logs", lambda days=7, limit=200: (False, []))

    resp = client.get("/api/v1/network/web-dns-history?days=7")
    assert resp.status_code == 200
    parsed = WebDnsHistoryResponse.model_validate(resp.json())
    assert parsed.days_scanned == 7
    assert parsed.total_entries == 2
    assert parsed.detected_browsers == ["Chrome"]
    assert parsed.os_dns_logging_enabled is False
    assert parsed.dns_logs == []


def test_time_ranges_7d_30d_all_time_and_no_200_cap(tmp_path, monkeypatch):
    now_utc = datetime.datetime.now(tz=datetime.timezone.utc).replace(microsecond=0)
    local_root = tmp_path / "AppData" / "Local"
    roaming_root = tmp_path / "AppData" / "Roaming"

    # Chromium DB with 220 recent entries (<7d), 15 entries at 15 days ago, and 10 entries at 90 days ago
    helium_db = local_root / "Helium" / "User Data" / "Default" / "History"
    helium_db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(helium_db))
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE urls (
            id INTEGER PRIMARY KEY,
            url LONGVARCHAR,
            title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0,
            last_visit_time INTEGER NOT NULL
        )
        """
    )
    row_id = 1
    for i in range(220):
        ts = _to_webkit_us(now_utc - datetime.timedelta(minutes=i + 1))
        cur.execute(
            "INSERT INTO urls (id, url, title, visit_count, last_visit_time) VALUES (?, ?, ?, ?, ?)",
            (row_id, f"https://recent.example/page/{i}", f"Recent {i}", 1, ts),
        )
        row_id += 1
    for i in range(15):
        ts = _to_webkit_us(now_utc - datetime.timedelta(days=15, minutes=i + 1))
        cur.execute(
            "INSERT INTO urls (id, url, title, visit_count, last_visit_time) VALUES (?, ?, ?, ?, ?)",
            (row_id, f"https://month.example/page/{i}", f"Month {i}", 1, ts),
        )
        row_id += 1
    for i in range(10):
        ts = _to_webkit_us(now_utc - datetime.timedelta(days=90, minutes=i + 1))
        cur.execute(
            "INSERT INTO urls (id, url, title, visit_count, last_visit_time) VALUES (?, ?, ?, ?, ?)",
            (row_id, f"https://archive.example/page/{i}", f"Archive {i}", 1, ts),
        )
        row_id += 1
    conn.commit()
    conn.close()

    # Gecko DB with 5 entries at 20 days ago and 5 entries at 120 days ago
    zen_db = roaming_root / "zen" / "Profiles" / "prof1.default" / "places.sqlite"
    zen_db.parent.mkdir(parents=True, exist_ok=True)
    gconn = sqlite3.connect(str(zen_db))
    gcur = gconn.cursor()
    gcur.execute(
        "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0)"
    )
    gcur.execute(
        "CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER)"
    )
    gid = 1
    for i in range(5):
        ts = _to_prtime_us(now_utc - datetime.timedelta(days=20, minutes=i + 1))
        gcur.execute("INSERT INTO moz_places VALUES (?, ?, ?, ?)", (gid, f"https://zen20.example/{i}", f"Zen20 {i}", 1))
        gcur.execute("INSERT INTO moz_historyvisits VALUES (?, ?, ?)", (gid, gid, ts))
        gid += 1
    for i in range(5):
        ts = _to_prtime_us(now_utc - datetime.timedelta(days=120, minutes=i + 1))
        gcur.execute("INSERT INTO moz_places VALUES (?, ?, ?, ?)", (gid, f"https://zen120.example/{i}", f"Zen120 {i}", 1))
        gcur.execute("INSERT INTO moz_historyvisits VALUES (?, ?, ?)", (gid, gid, ts))
        gid += 1
    gconn.commit()
    gconn.close()

    monkeypatch.setattr(browser_history, "get_default_appdata_roots", lambda: [str(local_root), str(roaming_root)])
    monkeypatch.setattr(browser_history, "collect_os_dns_logs", lambda days=7, limit=200: (False, []))

    # 1. Last 7 Days: 220 entries (exceeds old 200 cap!)
    resp_7 = client.get("/api/v1/network/web-dns-history?days=7")
    assert resp_7.status_code == 200
    parsed_7 = WebDnsHistoryResponse.model_validate(resp_7.json())
    assert parsed_7.days_scanned == 7
    assert parsed_7.total_entries == 220
    assert len(parsed_7.entries) == 220

    # 2. Last 30 Days: 220 + 15 + 5 = 240 entries across Helium & Zen
    resp_30 = client.get("/api/v1/network/web-dns-history?days=30")
    assert resp_30.status_code == 200
    parsed_30 = WebDnsHistoryResponse.model_validate(resp_30.json())
    assert parsed_30.days_scanned == 30
    assert parsed_30.total_entries == 240
    assert set(parsed_30.detected_browsers) == {"Helium", "Zen Browser"}

    # 3. All Time (days=0): 220 + 15 + 10 + 5 + 5 = 255 entries
    resp_all = client.get("/api/v1/network/web-dns-history?days=0")
    assert resp_all.status_code == 200
    parsed_all = WebDnsHistoryResponse.model_validate(resp_all.json())
    assert parsed_all.days_scanned == 0
    assert parsed_all.total_entries == 255
    assert len(parsed_all.entries) == 255
