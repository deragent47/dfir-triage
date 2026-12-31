"""Defender-safe unit tests for v2.6.6 Unified Super Timeline Engine (Plaso-Lite)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from backend.main import app
from backend.modules import super_timeline

client = TestClient(app)


# ---------------------------------------------------------------------------
# 1. Timestamp Normalization
# ---------------------------------------------------------------------------


def test_normalize_timestamp_utc_handles_iso_offsets_naive_datetime_and_epoch():
    # ISO with Z
    assert super_timeline.normalize_timestamp_utc("2026-11-25T14:30:15Z") == "2026-11-25T14:30:15Z"
    # ISO with positive timezone offset (+03:00 -> UTC)
    assert super_timeline.normalize_timestamp_utc("2026-11-25T17:30:15+03:00") == "2026-11-25T14:30:15Z"
    # ISO with negative timezone offset (-05:00 -> UTC)
    assert super_timeline.normalize_timestamp_utc("2026-11-25T09:30:15-05:00") == "2026-11-25T14:30:15Z"
    # Naive space-separated string (treated as UTC)
    assert super_timeline.normalize_timestamp_utc("2026-11-25 14:30:15") == "2026-11-25T14:30:15Z"
    # High-precision Windows fractional ticks
    assert super_timeline.normalize_timestamp_utc("2026-11-25T14:30:15.1234567Z") == "2026-11-25T14:30:15Z"
    # Datetime object (aware & naive)
    dt_aware = datetime(2026, 11, 25, 17, 30, 15, tzinfo=timezone(timedelta(hours=3)))
    assert super_timeline.normalize_timestamp_utc(dt_aware) == "2026-11-25T14:30:15Z"
    dt_naive = datetime(2026, 11, 25, 14, 30, 15)
    assert super_timeline.normalize_timestamp_utc(dt_naive) == "2026-11-25T14:30:15Z"
    # Epoch float
    epoch = datetime(2026, 11, 25, 14, 30, 15, tzinfo=timezone.utc).timestamp()
    assert super_timeline.normalize_timestamp_utc(epoch) == "2026-11-25T14:30:15Z"


def test_normalize_timestamp_utc_skips_invalid_and_pre_2000_placeholders():
    for bad in (
        None,
        "",
        "   ",
        "not-a-timestamp",
        "1999-12-31T23:59:59Z",
        "1970-01-01T00:00:00Z",
        "1601-01-01T00:00:00Z",
        0,
        -100,
        True,
        False,
        datetime(1998, 5, 1, tzinfo=timezone.utc),
    ):
        assert super_timeline.normalize_timestamp_utc(bad) == ""


# ---------------------------------------------------------------------------
# 2. Multi-Source Correlation, Sorting, Window Filtering & Deduplication
# ---------------------------------------------------------------------------


def test_normalize_timestamp_utc_assume_local_and_no_double_shift():
    local_tz = datetime.now().astimezone().tzinfo or timezone.utc
    expected_local_to_utc = (
        datetime(2026, 11, 26, 11, 4, 44, tzinfo=local_tz)
        .astimezone(timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    # Naive local timestamp with assume_local=True converts from host local TZ to UTC
    assert (
        super_timeline.normalize_timestamp_utc("2026-11-26 11:04:44", assume_local=True)
        == expected_local_to_utc
    )
    # Default assume_local=False preserves backward-compatible UTC interpretation
    assert (
        super_timeline.normalize_timestamp_utc("2026-11-26 11:04:44", assume_local=False)
        == "2026-11-26T11:04:44Z"
    )
    # Aware timestamps with Z or +/-HH:MM are NEVER double-shifted even when assume_local=True
    assert (
        super_timeline.normalize_timestamp_utc("2026-11-26T08:53:33Z", assume_local=True)
        == "2026-11-26T08:53:33Z"
    )
    assert (
        super_timeline.normalize_timestamp_utc("2026-11-26T11:53:33+03:00", assume_local=True)
        == "2026-11-26T08:53:33Z"
    )
    # Naive datetime object with assume_local=True
    assert (
        super_timeline.normalize_timestamp_utc(datetime(2026, 11, 26, 11, 4, 44), assume_local=True)
        == expected_local_to_utc
    )


def _sample_sources():
    local_naive_1000z = (
        datetime(2026, 11, 25, 10, 0, 0, tzinfo=timezone.utc)
        .astimezone()
        .strftime("%Y-%m-%d %H:%M:%S")
    )
    event_logs_data = {
        "events": [
            {
                "timestamp": local_naive_1000z,
                "event_id": 4624,
                "log_name": "Security",
                "category": "RDP Logon",
                "severity": "Medium",
                "summary": "RDP logon succeeded for AdminUser",
                "username": "AdminUser",
                "source_ip": "198.51.100.25",
                "access_mode": "remote",
                "mitre_techniques": ["T1021.001"],
            },
            # Exact duplicate event to test deduplication
            {
                "timestamp": "2026-11-25T10:00:00Z",
                "event_id": 4624,
                "log_name": "Security",
                "category": "RDP Logon",
                "severity": "Medium",
                "summary": "RDP logon succeeded for AdminUser",
                "username": "AdminUser",
                "source_ip": "198.51.100.25",
                "access_mode": "remote",
                "mitre_techniques": ["T1021.001"],
            },
            # Older event (48h before reference now)
            {
                "timestamp": "2026-11-23T10:00:00Z",
                "event_id": 1102,
                "log_name": "Security",
                "category": "Log Cleared",
                "severity": "Critical",
                "summary": "Security audit log was cleared",
                "username": "SYSTEM",
                "source_ip": "",
                "access_mode": "",
                "mitre_techniques": ["T1070.001"],
            },
        ]
    }

    usb_data = {
        "usb_sessions": [
            {
                "device_label": "SanDisk Cruzer Blade",
                "serial_id": "4C5300011223344",
                "drive_letters": ["E:"],
                "plugged_in_at": "2026-11-25T10:05:00Z",
                "unplugged_at": "2026-11-25T10:25:00Z",
                "duration_seconds": 1200,
                "status": "connected_and_removed",
            }
        ],
        "removable_execution_hits": [],
    }

    swiss_data = {
        "structured": {
            "bam_userassist": {
                "bam_dam": [
                    {
                        "source": "BAM",
                        "sid": "S-1-5-21-1001",
                        "path": r"\Device\HarddiskVolume3\Users\Alice\Downloads\payload.exe",
                        "last_executed_utc": "2026-11-25T10:10:00Z",
                        "is_suspicious": True,
                    }
                ],
                "userassist": [
                    {
                        "decoded_path": r"C:\Users\Alice\Desktop\tool.exe",
                        "run_count": 3,
                        "last_executed_utc": "2026-11-25T10:12:00Z",
                        "is_suspicious": False,
                    }
                ],
            },
            "recycle_bin": {
                "entries": [
                    {
                        "sid": "S-1-5-21-1001",
                        "original_path": r"C:\Users\Alice\AppData\Local\Temp\stage.exe",
                        "original_size": 204800,
                        "deleted_utc": "2026-11-25T10:20:00Z",
                        "is_suspicious": True,
                        "risk_reason": "Deleted executable from staging directory",
                    }
                ]
            },
            "ads_and_magic": {
                "motw_entries": [
                    {
                        "file_path": r"C:\Users\Alice\Downloads\payload.exe",
                        "zone_id": "3",
                        "host_url": "https://cdn.example.invalid/payload.exe",
                        "evasion_detected": False,
                        "timestamp": "2026-11-25T10:08:00Z",
                    }
                ],
                "hidden_ads": [],
                "magic_mismatches": [
                    {
                        "file_path": r"C:\Users\Alice\Downloads\invoice.pdf",
                        "extension": ".pdf",
                        "detected_binary_type": "PE",
                        "timestamp": "2026-11-25T10:09:00Z",
                    }
                ],
            },
            "rmm_traces": {
                "traces": [
                    {
                        "tool": "AnyDesk",
                        "kind": "log",
                        "path": r"C:\Users\Alice\AppData\Roaming\AnyDesk\ad.trace",
                        "severity": "Medium",
                        "status": "Recent Connection Log Activity",
                        "modified_utc": "2026-11-25T10:15:00Z",
                    }
                ]
            },
        }
    }

    prefetch_data = {
        "status": "ok",
        "items": [
            {
                "executable_name": "RCLONE.EXE",
                "file_path": r"C:\Windows\Prefetch\RCLONE.EXE-1234ABCD.pf",
                "run_count": 2,
                "last_run_time": "2026-11-25T10:18:00Z",
                "is_suspicious": True,
                "risk_reason": "Known offensive/exfil tool executed",
            }
        ],
    }

    lnk_data = {"status": "ok", "items": []}
    return event_logs_data, usb_data, swiss_data, prefetch_data, lnk_data


def test_build_super_timeline_aggregates_dedups_sorts_and_filters_window():
    ev_data, usb_data, swiss_data, pf_data, lnk_data = _sample_sources()
    ref_now = datetime(2026, 11, 25, 12, 0, 0, tzinfo=timezone.utc)

    # 24h window should exclude the 48h-old Event 1102 and deduplicate the duplicate Event 4624
    res_24h = super_timeline.build_super_timeline(
        hours=24,
        max_events=500,
        sort_order="desc",
        event_logs_fn=lambda h: ev_data,
        usb_audit_fn=lambda h: usb_data,
        swiss_audit_fn=lambda: swiss_data,
        prefetch_fn=lambda: pf_data,
        recent_lnk_fn=lambda: lnk_data,
        now_utc=ref_now,
    )

    events = res_24h["events"]
    summary = res_24h["summary"]

    # Expected 10 unique events within 24h:
    # 1 event_log (4624 deduped), 2 usb (plug + unplug), 3 execution (BAM + UA + Prefetch),
    # 1 recycle_bin, 2 ads_file (MOTW + magic mismatch), 1 rmm
    assert summary["total_events"] == 10
    assert summary["window_hours"] == 24
    assert summary["by_source"]["event_log"] == 1
    assert summary["by_source"]["usb"] == 2
    assert summary["by_source"]["execution"] == 3
    assert summary["by_source"]["recycle_bin"] == 1
    assert summary["by_source"]["ads_file"] == 2
    assert summary["by_source"]["rmm"] == 1
    assert summary["sources_failed"] == []

    # Strictly descending chronological order
    timestamps = [e["timestamp"] for e in events]
    assert timestamps == sorted(timestamps, reverse=True)
    assert summary["time_range_end"] == "2026-11-25T10:25:00Z"
    assert summary["time_range_start"] == "2026-11-25T10:00:00Z"

    # hours=0 ("All") includes the 48h-old Critical Event 1102 and ascending sort works
    res_all_asc = super_timeline.build_super_timeline(
        hours=0,
        max_events=500,
        sort_order="asc",
        event_logs_fn=lambda h: ev_data,
        usb_audit_fn=lambda h: usb_data,
        swiss_audit_fn=lambda: swiss_data,
        prefetch_fn=lambda: pf_data,
        recent_lnk_fn=lambda: lnk_data,
        now_utc=ref_now,
    )
    assert res_all_asc["summary"]["total_events"] == 11
    assert res_all_asc["summary"]["by_severity"]["Critical"] == 1
    assert res_all_asc["events"][0]["timestamp"] == "2026-11-23T10:00:00Z"
    assert res_all_asc["events"][-1]["timestamp"] == "2026-11-25T10:25:00Z"


# ---------------------------------------------------------------------------
# 3. Graceful Fault Isolation
# ---------------------------------------------------------------------------


def test_build_super_timeline_isolates_failing_sources():
    _, usb_data, swiss_data, _, _ = _sample_sources()
    ref_now = datetime(2026, 11, 25, 12, 0, 0, tzinfo=timezone.utc)

    def _boom(_hours=None):
        raise PermissionError("Simulated non-admin failure")

    res = super_timeline.build_super_timeline(
        hours=24,
        event_logs_fn=_boom,
        usb_audit_fn=lambda h: usb_data,
        swiss_audit_fn=lambda: swiss_data,
        prefetch_fn=_boom,
        recent_lnk_fn=lambda: {"items": []},
        now_utc=ref_now,
    )

    assert "event_log" in res["summary"]["sources_failed"]
    assert "prefetch" in res["summary"]["sources_failed"]
    # Remaining sources still succeed cleanly
    assert res["summary"]["by_source"]["usb"] == 2
    assert res["summary"]["by_source"]["recycle_bin"] == 1
    assert res["summary"]["by_source"]["rmm"] == 1
    assert res["summary"]["total_events"] == 8


# ---------------------------------------------------------------------------
# 4. Path Masking (Drive & NT Device Paths) + API Endpoint
# ---------------------------------------------------------------------------


def test_mask_user_paths_redacts_drive_and_harddiskvolume_paths():
    sample = {
        "drive_path": r"C:\Users\VictimElena\Downloads\dropper.exe",
        "nt_path": r"\Device\HarddiskVolume3\Users\VictimElena\AppData\Local\Temp\loader.exe",
        "public_path": r"C:\Users\Public\shared.txt",
        "default_path": r"\Device\HarddiskVolume2\Users\Default\NTUSER.DAT",
    }
    masked = super_timeline.mask_user_paths(sample)
    assert "VictimElena" not in str(masked)
    assert masked["drive_path"] == r"C:\Users\<REDACTED>\Downloads\dropper.exe"
    assert masked["nt_path"] == r"\Device\HarddiskVolume3\Users\<REDACTED>\AppData\Local\Temp\loader.exe"
    assert masked["public_path"] == r"C:\Users\Public\shared.txt"
    assert masked["default_path"] == r"\Device\HarddiskVolume2\Users\Default\NTUSER.DAT"


def test_super_timeline_api_endpoint_returns_structured_json(monkeypatch):
    fake_payload = {
        "summary": {
            "total_events": 1,
            "by_source": {"event_log": 1, "usb": 0, "execution": 0, "recycle_bin": 0, "ads_file": 0, "rmm": 0},
            "by_severity": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
            "time_range_start": "2026-11-25T10:00:00Z",
            "time_range_end": "2026-11-25T10:00:00Z",
            "window_hours": 24,
            "sources_failed": [],
        },
        "events": [
            {
                "timestamp": "2026-11-25T10:00:00Z",
                "source": "event_log",
                "event_type": "Log Cleared",
                "severity": "Critical",
                "mitre_id": "T1070.001",
                "actor": "SYSTEM",
                "artifact": "Security / EventID 1102",
                "summary": "Security audit log cleared",
            }
        ],
    }

    monkeypatch.setattr(
        "backend.main.build_super_timeline",
        lambda hours=72, max_events=1500, sort_order="desc": fake_payload,
    )

    resp = client.get("/api/v1/super-timeline?hours=24&limit=100")
    assert resp.status_code == 200
    body = resp.json()
    assert body["summary"]["total_events"] == 1
    assert body["events"][0]["source"] == "event_log"
    assert body["events"][0]["mitre_id"] == "T1070.001"
