import csv
import hashlib
import io
import json
import re
import zipfile

from fastapi.testclient import TestClient

from backend.main import app
from backend.modules import evidence_export

client = TestClient(app)


def _sample_payload() -> dict:
    return {
        "system_info": {
            "os_info": {
                "name": "Windows 11 Pro",
                "hostname": "FORENSIC-WS01",
                "version": "10.0.22631",
                "build": "22631",
            },
            "security_status": {
                "is_admin": True,
                "defender_status": "Enabled",
                "firewall_status": "Enabled",
            },
            "credential_protection": {
                "lsass_ppl_enabled": True,
                "credential_guard_enabled": False,
                "wdigest_cleartext_enabled": False,
            },
        },
        "signature_check": {
            "total_scanned": 2,
            "unsigned_or_invalid_count": 1,
            "files": [
                {
                    "file_path": r"C:\Users\alice\AppData\Local\Temp\evil.exe",
                    "sha256": "abc123",
                    "signature_status": "Unsigned",
                    "signer": "",
                    "is_suspicious": True,
                }
            ],
            "kernel_drivers": [
                {
                    "name": "suspdrv",
                    "path": r"C:\Users\Public\suspdrv.sys",
                    "state": "Running",
                    "signature_status": "Unsigned",
                    "is_non_standard_path": True,
                    "is_suspicious": True,
                }
            ],
        },
        "anomaly_scan": {
            "high_risk_count": 1,
            "medium_risk_count": 1,
            "low_risk_count": 0,
            "findings": [
                {
                    "severity": "High",
                    "category": "Process Masquerading",
                    "process_name": "evil.exe",
                    "pid": 4242,
                    "reason": "Unsigned executable launched from user profile",
                    "evidence": r"C:\Users\alice\Downloads\evil.exe & C:\Users\Public\payload.exe",
                    "mitre_techniques": ["T1036", "T1059.001"],
                },
                {
                    "severity": "Medium",
                    "category": "Short Path Execution",
                    "process_name": "helper.exe",
                    "pid": 5150,
                    "reason": "8.3 short path execution",
                    "evidence": r"C:\Users\ALICE~1\AppData\Local\Temp\helper.exe",
                    "mitre_techniques": ["T1204"],
                },
            ],
            "persistence_entries": [
                {
                    "name": "Updater",
                    "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "command": r"C:\Users\alice\AppData\Roaming\updater.exe",
                    "is_suspicious": True,
                }
            ],
            "swiss_artifacts": {
                "recycle_bin": {
                    "total_entries": 1,
                    "suspicious_count": 1,
                    "entries": [
                        {
                            "deleted_at_utc": "2026-11-26T08:00:00Z",
                            "original_path": r"C:\Users\alice\Desktop\dropper.ps1",
                            "is_suspicious": True,
                        }
                    ],
                },
                "psreadline_history": {
                    "flagged_commands": [
                        {
                            "severity": "High",
                            "matched_rule": "FromBase64String",
                            "command": r"powershell -enc AAA # \Device\HarddiskVolume3\Users\alice\run.ps1",
                        }
                    ]
                },
                "bam_userassist": {
                    "bam_dam": [
                        {
                            "timestamp": "2026-11-26T08:05:00Z",
                            "path": r"\Device\HarddiskVolume3\Users\alice\Downloads\tool.exe",
                        }
                    ],
                    "userassist": [],
                },
                "ads_and_magic": {
                    "motw_entries": [],
                    "hidden_ads": [],
                    "magic_mismatches": [],
                },
                "rmm_traces": {
                    "detected_tools": ["AnyDesk"],
                    "traces": [
                        {
                            "tool": "AnyDesk",
                            "trace_type": "config",
                            "path": r"C:\Users\alice\AppData\Roaming\AnyDesk\system.conf",
                        }
                    ],
                },
            },
        },
        "network_monitor": {
            "is_capturing": False,
            "unique_external_ips": 1,
            "records": [
                {
                    "process_name": "evil.exe",
                    "remote_ip": "198.51.100.10",
                    "remote_port": 443,
                    "domain": "c2.example.invalid",
                    "is_external": True,
                    "hit_count": 5,
                }
            ],
            "listening_ports": [
                {
                    "pid": 4242,
                    "process_name": "evil.exe",
                    "bind_address": "0.0.0.0",
                    "local_port": 8443,
                    "scope": "External",
                }
            ],
            "proxy_dns": {
                "proxy_enabled": False,
                "proxy_server": "",
                "dns_servers": ["1.1.1.1"],
            },
        },
        "event_logs": {
            "hours_scanned": 72,
            "total_events": 1,
            "log_cleared_count": 1,
            "failed_logon_count": 2,
            "rdp_logon_count": 1,
            "session_and_boot_summary": {
                "boot_count": 2,
                "shutdown_count": 1,
                "physical_logon_count": 3,
                "remote_logon_count": 1,
            },
            "events": [
                {
                    "timestamp": "2026-11-26T07:55:00Z",
                    "event_id": 1102,
                    "log_name": "Security",
                    "category": "Defense Evasion",
                    "severity": "Critical",
                    "summary": "Audit log cleared",
                    "username": "alice",
                    "source_ip": "10.0.0.5",
                    "access_mode": "Remote (RDP)",
                    "mitre_techniques": ["T1070.001"],
                }
            ],
        },
        "usb_devices": {
            "usb_sessions": [
                {
                    "brand": "SanDisk",
                    "model": "Ultra USB 3.0",
                    "device_label": "SanDisk Ultra USB 3.0",
                    "serial_id": "4C53000123456789",
                    "plugged_in_at": "2026-11-26T07:30:00Z",
                    "unplugged_at": "",
                    "status": "still_attached",
                }
            ],
            "summary": {"usb_sessions_count": 1, "still_attached_sessions_count": 1},
        },
        "super_timeline": {
            "summary": {"total_events": 2},
            "events": [
                {
                    "timestamp": "2026-11-26T08:05:00Z",
                    "source": "execution",
                    "event_type": "BAM Execution",
                    "severity": "High",
                    "mitre_id": "T1204",
                    "actor": "alice",
                    "artifact": r"\Device\HarddiskVolume3\Users\alice\Downloads\tool.exe",
                    "summary": 'Executed "tool.exe", staging C:\\Users\\Public\\payload.exe',
                },
                {
                    "timestamp": "2026-11-26T07:30:00Z",
                    "source": "usb",
                    "event_type": "USB Plug-In",
                    "severity": "Info",
                    "mitre_id": "T1200",
                    "actor": "SYSTEM",
                    "artifact": "SanDisk Ultra USB 3.0",
                    "summary": "USB device connected",
                },
            ],
        },
        "ai_report_markdown": "# Forensic Report\n\nRisk Score: 85/100\n\n- Check C:\\Users\\alice\\Downloads\\evil.exe\n- Keep C:\\Users\\Public\\payload.exe\n",
        "language": "en",
    }


def test_export_evidence_zip_v27_complete_and_sha256_verified():
    payload = _sample_payload()
    response = client.post("/api/v1/export-evidence", json=payload)

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/zip")

    disposition = response.headers.get("content-disposition", "")
    match = re.match(
        r'^attachment; filename="(dfir-evidence-FORENSIC-WS01-\d{8}-\d{6}\.zip)"$',
        disposition,
    )
    assert match is not None, f"Unexpected Content-Disposition: {disposition}"

    with zipfile.ZipFile(io.BytesIO(response.content), "r") as zf:
        names = zf.namelist()
        expected_artifacts = [
            "00_manifest.json",
            "01_system_hardware_users.json",
            "02_signatures_hashes_drivers.json",
            "03_anomalies_persistence.json",
            "04_network_monitor.json",
            "05_event_logs.json",
            "06_usb_devices.json",
            "07_super_timeline.json",
            "07_super_timeline.csv",
            "08_ai_triage_report.md",
            "DFIR_Executive_Report.html",
        ]
        for expected in expected_artifacts:
            assert expected in names, f"Missing expected ZIP entry: {expected}"
        assert "hashes_sha256.txt" in names

        manifest = json.loads(zf.read("00_manifest.json").decode("utf-8"))
        assert manifest["hostname"] == "FORENSIC-WS01"
        assert "Windows 11 Pro" in manifest["os_version"]
        assert manifest["tool_version"] == "2.7.0"
        assert manifest["language"] == "en"
        assert manifest["paths_redacted"] is False
        assert manifest["included_files"] == expected_artifacts
        assert manifest["collected_at_utc"].endswith("Z")
        assert manifest["chain_of_custody_note"]

        # Verify NO circular self-hash in 00_manifest.json["file_hashes"]
        file_hashes = manifest["file_hashes"]
        assert "00_manifest.json" not in file_hashes
        assert "hashes_sha256.txt" not in file_hashes
        assert set(file_hashes.keys()) == set(expected_artifacts) - {"00_manifest.json"}
        for fname, recorded_digest in file_hashes.items():
            actual = hashlib.sha256(zf.read(fname)).hexdigest()
            assert recorded_digest == actual

        # Verify every SHA-256 hash in hashes_sha256.txt (including 00_manifest.json)
        hashes_text = zf.read("hashes_sha256.txt").decode("utf-8")
        lines = [line for line in hashes_text.splitlines() if line.strip()]
        assert len(lines) == len(expected_artifacts)

        recorded_files = []
        for line in lines:
            parts = line.split("  ", 1)
            assert len(parts) == 2, f"Invalid sha256sum line format: {line}"
            digest, filename = parts
            assert re.fullmatch(r"[0-9a-f]{64}", digest) is not None
            actual_digest = hashlib.sha256(zf.read(filename)).hexdigest()
            assert digest == actual_digest
            recorded_files.append(filename)

        assert recorded_files == expected_artifacts

        # Verify 07_super_timeline.csv starts with UTF-8 BOM and parses cleanly via RFC-4180
        csv_raw = zf.read("07_super_timeline.csv")
        assert csv_raw.startswith(b"\xef\xbb\xbf"), "CSV must start with UTF-8 BOM"
        csv_text = csv_raw.decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(csv_text)))
        assert rows[0] == [
            "timestamp_utc",
            "source",
            "event_type",
            "severity",
            "mitre_id",
            "actor",
            "artifact",
            "summary",
        ]
        assert len(rows) == 3
        assert rows[1][7] == 'Executed "tool.exe", staging C:\\Users\\Public\\payload.exe'


def test_export_evidence_strips_all_secret_keys():
    secrets = {
        "api_key": "sk-live-secret-1",
        "vt_api_key": "vt-secret-2",
        "abuseipdb_api_key": "abuse-secret-3",
        "Authorization": "Bearer secret-4",
        "X-Apikey": "xapi-secret-5",
        "token": "tok-secret-6",
    }
    payload = _sample_payload()
    payload["system_info"].update(secrets)
    payload["anomaly_scan"]["nested"] = {
        "API_KEY": secrets["api_key"],
        "vt_api_key": secrets["vt_api_key"],
        "items": [{"abuseipdb_api_key": secrets["abuseipdb_api_key"], "safe": "keep-me"}],
    }

    response = client.post("/api/v1/export-evidence", json=payload)
    assert response.status_code == 200

    with zipfile.ZipFile(io.BytesIO(response.content), "r") as zf:
        for name in zf.namelist():
            content = zf.read(name).decode("utf-8")
            for k, val in secrets.items():
                assert val not in content, f"Secret {k} leaked into {name}"

        anom_json = json.loads(zf.read("03_anomalies_persistence.json").decode("utf-8"))
        assert anom_json["nested"]["items"] == [{"safe": "keep-me"}]


def test_export_evidence_empty_unrun_modules_marked_not_run(monkeypatch):
    # Ensure fallback collectors returning None/empty are gracefully marked not_run
    monkeypatch.setattr(evidence_export, "_collect_usb_devices_fallback", lambda: None)
    monkeypatch.setattr(evidence_export, "_collect_super_timeline_fallback", lambda: None)

    payload = {
        "system_info": {
            "os_info": {
                "hostname": "CORP/HOST:01 *TEST*",
            }
        },
        "signature_check": {},
        "anomaly_scan": None,
        "network_monitor": {},
        "event_logs": None,
        "ai_report_markdown": "   ",
        "language": "tr",
    }
    response = client.post("/api/v1/export-evidence", json=payload)
    assert response.status_code == 200

    disposition = response.headers.get("content-disposition", "")
    assert "dfir-evidence-CORP_HOST_01_TEST-" in disposition

    with zipfile.ZipFile(io.BytesIO(response.content), "r") as zf:
        names = zf.namelist()
        assert names == [
            "00_manifest.json",
            "01_system_hardware_users.json",
            "DFIR_Executive_Report.html",
            "hashes_sha256.txt",
        ]
        manifest = json.loads(zf.read("00_manifest.json").decode("utf-8"))
        assert manifest["language"] == "tr"
        assert manifest["tool_version"] == "2.7.0"
        assert manifest["module_status"]["system_info"] == "included"
        assert manifest["module_status"]["signature_check"] == "not_run"
        assert manifest["module_status"]["anomaly_scan"] == "not_run"
        assert manifest["module_status"]["network_monitor"] == "not_run"
        assert manifest["module_status"]["event_logs"] == "not_run"
        assert manifest["module_status"]["usb_devices"] == "not_run"
        assert manifest["module_status"]["super_timeline"] == "not_run"
        assert manifest["module_status"]["ai_report"] == "not_run"

        html_doc = zf.read("DFIR_Executive_Report.html").decode("utf-8")
        assert 'lang="tr"' in html_doc
        assert "çalıştırılmadı" in html_doc.lower()


def test_export_evidence_smart_path_masking_and_public_exception():
    # 1. mask_paths=True masks alice, ALICE~1, HarddiskVolume3\Users\alice, preserves Public/Default
    masked_payload = _sample_payload()
    masked_payload["mask_paths"] = True
    masked_payload["anomaly_scan"]["findings"].append(
        {
            "severity": "Low",
            "category": "Built-in Profile Check",
            "process_name": "test.exe",
            "reason": "Verify built-in profiles stay unmasked",
            "evidence": r"C:\Users\Default\NTUSER.DAT | C:\Users\Default User\cfg | C:\Users\All Users\data",
            "mitre_techniques": [],
        }
    )

    resp_masked = client.post("/api/v1/export-evidence", json=masked_payload)
    assert resp_masked.status_code == 200

    with zipfile.ZipFile(io.BytesIO(resp_masked.content), "r") as zf:
        manifest = json.loads(zf.read("00_manifest.json").decode("utf-8"))
        assert manifest["paths_redacted"] is True

        for fname in (
            "02_signatures_hashes_drivers.json",
            "03_anomalies_persistence.json",
            "07_super_timeline.json",
            "07_super_timeline.csv",
            "08_ai_triage_report.md",
            "DFIR_Executive_Report.html",
        ):
            text = zf.read(fname).decode("utf-8")
            assert r"Users\alice" not in text and r"Users\\alice" not in text, f"alice leaked in {fname}"
            assert r"Users\ALICE~1" not in text and r"Users\\ALICE~1" not in text, f"ALICE~1 leaked in {fname}"
            assert "<REDACTED>" in text or "&lt;REDACTED&gt;" in text

        anom_text = zf.read("03_anomalies_persistence.json").decode("utf-8")
        assert r"C:\\Users\\Public\\payload.exe" in anom_text
        assert r"C:\\Users\\Default\\NTUSER.DAT" in anom_text
        assert r"C:\\Users\\Default User\\cfg" in anom_text
        assert r"C:\\Users\\All Users\\data" in anom_text
        assert r"HarddiskVolume3\\Users\\<REDACTED>\\Downloads\\tool.exe" in anom_text

        csv_text = zf.read("07_super_timeline.csv").decode("utf-8-sig")
        assert r"\Device\HarddiskVolume3\Users\<REDACTED>\Downloads\tool.exe" in csv_text
        assert r"C:\Users\Public\payload.exe" in csv_text

    # 2. mask_paths=False preserves all user paths
    unmasked_payload = _sample_payload()
    unmasked_payload["mask_paths"] = False
    resp_unmasked = client.post("/api/v1/export-evidence", json=unmasked_payload)
    assert resp_unmasked.status_code == 200
    with zipfile.ZipFile(io.BytesIO(resp_unmasked.content), "r") as zf:
        anom_text = zf.read("03_anomalies_persistence.json").decode("utf-8")
        assert r"C:\\Users\\alice\\Downloads\\evil.exe" in anom_text
        assert r"C:\\Users\\ALICE~1\\AppData\\Local\\Temp\\helper.exe" in anom_text


def test_html_report_endpoint_offline_xss_safe_and_bilingual():
    xss_payload = "<script>alert(1)</script>"
    script_breakout = "</script><img src=x onerror=alert(2)>"

    payload = _sample_payload()
    payload["system_info"]["os_info"]["hostname"] = f"HOST-{xss_payload}"
    payload["anomaly_scan"]["findings"][0]["reason"] = f"Bad {xss_payload} {script_breakout}"
    payload["super_timeline"]["events"][0]["summary"] = f"Timeline {script_breakout}"

    # English
    resp_en = client.post("/api/v1/export/html-report", json=payload)
    assert resp_en.status_code == 200
    assert resp_en.headers["content-type"].startswith("text/html")
    assert 'filename="DFIR_Executive_Report.html"' in resp_en.headers.get("content-disposition", "")

    html_en = resp_en.text
    assert 'lang="en"' in html_en
    # Zero external scripts or stylesheets
    assert "<script src=" not in html_en.lower()
    assert '<link href="http' not in html_en.lower()
    assert "http://" not in html_en.lower()
    assert "https://" not in html_en.lower()
    # Strict XSS escaping
    assert "<script>alert(1)</script>" not in html_en
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_en
    assert "</script><img" not in html_en
    assert "<\\/script>" in html_en

    # Turkish
    payload["language"] = "tr"
    resp_tr = client.post("/api/v1/export/html-report", json=payload)
    assert resp_tr.status_code == 200
    html_tr = resp_tr.text
    assert 'lang="tr"' in html_tr
    assert "Yönetici ve Teknik Triage Raporu" in html_tr


def test_v275_export_evidence_and_html_report_vuln_exposure_and_threat_intel():
    payload = _sample_payload()
    payload["mask_paths"] = True
    payload["ai_report_markdown"] = None
    payload["ai_report"] = {
        "risk_score": 18,
        "risk_level": "Low",
        "executive_summary": "No active compromise. Unexploited KEV software noted separately.",
        "key_findings": [],
        "remediation_steps": [],
        "vulnerability_exposure": [
            {
                "component": "WinRAR 6.22",
                "cve_ids": ["CVE-2023-38831"],
                "exposure_type": "Installed Software",
                "exploitation_detected": False,
                "evidence_detail": r"Installed under C:\Users\alice\Tools\WinRAR; no exploit artifacts.",
                "remediation": "Upgrade WinRAR to latest version.",
            },
            {
                "component": "OpenSSH <script>alert(9)</script>",
                "cve_ids": ["CVE-2024-6387"],
                "exposure_type": "Exposed Listening Service (Port 22)",
                "exploitation_detected": True,
                "evidence_detail": r"Crash observed referencing C:\Users\alice\AppData\Local\Temp\drop.exe",
                "remediation": "Patch OpenSSH and isolate host immediately.",
            },
        ],
        "threat_intel_checks": [
            {
                "indicator_type": "hash",
                "indicator": "a" * 64,
                "provider": "VirusTotal",
                "verdict": "Malicious",
                "detail": r"18/70 engines flagged binary at C:\Users\alice\Downloads\bad.exe",
            },
            {
                "indicator_type": "ip",
                "indicator": "198.51.100.77",
                "provider": "AbuseIPDB",
                "verdict": "Suspicious",
                "detail": "45% abuse confidence (12 reports)",
            },
        ],
    }

    resp_zip = client.post("/api/v1/export-evidence", json=payload)
    assert resp_zip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(resp_zip.content), "r") as zf:
        md = zf.read("08_ai_triage_report.md").decode("utf-8")
        assert "## Vulnerability & Exposure Posture (CISA KEV & Exploit Hunt)" in md
        assert "## Autonomous Threat Intelligence Lookups" in md
        assert "CVE-2023-38831" in md
        assert "Unexploited / Patch Recommended" in md
        assert "Exploitation Detected" in md
        assert "VirusTotal" in md
        assert "AbuseIPDB" in md
        assert r"Users\alice" not in md
        assert r"Users\<REDACTED>" in md

        html_doc = zf.read("DFIR_Executive_Report.html").decode("utf-8")
        assert "Vulnerability &amp; Exposure Posture (CISA KEV &amp; Exploit Hunt)" in html_doc
        assert "Autonomous Threat Intelligence Lookups" in html_doc
        assert "Exploitation Detected" in html_doc
        assert "Unexploited / Patch Recommended" in html_doc
        assert "<script>alert(9)</script>" not in html_doc
        assert "&lt;script&gt;alert(9)&lt;/script&gt;" in html_doc
        assert r"Users\alice" not in html_doc
        assert r"Users\&lt;REDACTED&gt;" in html_doc or r"Users\<REDACTED>" in html_doc

    # Backward compatibility: older ai_report dict without v2.7.5 fields
    legacy_payload = _sample_payload()
    legacy_payload["ai_report_markdown"] = None
    legacy_payload["ai_report"] = {
        "risk_score": 10,
        "risk_level": "Low",
        "executive_summary": "Legacy report without v2.7.5 fields.",
        "key_findings": [],
        "remediation_steps": [],
    }
    resp_legacy = client.post("/api/v1/export/html-report", json=legacy_payload)
    assert resp_legacy.status_code == 200
    assert "Legacy report without v2.7.5 fields." in resp_legacy.text
    assert "Vulnerability &amp; Exposure Posture" not in resp_legacy.text


def test_v275_export_and_html_always_render_kev_audit_when_empty_and_mask_paths():
    # 1. Online KEV audit with 0 matches / 0 exploited -> MUST still render in ZIP markdown & HTML (EN + TR)
    payload = _sample_payload()
    payload["language"] = "en"
    payload["mask_paths"] = True
    payload["ai_report_markdown"] = None
    payload["ai_report"] = {
        "risk_score": 10,
        "risk_level": "Low",
        "executive_summary": "Host is clean.",
        "key_findings": [],
        "remediation_steps": [],
        "vulnerability_exposure": [],
        "kev_audit": {
            "status": "online",
            "source": "cisa-github-mirror",
            "kev_catalog_version": "2026.11.26",
            "total_kev_entries": 1240,
            "total_matched_products": 0,
            "exploited_count": 0,
            "fetch_error": "",
            "matches": [],
        },
    }

    resp_zip = client.post("/api/v1/export-evidence", json=payload)
    assert resp_zip.status_code == 200
    with zipfile.ZipFile(io.BytesIO(resp_zip.content), "r") as zf:
        md = zf.read("08_ai_triage_report.md").decode("utf-8")
        assert "## Vulnerability & Exposure Posture (CISA KEV & Exploit Hunt)" in md
        assert "KEV `v2026.11.26`" in md
        assert "Matched Products: **0**" in md
        assert "0 exploitation traces" in md

        html_doc = zf.read("DFIR_Executive_Report.html").decode("utf-8")
        assert "Vulnerability &amp; Exposure Posture (CISA KEV &amp; Exploit Hunt)" in html_doc
        assert "Online • KEV v2026.11.26 • 0 Matched • 0 Exploitation Traces" in html_doc
        assert "0 exploitation traces" in html_doc

    # 2. Turkish HTML rendering + offline fetch_error XSS escaping & path masking
    tr_payload = _sample_payload()
    tr_payload["language"] = "tr"
    tr_payload["mask_paths"] = True
    tr_payload["ai_report_markdown"] = None
    tr_payload["ai_report"] = {
        "risk_score": 12,
        "risk_level": "Low",
        "executive_summary": "Sistem temiz.",
        "key_findings": [],
        "remediation_steps": [],
        "vulnerability_exposure": [],
        "kev_audit": {
            "status": "offline",
            "source": "",
            "kev_catalog_version": "",
            "total_kev_entries": 0,
            "total_matched_products": 0,
            "exploited_count": 0,
            "fetch_error": r"cisa.gov: HTTP 403 <script>alert(1)</script> C:\Users\alice\proxy.pac",
            "matches": [],
        },
    }
    resp_tr_html = client.post("/api/v1/export/html-report", json=tr_payload)
    assert resp_tr_html.status_code == 200
    assert "Çevrimdışı / Erişilemedi" in resp_tr_html.text
    assert "<script>alert(1)</script>" not in resp_tr_html.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in resp_tr_html.text
    assert r"Users\alice" not in resp_tr_html.text
    assert r"Users\&lt;REDACTED&gt;" in resp_tr_html.text or r"Users\<REDACTED>" in resp_tr_html.text
