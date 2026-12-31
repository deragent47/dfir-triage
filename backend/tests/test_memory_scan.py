import hashlib
import os
import struct
import time

from fastapi.testclient import TestClient

from backend.main import app
from backend.modules import anomaly_scan, memory_scan
from backend.schemas import AnomalyFinding

client = TestClient(app)


def _build_minimal_pe_header() -> bytes:
    """Construct a valid minimal MZ + e_lfanew -> PE\\x00\\x00 header buffer."""
    buf = bytearray(256)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    return bytes(buf)


def test_hard_exclude_blocks_protected_and_edr_and_self_from_inspect_and_dump(monkeypatch, tmp_path):
    open_called = {"count": 0}

    def fail_if_called(pid: int):
        open_called["count"] += 1
        raise AssertionError(f"OpenProcess must NEVER be called for protected PID {pid}!")

    monkeypatch.setattr(memory_scan, "_open_process_for_read", fail_if_called)

    protected_cases = [
        (600, "lsass.exe"),
        (604, "csrss.exe"),
        (2100, "CSFalconService.exe"),
        (2200, "MsMpEng.exe"),
        (os.getpid(), "python.exe"),
    ]

    for pid, proc_name in protected_cases:
        monkeypatch.setattr(
            memory_scan,
            "_resolve_process_metadata",
            lambda p, _n=proc_name: (_n, rf"C:\Windows\System32\{_n}"),
        )

        inspect_res = memory_scan.inspect_single_process_memory(pid=pid)
        assert inspect_res["status"] == "protected_excluded"
        assert "Protected" in inspect_res["reason"]

        dump_res = memory_scan.dump_process_memory_to_file(pid=pid, output_dir=str(tmp_path))
        assert dump_res["ok"] is False
        assert dump_res.get("status") == "protected_excluded"

    assert open_called["count"] == 0


def test_unbacked_rwx_pe_header_triggers_high_t1055_t1620(monkeypatch):
    pe_bytes = _build_minimal_pe_header() + b"\x90" * 128

    monkeypatch.setattr(
        memory_scan,
        "_resolve_process_metadata",
        lambda pid: ("loader.exe", r"C:\Users\VictimAlice\AppData\Local\Temp\loader.exe"),
    )
    monkeypatch.setattr(memory_scan, "_open_process_for_read", lambda pid: 9999)
    monkeypatch.setattr(memory_scan, "_close_handle", lambda h: None)
    monkeypatch.setattr(
        memory_scan,
        "_enumerate_memory_regions",
        lambda handle, max_regions=256: [
            {
                "base_address": 0x1A000000,
                "region_size": 0x20000,
                "state": memory_scan.MEM_COMMIT,
                "protect": memory_scan.PAGE_EXECUTE_READWRITE,
                "type": memory_scan.MEM_PRIVATE,
            }
        ],
    )
    monkeypatch.setattr(memory_scan, "_read_process_memory", lambda h, addr, sz: pe_bytes[:sz])

    res = memory_scan.inspect_single_process_memory(pid=4321)
    assert res["status"] == "inspected"
    assert res["severity"] == "High"
    assert res["unbacked_pe_count"] == 1
    assert "T1055" in res["mitre_techniques"]
    assert "T1620" in res["mitre_techniques"]
    assert "VictimAlice" not in res["exe_path"]
    assert r"C:\Users\<REDACTED>\AppData\Local\Temp\loader.exe" == res["exe_path"]

    # Also verify candidate bulk scan converts this into a High Memory Injection AnomalyFinding
    findings = memory_scan.scan_candidate_processes_memory(
        processes={
            4321: {
                "pid": 4321,
                "name": "loader.exe",
                "exe": r"C:\Users\VictimAlice\AppData\Local\Temp\loader.exe",
            }
        },
        existing_findings=[],
    )
    assert len(findings) == 1
    assert findings[0].severity == "High"
    assert findings[0].category == "Memory Injection"
    assert "T1055" in findings[0].mitre_techniques
    assert "T1620" in findings[0].mitre_techniques


def test_jit_exemption_vs_non_jit_large_rwx_medium(monkeypatch):
    regions = [
        {
            "base_address": 0x20000000,
            "region_size": 128 * 1024,
            "state": memory_scan.MEM_COMMIT,
            "protect": memory_scan.PAGE_EXECUTE_READWRITE,
            "type": memory_scan.MEM_PRIVATE,
        },
        {
            "base_address": 0x21000000,
            "region_size": 128 * 1024,
            "state": memory_scan.MEM_COMMIT,
            "protect": memory_scan.PAGE_EXECUTE_READWRITE,
            "type": memory_scan.MEM_PRIVATE,
        },
    ]

    monkeypatch.setattr(memory_scan, "_open_process_for_read", lambda pid: 8888)
    monkeypatch.setattr(memory_scan, "_close_handle", lambda h: None)
    monkeypatch.setattr(memory_scan, "_enumerate_memory_regions", lambda h, max_regions=256: regions)
    monkeypatch.setattr(memory_scan, "_read_process_memory", lambda h, addr, sz: b"\x90" * min(sz, 512))

    # Non-JIT staging binary -> Medium T1055
    res_non_jit = memory_scan.inspect_single_process_memory(
        pid=5001,
        process_name="implant.exe",
        exe_path=r"C:\Users\Bob\AppData\Local\Temp\implant.exe",
    )
    assert res_non_jit["severity"] == "Medium"
    assert res_non_jit["mitre_techniques"] == ["T1055"]

    # Known JIT runtime (node.exe) without MZ/PE -> None (no FP)
    res_jit = memory_scan.inspect_single_process_memory(
        pid=5002,
        process_name="node.exe",
        exe_path=r"C:\Users\Bob\AppData\Local\Programs\node.exe",
    )
    assert res_jit["is_jit_runtime"] is True
    assert res_jit["severity"] == "None"


def test_in_memory_ransomware_strings_trigger_high_t1486(monkeypatch):
    # Mix ASCII shadow copy deletion + UTF-16LE ransom note & .onion extortion marker with user path
    payload = (
        b"cmd /c vssadmin.exe delete shadows /all /quiet\x00"
        + "ALL YOUR FILES HAVE BEEN ENCRYPTED. Visit lockbit777777777.onion to decrypt with bitcoin. Path: C:\\Users\\SecretUser\\Documents\\".encode(
            "utf-16le"
        )
    )

    monkeypatch.setattr(memory_scan, "_open_process_for_read", lambda pid: 7777)
    monkeypatch.setattr(memory_scan, "_close_handle", lambda h: None)
    monkeypatch.setattr(
        memory_scan,
        "_enumerate_memory_regions",
        lambda h, max_regions=256: [
            {
                "base_address": 0x30000000,
                "region_size": len(payload),
                "state": memory_scan.MEM_COMMIT,
                "protect": memory_scan.PAGE_READWRITE,
                "type": memory_scan.MEM_PRIVATE,
            }
        ],
    )
    monkeypatch.setattr(memory_scan, "_read_process_memory", lambda h, addr, sz: payload[:sz])

    res = memory_scan.inspect_single_process_memory(
        pid=6100,
        process_name="locker.exe",
        exe_path=r"C:\ProgramData\locker.exe",
    )
    assert res["status"] == "inspected"
    assert res["severity"] == "High"
    assert "T1486" in res["mitre_techniques"]
    assert "T1071" in res["mitre_techniques"]
    assert len(res["ransomware_indicators"]) >= 2
    assert "SecretUser" not in str(res)

    findings = memory_scan.scan_candidate_processes_memory(
        processes=[{"pid": 6100, "name": "locker.exe", "exe": r"C:\ProgramData\locker.exe"}],
        existing_findings=[],
    )
    assert len(findings) == 1
    assert findings[0].severity == "High"
    assert findings[0].category == "Ransomware Indicator"
    assert "T1486" in findings[0].mitre_techniques


def test_per_process_byte_cap_and_global_time_budget(monkeypatch):
    # 1. Per-process byte cap stops reading once max_bytes_read is reached
    regions = [
        {
            "base_address": 0x10000000 + i * 0x10000,
            "region_size": 4096,
            "state": memory_scan.MEM_COMMIT,
            "protect": memory_scan.PAGE_READWRITE,
            "type": memory_scan.MEM_PRIVATE,
        }
        for i in range(10)
    ]
    read_calls = {"count": 0}

    def fake_read(h, addr, sz):
        read_calls["count"] += 1
        return b"A" * sz

    monkeypatch.setattr(memory_scan, "_open_process_for_read", lambda pid: 5555)
    monkeypatch.setattr(memory_scan, "_close_handle", lambda h: None)
    monkeypatch.setattr(memory_scan, "_enumerate_memory_regions", lambda h, max_regions=256: regions)
    monkeypatch.setattr(memory_scan, "_read_process_memory", fake_read)

    res = memory_scan.inspect_single_process_memory(
        pid=7001,
        process_name="bigproc.exe",
        exe_path=r"C:\Users\Alice\Temp\bigproc.exe",
        max_bytes_read=8192,
    )
    assert res["bytes_read"] == 8192
    assert res["truncated_by_cap"] is True
    assert read_calls["count"] == 2

    # 2. Global time budget stops bulk candidate scan cleanly
    inspected_pids = []
    fake_clock = {"t": 100.0}

    def fake_monotonic():
        return fake_clock["t"]

    def fake_inspect(pid, process_name="", exe_path=""):
        inspected_pids.append(pid)
        fake_clock["t"] += 6.0  # Exceeds 10s budget after 2 processes
        return {"pid": pid, "process_name": process_name, "status": "inspected", "severity": "None"}

    monkeypatch.setattr(time, "monotonic", fake_monotonic)
    monkeypatch.setattr(memory_scan, "inspect_single_process_memory", fake_inspect)

    procs = [
        {"pid": 8000 + i, "name": f"cand{i}.exe", "exe": rf"C:\Users\Alice\Temp\cand{i}.exe"}
        for i in range(5)
    ]
    memory_scan.scan_candidate_processes_memory(procs, existing_findings=[], time_budget_seconds=10.0)
    assert len(inspected_pids) == 2


def test_dump_process_memory_to_file_creates_hashed_dmp(monkeypatch, tmp_path):
    dummy_dump_bytes = b"MDMP" + b"\x01\x02\x03\x04" * 256
    expected_sha256 = hashlib.sha256(dummy_dump_bytes).hexdigest()

    monkeypatch.setattr(
        memory_scan,
        "_resolve_process_metadata",
        lambda pid: ("suspect.exe", r"C:\Temp\suspect.exe"),
    )
    monkeypatch.setattr(memory_scan, "_open_process_for_read", lambda pid: 4444)
    monkeypatch.setattr(memory_scan, "_close_handle", lambda h: None)

    def fake_write_minidump(pid, handle, dump_path):
        with open(dump_path, "wb") as fh:
            fh.write(dummy_dump_bytes)
        return True, "MiniDumpWithPrivateReadWriteMemory", ""

    monkeypatch.setattr(memory_scan, "_write_minidump", fake_write_minidump)

    res = memory_scan.dump_process_memory_to_file(pid=9123, output_dir=str(tmp_path))
    assert res["ok"] is True
    assert res["sha256"] == expected_sha256
    assert res["dump_path"].endswith(".dmp")
    assert os.path.isfile(res["dump_path"])
    assert res["size_mb"] >= 0.0


def test_api_anomalies_keeps_include_memory_scan_false_by_default(monkeypatch):
    from backend.modules import deep_artifacts, infostealer_scan, swiss_artifacts

    mem_scan_calls = {"count": 0}

    monkeypatch.setattr(anomaly_scan, "_collect_processes", lambda: {})
    monkeypatch.setattr(anomaly_scan, "_check_persistence", lambda: ([], []))
    monkeypatch.setattr(anomaly_scan, "_check_hosts_file", lambda: [])
    monkeypatch.setattr(anomaly_scan, "_check_external_connections", lambda pm: [])
    monkeypatch.setattr(anomaly_scan, "_collect_execution_artifacts", lambda: [])
    monkeypatch.setattr(infostealer_scan, "run_infostealer_anomaly_checks", lambda pm: [])
    monkeypatch.setattr(deep_artifacts, "collect_deep_forensic_artifacts", lambda progress_callback=None: ([], [], {}))
    monkeypatch.setattr(swiss_artifacts, "run_swiss_artifacts_audit", lambda progress_callback=None: {"structured": {}, "findings": []})

    def fake_mem_scan(procs, existing_findings):
        mem_scan_calls["count"] += 1
        return [
            AnomalyFinding(
                severity="High",
                category="Memory Injection",
                process_name="injected.exe",
                pid=9999,
                reason="Unbacked executable PE header detected.",
                evidence="Region 0x10000000",
                mitre_techniques=["T1055", "T1620"],
            )
        ]

    monkeypatch.setattr(memory_scan, "scan_candidate_processes_memory", fake_mem_scan)

    # Default call on /api/v1/anomalies and /api/v1/anomaly-scan MUST NOT run RAM scan
    r1 = client.get("/api/v1/anomalies")
    assert r1.status_code == 200
    assert mem_scan_calls["count"] == 0
    assert r1.json()["findings"] == []

    r2 = client.get("/api/v1/anomaly-scan")
    assert r2.status_code == 200
    assert mem_scan_calls["count"] == 0

    # Explicit opt-in include_memory_scan=true DOES run RAM scan and merges findings
    r3 = client.get("/api/v1/anomalies?include_memory_scan=true")
    assert r3.status_code == 200
    assert mem_scan_calls["count"] == 1
    body = r3.json()
    assert len(body["findings"]) == 1
    assert body["findings"][0]["category"] == "Memory Injection"
    assert body["findings"][0]["mitre_techniques"] == ["T1055", "T1620"]


def test_strict_onion_regex_and_browser_context_calibration(monkeypatch):
    # 1. Strict .onion length validation: 25-char rejected, 16-char (v2) and 56-char (v3) accepted
    invalid_25 = "fbgcmvfimaftt6twagswzczad.onion"
    valid_16 = "abcdef234567abcd.onion"
    valid_56 = ("a" * 56) + ".onion"

    assert memory_scan._ONION_RE.search(invalid_25) is None
    assert memory_scan._ONION_RE.search(valid_16) is not None
    assert memory_scan._ONION_RE.search(valid_56) is not None

    monkeypatch.setattr(memory_scan, "_open_process_for_read", lambda pid: 7777)
    monkeypatch.setattr(memory_scan, "_close_handle", lambda h: None)

    def _run_with_payload(proc_name, exe_path, payload, protect=memory_scan.PAGE_READWRITE):
        monkeypatch.setattr(
            memory_scan,
            "_enumerate_memory_regions",
            lambda h, max_regions=256: [
                {
                    "base_address": 0x30000000,
                    "region_size": len(payload),
                    "state": memory_scan.MEM_COMMIT,
                    "protect": protect,
                    "type": memory_scan.MEM_PRIVATE,
                }
            ],
        )
        monkeypatch.setattr(memory_scan, "_read_process_memory", lambda h, addr, sz: payload[:sz])
        return memory_scan.inspect_single_process_memory(
            pid=6200,
            process_name=proc_name,
            exe_path=exe_path,
        )

    # 25-char invalid .onion + extortion word -> NO match
    res_invalid = _run_with_payload(
        "notes.exe",
        r"C:\Temp\notes.exe",
        f"Visit {invalid_25} to decrypt with bitcoin".encode("utf-8"),
    )
    assert res_invalid["severity"] == "None"
    assert res_invalid["ransomware_indicators"] == []

    # Valid 56-char .onion in known browser (text-only RW memory, no RWX/PE) -> Low + context note
    v3_payload = f"Article mentions {valid_56} and ransom bitcoin".encode("utf-8")
    res_browser = _run_with_payload(
        "chrome.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        v3_payload,
        protect=memory_scan.PAGE_READWRITE,
    )
    assert res_browser["severity"] == "Low"
    assert res_browser["context_note"] == "Browser memory — may reflect open tab or extension text"
    assert len(res_browser["ransomware_indicators"]) == 1
    assert res_browser["ransomware_indicators"][0]["context_note"] == "Browser memory — may reflect open tab or extension text"

    # Bulk candidate scan also preserves Low severity and context note for browser text-only hit
    findings = memory_scan.scan_candidate_processes_memory(
        processes=[{"pid": 6200, "name": "helium.exe", "exe": r"C:\Users\Alice\AppData\Local\Helium\helium.exe"}],
        existing_findings=[],
    )
    assert len(findings) == 1
    assert findings[0].severity == "Low"
    assert "Browser memory — may reflect open tab or extension text" in findings[0].reason

    # Known browser WITH RWX injection indicator -> stays High
    res_browser_rwx = _run_with_payload(
        "chrome.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        v3_payload,
        protect=memory_scan.PAGE_EXECUTE_READWRITE,
    )
    assert res_browser_rwx["severity"] == "High"

    # Non-browser process with valid 16-char .onion + extortion keyword -> stays High
    res_non_browser = _run_with_payload(
        "cryptor.exe",
        r"C:\Temp\cryptor.exe",
        f"Send monero to {valid_16} to decrypt".encode("utf-8"),
        protect=memory_scan.PAGE_READWRITE,
    )
    assert res_non_browser["severity"] == "High"
