import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.main import app  # noqa: E402
from backend.schemas import SignatureScanResponse  # noqa: E402

client = TestClient(app)


def test_signature_check_returns_200_and_valid_schema():
    response = client.get("/api/v1/signature-check")
    assert response.status_code == 200

    data = response.json()
    parsed = SignatureScanResponse.model_validate(data)

    assert parsed.total_scanned == len(parsed.files)
    assert parsed.valid_signed_count > 0
    assert parsed.unsigned_or_invalid_count >= 0
    assert parsed.valid_signed_count + parsed.unsigned_or_invalid_count <= parsed.total_scanned
    assert parsed.scan_duration_seconds >= 0

    non_suspicious_statuses = {"Valid", "KernelProcess", "ProtectedProcess"}
    sentinel_paths = {"Virtual / No On-Disk Binary", "Access Restricted"}
    cwd_norm = os.path.normcase(os.path.normpath(os.getcwd()))

    seen_accessible_paths = set()
    for item in parsed.files:
        assert isinstance(item.process_names, list) and len(item.process_names) >= 1
        assert all(isinstance(p, str) and p for p in item.process_names)
        assert isinstance(item.file_path, str) and item.file_path
        assert isinstance(item.sha256, str) and item.sha256
        assert isinstance(item.signature_status, str) and item.signature_status
        assert isinstance(item.signer, str) and item.signer
        assert item.is_suspicious == (item.signature_status not in non_suspicious_statuses)

        if item.signature_status == "KernelProcess":
            assert item.signer == "Windows Kernel"
            assert item.file_path == "Virtual / No On-Disk Binary"
            assert item.sha256 == "-"
            assert item.is_suspicious is False
        elif item.signature_status == "ProtectedProcess":
            assert item.signer == "Protected Process (PPL)"
            assert item.sha256 == "-"

        if item.file_path not in sentinel_paths:
            norm_path = os.path.normcase(os.path.normpath(item.file_path))
            assert norm_path != cwd_norm
            assert norm_path not in seen_accessible_paths
            seen_accessible_paths.add(norm_path)


def test_kernel_drivers_flagging_normalization_and_sorting(monkeypatch):
    from backend.modules import signature_check

    raw_drivers = [
        {
            "Name": "zz_std_signed",
            "DisplayName": "Standard Signed Driver",
            "PathName": r"\SystemRoot\System32\drivers\zz_std_signed.sys",
            "State": "Running",
        },
        {
            "Name": "aa_std_unsigned",
            "DisplayName": "Standard Unsigned Driver",
            "PathName": r"\??\C:\Windows\System32\drivers\aa_std_unsigned.sys",
            "State": "Running",
        },
        {
            "Name": "byovd_temp",
            "DisplayName": "Temp BYOVD Driver",
            "PathName": r"\??\C:\Users\Public\byovd_temp.sys",
            "State": "Running",
        },
        {
            "Name": "aa_driverstore_ok",
            "DisplayName": "DriverStore Signed",
            "PathName": r"C:\Windows\System32\DriverStore\FileRepository\gpu\gpu.sys",
            "State": "Running",
        },
    ]

    fake_sigs = {
        signature_check._normalize_path(r"C:\Windows\System32\drivers\zz_std_signed.sys"): (
            "Valid",
            "Microsoft Windows",
        ),
        signature_check._normalize_path(r"C:\Windows\System32\drivers\aa_std_unsigned.sys"): (
            "NotSigned",
            "Unsigned",
        ),
        signature_check._normalize_path(r"C:\Users\Public\byovd_temp.sys"): (
            "Valid",
            "Vulnerable Vendor Inc.",
        ),
        signature_check._normalize_path(r"C:\Windows\System32\DriverStore\FileRepository\gpu\gpu.sys"): (
            "Valid",
            "GPU Vendor",
        ),
    }

    monkeypatch.setattr(signature_check, "_query_running_kernel_drivers_raw", lambda: raw_drivers)
    monkeypatch.setattr(signature_check, "_batch_check_signatures", lambda paths: fake_sigs)

    drivers = signature_check._collect_running_kernel_drivers()
    assert len(drivers) == 4

    # Suspicious drivers must appear first, sorted alphabetically by name; then normal drivers alphabetically
    assert [d.name for d in drivers] == [
        "aa_std_unsigned",
        "byovd_temp",
        "aa_driverstore_ok",
        "zz_std_signed",
    ]

    by_name = {d.name: d for d in drivers}
    assert by_name["aa_std_unsigned"].is_non_standard_path is False
    assert by_name["aa_std_unsigned"].signature_status == "Unsigned"
    assert by_name["aa_std_unsigned"].is_suspicious is True

    assert by_name["byovd_temp"].is_non_standard_path is True
    assert by_name["byovd_temp"].signature_status == "Valid"
    assert by_name["byovd_temp"].is_suspicious is True
    assert by_name["byovd_temp"].path == r"C:\Users\Public\byovd_temp.sys"

    assert by_name["aa_driverstore_ok"].is_non_standard_path is False
    assert by_name["aa_driverstore_ok"].is_suspicious is False

    assert by_name["zz_std_signed"].is_non_standard_path is False
    assert by_name["zz_std_signed"].signature_status == "Valid"
    assert by_name["zz_std_signed"].is_suspicious is False
    assert by_name["zz_std_signed"].path.lower().endswith(r"\system32\drivers\zz_std_signed.sys")


def _parse_sse_events(raw_text: str):
    import json

    events = []
    for block in raw_text.strip().split("\n\n"):
        ev_name = None
        data_lines = []
        for line in block.splitlines():
            if line.startswith("event:"):
                ev_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if ev_name and data_lines:
            events.append((ev_name, json.loads("\n".join(data_lines))))
    return events


def test_signature_check_stream_emits_progress_and_complete(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from backend.modules import signature_check

    fake_exe = tmp_path / "sample_app.exe"
    fake_exe.write_bytes(b"MZ-fake-binary-content")

    class _FakeProc:
        def __init__(self, pid, name, exe_path):
            self.pid = pid
            self.info = {"pid": pid, "name": name}
            self._exe_path = exe_path

        def exe(self):
            return self._exe_path

    monkeypatch.setattr(
        signature_check.psutil,
        "process_iter",
        lambda attrs=None: iter([_FakeProc(1234, "sample_app.exe", str(fake_exe))]),
    )
    monkeypatch.setattr(
        signature_check,
        "_batch_check_signatures",
        lambda paths: {signature_check._normalize_path(str(fake_exe)): ("Valid", "Test Publisher")},
    )
    monkeypatch.setattr(signature_check, "_collect_running_kernel_drivers", lambda: [])

    res = client.get("/api/v1/signature-check/stream")
    assert res.status_code == 200
    assert "text/event-stream" in res.headers.get("content-type", "")
    events = _parse_sse_events(res.text)
    progress_events = [payload for name, payload in events if name == "progress"]
    complete_events = [payload for name, payload in events if name == "complete"]

    assert len(complete_events) == 1
    parsed = SignatureScanResponse.model_validate(complete_events[0])
    assert parsed.total_scanned == 1
    assert parsed.valid_signed_count == 1

    stage_keys = [p["stage_key"] for p in progress_events]
    assert "sig_enumerate" in stage_keys
    assert "sig_verify" in stage_keys
    assert "sig_summarize" in stage_keys
    assert stage_keys[-1] == "complete"
    assert progress_events[-1]["percent"] == 100
    assert any("sample_app.exe" in p["detail"] for p in progress_events if p["stage_key"] == "sig_verify")


def test_cdd_dll_microsoft_signed_not_suspicious_and_driver_batch_coverage(monkeypatch):
    from backend.modules import signature_check

    raw_drivers = [
        {
            "Name": "cdd",
            "DisplayName": "Canonical Display Driver",
            "PathName": r"\SystemRoot\System32\cdd.dll",
            "State": "Running",
        },
        {
            "Name": "pwdrvio",
            "DisplayName": "Third-Party System32 Driver",
            "PathName": r"\??\C:\Windows\System32\pwdrvio.sys",
            "State": "Running",
        },
    ]
    # Add 90 standard drivers (> old 35 limit) to verify chunked full coverage
    for i in range(90):
        raw_drivers.append(
            {
                "Name": f"std_drv_{i:03d}",
                "DisplayName": f"Standard Driver {i}",
                "PathName": rf"\SystemRoot\System32\drivers\std_drv_{i:03d}.sys",
                "State": "Running",
            }
        )

    batch_calls = []

    def fake_batch_check(paths):
        batch_calls.append(list(paths))
        out = {}
        for p in paths:
            norm = signature_check._normalize_path(p)
            if p.lower().endswith("pwdrvio.sys"):
                out[norm] = ("Valid", "ThirdParty Vendor")
            else:
                out[norm] = ("Valid", "Microsoft Windows")
        return out

    monkeypatch.setattr(signature_check, "_query_running_kernel_drivers_raw", lambda: raw_drivers)
    monkeypatch.setattr(signature_check, "_batch_check_signatures", fake_batch_check)

    drivers = signature_check._collect_running_kernel_drivers()
    assert len(drivers) == 92
    assert len(batch_calls) == 2  # 92 paths split into 75 + 17 chunks

    by_name = {d.name: d for d in drivers}
    # Microsoft-signed cdd.dll is NOT flagged
    assert by_name["cdd"].signature_status == "Valid"
    assert by_name["cdd"].is_non_standard_path is False
    assert by_name["cdd"].is_suspicious is False

    # Non-Microsoft driver in System32\ (pwdrvio.sys) IS still flagged
    assert by_name["pwdrvio"].is_non_standard_path is True
    assert by_name["pwdrvio"].is_suspicious is True

    # All 90 standard drivers verified (none left Unknown)
    assert all(by_name[f"std_drv_{i:03d}"].signature_status == "Valid" for i in range(90))
