import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.modules import infostealer_scan  # noqa: E402


def test_detect_browser_debug_abuse_flags_stealer_flags_and_ignores_benign():
    fake_procs = {
        101: {
            "pid": 101,
            "name": "chrome.exe",
            "cmdline": r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222',
        },
        102: {
            "pid": 102,
            "name": "msedge.exe",
            "cmdline": r'msedge.exe --headless=new --user-data-dir="C:\Users\Alice\AppData\Local\Microsoft\Edge\User Data"',
        },
        103: {
            "pid": 103,
            "name": "brave.exe",
            "cmdline": r'brave.exe --load-extension="C:\Users\Alice\AppData\Local\Temp\stealer_ext"',
        },
        104: {
            "pid": 104,
            "name": "chrome.exe",
            "cmdline": r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default',
        },
        105: {
            "pid": 105,
            "name": "notepad.exe",
            "cmdline": "notepad.exe --remote-debugging-port=9222",
        },
    }

    findings = infostealer_scan.detect_browser_debug_abuse(fake_procs)
    assert len(findings) == 3

    pids = {f.pid for f in findings}
    assert pids == {101, 102, 103}
    assert 104 not in pids
    assert 105 not in pids

    for f in findings:
        assert f.severity == "High"
        assert f.category == "Credential Theft"
        assert "T1555.003" in f.mitre_techniques
        assert "T1539" in f.mitre_techniques


class _FakeProc:
    def __init__(self, pid: int, name: str, open_files):
        self.pid = pid
        self._name = name
        self._open_files = open_files

    def name(self):
        return self._name

    def open_files(self):
        if isinstance(self._open_files, Exception):
            raise self._open_files
        return [SimpleNamespace(path=p) for p in self._open_files]


def test_detect_unauthorized_cred_store_handles_flags_non_browser_only():
    import psutil

    fake_processes = [
        # Legitimate browser holding Login Data -> MUST NOT be flagged
        _FakeProc(
            1001,
            "chrome.exe",
            [r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Login Data"],
        ),
        # Legitimate Defender holding key4.db -> MUST NOT be flagged
        _FakeProc(
            1002,
            "MsMpEng.exe",
            [r"C:\Users\Alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\key4.db"],
        ),
        # Suspicious python/stealer process holding Login Data and key4.db -> MUST be flagged
        _FakeProc(
            2001,
            "updater_helper.exe",
            [
                r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Login Data",
                r"C:\Users\Alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default\key4.db",
            ],
        ),
        # Process throwing AccessDenied -> MUST be skipped gracefully
        _FakeProc(3001, "protected.exe", psutil.AccessDenied(3001)),
    ]

    findings = infostealer_scan.detect_unauthorized_cred_store_handles(fake_processes)
    assert len(findings) == 2
    assert all(f.pid == 2001 for f in findings)
    assert all(f.process_name == "updater_helper.exe" for f in findings)
    assert all(f.severity == "High" for f in findings)
    assert all(f.category == "Credential Theft" for f in findings)
    assert all(f.mitre_techniques == ["T1555.003"] for f in findings)

    evidences = " | ".join(f.evidence for f in findings)
    assert "Login Data" in evidences
    assert "key4.db" in evidences


def test_detect_infostealer_staging_artifacts_in_temp_dir(tmp_path):
    # Create classic infostealer staging layout in mocked Temp directory
    stealer_dir = tmp_path / "lumma_stage"
    (stealer_dir / "Browsers").mkdir(parents=True)
    (stealer_dir / "Passwords.txt").write_text("dummy", encoding="utf-8")
    (stealer_dir / "Cookies.txt").write_text("dummy", encoding="utf-8")
    (stealer_dir / "UserInformation.txt").write_text("dummy", encoding="utf-8")
    (tmp_path / "stealer_passwords_2026.zip").write_bytes(b"PK\x03\x04")
    # Benign file that must not trigger
    (tmp_path / "normal_notes.txt").write_text("hello", encoding="utf-8")

    findings = infostealer_scan.detect_infostealer_staging_artifacts(roots=[str(tmp_path)], max_depth=2)
    assert len(findings) >= 4

    by_evidence = {Path(f.evidence).name.lower(): f for f in findings}
    assert "passwords.txt" in by_evidence
    assert by_evidence["passwords.txt"].severity == "High"
    assert "cookies.txt" in by_evidence
    assert by_evidence["cookies.txt"].severity == "High"
    assert "userinformation.txt" in by_evidence
    assert by_evidence["userinformation.txt"].severity == "Medium"
    assert "stealer_passwords_2026.zip" in by_evidence
    assert by_evidence["stealer_passwords_2026.zip"].severity == "Medium"
    assert "lumma_stage" in by_evidence
    assert by_evidence["lumma_stage"].severity == "High"
    assert "normal_notes.txt" not in by_evidence

    for f in findings:
        assert f.category == "Credential Theft"
        assert "T1555.003" in f.mitre_techniques
        assert "T1074.001" in f.mitre_techniques


def test_inspect_browser_credential_posture_abe_boolean_never_leaks_keys(tmp_path):
    local_root = tmp_path / "AppData" / "Local"
    roaming_root = tmp_path / "AppData" / "Roaming"

    secret_dpapi_key = "RFBBSS1TRUNSRVQtS0VZLTEyMzQ1Njc4OTA="
    secret_abe_key = "QVBQLUJPVU5ELVNFQ1JFVC1LRVktOTg3NjU0MzIx"

    # 1. Chrome WITH App-Bound Encryption
    chrome_ud = local_root / "Google" / "Chrome" / "User Data"
    (chrome_ud / "Default").mkdir(parents=True)
    (chrome_ud / "Local State").write_text(
        json.dumps(
            {
                "os_crypt": {
                    "encrypted_key": secret_dpapi_key,
                    "app_bound_encrypted_key": secret_abe_key,
                }
            }
        ),
        encoding="utf-8",
    )
    (chrome_ud / "Default" / "Login Data").write_bytes(b"SQLite format 3\x00" + b"0" * 2048)

    # 2. Brave WITHOUT App-Bound Encryption
    brave_ud = local_root / "BraveSoftware" / "Brave-Browser" / "User Data"
    (brave_ud / "Default").mkdir(parents=True)
    (brave_ud / "Local State").write_text(
        json.dumps({"os_crypt": {"encrypted_key": secret_dpapi_key}}),
        encoding="utf-8",
    )
    (brave_ud / "Default" / "Login Data").write_bytes(b"SQLite format 3\x00" + b"0" * 1024)

    # 3. Firefox Gecko profile
    ff_prof = roaming_root / "Mozilla" / "Firefox" / "Profiles" / "xyz123.default-release"
    ff_prof.mkdir(parents=True)
    (ff_prof / "logins.json").write_text('{"logins":[]}', encoding="utf-8")
    (ff_prof / "key4.db").write_bytes(b"SQLite format 3\x00" + b"0" * 512)

    posture = infostealer_scan.inspect_browser_credential_posture(
        local_appdata=str(local_root),
        roaming_appdata=str(roaming_root),
    )

    serialized = json.dumps(posture)
    # CRITICAL PRIVACY INVARIANT: Raw key values must NEVER appear in output
    assert secret_dpapi_key not in serialized
    assert secret_abe_key not in serialized
    assert "encrypted_key" not in serialized

    by_browser = {item["browser_name"]: item for item in posture}
    assert "Google Chrome" in by_browser
    assert by_browser["Google Chrome"]["engine"] == "Chromium"
    assert by_browser["Google Chrome"]["has_login_store"] is True
    assert by_browser["Google Chrome"]["app_bound_encryption"] is True
    assert by_browser["Google Chrome"]["login_store_size_kb"] >= 2.0

    assert "Brave" in by_browser
    assert by_browser["Brave"]["engine"] == "Chromium"
    assert by_browser["Brave"]["has_login_store"] is True
    assert by_browser["Brave"]["app_bound_encryption"] is False

    assert "Mozilla Firefox" in by_browser
    assert by_browser["Mozilla Firefox"]["engine"] == "Gecko"
    assert by_browser["Mozilla Firefox"]["has_login_store"] is True
    assert by_browser["Mozilla Firefox"]["app_bound_encryption"] is None


def test_check_credential_theft_event_logs_parses_powershell_and_security_hits(monkeypatch):
    fake_hits = [
        {
            "timestamp": "2026-11-25T10:15:00+00:00",
            "event_id": 4104,
            "log_name": "PowerShell/Operational",
            "matched_keyword": "CryptUnprotectData",
            "snippet": "[System.Security.Cryptography.ProtectedData]::Unprotect(...)",
        }
    ]

    def fake_run(cmd, **kwargs):
        assert kwargs.get("shell") is False
        assert kwargs.get("timeout") == 8
        assert kwargs.get("encoding") == "utf-8"
        assert kwargs.get("errors") == "replace"
        assert "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8;" in cmd[-1]
        assert "$OutputEncoding = [System.Text.Encoding]::UTF8;" in cmd[-1]
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(fake_hits), stderr="")

    monkeypatch.setattr(infostealer_scan.subprocess, "run", fake_run)

    hits = infostealer_scan.check_credential_theft_event_logs(hours=12)
    assert len(hits) == 1
    assert hits[0]["event_id"] == 4104
    assert hits[0]["matched_keyword"] == "CryptUnprotectData"


def test_subprocess_utf8_decoding_handles_raw_0x8d_and_turkish_chars():
    """Verify subprocess output with raw 0x8d (cp857) and Turkish UTF-8 never raises UnicodeDecodeError."""
    import ast

    # 1. Live subprocess emitting raw 0x8d byte + Turkish UTF-8 characters
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            r"import sys; sys.stdout.buffer.write(b'raw:\x8d|tr:' + 'ıiğşİöüç'.encode('utf-8'))",
        ],
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5,
    )
    assert proc.returncode == 0
    assert "\ufffd" in proc.stdout  # raw 0x8d safely replaced instead of crashing cp1254
    assert "ıiğşİöüç" in proc.stdout

    # 2. Static AST regression check: every subprocess.run in backend/modules/*.py specifies utf-8 + replace
    modules_dir = PROJECT_ROOT / "backend" / "modules"
    checked = 0
    for py_file in sorted(modules_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "run"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
            ):
                checked += 1
                kw = {k.arg: k.value for k in node.keywords if k.arg}
                assert "encoding" in kw and isinstance(kw["encoding"], ast.Constant) and kw["encoding"].value == "utf-8", (
                    f"{py_file.name}:{node.lineno} missing encoding='utf-8'"
                )
                assert "errors" in kw and isinstance(kw["errors"], ast.Constant) and kw["errors"].value == "replace", (
                    f"{py_file.name}:{node.lineno} missing errors='replace'"
                )
    assert checked >= 20


def test_electron_self_profile_suppressed_but_cross_browser_theft_flagged():
    fake_processes = [
        # Electron apps accessing their OWN AppData profile stores -> MUST NOT be flagged
        _FakeProc(
            4001,
            "Antigravity.exe",
            [
                r"C:\Users\alice\AppData\Roaming\Antigravity\Network\Cookies",
                r"C:\Users\alice\AppData\Local\Antigravity\Local State",
            ],
        ),
        _FakeProc(
            4002,
            "Code.exe",
            [r"C:\Users\alice\AppData\Roaming\Code\Network\Cookies"],
        ),
        _FakeProc(
            4003,
            "Discord.exe",
            [r"C:\Users\alice\AppData\Roaming\discord\Local State"],
        ),
        _FakeProc(
            4004,
            "ollama app.exe",
            [r"C:\Users\alice\AppData\Roaming\Ollama\Network\Cookies"],
        ),
        # Electron app accessing ANOTHER browser's credential store -> MUST trigger High Credential Theft
        _FakeProc(
            4005,
            "Antigravity.exe",
            [r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data"],
        ),
    ]

    findings = infostealer_scan.detect_unauthorized_cred_store_handles(fake_processes)
    assert len(findings) == 1
    assert findings[0].pid == 4005
    assert findings[0].process_name == "Antigravity.exe"
    assert findings[0].severity == "High"
    assert findings[0].category == "Credential Theft"
    assert r"Google\Chrome\User Data\Default\Login Data" in findings[0].evidence
