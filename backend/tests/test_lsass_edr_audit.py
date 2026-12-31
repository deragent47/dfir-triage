"""Unit tests for v2.4 LSASS & EDR Integrity Audit (backend/modules/lsass_edr_audit.py)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Tuple

from backend.modules import lsass_edr_audit


# ---------------------------------------------------------------------------
# 1. LSA SSP / Authentication / Notification Package Persistence (T1547.005)
# ---------------------------------------------------------------------------


def test_lsa_ssp_standard_packages_produce_zero_findings():
    clean_values: Dict[Tuple[str, str], List[str]] = {
        (r"SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages"): [
            '""',
            "kerberos",
            "msv1_0",
            "schannel",
            "wdigest",
            "tspkg",
            "pku2u",
            "cloudap",
            "negoexts",
            "livessp",
        ],
        (r"SYSTEM\CurrentControlSet\Control\Lsa", "Authentication Packages"): [
            "msv1_0",
        ],
        (r"SYSTEM\CurrentControlSet\Control\Lsa", "Notification Packages"): [
            "scecli",
            "rassfm",
            "sfapm",
        ],
        (r"SYSTEM\CurrentControlSet\Control\Lsa\OSConfig", "Security Packages"): [
            "kerberos",
            "msv1_0",
            "schannel",
            "wdigest",
            "tspkg",
            "pku2u",
        ],
    }

    findings = lsass_edr_audit.check_lsa_ssp_persistence(lsa_values=clean_values)
    assert findings == []


def test_lsa_ssp_malicious_dll_triggers_high_finding():
    tampered_values: Dict[Tuple[str, str], List[str]] = {
        (r"SYSTEM\CurrentControlSet\Control\Lsa", "Security Packages"): [
            "kerberos",
            "msv1_0",
            "evil_ssp.dll",
        ],
        (r"SYSTEM\CurrentControlSet\Control\Lsa", "Authentication Packages"): [
            "msv1_0",
        ],
        (r"SYSTEM\CurrentControlSet\Control\Lsa", "Notification Packages"): [
            "scecli",
        ],
    }

    findings = lsass_edr_audit.check_lsa_ssp_persistence(lsa_values=tampered_values)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "High"
    assert f.category == "LSASS Tampering"
    assert f.process_name == "evil_ssp.dll"
    assert "T1547.005" in f.mitre_techniques
    assert "T1003.001" in f.mitre_techniques
    assert "Security Packages" in f.evidence


# ---------------------------------------------------------------------------
# 2. Hidden / Renamed MiniDump (MDMP) Remnants (T1003.001)
# ---------------------------------------------------------------------------


def test_mdmp_dump_remnants_detects_disguised_and_lsass_dumps_skips_normal_and_own_dumps(tmp_path: Path):
    # Disguised MiniDump named cache.tmp
    disguised_dump = tmp_path / "cache.tmp"
    disguised_dump.write_bytes(b"MDMP\x93\xa7\x00\x00" + b"\x00" * 64)

    # Explicit lsass.dmp inside a nested subdir (depth 1)
    sub = tmp_path / "staging"
    sub.mkdir()
    lsass_dump = sub / "lsass.dmp"
    lsass_dump.write_bytes(b"MDMP\x93\xa7\x00\x00" + b"\x00" * 128)

    # Normal .tmp file without MDMP header
    normal_tmp = tmp_path / "normal_cache.tmp"
    normal_tmp.write_bytes(b"NOT_A_MINIDUMP_JUST_TEMP_DATA")

    # Our own tool's dumps folder should be skipped when passed in skip_dirs
    own_dumps = tmp_path / "dumps"
    own_dumps.mkdir()
    legit_dump = own_dumps / "pid_4242_locker.exe.dmp"
    legit_dump.write_bytes(b"MDMP\x93\xa7\x00\x00" + b"\x00" * 64)

    findings = lsass_edr_audit.detect_mdmp_dump_remnants(
        scan_dirs=[str(tmp_path)],
        skip_dirs=[str(own_dumps)],
    )

    assert len(findings) == 2
    by_name = {f.process_name: f for f in findings}
    assert "cache.tmp" in by_name
    assert "lsass.dmp" in by_name
    assert "normal_cache.tmp" not in by_name
    assert "pid_4242_locker.exe.dmp" not in by_name

    for f in findings:
        assert f.severity == "High"
        assert f.category == "Credential Theft"
        assert "T1003.001" in f.mitre_techniques


# ---------------------------------------------------------------------------
# 3. BYOVD / Vulnerable EDR-Killer Drivers (T1562.001, T1068)
# ---------------------------------------------------------------------------


def test_byovd_clean_windows_drivers_produce_zero_findings():
    clean_drivers = [
        "ntoskrnl.exe",
        "hal.dll",
        "ntfs.sys",
        "fltmgr.sys",
        "tcpip.sys",
        "WdFilter.sys",
    ]
    findings = lsass_edr_audit.detect_byovd_vulnerable_drivers(loaded_drivers=clean_drivers)
    assert findings == []


def test_byovd_detects_rtcore64_and_truesight_case_insensitive():
    loaded = [
        "ntoskrnl.exe",
        "RTCore64.sys",
        r"C:\Users\Attacker\AppData\Local\Temp\TrueSight.sys",
        "tcpip.sys",
    ]
    findings = lsass_edr_audit.detect_byovd_vulnerable_drivers(loaded_drivers=loaded)
    assert len(findings) == 2

    names = {f.process_name.lower() for f in findings}
    assert names == {"rtcore64.sys", "truesight.sys"}
    for f in findings:
        assert f.severity == "High"
        assert f.category == "EDR Evasion / BYOVD"
        assert "T1562.001" in f.mitre_techniques
        assert "T1068" in f.mitre_techniques


# ---------------------------------------------------------------------------
# 4. Event Log Correlation (Sysmon 10, CodeIntegrity 3033, System 7036/7040)
# ---------------------------------------------------------------------------


def test_event_log_correlation_parses_all_three_sources_and_masks_usernames():
    sysmon_xml = r"""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>10</EventID>
        <TimeCreated SystemTime="2026-11-25T10:15:00.000Z"/>
      </System>
      <EventData>
        <Data Name="SourceProcessId">4444</Data>
        <Data Name="SourceImage">C:\Users\AliceVictim\AppData\Local\Temp\dumper.exe</Data>
        <Data Name="TargetImage">C:\Windows\System32\lsass.exe</Data>
        <Data Name="GrantedAccess">0x1010</Data>
        <Data Name="CallTrace">C:\Users\AliceVictim\Temp\dumper.exe+1234</Data>
      </EventData>
    </Event>
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>10</EventID>
        <TimeCreated SystemTime="2026-11-25T10:16:00.000Z"/>
      </System>
      <EventData>
        <Data Name="SourceProcessId">1100</Data>
        <Data Name="SourceImage">C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe</Data>
        <Data Name="TargetImage">C:\Windows\System32\lsass.exe</Data>
        <Data Name="GrantedAccess">0x1410</Data>
      </EventData>
    </Event>
    """

    ci_xml = r"""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>3033</EventID>
        <TimeCreated SystemTime="2026-11-25T10:18:00.000Z"/>
      </System>
      <EventData>
        <Data Name="FileNameBuffer">C:\Users\AliceVictim\AppData\Local\Temp\evil_ssp.dll</Data>
        <Data Name="ProcessNameBuffer">\Device\HarddiskVolume3\Windows\System32\lsass.exe</Data>
        <Data Name="RequestedSigningLevel">12</Data>
        <Data Name="ValidatedSigningLevel">1</Data>
      </EventData>
    </Event>
    """

    system_xml = r"""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>7036</EventID>
        <TimeCreated SystemTime="2026-11-25T10:20:00.000Z"/>
      </System>
      <EventData>
        <Data Name="param1">CSFalconService</Data>
        <Data Name="param2">stopped</Data>
      </EventData>
    </Event>
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>7040</EventID>
        <TimeCreated SystemTime="2026-11-25T10:21:00.000Z"/>
      </System>
      <EventData>
        <Data Name="param1">WinDefend</Data>
        <Data Name="param2">auto start</Data>
        <Data Name="param3">disabled</Data>
      </EventData>
    </Event>
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>7036</EventID>
        <TimeCreated SystemTime="2026-11-25T10:22:00.000Z"/>
      </System>
      <EventData>
        <Data Name="param1">Print Spooler</Data>
        <Data Name="param2">stopped</Data>
      </EventData>
    </Event>
    """

    def fake_query(log_name: str, xpath: str, max_events: int):
        if "Sysmon" in log_name:
            return True, sysmon_xml, ""
        if "CodeIntegrity" in log_name:
            return True, ci_xml, ""
        if log_name == "System":
            return True, system_xml, ""
        return False, "", "not found"

    res = lsass_edr_audit.query_lsass_and_edr_event_logs(hours=24, query_fn=fake_query)

    assert res["sysmon_available"] is True
    # MsMpEng.exe must be excluded; only dumper.exe remains
    assert len(res["sysmon_lsass_access_hits"]) == 1
    sysmon_hit = res["sysmon_lsass_access_hits"][0]
    assert sysmon_hit["granted_access"] == "0x1010"
    assert r"C:\Users\<REDACTED>\AppData\Local\Temp\dumper.exe" == sysmon_hit["source_image"]

    # CodeIntegrity 3033 hit with masked path
    assert len(res["code_integrity_3033_hits"]) == 1
    ci_hit = res["code_integrity_3033_hits"][0]
    assert r"C:\Users\<REDACTED>\AppData\Local\Temp\evil_ssp.dll" == ci_hit["blocked_file"]

    # EDR 7036 (CSFalconService stopped) & 7040 (WinDefend disabled); Print Spooler ignored
    assert len(res["edr_service_tampering_hits"]) == 2
    svcs = {h["service_name"] for h in res["edr_service_tampering_hits"]}
    assert svcs == {"CSFalconService", "WinDefend"}

    # Ensure raw username never leaks anywhere in output
    assert "AliceVictim" not in str(res)


def test_event_log_correlation_reports_sysmon_unavailable_gracefully():
    def fake_query(log_name: str, xpath: str, max_events: int):
        if "Sysmon" in log_name:
            return False, "", "The specified channel could not be found."
        return True, "", ""

    res = lsass_edr_audit.query_lsass_and_edr_event_logs(hours=12, query_fn=fake_query)
    assert res["sysmon_available"] is False
    assert res["sysmon_lsass_access_hits"] == []
    assert res["code_integrity_3033_hits"] == []
    assert res["edr_service_tampering_hits"] == []
