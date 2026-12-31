"""Deep Windows Security Posture Audit (Phase 2A).

Read-only, RAM-only audit covering:
1. Root CA certificate stores (Rogue/MITM proxy CAs & recent unknown self-signed roots - T1553.004)
2. Volume Shadow Copy (VSS) & Boot Recovery configuration (Ransomware tampering - T1490)
3. PowerShell security posture (ScriptBlock/Module/Transcription logging, Language Mode, PS v2 - T1059.001)

Security invariants:
- Strictly RAM-only; never writes temporary files to disk.
- Every subprocess invocation uses shell=False and timeout <= 15 seconds.
- Graceful degradation on non-admin / AccessDenied / FileNotFoundError / TimeoutExpired.
- All user profile paths are masked with <REDACTED>.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import re
import subprocess
from typing import Any, Dict, List, Optional, Tuple

import psutil

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]


MAX_SUBPROCESS_TIMEOUT_SECONDS = 15
DEFAULT_SUBPROCESS_TIMEOUT_SECONDS = 12
RECENT_ROOT_CA_DAYS = 90

_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)((?:[A-Z]:|[\\/]Device[\\/]HarddiskVolume[^\\/]*)[\\/]Users[\\/])"
    r"(?!Public(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))"
    r"([^\\/\r\n\"'<>|]+)"
)

_ACCESS_DENIED_PATTERNS = (
    "access is denied",
    "access denied",
    "accessdenied",
    "unauthorizedaccessexception",
    "requires elevation",
    "run as administrator",
    "privilege",
    "erişim engellendi",
    "yönetici",
)

_MITM_PROXY_CA_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("portswigger", "PortSwigger / Burp Suite"),
    ("burp", "Burp Suite"),
    ("fiddler", "Fiddler Proxy"),
    ("do_not_trust_fiddlerroot", "Fiddler Proxy"),
    ("mitmproxy", "mitmproxy"),
    ("charles proxy", "Charles Proxy"),
    ("charlesproxy", "Charles Proxy"),
    ("owasp zap", "OWASP ZAP"),
    ("zap_root_ca", "OWASP ZAP"),
    ("proxyman", "Proxyman"),
    ("http toolkit", "HTTP Toolkit"),
    ("httptoolkit", "HTTP Toolkit"),
    ("telerik", "Telerik Fiddler"),
    ("superfish", "Superfish Adware CA"),
    ("edellroot", "eDellRoot CA"),
    ("privdog", "PrivDog CA"),
    ("bettercap", "Bettercap MITM CA"),
    ("sslstrip", "SSLStrip CA"),
)

_TRUSTED_ROOT_CA_VENDORS = (
    "microsoft",
    "digicert",
    "globalsign",
    "sectigo",
    "comodo",
    "verisign",
    "symantec",
    "entrust",
    "godaddy",
    "go daddy",
    "baltimore",
    "identrust",
    "isrg",
    "let's encrypt",
    "lets encrypt",
    "google trust",
    "gts root",
    "amazon",
    "starfield",
    "thawte",
    "geotrust",
    "usertrust",
    "aaa certificate",
    "addtrust",
    "quovadis",
    "buypass",
    "swisssign",
    "certum",
    "actalis",
    "d-trust",
    "t-telesec",
    "affirmtrust",
    "secom",
    "trustwave",
    "ssl.com",
    "apple",
    "mozilla",
    "globalsign",
    "certigna",
    "harica",
    "naver",
    "telia",
    "tunisian",
    "turktrust",
    "kamu sm",
)

_SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "clean": 0,
}

_PS_POLICY_BASE = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell"


def _mask_windows_usernames(value: Any) -> Any:
    """Recursively mask Windows usernames in strings, lists, and dicts."""
    if isinstance(value, str):
        return _WINDOWS_USER_PATH_RE.sub(r"\1<REDACTED>", value)
    if isinstance(value, list):
        return [_mask_windows_usernames(item) for item in value]
    if isinstance(value, dict):
        return {k: _mask_windows_usernames(v) for k, v in value.items()}
    return value


def _is_access_denied_text(text: str) -> bool:
    low = (text or "").lower()
    return any(pat in low for pat in _ACCESS_DENIED_PATTERNS)


def _run_subprocess(cmd: List[str], timeout: int = DEFAULT_SUBPROCESS_TIMEOUT_SECONDS) -> Dict[str, Any]:
    """Run an external command safely with shell=False and timeout <= 15s."""
    bounded_timeout = max(1, min(int(timeout), MAX_SUBPROCESS_TIMEOUT_SECONDS))
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=bounded_timeout,
            creationflags=creation_flags,
        )
        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
        if proc.returncode == 0:
            return {
                "status": "ok",
                "returncode": 0,
                "stdout": stdout,
                "stderr": stderr,
                "error": "",
            }
        combined = f"{stderr}\n{stdout}".strip()
        if _is_access_denied_text(combined):
            return {
                "status": "restricted",
                "returncode": proc.returncode,
                "stdout": stdout,
                "stderr": stderr,
                "error": combined[:240] or "Access denied (Administrator privileges required).",
            }
        return {
            "status": "error",
            "returncode": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "error": combined[:240] or f"Command exited with code {proc.returncode}.",
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": f"Command timed out after {bounded_timeout}s.",
        }
    except PermissionError as exc:
        return {
            "status": "restricted",
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": f"Access denied: {exc}",
        }
    except FileNotFoundError as exc:
        return {
            "status": "error",
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": f"Executable not found: {exc}",
        }
    except OSError as exc:
        if getattr(exc, "winerror", None) == 5 or _is_access_denied_text(str(exc)):
            return {
                "status": "restricted",
                "returncode": None,
                "stdout": "",
                "stderr": "",
                "error": f"Access denied: {exc}",
            }
        return {
            "status": "error",
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": f"OS error: {exc}",
        }
    except Exception as exc:
        return {
            "status": "error",
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": f"Unexpected error: {exc}",
        }


def _run_powershell(script: str, timeout: int = DEFAULT_SUBPROCESS_TIMEOUT_SECONDS) -> Dict[str, Any]:
    """Run a read-only PowerShell command with UTF-8 encoding and shell=False."""
    utf8_cmd = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"{script}"
    )
    return _run_subprocess(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", utf8_cmd],
        timeout=timeout,
    )


def _parse_iso_utc(raw: Any) -> Optional[datetime]:
    """Parse ISO8601 or WMI/PowerShell timestamp string to timezone-aware UTC datetime."""
    text = str(raw or "").strip()
    if not text:
        return None
    # Handle /Date(1700000000000)/ JSON format from older PowerShell
    m_ms = re.match(r"^/Date\((\d+)(?:[+-]\d+)?\)/$", text)
    if m_ms:
        try:
            ms = int(m_ms.group(1))
            return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
        except Exception:
            return None
    # Handle WMI DMTF timestamp e.g. 20261130120000.000000+180
    m_dmtf = re.match(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})", text)
    if m_dmtf and "-" not in text[:10]:
        try:
            return datetime(
                int(m_dmtf.group(1)),
                int(m_dmtf.group(2)),
                int(m_dmtf.group(3)),
                int(m_dmtf.group(4)),
                int(m_dmtf.group(5)),
                int(m_dmtf.group(6)),
                tzinfo=timezone.utc,
            )
        except Exception:
            return None
    try:
        cleaned = text.replace("Z", "+00:00")
        # Truncate fractional seconds beyond 6 digits (e.g. .NET 7-digit ticks)
        cleaned = re.sub(r"(\.\d{6})\d+", r"\1", cleaned)
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _analyze_root_certificates(
    certs: List[Dict[str, Any]],
    now_utc: Optional[datetime] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Identify known MITM proxy Root CAs and recent unknown self-signed Root CAs."""
    ref_now = now_utc or datetime.now(timezone.utc)
    recent_cutoff = ref_now - timedelta(days=RECENT_ROOT_CA_DAYS)

    suspicious_certs: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    seen_thumbprints: set[str] = set()

    for idx, cert in enumerate(certs):
        if not isinstance(cert, dict):
            continue
        store = str(cert.get("store") or cert.get("Store") or "").strip()
        subject = str(cert.get("subject") or cert.get("Subject") or "").strip()
        issuer = str(cert.get("issuer") or cert.get("Issuer") or "").strip()
        friendly_name = str(cert.get("friendly_name") or cert.get("FriendlyName") or "").strip()
        thumbprint = str(cert.get("thumbprint") or cert.get("Thumbprint") or "").strip()
        not_before_raw = cert.get("not_before") or cert.get("NotBefore") or ""
        not_after_raw = cert.get("not_after") or cert.get("NotAfter") or ""

        dedup_key = f"{store.lower()}::{thumbprint.lower() or subject.lower()}"
        if dedup_key in seen_thumbprints:
            continue
        seen_thumbprints.add(dedup_key)

        combined_text = f"{subject} {issuer} {friendly_name}".lower()

        matched_proxy = ""
        for pat, label in _MITM_PROXY_CA_PATTERNS:
            if pat in combined_text:
                matched_proxy = label
                break

        not_before_dt = _parse_iso_utc(not_before_raw)
        is_self_signed = bool(subject and issuer and subject.lower() == issuer.lower())
        is_known_vendor = any(vendor in combined_text for vendor in _TRUSTED_ROOT_CA_VENDORS)
        is_recent_unknown_self_signed = (
            is_self_signed
            and not is_known_vendor
            and not_before_dt is not None
            and not_before_dt >= recent_cutoff
        )

        if not matched_proxy and not is_recent_unknown_self_signed:
            continue

        if matched_proxy:
            severity = "high"
            reason = f"Known MITM/interception proxy Root CA detected ({matched_proxy})"
            title = f"Rogue/Proxy Root CA detected: {matched_proxy}"
        else:
            severity = "medium"
            reason = (
                f"Unknown self-signed Root CA created within last {RECENT_ROOT_CA_DAYS} days"
            )
            title = "Recent unknown self-signed Root CA detected"

        entry = {
            "store": store,
            "subject": subject,
            "issuer": issuer,
            "friendly_name": friendly_name,
            "thumbprint": thumbprint,
            "not_before": not_before_dt.isoformat() if not_before_dt else str(not_before_raw),
            "not_after": str(not_after_raw),
            "severity": severity,
            "reason": reason,
            "mitre_technique": "T1553.004",
        }
        suspicious_certs.append(entry)
        findings.append(
            {
                "id": f"root_ca_{len(findings) + 1}",
                "category": "root_ca",
                "severity": severity,
                "title": title,
                "detail": (
                    f"{reason}. Store={store or 'Unknown'}, Subject={subject or 'N/A'}, "
                    f"Thumbprint={thumbprint or 'N/A'}"
                ),
                "mitre_technique": "T1553.004",
            }
        )

    return suspicious_certs[:50], findings


def _audit_root_ca() -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Audit Cert:\\LocalMachine\\Root and Cert:\\CurrentUser\\Root stores (read-only)."""
    stores = [r"Cert:\LocalMachine\Root", r"Cert:\CurrentUser\Root"]
    ps_script = (
        "$stores = @('Cert:\\LocalMachine\\Root', 'Cert:\\CurrentUser\\Root'); "
        "$certs = @(); "
        "$restricted = $false; "
        "$errs = @(); "
        "foreach ($s in $stores) { "
        "  try { "
        "    Get-ChildItem -Path $s -ErrorAction Stop | ForEach-Object { "
        "      $certs += @{ "
        "        store = $s; "
        "        subject = [string]$_.Subject; "
        "        issuer = [string]$_.Issuer; "
        "        friendly_name = [string]$_.FriendlyName; "
        "        thumbprint = [string]$_.Thumbprint; "
        "        not_before = if ($_.NotBefore) { $_.NotBefore.ToUniversalTime().ToString('o') } else { '' }; "
        "        not_after = if ($_.NotAfter) { $_.NotAfter.ToUniversalTime().ToString('o') } else { '' } "
        "      } "
        "    } "
        "  } catch { "
        "    $msg = [string]$_.Exception.Message; "
        "    if ($msg -match 'denied|unauthorized|privilege') { $restricted = $true } "
        "    $errs += ($s + ': ' + $msg) "
        "  } "
        "}; "
        "@{ certs = $certs; restricted = $restricted; errors = $errs } | ConvertTo-Json -Depth 4 -Compress"
    )
    res = _run_powershell(ps_script, timeout=DEFAULT_SUBPROCESS_TIMEOUT_SECONDS)
    if res["status"] != "ok":
        return (
            {
                "status": res["status"],
                "stores_checked": stores,
                "total_certs": 0,
                "local_machine_count": 0,
                "current_user_count": 0,
                "suspicious_count": 0,
                "suspicious_certs": [],
                "error": res["error"],
            },
            [],
        )

    raw_out = res["stdout"]
    if not raw_out:
        return (
            {
                "status": "ok",
                "stores_checked": stores,
                "total_certs": 0,
                "local_machine_count": 0,
                "current_user_count": 0,
                "suspicious_count": 0,
                "suspicious_certs": [],
                "error": "",
            },
            [],
        )

    try:
        parsed = json.loads(raw_out)
    except Exception as exc:
        return (
            {
                "status": "error",
                "stores_checked": stores,
                "total_certs": 0,
                "local_machine_count": 0,
                "current_user_count": 0,
                "suspicious_count": 0,
                "suspicious_certs": [],
                "error": f"Failed to parse Root CA JSON: {exc}",
            },
            [],
        )

    if isinstance(parsed, list):
        raw_certs = parsed
        restricted = False
        errors: List[str] = []
    elif isinstance(parsed, dict):
        raw_certs_val = parsed.get("certs")
        if isinstance(raw_certs_val, dict):
            raw_certs = [raw_certs_val]
        elif isinstance(raw_certs_val, list):
            raw_certs = raw_certs_val
        else:
            raw_certs = []
        restricted = bool(parsed.get("restricted"))
        raw_errs = parsed.get("errors")
        if isinstance(raw_errs, str) and raw_errs:
            errors = [raw_errs]
        elif isinstance(raw_errs, list):
            errors = [str(e) for e in raw_errs if str(e).strip()]
        else:
            errors = []
    else:
        raw_certs = []
        restricted = False
        errors = []

    lm_count = sum(
        1 for c in raw_certs if isinstance(c, dict) and "localmachine" in str(c.get("store") or "").lower()
    )
    cu_count = sum(
        1 for c in raw_certs if isinstance(c, dict) and "currentuser" in str(c.get("store") or "").lower()
    )

    suspicious_certs, findings = _analyze_root_certificates(raw_certs)

    block_status = "ok"
    if restricted and not raw_certs:
        block_status = "restricted"
    elif errors and not raw_certs:
        block_status = "error"

    return (
        {
            "status": block_status,
            "stores_checked": stores,
            "total_certs": len(raw_certs),
            "local_machine_count": lm_count,
            "current_user_count": cu_count,
            "suspicious_count": len(suspicious_certs),
            "suspicious_certs": suspicious_certs,
            "error": "; ".join(errors)[:240] if errors else "",
        },
        findings,
    )


def _get_vss_service_status() -> Tuple[str, str]:
    """Query the Windows VSS service status and start type via psutil."""
    win_service_get = getattr(psutil, "win_service_get", None)
    if callable(win_service_get):
        try:
            svc = win_service_get("VSS")
            svc_status = str(svc.status() or "unknown").strip().lower()
            start_type = str(svc.start_type() or "unknown").strip().lower()
            return svc_status, start_type
        except Exception:
            pass
    return "unknown", "unknown"


def _parse_bcdedit_output(stdout: str) -> Tuple[Optional[str], Optional[str]]:
    """Extract recoveryenabled and bootstatuspolicy values from `bcdedit /enum {current}`."""
    recovery_enabled: Optional[str] = None
    boot_status_policy: Optional[str] = None

    m_rec = re.search(r"(?im)^\s*recoveryenabled\s+(.+?)\s*$", stdout or "")
    if m_rec:
        recovery_enabled = m_rec.group(1).strip()

    m_bsp = re.search(r"(?im)^\s*bootstatuspolicy\s+(.+?)\s*$", stdout or "")
    if m_bsp:
        boot_status_policy = m_bsp.group(1).strip()

    return recovery_enabled, boot_status_policy


def _audit_vss_recovery() -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Audit VSS service, Win32_ShadowCopy count/timestamp, and bcdedit recovery flags (T1490)."""
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []

    vss_service_status, vss_service_start_type = _get_vss_service_status()
    if vss_service_start_type == "disabled":
        findings.append(
            {
                "id": f"vss_recovery_{len(findings) + 1}",
                "category": "vss_recovery",
                "severity": "high",
                "title": "Volume Shadow Copy (VSS) service is disabled",
                "detail": (
                    f"VSS service start_type={vss_service_start_type}, status={vss_service_status}. "
                    "Disabling VSS is a common ransomware anti-recovery technique."
                ),
                "mitre_technique": "T1490",
            }
        )

    # 1. Query Win32_ShadowCopy
    shadow_status = "ok"
    shadow_copy_count: Optional[int] = None
    latest_shadow_copy: Optional[str] = None

    shadow_ps = (
        "$copies = @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop | "
        "Select-Object ID, InstallDate, VolumeName); "
        "$dates = @(); "
        "foreach ($c in $copies) { "
        "  if ($c.InstallDate) { "
        "    try { $dates += ([datetime]$c.InstallDate).ToUniversalTime().ToString('o') } "
        "    catch { $dates += [string]$c.InstallDate } "
        "  } "
        "}; "
        "@{ count = $copies.Count; dates = $dates } | ConvertTo-Json -Depth 3 -Compress"
    )
    shadow_res = _run_powershell(shadow_ps, timeout=DEFAULT_SUBPROCESS_TIMEOUT_SECONDS)
    if shadow_res["status"] == "ok" and shadow_res["stdout"]:
        try:
            parsed_shadow = json.loads(shadow_res["stdout"])
            if isinstance(parsed_shadow, dict):
                shadow_copy_count = int(parsed_shadow.get("count") or 0)
                raw_dates = parsed_shadow.get("dates")
                if isinstance(raw_dates, str):
                    raw_dates = [raw_dates]
                elif not isinstance(raw_dates, list):
                    raw_dates = []
                parsed_dts = [dt for dt in (_parse_iso_utc(d) for d in raw_dates) if dt is not None]
                if parsed_dts:
                    latest_shadow_copy = max(parsed_dts).isoformat()
        except Exception as exc:
            shadow_status = "error"
            errors.append(f"Win32_ShadowCopy parse error: {exc}")
    elif shadow_res["status"] != "ok":
        shadow_status = shadow_res["status"]
        if shadow_res["error"]:
            errors.append(f"Win32_ShadowCopy: {shadow_res['error']}")

    # 2. Query bcdedit /enum {current}
    bcdedit_status = "ok"
    recovery_enabled: Optional[str] = None
    boot_status_policy: Optional[str] = None

    bcd_res = _run_subprocess(["bcdedit", "/enum", "{current}"], timeout=10)
    if bcd_res["status"] == "ok":
        recovery_enabled, boot_status_policy = _parse_bcdedit_output(bcd_res["stdout"])
    else:
        bcdedit_status = bcd_res["status"]
        if bcd_res["error"]:
            errors.append(f"bcdedit: {bcd_res['error']}")

    rec_disabled = bool(recovery_enabled and recovery_enabled.strip().lower() == "no")
    ignore_failures = bool(
        boot_status_policy and boot_status_policy.strip().lower() == "ignoreallfailures"
    )
    ransomware_tampering_detected = rec_disabled or ignore_failures

    if rec_disabled and ignore_failures:
        findings.append(
            {
                "id": f"vss_recovery_{len(findings) + 1}",
                "category": "vss_recovery",
                "severity": "critical",
                "title": "Boot recovery disabled and boot failures ignored (ransomware indicator)",
                "detail": (
                    f"bcdedit /enum {{current}} reports recoveryenabled={recovery_enabled} and "
                    f"bootstatuspolicy={boot_status_policy}. Strongly indicative of ransomware "
                    "Inhibit System Recovery (T1490)."
                ),
                "mitre_technique": "T1490",
            }
        )
    elif rec_disabled:
        findings.append(
            {
                "id": f"vss_recovery_{len(findings) + 1}",
                "category": "vss_recovery",
                "severity": "high",
                "title": "Windows boot recovery is disabled (recoveryenabled=No)",
                "detail": (
                    f"bcdedit /enum {{current}} reports recoveryenabled={recovery_enabled}. "
                    "Disabling Windows Recovery Environment is a high-severity ransomware indicator (T1490)."
                ),
                "mitre_technique": "T1490",
            }
        )
    elif ignore_failures:
        findings.append(
            {
                "id": f"vss_recovery_{len(findings) + 1}",
                "category": "vss_recovery",
                "severity": "high",
                "title": "Boot status policy ignores all failures (IgnoreAllFailures)",
                "detail": (
                    f"bcdedit /enum {{current}} reports bootstatuspolicy={boot_status_policy}. "
                    "Suppressing boot recovery on failure is a high-severity ransomware indicator (T1490)."
                ),
                "mitre_technique": "T1490",
            }
        )

    if "error" in (shadow_status, bcdedit_status):
        overall_status = "error"
    elif "restricted" in (shadow_status, bcdedit_status):
        overall_status = "restricted"
    else:
        overall_status = "ok"

    return (
        {
            "status": overall_status,
            "vss_service_status": vss_service_status,
            "vss_service_start_type": vss_service_start_type,
            "shadow_copy_status": shadow_status,
            "shadow_copy_count": shadow_copy_count,
            "latest_shadow_copy": latest_shadow_copy,
            "bcdedit_status": bcdedit_status,
            "recovery_enabled": recovery_enabled,
            "boot_status_policy": boot_status_policy,
            "ransomware_tampering_detected": ransomware_tampering_detected,
            "error": "; ".join(errors)[:240] if errors else "",
        },
        findings,
    )


def _read_reg_dword(subkey: str, value_name: str) -> Tuple[Optional[int], str]:
    """Read a single HKLM DWORD value safely. Returns (int_or_none, status)."""
    if winreg is None:
        return None, "error"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            try:
                return int(val), "ok"
            except (TypeError, ValueError):
                return None, "ok"
    except FileNotFoundError:
        return None, "ok"
    except PermissionError:
        return None, "restricted"
    except OSError as exc:
        if getattr(exc, "winerror", None) == 5:
            return None, "restricted"
        return None, "error"


def _read_reg_str(subkey: str, value_name: str) -> Tuple[Optional[str], str]:
    """Read a single HKLM string value safely. Returns (str_or_none, status)."""
    if winreg is None:
        return None, "error"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return str(val).strip(), "ok"
    except FileNotFoundError:
        return None, "ok"
    except PermissionError:
        return None, "restricted"
    except OSError as exc:
        if getattr(exc, "winerror", None) == 5:
            return None, "restricted"
        return None, "error"


def _audit_powershell_posture() -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Audit PowerShell logging policies via winreg, Language Mode, and PS v2 engine (T1059.001)."""
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    reg_statuses: List[str] = []

    sbl_val, sbl_st = _read_reg_dword(
        rf"{_PS_POLICY_BASE}\ScriptBlockLogging", "EnableScriptBlockLogging"
    )
    reg_statuses.append(sbl_st)
    script_block_logging = sbl_val == 1

    mod_val, mod_st = _read_reg_dword(
        rf"{_PS_POLICY_BASE}\ModuleLogging", "EnableModuleLogging"
    )
    reg_statuses.append(mod_st)
    module_logging = mod_val == 1

    trans_val, trans_st = _read_reg_dword(
        rf"{_PS_POLICY_BASE}\Transcription", "EnableTranscripting"
    )
    reg_statuses.append(trans_st)
    transcription = trans_val == 1

    # Check PS v2 engine via Registry first (fast, non-elevated)
    ps_v2_ver, ps_v2_reg_st = _read_reg_str(
        r"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine", "PowerShellVersion"
    )
    ps_v2_enabled: Optional[bool] = None
    ps_v2_detail = "Not detected"
    if ps_v2_ver and ps_v2_ver.startswith("2."):
        ps_v2_enabled = True
        ps_v2_detail = f"Engine version {ps_v2_ver} present in registry"
    elif ps_v2_reg_st == "ok":
        ps_v2_enabled = False
        ps_v2_detail = "PowerShell v2 engine not present"

    # Query Language Mode and optional feature confirmation for PS v2 via PowerShell
    ps_check_script = (
        "$lm = [string]$ExecutionContext.SessionState.LanguageMode; "
        "$v2feat = ''; "
        "try { "
        "  $f = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -ErrorAction Stop; "
        "  $v2feat = [string]$f.State "
        "} catch {}; "
        "@{ language_mode = $lm; ps_v2_feature = $v2feat } | ConvertTo-Json -Compress"
    )
    ps_res = _run_powershell(ps_check_script, timeout=10)
    language_mode = "Unknown"
    if ps_res["status"] == "ok" and ps_res["stdout"]:
        try:
            parsed = json.loads(ps_res["stdout"])
            if isinstance(parsed, dict):
                lm_raw = str(parsed.get("language_mode") or "").strip()
                if lm_raw:
                    language_mode = lm_raw
                v2_feat = str(parsed.get("ps_v2_feature") or "").strip()
                if v2_feat:
                    low_feat = v2_feat.lower()
                    if low_feat == "enabled":
                        ps_v2_enabled = True
                        ps_v2_detail = f"WindowsOptionalFeature MicrosoftWindowsPowerShellV2={v2_feat}"
                    elif low_feat in ("disabled", "disabledwithpayloadremoved"):
                        ps_v2_enabled = False
                        ps_v2_detail = f"WindowsOptionalFeature MicrosoftWindowsPowerShellV2={v2_feat}"
        except Exception as exc:
            errors.append(f"PowerShell posture JSON parse error: {exc}")
    elif ps_res["status"] != "ok" and ps_res["error"]:
        errors.append(f"PowerShell runtime check: {ps_res['error']}")

    if "restricted" in reg_statuses:
        block_status = "restricted"
        errors.append("Access denied reading HKLM PowerShell policy registry keys.")
    elif "error" in reg_statuses and ps_res["status"] != "ok":
        block_status = "error"
    elif ps_res["status"] == "error" and language_mode == "Unknown":
        block_status = "error"
    elif ps_res["status"] == "restricted" and language_mode == "Unknown":
        block_status = "restricted"
    else:
        block_status = "ok"

    # Generate posture findings only when registry read was not restricted
    if "restricted" not in reg_statuses and "error" not in reg_statuses:
        if not script_block_logging:
            findings.append(
                {
                    "id": f"ps_posture_{len(findings) + 1}",
                    "category": "powershell_posture",
                    "severity": "medium",
                    "title": "PowerShell ScriptBlock Logging is disabled",
                    "detail": (
                        "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging"
                        "\\EnableScriptBlockLogging is not enabled (1). Obfuscated PowerShell execution "
                        "may go unlogged (T1059.001)."
                    ),
                    "mitre_technique": "T1059.001",
                }
            )
        if not module_logging:
            findings.append(
                {
                    "id": f"ps_posture_{len(findings) + 1}",
                    "category": "powershell_posture",
                    "severity": "low",
                    "title": "PowerShell Module Logging is disabled",
                    "detail": (
                        "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging"
                        "\\EnableModuleLogging is not enabled (1) (T1059.001)."
                    ),
                    "mitre_technique": "T1059.001",
                }
            )
        if not transcription:
            findings.append(
                {
                    "id": f"ps_posture_{len(findings) + 1}",
                    "category": "powershell_posture",
                    "severity": "low",
                    "title": "PowerShell Transcription is disabled",
                    "detail": (
                        "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription"
                        "\\EnableTranscripting is not enabled (1) (T1059.001)."
                    ),
                    "mitre_technique": "T1059.001",
                }
            )

    if ps_v2_enabled is True:
        findings.append(
            {
                "id": f"ps_posture_{len(findings) + 1}",
                "category": "powershell_posture",
                "severity": "medium",
                "title": "PowerShell v2 engine is enabled (downgrade attack risk)",
                "detail": (
                    f"{ps_v2_detail}. Attackers can invoke 'powershell -version 2' to bypass "
                    "AMSI and ScriptBlock Logging (T1059.001)."
                ),
                "mitre_technique": "T1059.001",
            }
        )

    return (
        {
            "status": block_status,
            "script_block_logging": script_block_logging,
            "module_logging": module_logging,
            "transcription": transcription,
            "language_mode": language_mode,
            "ps_v2_enabled": ps_v2_enabled,
            "ps_v2_detail": ps_v2_detail,
            "error": "; ".join(errors)[:240] if errors else "",
        },
        findings,
    )


def _compute_risk_level(findings: List[Dict[str, Any]]) -> str:
    highest = 0
    for f in findings:
        sev = str(f.get("severity") or "").strip().lower()
        score = _SEVERITY_ORDER.get(sev, 0)
        if score > highest:
            highest = score
    for label, score in _SEVERITY_ORDER.items():
        if score == highest:
            return label
    return "clean"


def scan_posture_audit() -> Dict[str, Any]:
    """Run deep Windows security posture audit (Root CA, VSS/Recovery, PowerShell policies)."""
    root_ca, root_ca_findings = _audit_root_ca()
    vss_recovery, vss_findings = _audit_vss_recovery()
    powershell_posture, ps_findings = _audit_powershell_posture()

    findings = root_ca_findings + vss_findings + ps_findings
    findings.sort(
        key=lambda f: _SEVERITY_ORDER.get(str(f.get("severity") or "").lower(), 0),
        reverse=True,
    )

    critical_count = sum(1 for f in findings if f.get("severity") == "critical")
    high_count = sum(1 for f in findings if f.get("severity") == "high")
    medium_count = sum(1 for f in findings if f.get("severity") == "medium")
    low_count = sum(1 for f in findings if f.get("severity") == "low")

    result = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "risk_level": _compute_risk_level(findings),
        "summary": {
            "total_findings": len(findings),
            "critical_count": critical_count,
            "high_count": high_count,
            "medium_count": medium_count,
            "low_count": low_count,
        },
        "root_ca": root_ca,
        "vss_recovery": vss_recovery,
        "powershell_posture": powershell_posture,
        "findings": findings,
    }
    return _mask_windows_usernames(result)
