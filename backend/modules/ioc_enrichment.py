"""Threat Intelligence & IOC Enrichment Engine (Ephemeral RAM-only API Keys).

Supports:
- SHA-256 Hash enrichment: VirusTotal v3 (optional key).
- Public IPv4/IPv6 enrichment: AbuseIPDB v2 (optional key), VirusTotal v3 (optional key).

Security invariants:
- API keys are strictly ephemeral (in-memory only), never logged, persisted, or echoed in responses/errors.
- Private, loopback, link-local, multicast, reserved, and unspecified IPs are never sent to external APIs.
- Strict 64-character hexadecimal SHA-256 validation before external hash lookups.
"""

from __future__ import annotations

import datetime
import ipaddress
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import httpx

from backend.schemas import IOCEnrichResponse, IOCSourceResult, IOCTestKeyResponse

IOC_TIMEOUT_SECONDS = 9.0
TI_TEST_TIMEOUT_SECONDS = 8.0
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def _redact_secrets(text: str, secrets: List[Optional[str]]) -> str:
    """Ensure API keys can never leak into error messages or summaries."""
    sanitized = str(text or "")
    for secret in secrets:
        cleaned = (secret or "").strip()
        if cleaned and len(cleaned) >= 4:
            sanitized = sanitized.replace(cleaned, "<REDACTED>")
    return sanitized


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _aggregate_verdict(sources: List[IOCSourceResult]) -> str:
    verdicts = {s.verdict for s in sources}
    if "Malicious" in verdicts:
        return "Malicious"
    if "Suspicious" in verdicts:
        return "Suspicious"
    if "Clean" in verdicts:
        return "Clean"
    return "Unknown"


def _vt_verdict_from_stats(malicious: int, suspicious: int) -> str:
    if malicious >= 3:
        return "Malicious"
    if malicious >= 1 or suspicious >= 2:
        return "Suspicious"
    return "Clean"


def _query_virustotal_hash(
    client: httpx.Client,
    sha256: str,
    vt_api_key: Optional[str],
    secrets: List[Optional[str]],
) -> IOCSourceResult:
    ref_url = f"https://www.virustotal.com/gui/file/{sha256}"
    cleaned_key = (vt_api_key or "").strip()
    if not cleaned_key:
        return IOCSourceResult(
            source="VirusTotal",
            status="skipped_no_key",
            verdict="Unknown",
            summary="VirusTotal API key not configured.",
            details={},
            reference_url=ref_url,
        )

    try:
        resp = client.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": cleaned_key, "Accept": "application/json"},
        )
        if resp.status_code == 404:
            return IOCSourceResult(
                source="VirusTotal",
                status="not_found",
                verdict="Unknown",
                summary="Hash not found in VirusTotal.",
                details={},
                reference_url=ref_url,
            )
        if resp.status_code in (401, 403):
            return IOCSourceResult(
                source="VirusTotal",
                status="error",
                verdict="Unknown",
                summary="VirusTotal authentication failed (invalid or unauthorized API key).",
                details={"http_status": resp.status_code},
                reference_url=ref_url,
            )
        if resp.status_code == 429:
            return IOCSourceResult(
                source="VirusTotal",
                status="error",
                verdict="Unknown",
                summary="VirusTotal rate limit or quota exceeded.",
                details={"http_status": 429},
                reference_url=ref_url,
            )
        if resp.status_code >= 400:
            return IOCSourceResult(
                source="VirusTotal",
                status="error",
                verdict="Unknown",
                summary=f"VirusTotal API returned HTTP {resp.status_code}.",
                details={"http_status": resp.status_code},
                reference_url=ref_url,
            )

        body = resp.json()
        attrs = (body.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)
        total = malicious + suspicious + harmless + undetected

        ptc = attrs.get("popular_threat_classification") or {}
        threat_label = str(ptc.get("suggested_threat_label") or "").strip()

        verdict = _vt_verdict_from_stats(malicious, suspicious)
        summary = f"{malicious}/{total} engines flagged malicious"
        if suspicious:
            summary += f", {suspicious} suspicious"
        if threat_label:
            summary += f" ({threat_label})"

        details: Dict[str, Any] = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total_engines": total,
        }
        if threat_label:
            details["suggested_threat_label"] = threat_label

        return IOCSourceResult(
            source="VirusTotal",
            status="ok",
            verdict=verdict,
            summary=summary,
            details=details,
            reference_url=ref_url,
        )
    except httpx.TimeoutException:
        return IOCSourceResult(
            source="VirusTotal",
            status="error",
            verdict="Unknown",
            summary="VirusTotal request timed out.",
            details={},
            reference_url=ref_url,
        )
    except Exception as exc:
        return IOCSourceResult(
            source="VirusTotal",
            status="error",
            verdict="Unknown",
            summary=_redact_secrets(f"VirusTotal lookup failed: {exc}", secrets)[:200],
            details={},
            reference_url=ref_url,
        )


def _query_abuseipdb(
    client: httpx.Client,
    ip_str: str,
    abuseipdb_api_key: Optional[str],
    secrets: List[Optional[str]],
) -> IOCSourceResult:
    ref_url = f"https://www.abuseipdb.com/check/{quote(ip_str, safe='')}"
    cleaned_key = (abuseipdb_api_key or "").strip()
    if not cleaned_key:
        return IOCSourceResult(
            source="AbuseIPDB",
            status="skipped_no_key",
            verdict="Unknown",
            summary="AbuseIPDB API key not configured.",
            details={},
            reference_url=ref_url,
        )

    try:
        resp = client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip_str, "maxAgeInDays": "90"},
            headers={"Key": cleaned_key, "Accept": "application/json"},
        )
        if resp.status_code in (401, 403):
            return IOCSourceResult(
                source="AbuseIPDB",
                status="error",
                verdict="Unknown",
                summary="AbuseIPDB authentication failed (invalid or unauthorized API key).",
                details={"http_status": resp.status_code},
                reference_url=ref_url,
            )
        if resp.status_code == 429:
            return IOCSourceResult(
                source="AbuseIPDB",
                status="error",
                verdict="Unknown",
                summary="AbuseIPDB rate limit or daily quota exceeded.",
                details={"http_status": 429},
                reference_url=ref_url,
            )
        if resp.status_code >= 400:
            return IOCSourceResult(
                source="AbuseIPDB",
                status="error",
                verdict="Unknown",
                summary=f"AbuseIPDB API returned HTTP {resp.status_code}.",
                details={"http_status": resp.status_code},
                reference_url=ref_url,
            )

        body = resp.json()
        data = body.get("data") or {}
        score = int(data.get("abuseConfidenceScore") or 0)
        total_reports = int(data.get("totalReports") or 0)
        country_code = str(data.get("countryCode") or "").strip()
        isp = str(data.get("isp") or "").strip()
        usage_type = str(data.get("usageType") or "").strip()
        domain = str(data.get("domain") or "").strip()

        if score >= 50:
            verdict = "Malicious"
        elif score >= 15 or total_reports >= 3:
            verdict = "Suspicious"
        else:
            verdict = "Clean"

        summary = f"Abuse confidence {score}% ({total_reports} reports)"
        meta_parts = [p for p in (country_code, isp) if p]
        if meta_parts:
            summary += f" | {' - '.join(meta_parts)}"

        return IOCSourceResult(
            source="AbuseIPDB",
            status="ok",
            verdict=verdict,
            summary=summary,
            details={
                "abuse_confidence_score": score,
                "total_reports": total_reports,
                "country_code": country_code,
                "isp": isp,
                "usage_type": usage_type,
                "domain": domain,
            },
            reference_url=ref_url,
        )
    except httpx.TimeoutException:
        return IOCSourceResult(
            source="AbuseIPDB",
            status="error",
            verdict="Unknown",
            summary="AbuseIPDB request timed out.",
            details={},
            reference_url=ref_url,
        )
    except Exception as exc:
        return IOCSourceResult(
            source="AbuseIPDB",
            status="error",
            verdict="Unknown",
            summary=_redact_secrets(f"AbuseIPDB lookup failed: {exc}", secrets)[:200],
            details={},
            reference_url=ref_url,
        )


def _query_virustotal_ip(
    client: httpx.Client,
    ip_str: str,
    vt_api_key: Optional[str],
    secrets: List[Optional[str]],
) -> IOCSourceResult:
    ref_url = f"https://www.virustotal.com/gui/ip-address/{quote(ip_str, safe='')}"
    cleaned_key = (vt_api_key or "").strip()
    if not cleaned_key:
        return IOCSourceResult(
            source="VirusTotal",
            status="skipped_no_key",
            verdict="Unknown",
            summary="VirusTotal API key not configured.",
            details={},
            reference_url=ref_url,
        )

    try:
        resp = client.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{quote(ip_str, safe='')}",
            headers={"x-apikey": cleaned_key, "Accept": "application/json"},
        )
        if resp.status_code == 404:
            return IOCSourceResult(
                source="VirusTotal",
                status="not_found",
                verdict="Unknown",
                summary="IP address not found in VirusTotal.",
                details={},
                reference_url=ref_url,
            )
        if resp.status_code in (401, 403):
            return IOCSourceResult(
                source="VirusTotal",
                status="error",
                verdict="Unknown",
                summary="VirusTotal authentication failed (invalid or unauthorized API key).",
                details={"http_status": resp.status_code},
                reference_url=ref_url,
            )
        if resp.status_code == 429:
            return IOCSourceResult(
                source="VirusTotal",
                status="error",
                verdict="Unknown",
                summary="VirusTotal rate limit or quota exceeded.",
                details={"http_status": 429},
                reference_url=ref_url,
            )
        if resp.status_code >= 400:
            return IOCSourceResult(
                source="VirusTotal",
                status="error",
                verdict="Unknown",
                summary=f"VirusTotal API returned HTTP {resp.status_code}.",
                details={"http_status": resp.status_code},
                reference_url=ref_url,
            )

        body = resp.json()
        attrs = (body.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)
        total = malicious + suspicious + harmless + undetected

        as_owner = str(attrs.get("as_owner") or "").strip()
        country = str(attrs.get("country") or "").strip()

        verdict = _vt_verdict_from_stats(malicious, suspicious)
        summary = f"{malicious}/{total} engines flagged malicious"
        if suspicious:
            summary += f", {suspicious} suspicious"
        meta_parts = [p for p in (country, as_owner) if p]
        if meta_parts:
            summary += f" | {' - '.join(meta_parts)}"

        return IOCSourceResult(
            source="VirusTotal",
            status="ok",
            verdict=verdict,
            summary=summary,
            details={
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
                "total_engines": total,
                "as_owner": as_owner,
                "country": country,
            },
            reference_url=ref_url,
        )
    except httpx.TimeoutException:
        return IOCSourceResult(
            source="VirusTotal",
            status="error",
            verdict="Unknown",
            summary="VirusTotal request timed out.",
            details={},
            reference_url=ref_url,
        )
    except Exception as exc:
        return IOCSourceResult(
            source="VirusTotal",
            status="error",
            verdict="Unknown",
            summary=_redact_secrets(f"VirusTotal lookup failed: {exc}", secrets)[:200],
            details={},
            reference_url=ref_url,
        )


def enrich_ioc(
    ioc_type: str,
    value: str,
    vt_api_key: Optional[str] = None,
    abuseipdb_api_key: Optional[str] = None,
) -> IOCEnrichResponse:
    """Enrich a SHA-256 hash or public IPv4/IPv6 address against Threat Intelligence APIs."""
    norm_type = (ioc_type or "").strip().lower()
    raw_value = (value or "").strip()
    secrets = [vt_api_key, abuseipdb_api_key]

    if norm_type not in ("hash", "ip"):
        raise ValueError(f"Unsupported ioc_type '{ioc_type}'. Must be 'hash' or 'ip'.")

    if not raw_value:
        raise ValueError("IOC value is required.")

    if norm_type == "hash":
        sha256 = raw_value.lower()
        if not _SHA256_RE.match(sha256):
            raise ValueError("Invalid SHA-256 hash format. Expected exactly 64 hexadecimal characters.")

        with httpx.Client(timeout=IOC_TIMEOUT_SECONDS) as client:
            sources = [
                _query_virustotal_hash(client, sha256, vt_api_key, secrets),
            ]

        return IOCEnrichResponse(
            ioc_type="hash",
            value=sha256,
            overall_verdict=_aggregate_verdict(sources),
            sources=sources,
            checked_at_utc=_utc_now_iso(),
        )

    # norm_type == "ip"
    try:
        ip_obj = ipaddress.ip_address(raw_value)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address format: '{raw_value}'.") from exc

    canonical_ip = str(ip_obj)
    if _is_non_public_ip(ip_obj):
        return IOCEnrichResponse(
            ioc_type="ip",
            value=canonical_ip,
            overall_verdict="Private IP",
            sources=[
                IOCSourceResult(
                    source="Local Guardrail",
                    status="ok",
                    verdict="Unknown",
                    summary="Local / Private IP — skipped external lookup",
                    details={"reason": "non_public_ip"},
                    reference_url="",
                )
            ],
            checked_at_utc=_utc_now_iso(),
        )

    with httpx.Client(timeout=IOC_TIMEOUT_SECONDS) as client:
        sources = [
            _query_abuseipdb(client, canonical_ip, abuseipdb_api_key, secrets),
            _query_virustotal_ip(client, canonical_ip, vt_api_key, secrets),
        ]

    return IOCEnrichResponse(
        ioc_type="ip",
        value=canonical_ip,
        overall_verdict=_aggregate_verdict(sources),
        sources=sources,
        checked_at_utc=_utc_now_iso(),
    )


def test_ti_api_key(provider: str, api_key: str) -> IOCTestKeyResponse:
    """Verify live connectivity and validity of a VirusTotal v3 or AbuseIPDB v2 API key."""
    norm_provider = (provider or "").strip().lower()
    cleaned_key = (api_key or "").strip()

    if norm_provider not in ("virustotal", "abuseipdb"):
        return IOCTestKeyResponse(
            provider=norm_provider,
            ok=False,
            status_code=400,
            message=f"Unsupported Threat Intel provider '{provider}'. Supported: virustotal, abuseipdb.",
        )

    if not cleaned_key:
        return IOCTestKeyResponse(
            provider=norm_provider,
            ok=False,
            status_code=400,
            message="API key is required.",
        )

    secrets: List[Optional[str]] = [cleaned_key]

    try:
        with httpx.Client(timeout=TI_TEST_TIMEOUT_SECONDS) as client:
            if norm_provider == "virustotal":
                resp = client.get(
                    "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
                    headers={"x-apikey": cleaned_key, "Accept": "application/json"},
                )
                code = resp.status_code
                if code == 200:
                    return IOCTestKeyResponse(
                        provider="virustotal",
                        ok=True,
                        status_code=200,
                        message="Connection successful (VirusTotal v3 key valid)",
                    )
                if code in (401, 403):
                    return IOCTestKeyResponse(
                        provider="virustotal",
                        ok=False,
                        status_code=code,
                        message="Invalid or unauthorized VirusTotal API key",
                    )
                if code == 429:
                    return IOCTestKeyResponse(
                        provider="virustotal",
                        ok=False,
                        status_code=429,
                        message="VirusTotal rate limit or daily quota exceeded",
                    )
                return IOCTestKeyResponse(
                    provider="virustotal",
                    ok=False,
                    status_code=code,
                    message=f"VirusTotal API returned HTTP {code}",
                )

            # norm_provider == "abuseipdb"
            resp = client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": "8.8.8.8", "maxAgeInDays": "1"},
                headers={"Key": cleaned_key, "Accept": "application/json"},
            )
            code = resp.status_code
            if code == 200:
                raw_headers = getattr(resp, "headers", None) or {}
                quota_val: Optional[str] = None
                for hk, hv in raw_headers.items():
                    if str(hk).lower() == "x-ratelimit-remaining" and str(hv).strip():
                        quota_val = str(hv).strip()
                        break
                return IOCTestKeyResponse(
                    provider="abuseipdb",
                    ok=True,
                    status_code=200,
                    message="Connection successful (AbuseIPDB v2 key valid)",
                    quota_remaining=quota_val,
                )
            if code in (401, 403):
                return IOCTestKeyResponse(
                    provider="abuseipdb",
                    ok=False,
                    status_code=code,
                    message="Invalid or unauthorized AbuseIPDB API key",
                )
            if code == 429:
                return IOCTestKeyResponse(
                    provider="abuseipdb",
                    ok=False,
                    status_code=429,
                    message="AbuseIPDB rate limit exceeded",
                )
            return IOCTestKeyResponse(
                provider="abuseipdb",
                ok=False,
                status_code=code,
                message=f"AbuseIPDB API returned HTTP {code}",
            )
    except httpx.TimeoutException:
        return IOCTestKeyResponse(
            provider=norm_provider,
            ok=False,
            status_code=0,
            message="Connection test timed out after 8 seconds",
        )
    except Exception as exc:
        return IOCTestKeyResponse(
            provider=norm_provider,
            ok=False,
            status_code=0,
            message=_redact_secrets(f"Connection error: {exc}", secrets)[:200],
        )
