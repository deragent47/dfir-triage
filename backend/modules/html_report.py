"""v2.7 — Single-File 100% Offline HTML Executive & Technical Report Renderer.

Design Invariants:
- 100% Self-Contained & Air-Gap Safe: ZERO external <link>, <script src=...>, CDN fonts, or external URLs.
- Strict XSS Safety: Every server-rendered string is escaped via html.escape(..., quote=True).
- Strict Inline-JS Safety: Client-side filter/sort data is embedded strictly inside
  <script type="application/json" id="..."> tags with '</' escaped as '<\\/' and
  U+2028/U+2029 escaped, parsed via JSON.parse(document.getElementById(...).textContent).
- 100% Bilingual (EN default / TR).
- Print / Save-as-PDF Ready (@media print light theme).
- Purely in-memory (zero disk writes).
"""

from __future__ import annotations

from collections import Counter
import html
import json
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

TOOL_VERSION = "2.7.0"

_SEVERITY_RANK: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
    "informational": 0,
}

_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# ---------------------------------------------------------------------------
# Bilingual Dictionary (EN / TR)
# ---------------------------------------------------------------------------

_LABELS: Dict[str, Dict[str, str]] = {
    "en": {
        "report_title": "Windows DFIR Executive & Technical Triage Report",
        "subtitle": "100% Offline Self-Contained Forensic Evidence Summary",
        "hostname": "Hostname",
        "os_version": "OS / Build",
        "collected_utc": "Collected (UTC)",
        "tool_version": "Tool Version",
        "security_posture": "Security Posture",
        "admin": "Admin",
        "non_admin": "Standard User",
        "defender": "Defender",
        "lsass_ppl": "LSASS PPL",
        "enabled": "Enabled",
        "disabled": "Disabled",
        "unknown": "Unknown",
        "redaction_on": "User Paths Redacted (<REDACTED>)",
        "redaction_off": "Full Forensic Paths (Unredacted)",
        "overall_risk": "Overall Risk Verdict",
        "risk_critical": "CRITICAL",
        "risk_high": "HIGH",
        "risk_medium": "MEDIUM",
        "risk_low": "LOW",
        "risk_clean": "CLEAN",
        "module_coverage": "Module Coverage",
        "status_included": "Included",
        "status_not_run": "Not Run",
        "module_not_run_msg": "Module not run during this triage session.",
        "sec_kpi": "1. Executive KPI Summary & MITRE ATT&CK Breakdown",
        "sec_ai": "2. AI Triage Assessment",
        "sec_findings": "3. Anomalies & Host Findings",
        "sec_swiss": "4. Swiss-Army Forensic Artifacts",
        "sec_sig": "5. Unsigned Processes & Suspicious Kernel Drivers",
        "sec_persist_net": "6. Persistence & Network Summary",
        "sec_events": "7. Event Logs, Boot/Shutdown & Physical vs. Remote Sessions",
        "sec_usb": "8. USB Plug-In / Unplug Device Timeline",
        "sec_timeline": "9. Unified Super Timeline (Plaso-Lite)",
        "kpi_crit_high": "Critical / High Findings",
        "kpi_med_low": "Medium / Low Findings",
        "kpi_unsigned": "Unsigned Binaries",
        "kpi_drivers": "Suspicious Drivers",
        "kpi_ext_ips": "Unique External IPs",
        "kpi_usb": "USB Sessions",
        "kpi_swiss_recycle": "Recycle Bin ($I)",
        "kpi_swiss_ps": "PSReadLine Flagged",
        "kpi_swiss_ads": "Hidden ADS / Magic",
        "kpi_swiss_rmm": "RMM Tools Detected",
        "mitre_heading": "MITRE ATT&CK Technique Coverage",
        "mitre_none": "No MITRE ATT&CK techniques mapped in collected findings.",
        "search_placeholder": "Instant search across rows...",
        "filter_all": "All",
        "sev_critical": "Critical",
        "sev_high": "High",
        "sev_medium": "Medium",
        "sev_low": "Low",
        "sev_info": "Info",
        "col_severity": "Severity",
        "col_category": "Category",
        "col_process": "Process / PID",
        "col_mitre": "MITRE",
        "col_reason": "Reason",
        "col_evidence": "Evidence",
        "col_file_path": "File Path",
        "col_sig_status": "Signature Status",
        "col_signer": "Signer",
        "col_sha256": "SHA-256",
        "col_driver": "Driver",
        "col_state": "State",
        "col_name": "Name",
        "col_location": "Location",
        "col_command": "Command",
        "col_suspicious": "Suspicious",
        "col_remote": "Remote IP:Port",
        "col_domain": "Domain",
        "col_hits": "Hits",
        "col_bind": "Bind Address:Port",
        "col_scope": "Scope",
        "col_timestamp": "Timestamp (UTC)",
        "col_event_id": "Event ID",
        "col_log": "Log",
        "col_summary": "Summary",
        "col_user_ip": "User / Source IP",
        "col_access_mode": "Access Mode",
        "col_usb_device": "Brand / Model",
        "col_usb_serial": "Serial / Instance",
        "col_usb_in": "Plugged-In (UTC)",
        "col_usb_out": "Unplugged / Status",
        "col_st_source": "Source",
        "col_st_type": "Event Type / MITRE",
        "col_st_actor": "Actor",
        "col_st_artifact": "Artifact & Summary",
        "usb_still_attached": "Still Attached",
        "yes": "Yes",
        "no": "No",
        "no_rows": "No records match the current filter.",
        "no_data": "No items recorded.",
        "showing_rows": "Showing",
        "of_rows": "of",
        "sort_newest": "Sort: Newest First",
        "sort_oldest": "Sort: Oldest First",
        "print_btn": "Print / Save PDF",
        "swiss_recycle_title": "$Recycle.Bin Deleted Files",
        "swiss_ps_title": "PSReadLine Flagged Commands",
        "swiss_bam_title": "BAM / UserAssist Execution Highlights",
        "swiss_ads_title": "Zone.Identifier / Hidden ADS / Magic-Byte Mismatches",
        "swiss_rmm_title": "Dual-Use RMM Tool Traces",
        "sig_unsigned_title": "Unsigned or Invalid Process Binaries",
        "sig_drivers_title": "Suspicious or Non-Standard Kernel Drivers",
        "persist_title": "Persistence Entries (Autoruns / Tasks / Services)",
        "net_ext_title": "External Network Connections",
        "net_listen_title": "Listening Ports",
        "net_proxy_title": "Proxy & DNS Configuration",
        "boot_count": "Boot / Startup",
        "shutdown_count": "Shutdown / Reboot",
        "physical_logons": "Physical / Local Logons",
        "remote_logons": "Remote (RDP/WinRM) Logons",
        "failed_logons": "Failed Logons",
        "log_clears": "Log Clears",
        "mod_system_info": "System & Hardware",
        "mod_signature_check": "Signatures & Drivers",
        "mod_anomaly_scan": "Anomalies & Persistence",
        "mod_network_monitor": "Network Monitor",
        "mod_event_logs": "Event Logs & Sessions",
        "mod_usb_devices": "USB Devices",
        "mod_super_timeline": "Super Timeline",
        "mod_ai_report": "AI Triage Report",
        "ai_vuln_heading": "Vulnerability & Exposure Posture (CISA KEV & Exploit Hunt)",
        "ai_vuln_exploited": "Exploitation Detected",
        "ai_vuln_unexploited": "Unexploited / Patch Recommended",
        "ai_vuln_col_component": "Component",
        "ai_vuln_col_cves": "CVEs",
        "ai_vuln_col_exposure": "Exposure Type",
        "ai_vuln_col_status": "Exploitation Status",
        "ai_vuln_col_detail": "Evidence & Remediation",
        "ai_kev_online": "Online",
        "ai_kev_offline": "Offline / Unreachable",
        "ai_kev_matched": "Matched",
        "ai_kev_exploited_traces": "Exploitation Traces",
        "ai_kev_clean_msg": "No matched CISA KEV vulnerabilities or exploitation traces detected on this host (0 exploitation traces).",
        "ai_kev_offline_msg": "CISA KEV catalog could not be reached; local DFIR triage was unaffected.",
        "ai_ti_heading": "Autonomous Threat Intelligence Lookups",
        "ai_ti_col_type": "Type",
        "ai_ti_col_indicator": "Indicator",
        "ai_ti_col_provider": "Provider",
        "ai_ti_col_verdict": "Verdict",
        "ai_ti_col_detail": "Detail",
        "sec_phase5a": "10. Extended DFIR Modules (Posture, Process Tree, IOC Sweep, RMM & Sigma-Lite)",
        "ext_posture_title": "Security Posture Audit",
        "ext_ptree_title": "Process Tree Anomalies",
        "ext_ioc_title": "Custom IOC Sweep",
        "ext_rmm_title": "RMM & Tunnel Remnants",
        "ext_sigma_title": "Sigma-Lite Detections",
        "ext_attack_chain": "Attack Chain Detected",
        "ext_blind_spots": "Coverage Blind Spots",
        "footer_note": "Generated locally in RAM by Windows DFIR Triage v2.7.0 — Zero external network calls, zero disk writes.",
    },
    "tr": {
        "report_title": "Windows DFIR Yönetici ve Teknik Triage Raporu",
        "subtitle": "%100 Çevrimdışı Tek Dosya Adli Kanıt Özeti",
        "hostname": "Bilgisayar Adı",
        "os_version": "İşletim Sistemi / Yapı",
        "collected_utc": "Toplanma (UTC)",
        "tool_version": "Araç Sürümü",
        "security_posture": "Güvenlik Durumu",
        "admin": "Yönetici",
        "non_admin": "Standart Kullanıcı",
        "defender": "Defender",
        "lsass_ppl": "LSASS PPL",
        "enabled": "Etkin",
        "disabled": "Devre Dışı",
        "unknown": "Bilinmiyor",
        "redaction_on": "Kullanıcı Yolları Maskelendi (<REDACTED>)",
        "redaction_off": "Tam Adli Yollar (Maskesiz)",
        "overall_risk": "Genel Risk Kararı",
        "risk_critical": "KRİTİK",
        "risk_high": "YÜKSEK",
        "risk_medium": "ORTA",
        "risk_low": "DÜŞÜK",
        "risk_clean": "TEMİZ",
        "module_coverage": "Modül Kapsamı",
        "status_included": "Dahil",
        "status_not_run": "Çalıştırılmadı",
        "module_not_run_msg": "Bu triage oturumunda modül çalıştırılmadı.",
        "sec_kpi": "1. Yönetici KPI Özeti ve MITRE ATT&CK Dağılımı",
        "sec_ai": "2. Yapay Zeka (AI) Triage Değerlendirmesi",
        "sec_findings": "3. Anomaliler ve Sistem Bulguları",
        "sec_swiss": "4. Çok Amaçlı Adli Artifaktlar (Swiss-Army)",
        "sec_sig": "5. İmzasız Süreçler ve Şüpheli Çekirdek Sürücüleri",
        "sec_persist_net": "6. Kalıcılık (Persistence) ve Ağ Özeti",
        "sec_events": "7. Olay Günlükleri, Açılış/Kapanış ve Fiziksel / Uzak Oturumlar",
        "sec_usb": "8. USB Takılma / Çıkarılma Cihaz Zaman Çizelgesi",
        "sec_timeline": "9. Birleşik Süper Zaman Çizelgesi (Plaso-Lite)",
        "kpi_crit_high": "Kritik / Yüksek Bulgular",
        "kpi_med_low": "Orta / Düşük Bulgular",
        "kpi_unsigned": "İmzasız İkili Dosyalar",
        "kpi_drivers": "Şüpheli Sürücüler",
        "kpi_ext_ips": "Tekil Dış IP'ler",
        "kpi_usb": "USB Oturumları",
        "kpi_swiss_recycle": "Geri Dönüşüm ($I)",
        "kpi_swiss_ps": "PSReadLine İşaretli",
        "kpi_swiss_ads": "Gizli ADS / Magic",
        "kpi_swiss_rmm": "Tespit Edilen RMM",
        "mitre_heading": "MITRE ATT&CK Teknik Dağılımı",
        "mitre_none": "Toplanan bulgularda eşleşen MITRE ATT&CK tekniği yok.",
        "search_placeholder": "Satırlarda anlık ara...",
        "filter_all": "Tümü",
        "sev_critical": "Kritik",
        "sev_high": "Yüksek",
        "sev_medium": "Orta",
        "sev_low": "Düşük",
        "sev_info": "Bilgi",
        "col_severity": "Önem",
        "col_category": "Kategori",
        "col_process": "Süreç / PID",
        "col_mitre": "MITRE",
        "col_reason": "Neden",
        "col_evidence": "Kanıt",
        "col_file_path": "Dosya Yolu",
        "col_sig_status": "İmza Durumu",
        "col_signer": "İmzalayan",
        "col_sha256": "SHA-256",
        "col_driver": "Sürücü",
        "col_state": "Durum",
        "col_name": "Ad",
        "col_location": "Konum",
        "col_command": "Komut",
        "col_suspicious": "Şüpheli",
        "col_remote": "Uzak IP:Port",
        "col_domain": "Alan Adı",
        "col_hits": "Erişim",
        "col_bind": "Dinleme Adresi:Port",
        "col_scope": "Kapsam",
        "col_timestamp": "Zaman Damgası (UTC)",
        "col_event_id": "Olay ID",
        "col_log": "Günlük",
        "col_summary": "Özet",
        "col_user_ip": "Kullanıcı / Kaynak IP",
        "col_access_mode": "Erişim Türü",
        "col_usb_device": "Marka / Model",
        "col_usb_serial": "Seri / Örnek ID",
        "col_usb_in": "Takılma (UTC)",
        "col_usb_out": "Çıkarılma / Durum",
        "col_st_source": "Kaynak",
        "col_st_type": "Olay Türü / MITRE",
        "col_st_actor": "Aktör",
        "col_st_artifact": "Artifakt ve Özet",
        "usb_still_attached": "Halen Takılı",
        "yes": "Evet",
        "no": "Hayır",
        "no_rows": "Mevcut filtreyle eşleşen kayıt yok.",
        "no_data": "Kayıt bulunamadı.",
        "showing_rows": "Gösterilen",
        "of_rows": "/",
        "sort_newest": "Sıralama: En Yeni",
        "sort_oldest": "Sıralama: En Eski",
        "print_btn": "Yazdır / PDF Kaydet",
        "swiss_recycle_title": "$Recycle.Bin Silinmiş Dosyalar",
        "swiss_ps_title": "PSReadLine İşaretli Komutlar",
        "swiss_bam_title": "BAM / UserAssist Çalıştırma Öne Çıkanlar",
        "swiss_ads_title": "Zone.Identifier / Gizli ADS / Magic-Byte Uyumsuzlukları",
        "swiss_rmm_title": "Çift Amaçlı RMM Araç İzleri",
        "sig_unsigned_title": "İmzasız veya Geçersiz Süreç İkili Dosyaları",
        "sig_drivers_title": "Şüpheli veya Standart Dışı Çekirdek Sürücüleri",
        "persist_title": "Kalıcılık Kayıtları (Autoruns / Görevler / Servisler)",
        "net_ext_title": "Dış Ağ Bağlantıları",
        "net_listen_title": "Dinlenen Portlar",
        "net_proxy_title": "Proxy ve DNS Yapılandırması",
        "boot_count": "Açılış / Başlatma",
        "shutdown_count": "Kapanış / Yeniden Başlatma",
        "physical_logons": "Fiziksel / Yerel Oturumlar",
        "remote_logons": "Uzak (RDP/WinRM) Oturumlar",
        "failed_logons": "Başarısız Oturumlar",
        "log_clears": "Günlük Temizleme",
        "mod_system_info": "Sistem ve Donanım",
        "mod_signature_check": "İmzalar ve Sürücüler",
        "mod_anomaly_scan": "Anomali ve Kalıcılık",
        "mod_network_monitor": "Ağ İzleme",
        "mod_event_logs": "Olay Günlükleri ve Oturumlar",
        "mod_usb_devices": "USB Cihazlar",
        "mod_super_timeline": "Süper Zaman Çizelgesi",
        "mod_ai_report": "AI Triage Raporu",
        "ai_vuln_heading": "Zafiyet ve Maruziyet Durumu (CISA KEV ve İstismar Avı)",
        "ai_vuln_exploited": "İstismar Tespit Edildi",
        "ai_vuln_unexploited": "İstismar Yok / Yama Önerilir",
        "ai_vuln_col_component": "Bileşen",
        "ai_vuln_col_cves": "CVE'ler",
        "ai_vuln_col_exposure": "Maruziyet Türü",
        "ai_vuln_col_status": "İstismar Durumu",
        "ai_vuln_col_detail": "Kanıt ve Giderim",
        "ai_kev_online": "Çevrimiçi",
        "ai_kev_offline": "Çevrimdışı / Erişilemedi",
        "ai_kev_matched": "Eşleşme",
        "ai_kev_exploited_traces": "Sömürü İzi",
        "ai_kev_clean_msg": "Bu sistemde eşleşen CISA KEV zafiyeti veya aktif sömürü izi tespit edilmedi (0 sömürü izi).",
        "ai_kev_offline_msg": "CISA KEV kataloğuna erişilemedi; yerel DFIR triage analizi etkilenmedi.",
        "ai_ti_heading": "Otonom Tehdit İstihbaratı Sorguları",
        "ai_ti_col_type": "Tür",
        "ai_ti_col_indicator": "Gösterge (IOC)",
        "ai_ti_col_provider": "Sağlayıcı",
        "ai_ti_col_verdict": "Karar",
        "ai_ti_col_detail": "Detay",
        "sec_phase5a": "10. Genişletilmiş DFIR Modülleri (Posture, Süreç Ağacı, IOC, RMM ve Sigma-Lite)",
        "ext_posture_title": "Güvenlik Durumu Denetimi (Posture Audit)",
        "ext_ptree_title": "Süreç Ağacı Anomalileri",
        "ext_ioc_title": "Özel IOC Taraması",
        "ext_rmm_title": "RMM ve Tünel Kalıntıları",
        "ext_sigma_title": "Sigma-Lite Tespitleri",
        "ext_attack_chain": "Saldırı Zinciri Tespit Edildi",
        "ext_blind_spots": "Kapsam Kör Noktaları",
        "footer_note": "Windows DFIR Triage v2.7.0 tarafından RAM üzerinde yerel olarak üretildi — Sıfır dış ağ çağrısı, sıfır disk yazımı.",
    },
}


# ---------------------------------------------------------------------------
# Escaping & Safe JSON Embedding Helpers
# ---------------------------------------------------------------------------

def _esc(val: Any) -> str:
    """Strictly escape text for HTML content and attribute values."""
    if val is None:
        return ""
    return html.escape(str(val), quote=True)


def _safe_json_for_script_tag(data: Any) -> str:
    """Serialize JSON safely for embedding inside <script type='application/json'>.

    Escapes '</' as '<\\/' (preventing </script> breakout) and U+2028/U+2029.
    """
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("</", "<\\/")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _as_dict(val: Any) -> Dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _as_list(val: Any) -> List[Any]:
    return val if isinstance(val, list) else []


def _sev_badge_class(severity: str) -> str:
    s = str(severity or "Info").strip().lower()
    if s == "critical":
        return "badge-critical"
    if s == "high":
        return "badge-high"
    if s == "medium":
        return "badge-medium"
    if s == "low":
        return "badge-low"
    return "badge-info"


def _compute_overall_risk(
    findings: List[Dict[str, Any]],
    events: List[Dict[str, Any]],
    unsigned_count: int,
    suspicious_drivers_count: int,
    log_clears: int,
) -> Tuple[str, str]:
    """Return (risk_key, css_class) for executive verdict badge."""
    crit_findings = sum(1 for f in findings if str(f.get("severity", "")).lower() == "critical")
    high_findings = sum(1 for f in findings if str(f.get("severity", "")).lower() == "high")
    med_findings = sum(1 for f in findings if str(f.get("severity", "")).lower() == "medium")
    low_findings = sum(1 for f in findings if str(f.get("severity", "")).lower() == "low")
    crit_events = sum(1 for e in events if str(e.get("severity", "")).lower() == "critical")

    if crit_findings > 0 or log_clears > 0 or crit_events > 0 or high_findings >= 3:
        return "risk_critical", "verdict-critical"
    if high_findings > 0 or suspicious_drivers_count > 0:
        return "risk_high", "verdict-high"
    if med_findings > 0 or unsigned_count > 0:
        return "risk_medium", "verdict-medium"
    if low_findings > 0:
        return "risk_low", "verdict-low"
    return "risk_clean", "verdict-clean"


def _collect_mitre_counts(
    findings: List[Dict[str, Any]],
    events: List[Dict[str, Any]],
    timeline_events: List[Dict[str, Any]],
) -> List[Tuple[str, int]]:
    counter: Counter[str] = Counter()
    for item in findings:
        for t in _as_list(item.get("mitre_techniques")):
            for m in _MITRE_RE.findall(str(t)):
                counter[m] += 1
    for item in events:
        for t in _as_list(item.get("mitre_techniques")):
            for m in _MITRE_RE.findall(str(t)):
                counter[m] += 1
    for item in timeline_events:
        mitre_val = str(item.get("mitre_id") or "")
        for m in _MITRE_RE.findall(mitre_val):
            counter[m] += 1
    return counter.most_common(30)


def _render_simple_markdown(md_text: str) -> str:
    """Safely render basic Markdown headings/bullets/paragraphs with strict HTML escaping."""
    lines = md_text.splitlines()
    out: List[str] = []
    in_list = False
    for line in lines:
        stripped = line.strip()
        if not stripped:
            if in_list:
                out.append("</ul>")
                in_list = False
            continue
        if stripped.startswith("### "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<h4>{_esc(stripped[4:])}</h4>")
        elif stripped.startswith("## "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<h3>{_esc(stripped[3:])}</h3>")
        elif stripped.startswith("# "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<h2>{_esc(stripped[2:])}</h2>")
        elif stripped.startswith(("- ", "* ")):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{_esc(stripped[2:])}</li>")
        else:
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<p>{_esc(stripped)}</p>")
    if in_list:
        out.append("</ul>")
    return "\n".join(out)


def _extract_usb_sessions(usb_devices: Any) -> List[Dict[str, Any]]:
    if isinstance(usb_devices, list):
        return [x for x in usb_devices if isinstance(x, dict)]
    if isinstance(usb_devices, dict):
        for key in ("usb_sessions", "device_timeline", "sessions"):
            val = usb_devices.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
    return []


# ---------------------------------------------------------------------------
# Main Public Renderer
# ---------------------------------------------------------------------------

def _build_ai_v275_sections_html(L: Dict[str, str], ai_report: Optional[Dict[str, Any]]) -> str:
    """Render styled Vulnerability & Exposure Posture and Autonomous Threat Intel tables (XSS-safe)."""
    if not isinstance(ai_report, dict):
        return ""

    blocks: List[str] = []

    vuln_items = [x for x in _as_list(ai_report.get("vulnerability_exposure")) if isinstance(x, dict)]
    kev_audit = ai_report.get("kev_audit") if isinstance(ai_report.get("kev_audit"), dict) else None
    if kev_audit is not None or vuln_items:
        rows_html: List[str] = []
        status_banner_html = ""
        k_status = ""

        if kev_audit is not None:
            k_status = str(kev_audit.get("status") or "offline").strip().lower()
            k_ver = str(kev_audit.get("kev_catalog_version") or "").strip() or "N/A"
            k_matched = int(
                kev_audit.get("total_matched_products")
                if kev_audit.get("total_matched_products") is not None
                else len(_as_list(kev_audit.get("matches")))
            )
            k_exploited = max(
                int(kev_audit.get("exploited_count") or 0),
                sum(1 for v in vuln_items if bool(v.get("exploitation_detected", False))),
            )
            k_err = str(kev_audit.get("fetch_error") or "").strip()
            if k_status in ("online", "ok"):
                b_cls = "badge-critical" if k_exploited > 0 else "badge-low"
                banner_txt = (
                    f'{L["ai_kev_online"]} • KEV v{k_ver} • '
                    f'{k_matched} {L["ai_kev_matched"]} • '
                    f'{k_exploited} {L["ai_kev_exploited_traces"]}'
                )
            else:
                b_cls = "badge-medium"
                err_suffix = f" ({k_err})" if k_err else ""
                banner_txt = f'{L["ai_kev_offline"]}{err_suffix}'
            status_banner_html = (
                f'<p style="margin:0 0 10px 0;"><span class="badge {b_cls}">{_esc(banner_txt)}</span></p>'
            )

        if vuln_items:
            for item in vuln_items:
                comp = str(item.get("component") or "Unknown")
                cves = [str(c) for c in _as_list(item.get("cve_ids")) if str(c).strip()]
                cve_str = ", ".join(cves) if cves else "-"
                exp_type = str(item.get("exposure_type") or "-")
                exploited = bool(item.get("exploitation_detected", False))
                badge_cls = "badge-critical" if exploited else "badge-medium"
                status_txt = L["ai_vuln_exploited"] if exploited else L["ai_vuln_unexploited"]
                ev_detail = str(item.get("evidence_detail") or "").strip()
                remed = str(item.get("remediation") or "").strip()
                detail_parts = []
                if ev_detail:
                    detail_parts.append(_esc(ev_detail))
                if remed:
                    detail_parts.append(f"<strong>{_esc(remed)}</strong>")
                detail_cell = "<br>".join(detail_parts) if detail_parts else "-"
                rows_html.append(
                    "<tr>"
                    f"<td><strong>{_esc(comp)}</strong></td>"
                    f"<td class=\"mono\">{_esc(cve_str)}</td>"
                    f"<td>{_esc(exp_type)}</td>"
                    f"<td><span class=\"badge {badge_cls}\">{_esc(status_txt)}</span></td>"
                    f"<td>{detail_cell}</td>"
                    "</tr>"
                )
        elif kev_audit is not None:
            kev_matches = [x for x in _as_list(kev_audit.get("matches")) if isinstance(x, dict)]
            for m in kev_matches:
                prod = str(m.get("product") or "Unknown")
                ver = str(m.get("installed_version") or "").strip()
                comp = f"{prod} {ver}".strip()
                cves = [str(c) for c in _as_list(m.get("cve_ids")) if str(c).strip()]
                cve_str = ", ".join(cves) if cves else "-"
                exp_type = (
                    f"Exposed Listening Service (Port {m['exposed_port']})"
                    if m.get("exposed_port") is not None
                    else "Installed Software"
                )
                exploited = bool(m.get("exploitation_evidence_found", False))
                badge_cls = "badge-critical" if exploited else "badge-medium"
                status_txt = L["ai_vuln_exploited"] if exploited else L["ai_vuln_unexploited"]
                inds = [str(x) for x in _as_list(m.get("exploitation_indicators")) if str(x).strip()]
                detail_cell = _esc("; ".join(inds)) if inds else "-"
                rows_html.append(
                    "<tr>"
                    f"<td><strong>{_esc(comp)}</strong></td>"
                    f"<td class=\"mono\">{_esc(cve_str)}</td>"
                    f"<td>{_esc(exp_type)}</td>"
                    f"<td><span class=\"badge {badge_cls}\">{_esc(status_txt)}</span></td>"
                    f"<td>{detail_cell}</td>"
                    "</tr>"
                )

        if rows_html:
            body_html = (
                '<div class="table-wrap"><table><thead><tr>'
                f'<th>{_esc(L["ai_vuln_col_component"])}</th>'
                f'<th>{_esc(L["ai_vuln_col_cves"])}</th>'
                f'<th>{_esc(L["ai_vuln_col_exposure"])}</th>'
                f'<th>{_esc(L["ai_vuln_col_status"])}</th>'
                f'<th>{_esc(L["ai_vuln_col_detail"])}</th>'
                f'</tr></thead><tbody>{"".join(rows_html)}</tbody></table></div>'
            )
        else:
            empty_msg = L["ai_kev_clean_msg"] if k_status in ("online", "ok") else L["ai_kev_offline_msg"]
            body_html = f'<p class="muted" style="margin:0;">{_esc(empty_msg)}</p>'

        blocks.append(
            f'<div class="subcard" style="margin-top:12px;">'
            f'<h3>{_esc(L["ai_vuln_heading"])} ({len(rows_html)})</h3>'
            f'{status_banner_html}'
            f'{body_html}</div>'
        )

    ti_items = [x for x in _as_list(ai_report.get("threat_intel_checks")) if isinstance(x, dict)]
    if ti_items:
        ti_rows_html: List[str] = []
        for item in ti_items:
            itype = str(item.get("indicator_type") or "hash").upper()
            indicator = str(item.get("indicator") or "-")
            provider = str(item.get("provider") or "-")
            verdict = str(item.get("verdict") or "Unknown")
            vlow = verdict.strip().lower()
            if "malicious" in vlow:
                v_cls = "badge-critical"
            elif "suspicious" in vlow:
                v_cls = "badge-high"
            elif "clean" in vlow or "harmless" in vlow:
                v_cls = "badge-low"
            else:
                v_cls = "badge-info"
            detail = str(item.get("detail") or "-")
            ti_rows_html.append(
                "<tr>"
                f"<td><span class=\"badge badge-info\">{_esc(itype)}</span></td>"
                f"<td class=\"mono\">{_esc(indicator)}</td>"
                f"<td>{_esc(provider)}</td>"
                f"<td><span class=\"badge {v_cls}\">{_esc(verdict)}</span></td>"
                f"<td>{_esc(detail)}</td>"
                "</tr>"
            )
        blocks.append(
            f'<div class="subcard" style="margin-top:12px;">'
            f'<h3>{_esc(L["ai_ti_heading"])} ({len(ti_items)})</h3>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th>{_esc(L["ai_ti_col_type"])}</th>'
            f'<th>{_esc(L["ai_ti_col_indicator"])}</th>'
            f'<th>{_esc(L["ai_ti_col_provider"])}</th>'
            f'<th>{_esc(L["ai_ti_col_verdict"])}</th>'
            f'<th>{_esc(L["ai_ti_col_detail"])}</th>'
            f'</tr></thead><tbody>{"".join(ti_rows_html)}</tbody></table></div></div>'
        )

    return "\n".join(blocks)


def render_html_executive_report(
    *,
    hostname: str,
    os_version: str,
    collected_at_utc: str,
    language: str = "en",
    paths_redacted: bool = False,
    module_status: Optional[Dict[str, str]] = None,
    system_info: Optional[Dict[str, Any]] = None,
    signature_check: Optional[Dict[str, Any]] = None,
    anomaly_scan: Optional[Dict[str, Any]] = None,
    network_monitor: Optional[Dict[str, Any]] = None,
    event_logs: Optional[Dict[str, Any]] = None,
    usb_devices: Any = None,
    super_timeline: Optional[Dict[str, Any]] = None,
    ai_report_markdown: Optional[str] = None,
    ai_report: Optional[Dict[str, Any]] = None,
    posture_audit: Optional[Dict[str, Any]] = None,
    process_tree: Optional[Dict[str, Any]] = None,
    ioc_sweep: Optional[Dict[str, Any]] = None,
    rmm_remnants: Optional[Dict[str, Any]] = None,
    sigma_detections: Optional[Dict[str, Any]] = None,
) -> str:
    """Render a 100% offline, self-contained, bilingual DFIR Executive & Technical HTML report."""
    lang = "tr" if str(language or "").lower() == "tr" else "en"
    L = _LABELS[lang]
    mod_status = dict(module_status or {})

    sys_d = _as_dict(system_info)
    os_info = _as_dict(sys_d.get("os_info"))
    sec_status = _as_dict(sys_d.get("security_status"))
    cred_prot = _as_dict(sys_d.get("credential_protection"))

    sig_d = _as_dict(signature_check)
    sig_files = [x for x in _as_list(sig_d.get("files")) if isinstance(x, dict)]
    sig_drivers = [x for x in _as_list(sig_d.get("kernel_drivers")) if isinstance(x, dict)]

    anom_d = _as_dict(anomaly_scan)
    findings = [x for x in _as_list(anom_d.get("findings")) if isinstance(x, dict)]
    persistence = [x for x in _as_list(anom_d.get("persistence_entries")) if isinstance(x, dict)]
    swiss = _as_dict(anom_d.get("swiss_artifacts"))

    net_d = _as_dict(network_monitor)
    net_records = [x for x in _as_list(net_d.get("records")) if isinstance(x, dict)]
    net_listen = [x for x in _as_list(net_d.get("listening_ports")) if isinstance(x, dict)]
    net_proxy = _as_dict(net_d.get("proxy_dns"))

    ev_d = _as_dict(event_logs)
    ev_list = [x for x in _as_list(ev_d.get("events")) if isinstance(x, dict)]
    sess_summary = _as_dict(ev_d.get("session_and_boot_summary"))

    usb_sessions = _extract_usb_sessions(usb_devices)

    st_d = _as_dict(super_timeline)
    st_events = [x for x in _as_list(st_d.get("events")) if isinstance(x, dict)]

    # Metrics
    crit_high_count = sum(
        1 for f in findings if str(f.get("severity", "")).lower() in ("critical", "high")
    )
    med_low_count = sum(
        1 for f in findings if str(f.get("severity", "")).lower() in ("medium", "low")
    )
    unsigned_files = [
        f
        for f in sig_files
        if f.get("is_suspicious")
        or str(f.get("signature_status", "")).lower() not in ("valid", "signed", "microsoft")
    ]
    unsigned_count = int(sig_d.get("unsigned_or_invalid_count") or len(unsigned_files))
    suspicious_drivers = [
        d for d in sig_drivers if d.get("is_suspicious") or d.get("is_non_standard_path")
    ]
    ext_ips = sorted(
        {
            str(r.get("remote_ip") or "").strip()
            for r in net_records
            if r.get("is_external", True) and str(r.get("remote_ip") or "").strip()
        }
    )
    unique_ext_ips = int(net_d.get("unique_external_ips") or len(ext_ips))

    # Swiss-Army counters
    sw_recycle = _as_dict(swiss.get("recycle_bin"))
    sw_ps = _as_dict(swiss.get("psreadline_history"))
    sw_bam = _as_dict(swiss.get("bam_userassist"))
    sw_ads = _as_dict(swiss.get("ads_and_magic"))
    sw_rmm = _as_dict(swiss.get("rmm_traces"))

    sw_recycle_entries = [x for x in _as_list(sw_recycle.get("entries")) if isinstance(x, dict)]
    sw_ps_cmds = [x for x in _as_list(sw_ps.get("flagged_commands")) if isinstance(x, dict)]
    sw_bam_list = [x for x in _as_list(sw_bam.get("bam_dam")) if isinstance(x, dict)]
    sw_ua_list = [x for x in _as_list(sw_bam.get("userassist")) if isinstance(x, dict)]
    sw_motw = [x for x in _as_list(sw_ads.get("motw_entries")) if isinstance(x, dict)]
    sw_hidden_ads = [x for x in _as_list(sw_ads.get("hidden_ads")) if isinstance(x, dict)]
    sw_magic = [x for x in _as_list(sw_ads.get("magic_mismatches")) if isinstance(x, dict)]
    sw_rmm_traces = [x for x in _as_list(sw_rmm.get("traces")) if isinstance(x, dict)]
    sw_rmm_tools = _as_list(sw_rmm.get("detected_tools"))

    log_clears = int(ev_d.get("log_cleared_count") or 0)
    risk_key, risk_cls = _compute_overall_risk(
        findings, ev_list, unsigned_count, len(suspicious_drivers), log_clears
    )
    mitre_counts = _collect_mitre_counts(findings, ev_list, st_events)

    # Security posture badges
    is_admin = sec_status.get("is_admin")
    admin_label = (
        L["admin"] if is_admin is True else (L["non_admin"] if is_admin is False else L["unknown"])
    )
    defender_str = str(sec_status.get("defender_status") or L["unknown"])
    lsass_val = cred_prot.get("lsass_ppl_enabled")
    lsass_label = (
        L["enabled"] if lsass_val is True else (L["disabled"] if lsass_val is False else L["unknown"])
    )

    os_display = os_version or str(os_info.get("name") or "") or L["unknown"]
    build_str = str(os_info.get("build") or "").strip()
    if build_str and build_str not in os_display:
        os_display = f"{os_display} (Build {build_str})"

    # Module coverage pills
    module_order = [
        ("system_info", L["mod_system_info"]),
        ("signature_check", L["mod_signature_check"]),
        ("anomaly_scan", L["mod_anomaly_scan"]),
        ("network_monitor", L["mod_network_monitor"]),
        ("event_logs", L["mod_event_logs"]),
        ("usb_devices", L["mod_usb_devices"]),
        ("super_timeline", L["mod_super_timeline"]),
        ("ai_report", L["mod_ai_report"]),
    ]
    coverage_pills_html = "".join(
        f'<span class="mod-pill {"mod-inc" if mod_status.get(k) == "included" else "mod-nr"}">'
        f'{_esc(lbl)}: <strong>{_esc(L["status_included"] if mod_status.get(k) == "included" else L["status_not_run"])}</strong></span>'
        for k, lbl in module_order
    )

    # MITRE chips
    if mitre_counts:
        mitre_html = "".join(
            f'<span class="mitre-chip">{_esc(tid)} <span class="mitre-cnt">{cnt}</span></span>'
            for tid, cnt in mitre_counts
        )
    else:
        mitre_html = f'<p class="muted">{_esc(L["mitre_none"])}</p>'

    # AI section
    ai_v275_html = _build_ai_v275_sections_html(L, ai_report)
    if ai_report_markdown and ai_report_markdown.strip():
        ai_section_body = f'<div class="ai-box">{_render_simple_markdown(ai_report_markdown)}</div>{ai_v275_html}'
    elif ai_v275_html:
        ai_section_body = ai_v275_html
    else:
        ai_section_body = f'<div class="empty-state">{_esc(L["module_not_run_msg"])}</div>'

    # Prepare normalized client-side JSON arrays for interactive tables (Findings, Event Logs, Super Timeline)
    findings_rows: List[Dict[str, Any]] = []
    for f in findings:
        sev = str(f.get("severity") or "Info")
        proc = str(f.get("process_name") or "-")
        pid = f.get("pid")
        proc_disp = f"{proc} ({pid})" if pid is not None else proc
        mitre_str = ", ".join(str(m) for m in _as_list(f.get("mitre_techniques")))
        findings_rows.append(
            {
                "severity": sev,
                "severity_rank": _SEVERITY_RANK.get(sev.lower(), 0),
                "category": str(f.get("category") or "-"),
                "process": proc_disp,
                "mitre": mitre_str or "-",
                "reason": str(f.get("reason") or "-"),
                "evidence": str(f.get("evidence") or "-"),
            }
        )

    events_rows: List[Dict[str, Any]] = []
    for e in ev_list[:500]:
        sev = str(e.get("severity") or "Info")
        user_ip = " / ".join(
            p for p in (str(e.get("username") or "").strip(), str(e.get("source_ip") or "").strip()) if p
        )
        events_rows.append(
            {
                "timestamp": str(e.get("timestamp") or ""),
                "event_id": str(e.get("event_id") or ""),
                "log_name": str(e.get("log_name") or ""),
                "severity": sev,
                "severity_rank": _SEVERITY_RANK.get(sev.lower(), 0),
                "summary": str(e.get("summary") or ""),
                "user_ip": user_ip or "-",
                "access_mode": str(e.get("access_mode") or e.get("logon_type") or "-"),
            }
        )

    st_rows: List[Dict[str, Any]] = []
    for ev in st_events[:1500]:
        sev = str(ev.get("severity") or "Info")
        st_rows.append(
            {
                "timestamp": str(ev.get("timestamp") or ""),
                "source": str(ev.get("source") or ""),
                "severity": sev,
                "severity_rank": _SEVERITY_RANK.get(sev.lower(), 0),
                "event_type": str(ev.get("event_type") or ""),
                "mitre_id": str(ev.get("mitre_id") or ""),
                "actor": str(ev.get("actor") or "-"),
                "artifact": str(ev.get("artifact") or ""),
                "summary": str(ev.get("summary") or ""),
            }
        )

    # Server-rendered static tables for Swiss-Army, Signatures/Drivers, Persistence/Network, USB
    swiss_html = _build_swiss_section_html(
        L, mod_status.get("anomaly_scan") == "included", swiss,
        sw_recycle_entries, sw_ps_cmds, sw_bam_list, sw_ua_list,
        sw_motw, sw_hidden_ads, sw_magic, sw_rmm_traces, sw_rmm_tools,
    )
    sig_html = _build_signatures_section_html(
        L, mod_status.get("signature_check") == "included", unsigned_files, suspicious_drivers
    )
    persist_net_html = _build_persistence_network_html(
        L,
        mod_status.get("anomaly_scan") == "included",
        mod_status.get("network_monitor") == "included",
        persistence,
        net_records,
        net_listen,
        net_proxy,
    )
    ev_summary_html = _build_event_summary_html(
        L, mod_status.get("event_logs") == "included", ev_d, sess_summary
    )
    usb_html = _build_usb_section_html(
        L, mod_status.get("usb_devices") == "included", usb_sessions
    )

    ui_strings = {
        "noRows": L["no_rows"],
        "showing": L["showing_rows"],
        "of": L["of_rows"],
        "sortNewest": L["sort_newest"],
        "sortOldest": L["sort_oldest"],
    }

    findings_not_run = mod_status.get("anomaly_scan") != "included"
    events_not_run = mod_status.get("event_logs") != "included"
    timeline_not_run = mod_status.get("super_timeline") != "included"

    phase5a_section_html = _build_phase5a_section_html(
        L=L,
        posture_audit=posture_audit,
        process_tree=process_tree,
        ioc_sweep=ioc_sweep,
        rmm_remnants=rmm_remnants,
        sigma_detections=sigma_detections,
    )

    return f"""<!DOCTYPE html>
<html lang="{_esc(lang)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(L["report_title"])} — {_esc(hostname)}</title>
<style>
:root {{
  --bg: #0b1120;
  --surface: #111827;
  --surface-2: #1e293b;
  --border: #334155;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --crit: #f43f5e;
  --high: #f59e0b;
  --med: #38bdf8;
  --low: #10b981;
  --info: #94a3b8;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
  font-size: 13px;
}}
.container {{ max-width: 1400px; margin: 0 auto; padding: 20px 24px 48px; }}
header.hero {{
  background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 20px 24px;
  margin-bottom: 20px;
}}
.hero-top {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; }}
.hero h1 {{ margin: 0 0 4px; font-size: 20px; color: #f8fafc; }}
.hero .sub {{ margin: 0; color: var(--muted); font-size: 12px; }}
.hero-actions {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
.verdict {{
  display: inline-flex; align-items: center; gap: 6px;
  padding: 6px 14px; border-radius: 999px; font-weight: 700; font-size: 12px; letter-spacing: .04em;
}}
.verdict-critical {{ background: rgba(244,63,94,.2); color: #fda4af; border: 1px solid rgba(244,63,94,.5); }}
.verdict-high {{ background: rgba(245,158,11,.2); color: #fcd34d; border: 1px solid rgba(245,158,11,.5); }}
.verdict-medium {{ background: rgba(56,189,248,.2); color: #7dd3fc; border: 1px solid rgba(56,189,248,.5); }}
.verdict-low {{ background: rgba(16,185,129,.2); color: #6ee7b7; border: 1px solid rgba(16,185,129,.5); }}
.verdict-clean {{ background: rgba(16,185,129,.15); color: #6ee7b7; border: 1px solid rgba(16,185,129,.4); }}
.btn-print {{
  background: #0284c7; color: #fff; border: 1px solid #38bdf8;
  padding: 6px 12px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer;
}}
.btn-print:hover {{ background: #0369a1; }}
.meta-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 10px; margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--border);
}}
.meta-item {{ background: rgba(15,23,42,.65); border: 1px solid rgba(51,65,85,.7); border-radius: 8px; padding: 8px 12px; }}
.meta-item .k {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
.meta-item .v {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; color: #f8fafc; margin-top: 2px; word-break: break-word; }}
.coverage-bar {{ margin-top: 12px; display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
.mod-pill {{ font-size: 11px; padding: 3px 9px; border-radius: 999px; border: 1px solid var(--border); }}
.mod-inc {{ background: rgba(16,185,129,.12); color: #a7f3d0; border-color: rgba(16,185,129,.35); }}
.mod-nr {{ background: rgba(148,163,184,.1); color: #94a3b8; border-color: rgba(148,163,184,.25); }}
.redact-badge {{ font-size: 11px; padding: 4px 10px; border-radius: 999px; font-weight: 600; }}
.redact-on {{ background: rgba(245,158,11,.15); color: #fde68a; border: 1px solid rgba(245,158,11,.4); }}
.redact-off {{ background: rgba(56,189,248,.12); color: #bae6fd; border: 1px solid rgba(56,189,248,.35); }}
section.card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 18px 20px;
  margin-bottom: 18px;
}}
section.card h2 {{
  margin: 0 0 12px; font-size: 15px; color: #f8fafc;
  padding-bottom: 8px; border-bottom: 1px solid var(--border);
}}
section.card h3 {{ margin: 14px 0 8px; font-size: 13px; color: #cbd5e1; }}
.kpi-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px;
}}
.kpi {{
  background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 12px;
}}
.kpi .label {{ font-size: 11px; color: var(--muted); }}
.kpi .val {{ font-size: 22px; font-weight: 700; font-family: ui-monospace, Consolas, monospace; margin-top: 4px; color: #f8fafc; }}
.kpi.kpi-crit .val {{ color: #fda4af; }}
.kpi.kpi-high .val {{ color: #fcd34d; }}
.kpi.kpi-med .val {{ color: #7dd3fc; }}
.mitre-wrap {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }}
.mitre-chip {{
  display: inline-flex; align-items: center; gap: 5px;
  font-family: ui-monospace, Consolas, monospace; font-size: 11px;
  padding: 3px 8px; border-radius: 6px;
  background: rgba(56,189,248,.12); color: #7dd3fc; border: 1px solid rgba(56,189,248,.35);
}}
.mitre-cnt {{
  background: rgba(15,23,42,.8); color: #e2e8f0; padding: 0 5px; border-radius: 4px; font-size: 10px;
}}
.controls {{
  display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin-bottom: 10px;
}}
.pill-group {{ display: flex; flex-wrap: wrap; gap: 5px; align-items: center; }}
.pill {{
  background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 4px 10px; font-size: 11px; font-weight: 600; cursor: pointer;
}}
.pill.active {{ background: rgba(56,189,248,.2); color: #7dd3fc; border-color: #38bdf8; }}
.search-input {{
  background: #0f172a; color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 5px 10px; font-size: 12px; min-width: 220px;
}}
.table-wrap {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
th, td {{ padding: 8px 10px; text-align: left; border-bottom: 1px solid rgba(51,65,85,.6); vertical-align: top; }}
th {{
  background: var(--surface-2); color: #cbd5e1; font-weight: 600; font-size: 11px;
  text-transform: uppercase; letter-spacing: .03em; white-space: nowrap;
}}
th.sortable {{ cursor: pointer; user-select: none; }}
th.sortable:hover {{ color: #38bdf8; }}
tr:hover td {{ background: rgba(30,41,59,.45); }}
.mono {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; word-break: break-all; font-size: 11px; }}
.badge {{
  display: inline-block; padding: 2px 7px; border-radius: 5px; font-size: 11px; font-weight: 600; white-space: nowrap;
}}
.badge-critical {{ background: rgba(244,63,94,.2); color: #fda4af; border: 1px solid rgba(244,63,94,.45); }}
.badge-high {{ background: rgba(245,158,11,.2); color: #fcd34d; border: 1px solid rgba(245,158,11,.45); }}
.badge-medium {{ background: rgba(56,189,248,.2); color: #7dd3fc; border: 1px solid rgba(56,189,248,.45); }}
.badge-low {{ background: rgba(16,185,129,.2); color: #6ee7b7; border: 1px solid rgba(16,185,129,.45); }}
.badge-info {{ background: rgba(148,163,184,.18); color: #cbd5e1; border: 1px solid rgba(148,163,184,.35); }}
.empty-state {{
  padding: 18px; text-align: center; color: var(--muted);
  background: rgba(15,23,42,.5); border: 1px dashed var(--border); border-radius: 8px;
}}
.ai-box {{
  background: rgba(15,23,42,.65); border: 1px solid var(--border); border-radius: 8px; padding: 14px 18px;
}}
.ai-box h2, .ai-box h3, .ai-box h4 {{ border: none; padding: 0; margin: 10px 0 6px; color: #7dd3fc; }}
.ai-box ul {{ margin: 6px 0 10px 20px; padding: 0; }}
.swiss-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); gap: 12px; }}
.subcard {{
  background: rgba(15,23,42,.6); border: 1px solid var(--border); border-radius: 8px; padding: 12px;
}}
.subcard h3 {{ margin: 0 0 8px; font-size: 12px; color: #7dd3fc; }}
.row-count {{ font-size: 11px; color: var(--muted); font-family: ui-monospace, Consolas, monospace; }}
.muted {{ color: var(--muted); }}
footer {{ text-align: center; color: var(--muted); font-size: 11px; margin-top: 24px; }}
@media print {{
  body {{ background: #fff !important; color: #0f172a !important; font-size: 11px; }}
  header.hero, section.card, .kpi, .meta-item, .subcard, .ai-box {{
    background: #fff !important; color: #0f172a !important; border-color: #cbd5e1 !important;
    box-shadow: none !important;
  }}
  .hero h1, section.card h2, section.card h3, .kpi .val, .meta-item .v {{ color: #0f172a !important; }}
  th {{ background: #f1f5f9 !important; color: #0f172a !important; }}
  td {{ border-color: #cbd5e1 !important; }}
  .btn-print, .controls {{ display: none !important; }}
  section.card {{ break-inside: avoid-page; }}
}}
</style>
</head>
<body>
<div class="container">
  <header class="hero">
    <div class="hero-top">
      <div>
        <h1>{_esc(L["report_title"])}</h1>
        <p class="sub">{_esc(L["subtitle"])}</p>
      </div>
      <div class="hero-actions">
        <span class="redact-badge {"redact-on" if paths_redacted else "redact-off"}">{_esc(L["redaction_on"] if paths_redacted else L["redaction_off"])}</span>
        <span class="verdict {risk_cls}">{_esc(L["overall_risk"])}: {_esc(L[risk_key])}</span>
        <button type="button" class="btn-print" onclick="window.print()">{_esc(L["print_btn"])}</button>
      </div>
    </div>
    <div class="meta-grid">
      <div class="meta-item"><div class="k">{_esc(L["hostname"])}</div><div class="v">{_esc(hostname)}</div></div>
      <div class="meta-item"><div class="k">{_esc(L["os_version"])}</div><div class="v">{_esc(os_display)}</div></div>
      <div class="meta-item"><div class="k">{_esc(L["collected_utc"])}</div><div class="v">{_esc(collected_at_utc)}</div></div>
      <div class="meta-item"><div class="k">{_esc(L["tool_version"])}</div><div class="v">v{_esc(TOOL_VERSION)}</div></div>
      <div class="meta-item"><div class="k">{_esc(L["security_posture"])}</div><div class="v">{_esc(admin_label)} | {_esc(L["defender"])}: {_esc(defender_str)} | {_esc(L["lsass_ppl"])}: {_esc(lsass_label)}</div></div>
    </div>
    <div class="coverage-bar">
      <strong class="muted" style="font-size:11px;margin-right:4px;">{_esc(L["module_coverage"])}:</strong>
      {coverage_pills_html}
    </div>
  </header>

  <section class="card">
    <h2>{_esc(L["sec_kpi"])}</h2>
    <div class="kpi-grid">
      <div class="kpi kpi-crit"><div class="label">{_esc(L["kpi_crit_high"])}</div><div class="val">{crit_high_count}</div></div>
      <div class="kpi kpi-med"><div class="label">{_esc(L["kpi_med_low"])}</div><div class="val">{med_low_count}</div></div>
      <div class="kpi kpi-high"><div class="label">{_esc(L["kpi_unsigned"])}</div><div class="val">{unsigned_count}</div></div>
      <div class="kpi kpi-high"><div class="label">{_esc(L["kpi_drivers"])}</div><div class="val">{len(suspicious_drivers)}</div></div>
      <div class="kpi"><div class="label">{_esc(L["kpi_ext_ips"])}</div><div class="val">{unique_ext_ips}</div></div>
      <div class="kpi"><div class="label">{_esc(L["kpi_usb"])}</div><div class="val">{len(usb_sessions)}</div></div>
      <div class="kpi"><div class="label">{_esc(L["kpi_swiss_recycle"])}</div><div class="val">{int(sw_recycle.get("total_entries") or len(sw_recycle_entries))}</div></div>
      <div class="kpi"><div class="label">{_esc(L["kpi_swiss_ps"])}</div><div class="val">{len(sw_ps_cmds)}</div></div>
      <div class="kpi"><div class="label">{_esc(L["kpi_swiss_ads"])}</div><div class="val">{len(sw_hidden_ads) + len(sw_magic)}</div></div>
      <div class="kpi"><div class="label">{_esc(L["kpi_swiss_rmm"])}</div><div class="val">{len(sw_rmm_tools)}</div></div>
    </div>
    <h3>{_esc(L["mitre_heading"])}</h3>
    <div class="mitre-wrap">{mitre_html}</div>
  </section>

  <section class="card">
    <h2>{_esc(L["sec_ai"])}</h2>
    {ai_section_body}
  </section>

  <section class="card">
    <h2>{_esc(L["sec_findings"])}</h2>
    {"<div class='empty-state'>" + _esc(L["module_not_run_msg"]) + "</div>" if findings_not_run else f'''
    <div class="controls">
      <div class="pill-group" id="findings-sev-pills">
        <button type="button" class="pill active" data-sev="All">{_esc(L["filter_all"])}</button>
        <button type="button" class="pill" data-sev="Critical">{_esc(L["sev_critical"])}</button>
        <button type="button" class="pill" data-sev="High">{_esc(L["sev_high"])}</button>
        <button type="button" class="pill" data-sev="Medium">{_esc(L["sev_medium"])}</button>
        <button type="button" class="pill" data-sev="Low">{_esc(L["sev_low"])}</button>
      </div>
      <div style="display:flex;align-items:center;gap:10px;">
        <span class="row-count" id="findings-count"></span>
        <input type="search" class="search-input" id="findings-search" placeholder="{_esc(L["search_placeholder"])}">
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th class="sortable" data-f-sort="severity_rank">{_esc(L["col_severity"])} ⇅</th>
            <th class="sortable" data-f-sort="category">{_esc(L["col_category"])} ⇅</th>
            <th class="sortable" data-f-sort="process">{_esc(L["col_process"])} ⇅</th>
            <th class="sortable" data-f-sort="mitre">{_esc(L["col_mitre"])} ⇅</th>
            <th class="sortable" data-f-sort="reason">{_esc(L["col_reason"])} ⇅</th>
            <th class="sortable" data-f-sort="evidence">{_esc(L["col_evidence"])} ⇅</th>
          </tr>
        </thead>
        <tbody id="findings-tbody"></tbody>
      </table>
    </div>
    '''}
  </section>

  <section class="card">
    <h2>{_esc(L["sec_swiss"])}</h2>
    {swiss_html}
  </section>

  <section class="card">
    <h2>{_esc(L["sec_sig"])}</h2>
    {sig_html}
  </section>

  <section class="card">
    <h2>{_esc(L["sec_persist_net"])}</h2>
    {persist_net_html}
  </section>

  <section class="card">
    <h2>{_esc(L["sec_events"])}</h2>
    {ev_summary_html}
    {"" if events_not_run else f'''
    <div class="controls" style="margin-top:12px;">
      <div class="pill-group" id="events-sev-pills">
        <button type="button" class="pill active" data-sev="All">{_esc(L["filter_all"])}</button>
        <button type="button" class="pill" data-sev="Critical">{_esc(L["sev_critical"])}</button>
        <button type="button" class="pill" data-sev="High">{_esc(L["sev_high"])}</button>
        <button type="button" class="pill" data-sev="Medium">{_esc(L["sev_medium"])}</button>
        <button type="button" class="pill" data-sev="Low">{_esc(L["sev_low"])}</button>
        <button type="button" class="pill" data-sev="Info">{_esc(L["sev_info"])}</button>
      </div>
      <div style="display:flex;align-items:center;gap:10px;">
        <span class="row-count" id="events-count"></span>
        <input type="search" class="search-input" id="events-search" placeholder="{_esc(L["search_placeholder"])}">
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{_esc(L["col_timestamp"])}</th>
            <th>{_esc(L["col_event_id"])}</th>
            <th>{_esc(L["col_log"])}</th>
            <th>{_esc(L["col_severity"])}</th>
            <th>{_esc(L["col_access_mode"])}</th>
            <th>{_esc(L["col_user_ip"])}</th>
            <th>{_esc(L["col_summary"])}</th>
          </tr>
        </thead>
        <tbody id="events-tbody"></tbody>
      </table>
    </div>
    '''}
  </section>

  <section class="card">
    <h2>{_esc(L["sec_usb"])}</h2>
    {usb_html}
  </section>

  <section class="card">
    <h2>{_esc(L["sec_timeline"])}</h2>
    {"<div class='empty-state'>" + _esc(L["module_not_run_msg"]) + "</div>" if timeline_not_run else f'''
    <div class="controls">
      <div class="pill-group" id="st-src-pills">
        <button type="button" class="pill active" data-src="all">{_esc(L["filter_all"])}</button>
        <button type="button" class="pill" data-src="event_log">event_log</button>
        <button type="button" class="pill" data-src="usb">usb</button>
        <button type="button" class="pill" data-src="execution">execution</button>
        <button type="button" class="pill" data-src="recycle_bin">recycle_bin</button>
        <button type="button" class="pill" data-src="ads_file">ads_file</button>
        <button type="button" class="pill" data-src="rmm">rmm</button>
      </div>
      <div class="pill-group" id="st-sev-pills">
        <button type="button" class="pill active" data-sev="All">{_esc(L["filter_all"])}</button>
        <button type="button" class="pill" data-sev="Critical">{_esc(L["sev_critical"])}</button>
        <button type="button" class="pill" data-sev="High">{_esc(L["sev_high"])}</button>
        <button type="button" class="pill" data-sev="Medium">{_esc(L["sev_medium"])}</button>
        <button type="button" class="pill" data-sev="Low">{_esc(L["sev_low"])}</button>
        <button type="button" class="pill" data-sev="Info">{_esc(L["sev_info"])}</button>
      </div>
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        <button type="button" class="pill" id="st-sort-btn">{_esc(L["sort_newest"])}</button>
        <span class="row-count" id="st-count"></span>
        <input type="search" class="search-input" id="st-search" placeholder="{_esc(L["search_placeholder"])}">
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{_esc(L["col_timestamp"])}</th>
            <th>{_esc(L["col_st_source"])}</th>
            <th>{_esc(L["col_severity"])}</th>
            <th>{_esc(L["col_st_type"])}</th>
            <th>{_esc(L["col_st_actor"])}</th>
            <th>{_esc(L["col_st_artifact"])}</th>
          </tr>
        </thead>
        <tbody id="st-tbody"></tbody>
      </table>
    </div>
    '''}
  </section>
{phase5a_section_html}
  <footer>{_esc(L["footer_note"])}</footer>
</div>

<script type="application/json" id="dfir-ui-strings">{_safe_json_for_script_tag(ui_strings)}</script>
<script type="application/json" id="dfir-findings-data">{_safe_json_for_script_tag(findings_rows)}</script>
<script type="application/json" id="dfir-events-data">{_safe_json_for_script_tag(events_rows)}</script>
<script type="application/json" id="dfir-timeline-data">{_safe_json_for_script_tag(st_rows)}</script>
<script>
(function() {{
  function readJson(id, fallback) {{
    var el = document.getElementById(id);
    if (!el) return fallback;
    try {{ return JSON.parse(el.textContent || ''); }} catch (e) {{ return fallback; }}
  }}
  var UI = readJson('dfir-ui-strings', {{}});
  var FINDINGS = readJson('dfir-findings-data', []);
  var EVENTS = readJson('dfir-events-data', []);
  var TIMELINE = readJson('dfir-timeline-data', []);

  function sevClass(sev) {{
    var s = String(sev || 'Info').toLowerCase();
    if (s === 'critical') return 'badge-critical';
    if (s === 'high') return 'badge-high';
    if (s === 'medium') return 'badge-medium';
    if (s === 'low') return 'badge-low';
    return 'badge-info';
  }}

  function tdText(text, cls) {{
    var td = document.createElement('td');
    if (cls) td.className = cls;
    td.textContent = text == null ? '' : String(text);
    return td;
  }}

  function tdBadge(text, cls) {{
    var td = document.createElement('td');
    var sp = document.createElement('span');
    sp.className = 'badge ' + cls;
    sp.textContent = text == null ? '' : String(text);
    td.appendChild(sp);
    return td;
  }}

  // 1. Findings interactive table
  var fTbody = document.getElementById('findings-tbody');
  if (fTbody) {{
    var fSev = 'All', fSortKey = 'severity_rank', fSortDir = 'desc';
    var fSearch = document.getElementById('findings-search');
    var fCount = document.getElementById('findings-count');
    function renderFindings() {{
      var q = (fSearch ? fSearch.value : '').trim().toLowerCase();
      var rows = FINDINGS.filter(function(r) {{
        if (fSev !== 'All' && r.severity.toLowerCase() !== fSev.toLowerCase()) return false;
        if (q) {{
          var hay = (r.severity + ' ' + r.category + ' ' + r.process + ' ' + r.mitre + ' ' + r.reason + ' ' + r.evidence).toLowerCase();
          if (hay.indexOf(q) === -1) return false;
        }}
        return true;
      }});
      rows.sort(function(a, b) {{
        var av = a[fSortKey], bv = b[fSortKey];
        var cmp = (typeof av === 'number' && typeof bv === 'number') ? (av - bv) : String(av || '').localeCompare(String(bv || ''));
        return fSortDir === 'asc' ? cmp : -cmp;
      }});
      fTbody.textContent = '';
      if (fCount) fCount.textContent = UI.showing + ' ' + rows.length + ' ' + UI.of + ' ' + FINDINGS.length;
      if (!rows.length) {{
        var tr = document.createElement('tr');
        var td = document.createElement('td');
        td.colSpan = 6; td.className = 'muted'; td.textContent = UI.noRows || 'No records.';
        tr.appendChild(td); fTbody.appendChild(tr); return;
      }}
      rows.forEach(function(r) {{
        var tr = document.createElement('tr');
        tr.appendChild(tdBadge(r.severity, sevClass(r.severity)));
        tr.appendChild(tdText(r.category));
        tr.appendChild(tdText(r.process, 'mono'));
        tr.appendChild(tdText(r.mitre, 'mono'));
        tr.appendChild(tdText(r.reason));
        tr.appendChild(tdText(r.evidence, 'mono'));
        fTbody.appendChild(tr);
      }});
    }}
    var fPills = document.querySelectorAll('#findings-sev-pills .pill');
    fPills.forEach(function(btn) {{
      btn.addEventListener('click', function() {{
        fSev = btn.getAttribute('data-sev') || 'All';
        fPills.forEach(function(b) {{ b.classList.toggle('active', b === btn); }});
        renderFindings();
      }});
    }});
    document.querySelectorAll('th[data-f-sort]').forEach(function(th) {{
      th.addEventListener('click', function() {{
        var k = th.getAttribute('data-f-sort');
        if (fSortKey === k) fSortDir = fSortDir === 'asc' ? 'desc' : 'asc';
        else {{ fSortKey = k; fSortDir = k === 'severity_rank' ? 'desc' : 'asc'; }}
        renderFindings();
      }});
    }});
    if (fSearch) fSearch.addEventListener('input', renderFindings);
    renderFindings();
  }}

  // 2. Event Logs interactive table
  var eTbody = document.getElementById('events-tbody');
  if (eTbody) {{
    var eSev = 'All';
    var eSearch = document.getElementById('events-search');
    var eCount = document.getElementById('events-count');
    function renderEvents() {{
      var q = (eSearch ? eSearch.value : '').trim().toLowerCase();
      var rows = EVENTS.filter(function(r) {{
        if (eSev !== 'All' && r.severity.toLowerCase() !== eSev.toLowerCase()) return false;
        if (q) {{
          var hay = (r.timestamp + ' ' + r.event_id + ' ' + r.log_name + ' ' + r.severity + ' ' + r.access_mode + ' ' + r.user_ip + ' ' + r.summary).toLowerCase();
          if (hay.indexOf(q) === -1) return false;
        }}
        return true;
      }});
      eTbody.textContent = '';
      if (eCount) eCount.textContent = UI.showing + ' ' + rows.length + ' ' + UI.of + ' ' + EVENTS.length;
      if (!rows.length) {{
        var tr = document.createElement('tr');
        var td = document.createElement('td');
        td.colSpan = 7; td.className = 'muted'; td.textContent = UI.noRows || 'No records.';
        tr.appendChild(td); eTbody.appendChild(tr); return;
      }}
      rows.forEach(function(r) {{
        var tr = document.createElement('tr');
        tr.appendChild(tdText(r.timestamp, 'mono'));
        tr.appendChild(tdText(r.event_id, 'mono'));
        tr.appendChild(tdText(r.log_name));
        tr.appendChild(tdBadge(r.severity, sevClass(r.severity)));
        tr.appendChild(tdText(r.access_mode));
        tr.appendChild(tdText(r.user_ip, 'mono'));
        tr.appendChild(tdText(r.summary));
        eTbody.appendChild(tr);
      }});
    }}
    var ePills = document.querySelectorAll('#events-sev-pills .pill');
    ePills.forEach(function(btn) {{
      btn.addEventListener('click', function() {{
        eSev = btn.getAttribute('data-sev') || 'All';
        ePills.forEach(function(b) {{ b.classList.toggle('active', b === btn); }});
        renderEvents();
      }});
    }});
    if (eSearch) eSearch.addEventListener('input', renderEvents);
    renderEvents();
  }}

  // 3. Super Timeline interactive table
  var stTbody = document.getElementById('st-tbody');
  if (stTbody) {{
    var stSrc = 'all', stSev = 'All', stDir = 'desc';
    var stSearch = document.getElementById('st-search');
    var stCount = document.getElementById('st-count');
    var stSortBtn = document.getElementById('st-sort-btn');
    function renderTimeline() {{
      var q = (stSearch ? stSearch.value : '').trim().toLowerCase();
      var rows = TIMELINE.filter(function(r) {{
        if (stSrc !== 'all' && r.source !== stSrc) return false;
        if (stSev !== 'All' && r.severity.toLowerCase() !== stSev.toLowerCase()) return false;
        if (q) {{
          var hay = (r.timestamp + ' ' + r.source + ' ' + r.severity + ' ' + r.event_type + ' ' + r.mitre_id + ' ' + r.actor + ' ' + r.artifact + ' ' + r.summary).toLowerCase();
          if (hay.indexOf(q) === -1) return false;
        }}
        return true;
      }});
      rows.sort(function(a, b) {{
        var cmp = String(a.timestamp || '').localeCompare(String(b.timestamp || ''));
        return stDir === 'asc' ? cmp : -cmp;
      }});
      stTbody.textContent = '';
      if (stCount) stCount.textContent = UI.showing + ' ' + rows.length + ' ' + UI.of + ' ' + TIMELINE.length;
      if (!rows.length) {{
        var tr = document.createElement('tr');
        var td = document.createElement('td');
        td.colSpan = 6; td.className = 'muted'; td.textContent = UI.noRows || 'No records.';
        tr.appendChild(td); stTbody.appendChild(tr); return;
      }}
      rows.forEach(function(r) {{
        var tr = document.createElement('tr');
        tr.appendChild(tdText(r.timestamp, 'mono'));
        tr.appendChild(tdBadge(r.source, 'badge-info'));
        tr.appendChild(tdBadge(r.severity, sevClass(r.severity)));
        tr.appendChild(tdText(r.mitre_id ? (r.event_type + ' (' + r.mitre_id + ')') : r.event_type, 'mono'));
        tr.appendChild(tdText(r.actor, 'mono'));
        var tdA = document.createElement('td');
        var d1 = document.createElement('div'); d1.textContent = r.summary || '-';
        tdA.appendChild(d1);
        if (r.artifact) {{
          var d2 = document.createElement('div'); d2.className = 'mono muted'; d2.textContent = r.artifact;
          tdA.appendChild(d2);
        }}
        tr.appendChild(tdA);
        stTbody.appendChild(tr);
      }});
    }}
    var srcPills = document.querySelectorAll('#st-src-pills .pill');
    srcPills.forEach(function(btn) {{
      btn.addEventListener('click', function() {{
        stSrc = btn.getAttribute('data-src') || 'all';
        srcPills.forEach(function(b) {{ b.classList.toggle('active', b === btn); }});
        renderTimeline();
      }});
    }});
    var sevPills = document.querySelectorAll('#st-sev-pills .pill');
    sevPills.forEach(function(btn) {{
      btn.addEventListener('click', function() {{
        stSev = btn.getAttribute('data-sev') || 'All';
        sevPills.forEach(function(b) {{ b.classList.toggle('active', b === btn); }});
        renderTimeline();
      }});
    }});
    if (stSortBtn) {{
      stSortBtn.addEventListener('click', function() {{
        stDir = stDir === 'desc' ? 'asc' : 'desc';
        stSortBtn.textContent = stDir === 'desc' ? (UI.sortNewest || 'Newest') : (UI.sortOldest || 'Oldest');
        renderTimeline();
      }});
    }}
    if (stSearch) stSearch.addEventListener('input', renderTimeline);
    renderTimeline();
  }}
}})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Section HTML Builders (Server-Side Escaped)
# ---------------------------------------------------------------------------

def _build_swiss_section_html(
    L: Dict[str, str],
    included: bool,
    swiss: Dict[str, Any],
    recycle_entries: List[Dict[str, Any]],
    ps_cmds: List[Dict[str, Any]],
    bam_list: List[Dict[str, Any]],
    ua_list: List[Dict[str, Any]],
    motw: List[Dict[str, Any]],
    hidden_ads: List[Dict[str, Any]],
    magic: List[Dict[str, Any]],
    rmm_traces: List[Dict[str, Any]],
    rmm_tools: List[Any],
) -> str:
    if not included or not swiss:
        return f'<div class="empty-state">{_esc(L["module_not_run_msg"])}</div>'

    # Recycle Bin
    rec_rows = "".join(
        f"<tr><td class='mono'>{_esc(e.get('deleted_at_utc') or e.get('timestamp') or '-')}</td>"
        f"<td class='mono'>{_esc(e.get('original_path') or e.get('path') or '-')}</td>"
        f"<td><span class='badge {_sev_badge_class('High' if e.get('is_suspicious') else 'Info')}'>"
        f"{_esc(L['yes'] if e.get('is_suspicious') else L['no'])}</span></td></tr>"
        for e in recycle_entries[:25]
    ) or f"<tr><td colspan='3' class='muted'>{_esc(L['no_data'])}</td></tr>"

    # PSReadLine
    ps_rows = "".join(
        f"<tr><td><span class='badge {_sev_badge_class(str(c.get('severity') or 'Medium'))}'>{_esc(c.get('severity') or 'Medium')}</span></td>"
        f"<td class='mono'>{_esc(c.get('matched_rule') or c.get('rule') or '-')}</td>"
        f"<td class='mono'>{_esc(c.get('command') or c.get('line') or '-')}</td></tr>"
        for c in ps_cmds[:25]
    ) or f"<tr><td colspan='3' class='muted'>{_esc(L['no_data'])}</td></tr>"

    # BAM / UserAssist
    exec_combined = bam_list[:15] + ua_list[:15]
    bam_rows = "".join(
        f"<tr><td class='mono'>{_esc(x.get('timestamp') or x.get('last_executed_utc') or '-')}</td>"
        f"<td class='mono'>{_esc(x.get('path') or x.get('target') or x.get('program') or '-')}</td></tr>"
        for x in exec_combined
    ) or f"<tr><td colspan='2' class='muted'>{_esc(L['no_data'])}</td></tr>"

    # ADS / MOTW / Magic-Byte
    ads_items: List[str] = []
    for m in magic[:15]:
        ads_items.append(
            f"<tr><td><span class='badge badge-high'>Magic</span></td>"
            f"<td class='mono'>{_esc(m.get('path') or m.get('file_path') or '-')}</td>"
            f"<td>{_esc(m.get('details') or m.get('detected_type') or '-')}</td></tr>"
        )
    for a in hidden_ads[:15]:
        ads_items.append(
            f"<tr><td><span class='badge badge-medium'>ADS</span></td>"
            f"<td class='mono'>{_esc(a.get('path') or a.get('file_path') or '-')}</td>"
            f"<td class='mono'>{_esc(a.get('stream_name') or a.get('stream') or '-')}</td></tr>"
        )
    for z in motw[:15]:
        ads_items.append(
            f"<tr><td><span class='badge badge-info'>MOTW</span></td>"
            f"<td class='mono'>{_esc(z.get('path') or z.get('file_path') or '-')}</td>"
            f"<td class='mono'>{_esc(z.get('host_url') or z.get('referrer_url') or z.get('zone_id') or '-')}</td></tr>"
        )
    ads_rows = "".join(ads_items) or f"<tr><td colspan='3' class='muted'>{_esc(L['no_data'])}</td></tr>"

    # RMM
    rmm_rows = "".join(
        f"<tr><td><strong>{_esc(t.get('tool') or t.get('tool_name') or '-')}</strong></td>"
        f"<td>{_esc(t.get('trace_type') or t.get('status') or '-')}</td>"
        f"<td class='mono'>{_esc(t.get('path') or t.get('artifact') or '-')}</td></tr>"
        for t in rmm_traces[:25]
    ) or f"<tr><td colspan='3' class='muted'>{_esc(L['no_data'])}</td></tr>"

    rmm_tools_str = ", ".join(str(x) for x in rmm_tools) if rmm_tools else L["no_data"]

    return f"""
    <div class="swiss-grid">
      <div class="subcard">
        <h3>{_esc(L["swiss_recycle_title"])} ({len(recycle_entries)})</h3>
        <div class="table-wrap"><table><thead><tr><th>{_esc(L["col_timestamp"])}</th><th>{_esc(L["col_file_path"])}</th><th>{_esc(L["col_suspicious"])}</th></tr></thead><tbody>{rec_rows}</tbody></table></div>
      </div>
      <div class="subcard">
        <h3>{_esc(L["swiss_ps_title"])} ({len(ps_cmds)})</h3>
        <div class="table-wrap"><table><thead><tr><th>{_esc(L["col_severity"])}</th><th>Rule</th><th>{_esc(L["col_command"])}</th></tr></thead><tbody>{ps_rows}</tbody></table></div>
      </div>
      <div class="subcard">
        <h3>{_esc(L["swiss_bam_title"])} ({len(bam_list) + len(ua_list)})</h3>
        <div class="table-wrap"><table><thead><tr><th>{_esc(L["col_timestamp"])}</th><th>{_esc(L["col_file_path"])}</th></tr></thead><tbody>{bam_rows}</tbody></table></div>
      </div>
      <div class="subcard">
        <h3>{_esc(L["swiss_ads_title"])} ({len(magic) + len(hidden_ads) + len(motw)})</h3>
        <div class="table-wrap"><table><thead><tr><th>Type</th><th>{_esc(L["col_file_path"])}</th><th>{_esc(L["col_evidence"])}</th></tr></thead><tbody>{ads_rows}</tbody></table></div>
      </div>
      <div class="subcard">
        <h3>{_esc(L["swiss_rmm_title"])} — {_esc(rmm_tools_str)}</h3>
        <div class="table-wrap"><table><thead><tr><th>Tool</th><th>{_esc(L["col_state"])}</th><th>{_esc(L["col_file_path"])}</th></tr></thead><tbody>{rmm_rows}</tbody></table></div>
      </div>
    </div>
    """


def _build_signatures_section_html(
    L: Dict[str, str],
    included: bool,
    unsigned_files: List[Dict[str, Any]],
    suspicious_drivers: List[Dict[str, Any]],
) -> str:
    if not included:
        return f'<div class="empty-state">{_esc(L["module_not_run_msg"])}</div>'

    file_rows = "".join(
        f"<tr><td class='mono'>{_esc(f.get('file_path') or '-')}</td>"
        f"<td><span class='badge badge-high'>{_esc(f.get('signature_status') or 'Unsigned')}</span></td>"
        f"<td>{_esc(f.get('signer') or '-')}</td>"
        f"<td class='mono'>{_esc(str(f.get('sha256') or '-')[:24])}</td></tr>"
        for f in unsigned_files[:50]
    ) or f"<tr><td colspan='4' class='muted'>{_esc(L['no_data'])}</td></tr>"

    drv_rows = "".join(
        f"<tr><td class='mono'>{_esc(d.get('name') or '-')}</td>"
        f"<td class='mono'>{_esc(d.get('path') or '-')}</td>"
        f"<td>{_esc(d.get('state') or '-')}</td>"
        f"<td><span class='badge badge-high'>{_esc(d.get('signature_status') or 'Unknown')}</span></td></tr>"
        for d in suspicious_drivers[:40]
    ) or f"<tr><td colspan='4' class='muted'>{_esc(L['no_data'])}</td></tr>"

    return f"""
    <h3>{_esc(L["sig_unsigned_title"])} ({len(unsigned_files)})</h3>
    <div class="table-wrap"><table><thead><tr>
      <th>{_esc(L["col_file_path"])}</th><th>{_esc(L["col_sig_status"])}</th><th>{_esc(L["col_signer"])}</th><th>{_esc(L["col_sha256"])}</th>
    </tr></thead><tbody>{file_rows}</tbody></table></div>
    <h3>{_esc(L["sig_drivers_title"])} ({len(suspicious_drivers)})</h3>
    <div class="table-wrap"><table><thead><tr>
      <th>{_esc(L["col_driver"])}</th><th>{_esc(L["col_file_path"])}</th><th>{_esc(L["col_state"])}</th><th>{_esc(L["col_sig_status"])}</th>
    </tr></thead><tbody>{drv_rows}</tbody></table></div>
    """


def _build_persistence_network_html(
    L: Dict[str, str],
    anom_included: bool,
    net_included: bool,
    persistence: List[Dict[str, Any]],
    net_records: List[Dict[str, Any]],
    net_listen: List[Dict[str, Any]],
    net_proxy: Dict[str, Any],
) -> str:
    if not anom_included and not net_included:
        return f'<div class="empty-state">{_esc(L["module_not_run_msg"])}</div>'

    parts: List[str] = []
    if anom_included:
        p_rows = "".join(
            f"<tr><td>{_esc(p.get('name') or '-')}</td>"
            f"<td class='mono'>{_esc(p.get('location') or '-')}</td>"
            f"<td class='mono'>{_esc(p.get('command') or '-')}</td>"
            f"<td><span class='badge {_sev_badge_class('High' if p.get('is_suspicious') else 'Info')}'>"
            f"{_esc(L['yes'] if p.get('is_suspicious') else L['no'])}</span></td></tr>"
            for p in persistence[:50]
        ) or f"<tr><td colspan='4' class='muted'>{_esc(L['no_data'])}</td></tr>"
        parts.append(
            f"<h3>{_esc(L['persist_title'])} ({len(persistence)})</h3>"
            f"<div class='table-wrap'><table><thead><tr><th>{_esc(L['col_name'])}</th>"
            f"<th>{_esc(L['col_location'])}</th><th>{_esc(L['col_command'])}</th>"
            f"<th>{_esc(L['col_suspicious'])}</th></tr></thead><tbody>{p_rows}</tbody></table></div>"
        )
    else:
        parts.append(f"<h3>{_esc(L['persist_title'])}</h3><div class='empty-state'>{_esc(L['module_not_run_msg'])}</div>")

    if net_included:
        ext_recs = [r for r in net_records if r.get("is_external", True)]
        n_rows = "".join(
            f"<tr><td class='mono'>{_esc(r.get('process_name') or '-')}</td>"
            f"<td class='mono'>{_esc(r.get('remote_ip') or '-')}:{_esc(r.get('remote_port') or '')}</td>"
            f"<td class='mono'>{_esc(r.get('domain') or '-')}</td>"
            f"<td>{_esc(r.get('hit_count') or 1)}</td></tr>"
            for r in ext_recs[:50]
        ) or f"<tr><td colspan='4' class='muted'>{_esc(L['no_data'])}</td></tr>"
        l_rows = "".join(
            f"<tr><td class='mono'>{_esc(l.get('process_name') or '-')} ({_esc(l.get('pid') or '-')})</td>"
            f"<td class='mono'>{_esc(l.get('bind_address') or '*')}:{_esc(l.get('local_port') or '')}</td>"
            f"<td>{_esc(l.get('scope') or '-')}</td></tr>"
            for l in net_listen[:30]
        ) or f"<tr><td colspan='3' class='muted'>{_esc(L['no_data'])}</td></tr>"
        dns_list = ", ".join(str(x) for x in _as_list(net_proxy.get("dns_servers"))) or "-"
        proxy_srv = str(net_proxy.get("proxy_server") or "-")
        parts.append(
            f"<h3>{_esc(L['net_ext_title'])} ({len(ext_recs)})</h3>"
            f"<div class='table-wrap'><table><thead><tr><th>{_esc(L['col_process'])}</th>"
            f"<th>{_esc(L['col_remote'])}</th><th>{_esc(L['col_domain'])}</th>"
            f"<th>{_esc(L['col_hits'])}</th></tr></thead><tbody>{n_rows}</tbody></table></div>"
            f"<h3>{_esc(L['net_listen_title'])} ({len(net_listen)})</h3>"
            f"<div class='table-wrap'><table><thead><tr><th>{_esc(L['col_process'])}</th>"
            f"<th>{_esc(L['col_bind'])}</th><th>{_esc(L['col_scope'])}</th></tr></thead><tbody>{l_rows}</tbody></table></div>"
            f"<h3>{_esc(L['net_proxy_title'])}</h3>"
            f"<p class='mono muted'>Proxy: {_esc(proxy_srv)} | DNS: {_esc(dns_list)}</p>"
        )
    else:
        parts.append(f"<h3>{_esc(L['net_ext_title'])}</h3><div class='empty-state'>{_esc(L['module_not_run_msg'])}</div>")

    return "\n".join(parts)


def _build_event_summary_html(
    L: Dict[str, str],
    included: bool,
    ev_d: Dict[str, Any],
    sess: Dict[str, Any],
) -> str:
    if not included:
        return f'<div class="empty-state">{_esc(L["module_not_run_msg"])}</div>'
    boots = int(sess.get("boot_count") or sess.get("startup_count") or 0)
    shutdowns = int(sess.get("shutdown_count") or sess.get("reboot_count") or 0)
    phys = int(sess.get("physical_logon_count") or sess.get("local_logon_count") or 0)
    remote = int(sess.get("remote_logon_count") or ev_d.get("rdp_logon_count") or 0)
    failed = int(ev_d.get("failed_logon_count") or 0)
    clears = int(ev_d.get("log_cleared_count") or 0)
    return f"""
    <div class="kpi-grid">
      <div class="kpi"><div class="label">{_esc(L["boot_count"])}</div><div class="val">{boots}</div></div>
      <div class="kpi"><div class="label">{_esc(L["shutdown_count"])}</div><div class="val">{shutdowns}</div></div>
      <div class="kpi"><div class="label">{_esc(L["physical_logons"])}</div><div class="val">{phys}</div></div>
      <div class="kpi"><div class="label">{_esc(L["remote_logons"])}</div><div class="val">{remote}</div></div>
      <div class="kpi kpi-high"><div class="label">{_esc(L["failed_logons"])}</div><div class="val">{failed}</div></div>
      <div class="kpi kpi-crit"><div class="label">{_esc(L["log_clears"])}</div><div class="val">{clears}</div></div>
    </div>
    """


def _build_usb_section_html(
    L: Dict[str, str],
    included: bool,
    usb_sessions: List[Dict[str, Any]],
) -> str:
    if not included:
        return f'<div class="empty-state">{_esc(L["module_not_run_msg"])}</div>'
    if not usb_sessions:
        return f'<div class="empty-state">{_esc(L["no_data"])}</div>'

    rows: List[str] = []
    for s in usb_sessions[:100]:
        label = (
            s.get("device_label")
            or s.get("friendly_name")
            or " ".join(p for p in (str(s.get("brand") or ""), str(s.get("model") or "")) if p).strip()
            or "-"
        )
        serial = s.get("serial_id") or s.get("serial") or s.get("device_instance_id") or "-"
        plugged_in = s.get("plugged_in_at") or s.get("connected_at") or "-"
        unplugged = s.get("unplugged_at") or s.get("disconnected_at") or ""
        status = str(s.get("status") or "")
        out_disp = unplugged if unplugged else (L["usb_still_attached"] if status == "still_attached" else (status or "-"))
        badge_cls = "badge-low" if status == "still_attached" else "badge-info"
        rows.append(
            f"<tr><td><strong>{_esc(label)}</strong></td>"
            f"<td class='mono'>{_esc(serial)}</td>"
            f"<td class='mono'>{_esc(plugged_in)}</td>"
            f"<td><span class='badge {badge_cls}'>{_esc(out_disp)}</span></td></tr>"
        )
    return f"""
    <div class="table-wrap"><table><thead><tr>
      <th>{_esc(L["col_usb_device"])}</th><th>{_esc(L["col_usb_serial"])}</th>
      <th>{_esc(L["col_usb_in"])}</th><th>{_esc(L["col_usb_out"])}</th>
    </tr></thead><tbody>{"".join(rows)}</tbody></table></div>
    """


def _build_phase5a_section_html(
    *,
    L: Dict[str, str],
    posture_audit: Optional[Dict[str, Any]] = None,
    process_tree: Optional[Dict[str, Any]] = None,
    ioc_sweep: Optional[Dict[str, Any]] = None,
    rmm_remnants: Optional[Dict[str, Any]] = None,
    sigma_detections: Optional[Dict[str, Any]] = None,
) -> str:
    """Render an XSS-safe summary card for Phase 1-4 extended DFIR modules when any is present."""
    subcards: List[str] = []

    if isinstance(posture_audit, dict) and posture_audit:
        checks = [
            c for c in _as_list(posture_audit.get("checks") or posture_audit.get("controls") or posture_audit.get("findings"))
            if isinstance(c, dict)
            and (
                str(c.get("status") or c.get("result") or "").strip().lower()
                in ("fail", "failed", "warn", "warning", "risk", "critical", "high", "non_compliant")
                or c.get("passed") is False
            )
        ]
        rows = "".join(
            f"<tr><td><span class='badge {_sev_badge_class(str(c.get('severity') or 'Medium'))}'>"
            f"{_esc(str(c.get('status') or 'fail').upper())}</span></td>"
            f"<td><strong>{_esc(c.get('name') or c.get('title') or '-')}</strong></td>"
            f"<td>{_esc(c.get('detail') or c.get('message') or c.get('description') or '-')}</td></tr>"
            for c in checks[:15]
        ) or f"<tr><td colspan='3' class='muted'>{_esc(L['no_data'])}</td></tr>"
        subcards.append(
            f"<div class='subcard'><h3>{_esc(L['ext_posture_title'])} ({len(checks)})</h3>"
            f"<div class='table-wrap'><table><thead><tr><th>{_esc(L['col_state'])}</th>"
            f"<th>{_esc(L['col_name'])}</th><th>{_esc(L['col_evidence'])}</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></div></div>"
        )

    if isinstance(process_tree, dict) and process_tree:
        susp_nodes = [n for n in _as_list(process_tree.get("suspicious_nodes")) if isinstance(n, dict)]
        if not susp_nodes:
            stack = list(_as_list(process_tree.get("roots") or process_tree.get("tree") or process_tree.get("nodes")))
            while stack and len(susp_nodes) < 15:
                node = stack.pop(0)
                if not isinstance(node, dict):
                    continue
                if node.get("is_suspicious") or node.get("suspicious") or node.get("suspicious_reasons"):
                    susp_nodes.append(node)
                stack.extend(_as_list(node.get("children")))
        rows = "".join(
            f"<tr><td class='mono'>{_esc(n.get('name') or '-')} (PID {_esc(n.get('pid') or '-')}, PPID {_esc(n.get('ppid') or '-')})</td>"
            f"<td class='mono'>{_esc(n.get('cmdline') or n.get('command_line') or '-')}</td></tr>"
            for n in susp_nodes[:15]
        ) or f"<tr><td colspan='2' class='muted'>{_esc(L['no_data'])}</td></tr>"
        subcards.append(
            f"<div class='subcard'><h3>{_esc(L['ext_ptree_title'])} ({len(susp_nodes)})</h3>"
            f"<div class='table-wrap'><table><thead><tr><th>{_esc(L['col_process'])}</th>"
            f"<th>{_esc(L['col_command'])}</th></tr></thead><tbody>{rows}</tbody></table></div></div>"
        )

    if isinstance(ioc_sweep, dict) and ioc_sweep:
        matches = [m for m in _as_list(ioc_sweep.get("matches") or ioc_sweep.get("hits")) if isinstance(m, dict)]
        matches.sort(key=lambda m: -_SEVERITY_RANK.get(str(m.get("severity") or m.get("level") or "medium").lower(), 1))
        rows = "".join(
            f"<tr><td><span class='badge {_sev_badge_class(str(m.get('severity') or m.get('level') or 'Medium'))}'>"
            f"{_esc(m.get('severity') or m.get('level') or 'Medium')}</span></td>"
            f"<td class='mono'>{_esc(m.get('ioc_type') or m.get('type') or '-')}</td>"
            f"<td class='mono'>{_esc(m.get('ioc_value') or m.get('indicator') or m.get('value') or '-')}</td>"
            f"<td>{_esc(m.get('detail') or m.get('evidence') or '-')}</td></tr>"
            for m in matches[:15]
        ) or f"<tr><td colspan='4' class='muted'>{_esc(L['no_data'])}</td></tr>"
        subcards.append(
            f"<div class='subcard'><h3>{_esc(L['ext_ioc_title'])} ({len(matches)})</h3>"
            f"<div class='table-wrap'><table><thead><tr><th>{_esc(L['col_severity'])}</th>"
            f"<th>Type</th><th>IOC</th><th>{_esc(L['col_evidence'])}</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></div></div>"
        )

    if isinstance(rmm_remnants, dict) and rmm_remnants:
        tools = [t for t in _as_list(rmm_remnants.get("tools") or rmm_remnants.get("detected_tools") or rmm_remnants.get("remnants")) if isinstance(t, dict)]
        rows = "".join(
            f"<tr><td><strong>{_esc(t.get('tool_name') or t.get('name') or '-')}</strong></td>"
            f"<td>{_esc(t.get('category') or 'rmm')}</td>"
            f"<td><span class='badge badge-medium'>{_esc(t.get('status') or '-')}</span></td>"
            f"<td class='mono'>{_esc(', '.join(str(x) for x in _as_list(t.get('mitre_techniques'))) or '-')}</td>"
            f"<td class='mono'>{_esc(t.get('evidence') if isinstance(t.get('evidence'), str) else '; '.join(str(x) for x in _as_list(t.get('evidence'))[:3]))}</td></tr>"
            for t in tools[:15]
        ) or f"<tr><td colspan='5' class='muted'>{_esc(L['no_data'])}</td></tr>"
        subcards.append(
            f"<div class='subcard'><h3>{_esc(L['ext_rmm_title'])} ({len(tools)})</h3>"
            f"<div class='table-wrap'><table><thead><tr><th>Tool</th><th>{_esc(L['col_category'])}</th>"
            f"<th>{_esc(L['col_state'])}</th><th>{_esc(L['col_mitre'])}</th><th>{_esc(L['col_evidence'])}</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></div></div>"
        )

    if isinstance(sigma_detections, dict) and sigma_detections:
        dets = [d for d in _as_list(sigma_detections.get("detections") or sigma_detections.get("matches")) if isinstance(d, dict)]
        dets.sort(key=lambda d: -_SEVERITY_RANK.get(str(d.get("level") or d.get("severity") or "medium").lower(), 1))
        banners: List[str] = []
        ac = _as_dict(sigma_detections.get("attack_chain"))
        if ac.get("detected"):
            banners.append(
                f"<p><span class='badge badge-critical'>{_esc(L['ext_attack_chain'])}</span> "
                f"{_esc(ac.get('chain_summary') or '')}</p>"
            )
        cov = _as_dict(sigma_detections.get("coverage"))
        if int(cov.get("rules_blind_count") or 0) > 0:
            miss = ", ".join(str(x) for x in _as_list(cov.get("missing_sources") or cov.get("missing_telemetry")))
            banners.append(
                f"<p><span class='badge badge-medium'>{_esc(L['ext_blind_spots'])}: {_esc(cov.get('rules_blind_count'))}</span> "
                f"{_esc(miss)}</p>"
            )
        rows = "".join(
            f"<tr><td><span class='badge {_sev_badge_class(str(d.get('level') or d.get('severity') or 'Medium'))}'>"
            f"{_esc(d.get('level') or d.get('severity') or 'Medium')}</span></td>"
            f"<td><strong>{_esc(d.get('title') or '-')}</strong></td>"
            f"<td class='mono'>{_esc(d.get('source_module') or '-')}</td>"
            f"<td class='mono'>{_esc(', '.join(str(x) for x in _as_list(d.get('mitre_techniques'))) or '-')}</td>"
            f"<td class='mono'>{_esc(str(d.get('evidence') or '-')[:220])}"
            f"{('<br>Decoded: ' + _esc(str(d.get('decoded_payload'))[:300])) if d.get('decoded_payload') else ''}</td></tr>"
            for d in dets[:15]
        ) or f"<tr><td colspan='5' class='muted'>{_esc(L['no_data'])}</td></tr>"
        subcards.append(
            f"<div class='subcard'><h3>{_esc(L['ext_sigma_title'])} ({len(dets)})</h3>"
            f"{''.join(banners)}"
            f"<div class='table-wrap'><table><thead><tr><th>{_esc(L['col_severity'])}</th>"
            f"<th>{_esc(L['col_name'])}</th><th>{_esc(L['col_st_source'])}</th>"
            f"<th>{_esc(L['col_mitre'])}</th><th>{_esc(L['col_evidence'])}</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></div></div>"
        )

    if not subcards:
        return ""

    return (
        f"\n  <section class=\"card\">\n"
        f"    <h2>{_esc(L['sec_phase5a'])}</h2>\n"
        f"    <div class=\"swiss-grid\">{''.join(subcards)}</div>\n"
        f"  </section>\n"
    )
