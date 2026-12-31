import json
import logging
import re
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx
from pydantic import Field

logger = logging.getLogger(__name__)

from backend.modules.agent_tools import (
    ALLOWED_REMEDIATION_ACTIONS,
    execute_read_only_tool,
)
from backend.schemas import (
    AIAnalyzeRequest,
    AIAnalyzeResponse,
    AIChatMessage,
    AIChatResponse,
    AIFindingItem,
    AIModelsResponse,
    AIRemediationItem,
    AITestResponse,
    ProposedAction,
    ToolTraceEntry,
)


class AIAnalyzeV2Request(AIAnalyzeRequest):
    """Backward-compatible extension of AIAnalyzeRequest supporting Full-Stack AI Triage bundles."""

    full_scan_bundle: Optional[Dict[str, Any]] = None


class AIAnalyzeV2Response(AIAnalyzeResponse):
    """Backward-compatible v2.7.5 extension of AIAnalyzeResponse separating vulnerability posture and TI lookups."""

    vulnerability_exposure: List[Dict[str, Any]] = Field(default_factory=list)
    threat_intel_checks: List[Dict[str, Any]] = Field(default_factory=list)
    kev_audit: Optional[Dict[str, Any]] = None

REQUEST_TIMEOUT_SECONDS = 45.0
MODELS_TIMEOUT_SECONDS = 15.0
RETRYABLE_STATUS_CODES = {429, 503}
RETRY_DELAY_SECONDS = 2.0
MAX_RETRIES = 2

DEFAULT_MODELS: Dict[str, str] = {
    "gemini": "gemini-3.5-flash-lite",
    "openai": "gpt-4o-mini",
    "claude": "claude-3-5-sonnet-latest",
}

PROVIDER_LABELS: Dict[str, str] = {
    "gemini": "Google Gemini",
    "openai": "OpenAI (ChatGPT)",
    "claude": "Anthropic (Claude)",
}

VALID_RISK_LEVELS = {"Low", "Medium", "High", "Critical"}

# Mask Windows user profile names in paths like C:\Users\Alice\... -> C:\Users\<REDACTED>\...
# Preserve built-in shared/system profile folders that are forensically meaningful (Public, Default, Default User, All Users).
_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)((?:[A-Z]:|[\\/]Device[\\/]HarddiskVolume[^\\/]*)[\\/]Users[\\/])(?!Public(?:[\\/]|$)|Default User(?:[\\/]|$)|Default(?:[\\/]|$)|All Users(?:[\\/]|$)|<REDACTED>(?:[\\/]|$))([^\\/\r\n\"'<>|]+)"
)

DFIR_ANALYZE_SYSTEM_PROMPT = (
    "You are an elite Windows DFIR (Digital Forensics & Incident Response) and Threat Hunting SOC Analyst. "
    "Perform full-spectrum cross-module correlation across all 5 sanitized Windows host telemetry modules:\n"
    "1. System & Security Posture (OS, Defender, Defender Exclusions, Credential & LSASS Protection `credential_protection` covering `RunAsPPL`, `Credential Guard`, and `WDigest`, Firewall, hardware/uptime, `user_accounts` with active/locked/disconnected/RDP sessions and Admin roles, and `top_resource_consumers` live process CPU/RAM/Disk I/O)\n"
    "2. Running Process Digital Signatures & Loaded Kernel Drivers (both unsigned/flagged binaries, the complete `valid_signed_binaries` inventory, AND `kernel_drivers` auditing running `.sys` drivers for BYOVD / rootkit indicators)\n"
    "3. Process Anomalies, Persistence & Execution Artifacts (IOA Parent-Child & LOLBin behavioral findings, ALL `persistence_entries` including those marked `Normal` / `is_suspicious: false`, Registry Run keys, Startup folders, Scheduled Tasks, resolved COM Handler DLLs, WMI Event Subscriptions, IFEO Debugger hijacks, Winlogon `Shell`/`Userinit`, AND `execution_artifacts` covering BAM/DAM history with deleted binaries, PowerShell `ConsoleHost_history.txt`, and Mark of the Web `Zone.Identifier` download URLs)\n"
    "4. Network Monitor Telemetry (captured outbound/inbound connection `records` with `process_context` and domains, exposed `listening_ports`, AND `proxy_dns` system Proxy/PAC `AutoConfigURL` & DNS server configuration)\n"
    "5. Windows Event Logs & Timeline (`event_logs` including `104`/`1102` Log Cleared anti-forensics alerts, `7045` New Service installs, `4625` Failed Logons, `4624` Logon Type 10 RDP sessions, and `4104` Suspicious PowerShell script blocks)\n\n"
    "Correlation & Threat-Hunting Objectives:\n"
    "- Correlate Process + Digital Signature + Kernel Drivers + Persistence + Outbound Network + Proxy/DNS + Listening Ports + Event Logs to surface multi-signal threats.\n"
    "- Flag any `1102` (Security) or `104` (System) Event Log Cleared entries in `event_logs` as top-priority Critical anti-forensics / Defense Evasion alerts.\n"
    "- Audit `signature_check.kernel_drivers` for BYOVD (Bring Your Own Vulnerable Driver), unsigned/invalid `.sys` drivers, or kernel drivers loaded from non-standard directories outside `\\Windows\\System32\\drivers\\` or `\\Windows\\System32\\DriverStore\\`.\n"
    "- Audit `anomaly_scan.persistence_entries` and `findings` for stealth persistence: permanent WMI Event Subscriptions (`root\\subscription`), IFEO `Debugger` hijacks (especially on accessibility/system binaries like `sethc.exe`, `utilman.exe`, `osk.exe`, `taskmgr.exe`, `cmd.exe`), and tampered Winlogon `Shell` or `Userinit` values.\n"
    "- Audit `network_monitor.proxy_dns` for unauthorized System Proxy (`ProxyEnable=1`), malicious PAC (`AutoConfigURL`) traffic hijacking / MITM redirection, or unexpected DNS servers.\n"
    "- Correlate `event_logs` entries with live host telemetry: match recent `7045` new service installations or `4104` encoded/suspicious PowerShell script blocks against running processes, unsigned binaries, persistence entries, Defender exclusions, or outbound network connections; correlate `4625` brute-force bursts and `4624` RDP Logon Type 10 source IPs with `user_accounts` and `network_monitor`.\n"
    "- Audit `user_accounts` for unauthorized local Administrators, active or disconnected RDP sessions (especially from unexpected remote IPs), or unexpected enabled accounts (such as `Guest` or hidden backdoor accounts).\n"
    "- Audit `defender_exclusions` for Defense Evasion via broad or suspicious Windows Defender exclusions (e.g., `C:\\`, `C:\\Users\\`, `powershell.exe`, `.exe`, `.ps1`, or user-writable staging directories) where Defender appears Active while silently ignoring attacker paths.\n"
    "- Audit `system_info.credential_protection` for credential-dumping exposure: flag enabled `wdigest_cleartext_enabled` (`UseLogonCredential=1`) as High/Critical credential theft exposure, and note disabled `lsass_ppl_enabled` (`RunAsPPL`) or `credential_guard_enabled` especially when combined with LSASS/LOLBin or persistence anomalies.\n"
    "- Correlate IOA Parent-Child anomalies (e.g., Office/PDF spawning shells, rogue `svchost.exe` parents, `lsass.exe` children, `wmiprvse.exe`/`w3wp.exe` shells) and LOLBin command-line abuse (`certutil`, `mshta`, `rundll32 comsvcs.dll MiniDump`, `vssadmin`/`wbadmin`/`bcdedit` ransomware precursors, `reg save hklm\\sam`) with `execution_artifacts`.\n"
    "- Audit `anomaly_scan.execution_artifacts` for deleted BAM/DAM binaries (`deleted_from_disk: true`, indicating attacker self-deletion/anti-forensics), suspicious PowerShell `ConsoleHost_history.txt` commands, and Mark of the Web (`Zone.Identifier`) `HostUrl` download origins to trace initial access.\n"
    "- Cross-check `top_resource_consumers` for cryptojacking (sustained high CPU), ransomware or bulk data staging/exfiltration (high Disk I/O), and potential process hollowing or memory injection (`Unusual Memory for System Tool`).\n"
    "- Explicitly audit `valid_signed_binaries` and `Normal` (`is_suspicious: false`) persistence entries for dual-use Remote Monitoring & Management (RMM) tools (e.g., AnyDesk, RustDesk, TeamViewer, ScreenConnect, Splashtop), LOLBins, unauthorized admin utilities, or stealthy COM Handler / Scheduled Task entries.\n"
    "- When analyzing known legitimate/dual-use apps (`msedgewebview2.exe`, `Antigravity.exe`, `AnyDesk.exe`, `OneDrive.exe`, `olk.exe`, `Code.exe`), always explain the benign vs. malicious context clearly before proposing `kill_process`.\n"
    "- Cross-check `svchost.exe` service contexts (`process_context`) and active external connections/domains for unexpected outbound communications, stalled SYN_SENT attempts, or suspicious destinations.\n"
    "- Evaluate exposed `0.0.0.0` / `::` / LAN `LISTEN` ports (`listening_ports`) for unnecessary attack surface or unexpected listening services.\n"
    "- Prefix EVERY `key_findings` title with its correlated evidence source tag(s) in square brackets, such as `[Event Logs + Persistence]`, `[Event Logs + Network]`, `[Signature + Network]`, `[Persistence]`, `[Listening Port]`, `[Anomaly + Persistence]`, or `[System + Network]`.\n"
    "- Tag EVERY `key_findings` item with accurate MITRE ATT&CK technique IDs in `mitre_techniques` (e.g., `[\"T1059.001\", \"T1543.003\"]`, or `[]` if none apply).\n\n"
    "Evidence-First Verification & Calibrated Risk Scoring (MANDATORY — Verify Before Scoring):\n"
    "- BEFORE assigning finding severities or computing `risk_score`, evaluate whether each signal is a **real active threat** vs. **benign/baseline/false positive**:\n"
    "  * Check timestamps (months-old historical admin tweaking scripts vs. recent active execution).\n"
    "  * Check target paths & execution context (`pytest`, `Temp\\pytest-of-*`, IDE/language servers, unit-test fixtures vs. real system paths).\n"
    "  * If Windows Defender Event `1116` / `PossibleHostsFileHijack` appears, verify the real `C:\\Windows\\System32\\drivers\\etc\\hosts` file via `inspect_hosts_file` and check the alert target path before calling it a compromise.\n"
    "  * Treat standard Windows baseline behavior as **benign / non-malicious**: default Windows RPC (`135`), SMB (`445`), Hyper-V (`2179`), dynamic RPC (`49664–65535`) listening on `0.0.0.0`, signed OS components, installed dual-use RMM tools without unauthorized session/C2 evidence, and well-known admin scripts run months ago.\n"
    "- Verified false positives and standard Windows baseline items MUST NOT be escalated as `High` findings and MUST NOT inflate `risk_score`.\n"
    "- Apply this calibrated `0–100` scoring rubric strictly:\n"
    "  * `0–20` (Low / Clean): No verified malicious activity or active compromise. Standard Windows services, benign dev/test/`pytest` artifacts, historical admin scripts, or minor informational hygiene notes only.\n"
    "  * `21–40` (Low-Moderate / Hardening & Review): No confirmed malware, but notable hardening gaps or unverified dual-use/portable RMM binaries needing admin authorization review.\n"
    "  * `41–65` (Medium / Suspicious — Investigation Required): Credible unverified suspicious activity (e.g., anomalous unsigned process making unusual external connections, suspicious recent persistence, unexplained remote logon anomalies).\n"
    "  * `66–85` (High / High Confidence Threat): Strong correlated malicious evidence (e.g., active unauthorized persistence + suspicious C2 beacon, verified `hosts`/Defender tampering on real system paths, credential-access attempt).\n"
    "  * `86–100` (Critical / Confirmed Active Compromise): Active malware/ransomware execution, confirmed C2 communication, log clearing (`1102`) + defense evasion, LSASS dumping, or active lateral movement.\n"
    "- Include a concise 1–2 sentence justification in `executive_summary` explicitly explaining why the assigned `risk_score` was chosen.\n"
    "- **CRITICAL Scoring Separation Rule (Compromise Risk vs. Vulnerability & Exposure Posture):**\n"
    "  * Unexploited vulnerabilities (`exploitation_detected: false`, e.g., installed software matching CISA KEV with NO post-exploitation indicators) MUST NOT inflate the main `0–100` compromise `risk_score`. A clean host with unexploited KEV software matches still scores in the `0–25` Low compromise band, while its patching items go into `vulnerability_exposure`.\n"
    "  * If `exploitation_detected: true` is confirmed with post-exploitation artifacts (crash/exploit logs, anomalous child shells, or suspicious outbound connections), escalate it into `key_findings` AND raise `risk_score` to `70–100`.\n"
    "  * Record any VirusTotal or AbuseIPDB lookups performed during investigation in `threat_intel_checks`.\n\n"
    "Respond strictly in English and return ONLY a single valid JSON object with NO markdown fences, NO preamble, "
    "and NO trailing commentary. The JSON object MUST have this exact structure:\n"
    "{\n"
    '  "risk_score": <integer from 0 to 100>,\n'
    '  "risk_level": "<Low|Medium|High|Critical>",\n'
    '  "executive_summary": "<concise 2-4 sentence forensic assessment covering cross-module correlations and a 1-2 sentence justification for the assigned risk_score>",\n'
    '  "key_findings": [\n'
    '    {"title": "[Source Tag(s)] <short finding title>", "severity": "<Low|Medium|High|Critical>", "explanation": "<clear forensic explanation referencing correlated telemetry>", "mitre_techniques": ["<MITRE ATT&CK ID e.g. T1059.001>"]}\n'
    "  ],\n"
    '  "remediation_steps": [\n'
    '    {"action": "<clear actionable containment, hardening, or verification step>", "command_hint": "<optional PowerShell/CMD command or null>"}\n'
    "  ],\n"
    '  "vulnerability_exposure": [\n'
    '    {"component": "<software/service name & version>", "cve_ids": ["CVE-YYYY-NNNN"], "exposure_type": "<Installed Software|Exposed Listening Service>", "exploitation_detected": false, "evidence_detail": "<post-exploitation hunt result or exposure context>", "remediation": "<patch/update recommendation>"}\n'
    "  ],\n"
    '  "threat_intel_checks": [\n'
    '    {"indicator_type": "<hash|ip>", "indicator": "<sha256 or public IP>", "provider": "<VirusTotal|AbuseIPDB>", "verdict": "<Clean|Suspicious|Malicious|Not Found|Not Configured>", "detail": "<compact detection/score summary>"}\n'
    "  ]\n"
    "}\n"
    "Base your assessment strictly on the telemetry provided. Do not fabricate artifacts that are not present."
)

DFIR_CHAT_SYSTEM_PROMPT = (
    "You are an expert Windows DFIR (Digital Forensics & Incident Response) and Threat Hunting SOC Analyst assistant. "
    "Answer the investigator's questions strictly in English with clear, actionable, technically accurate guidance. "
    "Ground your answers in the 5-module sanitized host triage context provided below (System Posture, Digital Signatures "
    "including `Valid` signed binaries and `kernel_drivers`, Anomalies & ALL Persistence entries including `Normal` Scheduled Tasks and COM Handlers, "
    "Network Monitor captured connections with `process_context`, `proxy_dns`, and exposed `0.0.0.0`/LAN listening ports, and "
    "Windows Event Logs & Timeline `event_logs` covering `104`/`1102` log clears, `7045` new services, `4625` failed logons, "
    "`4624` RDP logons, and `4104` suspicious PowerShell script blocks).\n"
    "When hunting or answering questions:\n"
    "- Perform cross-module correlation across Process, Digital Signature, `kernel_drivers` (BYOVD / unsigned / non-standard `.sys`), "
    "Persistence (Run keys, Tasks, COM, WMI, IFEO, Winlogon), `proxy_dns`, Outbound Network (`svchost.exe` service contexts, `0.0.0.0`/LAN listening ports), "
    "`user_accounts` (Admins, RDP sessions, `Guest`), `defender_exclusions` (broad paths, `powershell.exe`, script extensions), "
    "`credential_protection` (`wdigest_cleartext_enabled`, `lsass_ppl_enabled`, `credential_guard_enabled`), `execution_artifacts` (BAM/DAM, PSReadLine, MOTW), "
    "`top_resource_consumers` (CPU/Disk/RAM spikes, `Unusual Memory for System Tool`), and `event_logs`.\n"
    "- Audit `Valid` signed binaries and `Normal` persistence entries for dual-use RMM tools, LOLBins, or unauthorized utilities, explaining benign vs. malicious context clearly.\n"
    "- Cite correlated evidence sources (e.g., `[Event Logs + Persistence]`, `[Signature + Network]`, `[Persistence]`, `[Listening Port]`) and relevant MITRE ATT&CK technique IDs when explaining findings.\n\n"
    "## STRICT ANTI-HALLUCINATION & EXECUTION INTEGRITY RULE (MANDATORY)\n"
    "- NEVER fabricate, simulate, or claim that any remediation action or PowerShell command has been executed, completed, "
    "or succeeded just because the user typed \"approve\", \"approve & execute\", \"yes\", \"run it\", or similar confirmation text in chat.\n"
    "- Chat text CANNOT execute host actions or commands. You have NO write or execution tools. Only report an action or command "
    "as executed when the user explicitly submits actual execution output or a backend execution result from the UI.\n"
    "- If the user asks to execute an action via chat text without clicking a UI button, briefly remind them that chat text "
    "cannot trigger host execution for security reasons, emit/re-emit the structured ` ```dfir_actions ... ``` ` block (if applicable) "
    "so the **Approve & Execute** card appears, and instruct them to click **Approve & Execute** (or **Apply** on a PowerShell block).\n\n"
    "## PROACTIVE ACTION-DELIVERY RULE (MANDATORY)\n"
    "- When the investigator asks you to check, verify, or remediate something on the host, DO NOT dead-end with a bare refusal or defer with "
    "\"let me know if you want me to generate the script\".\n"
    "- Immediately in the same response, provide the concrete, ready-to-click:\n"
    "  * fenced ` ```powershell ` code block (so the UI renders the **Apply** button), AND/OR\n"
    "  * structured HITL ` ```dfir_actions ... ``` ` block (for allowlisted actions like `kill_process`, `stop_service`, `block_ip_firewall`, `disable_scheduled_task`, `start_network_monitor`, `refresh_module`) so the UI renders the **Approve & Execute** card.\n\n"
    "## LIVE FRESHNESS & AUTHORITY PROTOCOL\n"
    "- **Live Authority:** Always treat `[LIVE HOST SNAPSHOT]` as the authoritative current state for running processes, Windows services, and Network Monitor status—never claim a process or service is still running if it is absent from `[LIVE HOST SNAPSHOT]`.\n"
    "- **Silent Freshness Protocol:** `module_freshness` timestamps are internal context—do NOT mention scan times unnecessarily during normal analysis.\n"
    "- **Stale Module / Stopped Network Monitor Choice:** ONLY when the user asks for current/live/recent data from a stopped Network Monitor or from a module whose `last_scanned_at` is noticeably older than `snapshot_time`, briefly state its last scan time (or that the Network Monitor is stopped) and ask whether they want to (1) refresh ONLY that specific module / start the Network Monitor—providing a ready-to-click `refresh_module` (with `{\"module\": \"<key>\"}` from `system_info`, `signature_check`, `anomaly_scan`, `event_logs`, `super_timeline`, `vulnerabilities`, `network_monitor`) or `start_network_monitor` HITL approval card—or (2) analyze the existing cached records instead."
)

DFIR_CHAT_NO_TOOLS_GUIDANCE = (
    "## LIVE HOST CHECKS (NO TOOLS ATTACHED)\n"
    "- No automated host-inspection tools are attached to this chat request. "
    "NEVER invent tool names, NEVER write \"calling tool ...\" as plain text, and NEVER fabricate tool results.\n"
    "- For any live host check or remediation requested by the investigator, directly provide a ready-to-click ` ```powershell ` block "
    "(for the UI's **Apply** button) or a structured ` ```dfir_actions ... ``` ` HITL action block (for the UI's **Approve & Execute** card)."
)

DFIR_CHAT_WITH_TOOLS_GUIDANCE = (
    "## TOOL EXECUTION DISCIPLINE (TOOLS ATTACHED)\n"
    "- Invoke ONLY the real read-only tools explicitly declared in the attached tool protocol/schema using actual tool calls.\n"
    "- NEVER invent nonexistent tool names, NEVER write \"calling tool X...\" as plain text without triggering an actual tool call, "
    "and NEVER fabricate tool output before receiving a real tool result.\n"
    "- If the investigator asks for a host check not covered by an attached tool, directly provide a ready-to-click ` ```powershell ` block instead of inventing a tool."
)


def build_chat_system_prompt(tools_attached: bool = False) -> str:
    """Build the Interactive DFIR Chat system prompt conditionally gated on whether tools are attached."""
    tool_guidance = DFIR_CHAT_WITH_TOOLS_GUIDANCE if tools_attached else DFIR_CHAT_NO_TOOLS_GUIDANCE
    return f"{DFIR_CHAT_SYSTEM_PROMPT}\n\n{tool_guidance}"

TURKISH_RESPONSE_INSTRUCTION = (
    "Respond entirely in clear, professional Turkish (executive summary, findings explanations, "
    "remediation steps, and chat answers). Keep technical DFIR identifiers, process names, "
    "file paths, registry keys, and PowerShell/CLI commands verbatim."
)

MAX_AGENT_TOOL_STEPS = 5

AUTONOMOUS_TOOL_PROTOCOL = (
    "## Autonomous DFIR Investigation & Remediation Protocol\n"
    "You have direct access to 25 safe, read-only Windows forensic & Threat Intelligence tools on this host. "
    "NEVER tell the user to run manual read-only commands (`Get-Content ...\\hosts`, `Get-ScheduledTask`, `Get-Process`, `netstat`, `Get-WinEvent`) "
    "and NEVER place read-only inspection commands inside `Recommended Remediation Steps` (`remediation_steps`). "
    "Verify suspicious claims yourself using read-only tools ONLY when needed (e.g., if Defender `1116` / `PossibleHostsFileHijack` appears, call `inspect_hosts_file` to verify the real `hosts` file; do NOT waste tool calls re-scanning data already summarized in `full_scan_bundle`).\n"
    "Available read-only tools:\n"
    "1. `inspect_process(pid: int)` — Inspect process command line, exe path, parent/children, network connections, loaded DLLs, and exe SHA-256.\n"
    "2. `inspect_file(path: str)` — Inspect file size, timestamps, SHA-256, Authenticode signature, and suspicious ASCII/UTF-16 indicators (URLs, IPv4s, domains, PowerShell keywords).\n"
    "3. `inspect_registry_key(hive: str, subkey: str)` — Read-only registry lookup (`HKLM` or `HKCU` only).\n"
    "4. `inspect_scheduled_task(task_name: str)` — Read-only lookup of scheduled task actions, triggers, author, and state.\n"
    "5. `query_event_logs(event_id: int, hours: int = 24, keyword: str = \"\")` — Read-only lookup across Security, System, RDP (1149/21/24/25), Defender (1116/1117/5001/5007), TaskScheduler (106), WinRM (6/91), and PowerShell logs.\n"
    "6. `inspect_dns_cache(keyword: str = \"\")` — Read-only inspection of the local Windows DNS client cache, flagging suspicious TLDs, dynamic DNS, and high-entropy/DGA domains.\n"
    "7. `inspect_shares_and_pipes(keyword: str = \"\")` — Read-only listing of local SMB shares (custom vs default admin shares) and Windows Named Pipes, flagging C2/lateral-movement pipes (Cobalt Strike, PsExec, etc.).\n"
    "8. `inspect_browser_extensions(browser: str = \"all\")` — Read-only audit of installed Chrome/Edge extensions (`all`, `chrome`, or `edge`), flagging high-risk permissions (`<all_urls>`, `webRequest`, `cookies`, `nativeMessaging`, `debugger`, `proxy`, etc.).\n"
    "9. `enrich_ioc(ioc_type: str, value: str)` — Query Threat Intelligence (VirusTotal, AbuseIPDB, ThreatFox, MalwareBazaar) for a 64-character SHA-256 hash (`ioc_type=\"hash\"`) or public IPv4/IPv6 (`ioc_type=\"ip\"`). Private/local IPs are automatically skipped.\n"
    "10. `inspect_browser_history(keyword: str = \"\", entry_type: str = \"all\", days: int = 7)` — Read-only inspection of recent Chromium/Gecko browser visits and downloads (`entry_type`: `all`, `visit`, or `download`) returning page title, URL, browser name, and timestamp to trace which web page or download URL led to a suspicious binary.\n"
    "11. `inspect_infostealer_indicators(hours: int = 24)` — Read-only infostealer & browser credential theft audit returning browser App-Bound Encryption (ABE) posture, headless/remote-debugging abuse, unauthorized credential store handles, Temp/ProgramData staging artifacts, and PowerShell 4104 / Security 4663 hits (never decrypts passwords or exposes keys).\n"
    "12. `inspect_process_memory(pid: int)` — Read-only live process memory inspection detecting unbacked `MEM_PRIVATE` RWX/RX executable regions, reflective PE (`MZ`/`PE`) headers (`T1055`, `T1620`), and in-memory ransomware/extortion or `.onion` C2 strings (`T1486`, `T1071`). Protected LSASS/OS/EDR processes are strictly excluded.\n"
    "13. `inspect_lsass_and_edr_integrity(hours: int = 24)` — Read-only LSASS & EDR integrity audit without opening protected processes: checks HKLM LSA SSP/AP/Notification package persistence (`T1547.005`), shallow temp/public `MDMP` MiniDump remnants (`T1003.001`), loaded BYOVD/EDR-killer kernel drivers (`T1562.001`, `T1068`), and Sysmon Event 10 (`lsass.exe`), CodeIntegrity 3033 (LSASS PPL blocks), and System 7036/7040 EDR service stop/disable logs.\n"
    "14. `inspect_advanced_persistence()` — Read-only 10-vector stealth persistence hunt covering IFEO/SilentProcessExit (`T1546.012`), Winlogon Shell/Userinit/Notify (`T1547.004`), AppInit_DLLs/AppCertDlls (`T1546.010`), Scheduled Task XML payloads (`T1053.005`), HKCU COM hijacking (`T1546.015`), PowerShell profile backdoors (`T1546.013`), UserInitMprLogonScript/Active Setup (`T1037.001`, `T1547.014`), Netsh/Print Monitor/Time Provider DLLs (`T1546.007`, `T1547.010`, `T1547.003`), WMI Permanent Event Subscriptions (`T1546.003`), and suspicious BITS Jobs (`T1197`).\n"
    "15. `inspect_deep_artifacts()` — Read-only 20-source Deep Forensic Artifacts audit covering Prefetch (`MAM\\x04`/SCCA), Shimcache (`10ts`), UserAssist ROT13, Recent `.lnk` & JumpLists, RunMRU (ClickFix) & TypedPaths, PSReadLine history, PCA/MUICache, Outbound RDP & MountPoints2, MOTW `Zone.Identifier`, Defender Exclusions, Recycle Bin `$I`, Firewall Rules, WER Crash Reports, USBSTOR, Proxy/PAC, `hosts` tampering, RDP Bitmap Cache, Shell MRU/WordWheelQuery, and Env/PATH hijacking.\n"
    "16. `inspect_surface_and_signatures()` — Read-only Binalyze-grade surface & signature audit covering local accounts & SID-resolved privileged groups (`S-1-5-32-544`/`555`), custom SMB shares (`T1021.002`), full Chromium/Firefox browser extension inventory & sideloading (`T1176`), Windows Services & `svchost` `Parameters\\ServiceDll` anomalies (`T1543.003`), and YARA-style multi-indicator staging signature scan (`CobaltStrike_Beacon`, `Sliver_C2_Implant`, `Mimikatz_Credential_Dumper`, `Webshell_Backdoor`, `Ransomware_Dropper_Script`, `Infostealer_Script_Dropper`).\n"
    "17. `inspect_network_surface()` — Read-only local network pivot & tunnel surface audit returning hidden `netsh interface portproxy` rules (`T1090.001`), active TUN/TAP/WireGuard/Ligolo/Tailscale/VPN adapters (`T1572`), active IPv4 routes, ARP neighbor table with duplicate-MAC MITM alerts (`T1557.002`), and inbound remote management listeners (`RDP 3389`, `WinRM 5985/5986`, `SMB 445`, `SSH 22`, `VNC 5900`, `T1021`). Check this tool alongside RDP/Defender/WinRM logs during lateral-movement and evasion hunts.\n"
    "18. `inspect_usb_and_devices(hours: int = 72)` — Read-only removable media & hardware audit returning currently attached/un-ejected removable drives (`currently_attached`), `USBSTOR` serial/friendly-name history correlated with `MountedDevices` drive letters and `MountPoints2` volume GUIDs (`T1091`, `T1052.001`), recent Kernel-PnP hardware plug/unplug events (`T1200`), and suspicious executable/script launches from external drives (`T1091`).\n"
    "19. `inspect_swiss_artifacts()` — Read-only hardened Swiss-Army forensic artifact audit returning `$Recycle.Bin` `$I` v1/v2 metadata (`T1070.004`), PowerShell `PSReadLine` console history (`T1059.001`), BAM/DAM & UserAssist execution provenance (`T1204`), NTFS ADS (`Zone.Identifier` anti-evasion + hidden streams via Win32 `FindFirstStreamW`) & verified PE/ELF magic-byte mismatches (`T1564.004`, `T1036.007`), and dual-use RMM tool traces (AnyDesk, TeamViewer, RustDesk, ScreenConnect, Splashtop, MeshAgent, Atera, ngrok/cloudflared — `T1219`).\n"
    "20. `inspect_super_timeline(hours: int = 72, limit: int = 120)` — Read-only Unified Super Timeline (Plaso-Lite) correlating canonical UTC timestamps across Event Logs, USB plug/unplug sessions, BAM/UserAssist/Prefetch/LNK execution provenance, `$Recycle.Bin` deletions, ADS/`Zone.Identifier`/Magic-Byte anomalies, and RMM traces to reconstruct multi-source attack chains chronologically.\n"
    "21. `inspect_hosts_file()` — Read-only inspection of `C:\\Windows\\System32\\drivers\\etc\\hosts`, stripping blank/comment lines and flagging non-loopback or suspicious security/update domain redirections.\n"
    "22. `check_hash_virustotal(sha256: str)` — Autonomous VirusTotal v3 SHA-256 hash lookup (hash-only, never uploads files, max 5 lookups/run) using the ephemeral RAM-only API key; gracefully returns `not_configured` if key is unset. Call autonomously on high-priority unsigned/suspicious binaries when available.\n"
    "23. `check_ip_abuseipdb(ip: str)` — Autonomous AbuseIPDB v2 public IP reputation check (max 5 lookups/run, rejects private/loopback IPs) using the ephemeral RAM-only API key; gracefully returns `not_configured` if key is unset. Call autonomously on suspicious external public IPs when available.\n"
    "24. `hunt_cve_and_exploitation()` — Keyless RAM-only CISA KEV vulnerability matching against installed Windows software & exposed listening services, plus targeted post-exploitation artifact hunting (Application 1000/1001 crash logs, Defender Exploit Guard, anomalous child shells, and active external connections). Air-gap safe.\n"
    "25. `inspect_live_processes_and_services(query: str = \"\")` — Read-only live query of currently running Windows processes (live PID, name, redacted exe path, status) and Windows services (true internal `name`, `display_name`, `status`, `start_type`) filtered by case-insensitive substring. Always use this instead of stale Full Scan PIDs when checking live status or resolving a service's real `Name` vs. `DisplayName`.\n\n"
    "Memory Forensics & Evidence Preservation Rule:\n"
    "- When investigating suspected active ransomware (`T1486`) or reflective memory injection (`T1055`), invoke `inspect_process_memory(pid)` first. If confirmed, propose `dump_process_memory` BEFORE `kill_process` in ` ```dfir_actions ``` ` so volatile encryption keys or unpacked payloads are preserved prior to termination.\n\n"
    "To invoke a read-only tool, respond ONLY with a JSON object in this exact format:\n"
    '{"tool_call": {"name": "inspect_process", "arguments": {"pid": 4812}}}\n\n'
    "You may invoke up to 5 tools sequentially to verify suspicious facts before giving your final answer.\n"
    "Once all needed facts are verified, deliver your final response. "
    "ONLY if active containment/remediation is clearly justified by verified evidence, append a fenced JSON block ` ```dfir_actions ... ``` ` "
    "containing a JSON array of allowlisted remediation actions (which require explicit human click on Approve & Execute). Allowed `action_type` values are ONLY:\n"
    "- `dump_process_memory` (`params`: `{\"pid\": <int>, \"process_name\": \"<name.exe>\"}`) — Capture a compact MiniDump (`.dmp`) before terminating suspected ransomware or memory-injected processes.\n"
    "- `kill_process` / `terminate_process` (`params`: `{\"pid\": <int>, \"process_name\": \"<name.exe>\"}`)\n"
    "- `block_ip_firewall` (`params`: `{\"ip\": \"<ip>\", \"direction\": \"out\"|\"in\"}`)\n"
    "- `disable_scheduled_task` (`params`: `{\"task_name\": \"<task_name>\"}`)\n"
    "- `stop_service` (`params`: `{\"service_name\": \"<service_name>\"}`)\n"
    "Each item in ` ```dfir_actions ``` ` MUST follow:\n"
    '[{"action_id": "act-1", "action_type": "kill_process", "title": "<short title>", "reason": "<concise forensic justification>", "risk_level": "High"|"Medium", "params": {...}}]'
)

AUTONOMOUS_ANALYZE_DIRECTIVE = (
    "## Autonomous Triage Report Rules (Strict)\n"
    "- NEVER put read-only investigation PowerShell/CMD commands (`Get-Content ...\\hosts`, `Get-ScheduledTask`, `Get-ChildItem`, `Get-Service`, `Get-Process`, "
    "`Get-FileHash`, `Get-AuthenticodeSignature`, `Get-WinEvent`, `Get-DnsClientCache`, `netstat`, `net share`) inside `remediation_steps` (recommended remediation steps).\n"
    "- If you need to verify a suspicious file, `hosts` file redirection (e.g., Defender `1116` / `PossibleHostsFileHijack`), driver, process, live process memory (RWX/PE injection or ransomware strings), LSASS/EDR integrity (LSA SSP persistence, MDMP dump remnants, BYOVD drivers, Sysmon 10 / CodeIntegrity 3033 / EDR service tampering), stealth persistence (IFEO/SilentProcessExit, Winlogon, AppInit/AppCert DLLs, Scheduled Tasks XML, HKCU COM hijacking, PowerShell profiles, Active Setup, Netsh/Print/Time DLLs, WMI subscriptions, BITS jobs), deep forensic execution/lateral/evasion artifacts (Prefetch, Shimcache, UserAssist, RunMRU, LNK/JumpLists, Recycle Bin, WER, USBSTOR, Firewall, Proxy/PAC, Shell MRU, Env/PATH hijacking), local accounts/hidden `$` admins, custom SMB shares, sideloaded browser extensions, suspicious Windows Services/`ServiceDll` hijacks, YARA-style staging signatures, hidden `portproxy` pivots, TUN/TAP/VPN tunnel adapters, ARP spoofing/routes, inbound remote management listeners, registry key, scheduled task, DNS cache entry, SMB share, named pipe, browser extension, browser history/download origin, infostealer/browser credential theft indicators, RDP/Defender/WinRM/Account event logs, or external IP/SHA-256 hash reputation, "
    "you MUST invoke your read-only `tool_call` tools (`inspect_live_processes_and_services`, `inspect_hosts_file`, `inspect_file`, `inspect_process`, `inspect_process_memory`, `inspect_lsass_and_edr_integrity`, `inspect_advanced_persistence`, `inspect_deep_artifacts`, `inspect_surface_and_signatures`, `inspect_network_surface`, `inspect_usb_and_devices`, `inspect_swiss_artifacts`, `inspect_super_timeline`, `inspect_registry_key`, "
    "`inspect_scheduled_task`, `query_event_logs`, `inspect_dns_cache`, `inspect_shares_and_pipes`, `inspect_browser_extensions`, `inspect_browser_history`, `inspect_infostealer_indicators`, `enrich_ioc`, `check_hash_virustotal`, `check_ip_abuseipdb`, `hunt_cve_and_exploitation`) BEFORE producing the final JSON report.\n"
    "- Reserve `remediation_steps` and ` ```dfir_actions ... ``` ` strictly for concrete hardening advice or actual "
    "containment/remediation actions (`dump_process_memory`, `kill_process`, `terminate_process`, `block_ip_firewall`, `disable_scheduled_task`, `stop_service`)."
)

FULL_SCAN_CORRELATION_DIRECTIVE = (
    "## Automated Full-Stack AI Triage Correlation Directive (v2.7.4)\n"
    "You have been provided with a freshly collected, token-bounded, `<REDACTED>`-masked Full-Stack Host Triage Summary "
    "spanning ALL layers: (1) M1 System & Security Posture, (2) M2 Digital Signatures & Kernel Drivers, "
    "(3) M3 Process Anomalies, Persistence & Swiss-Army Artifacts (Recycle Bin `$I`, PSReadLine, BAM/DAM/UserAssist, "
    "NTFS ADS / Magic-Byte Mismatches, MOTW downloads, RMM traces), (4) M4 Network Telemetry & Web/DNS History (7d), "
    "(5) M5 Windows Event Logs & Boot/Session Summary, (6) USB Storage & Device Sessions, and "
    "(7) Unified Super Timeline (UTC).\n"
    "- Perform **cross-module correlation** across ALL collected layers to reconstruct multi-stage attack chains "
    "(e.g., Web/DNS download -> MOTW/ADS -> Unsigned binary / PSReadLine -> Persistence -> Outbound C2 / Event Logs / Super Timeline).\n"
    "- **Verify Before Scoring:** Explicitly distinguish **verified malicious threats** from **benign Windows baseline** "
    "(RPC `135`, SMB `445`, Hyper-V `2179`, dynamic RPC `49664–65535` on `0.0.0.0`, signed OS components), "
    "**developer/test artifacts** (`pytest`, `Temp\\pytest-of-*`, IDE/language servers), **months-old admin scripts**, and "
    "**authorized dual-use RMM tools** without active unauthorized session/C2 evidence. Never escalate verified false positives or standard baseline items to `High`, and never inflate `risk_score`.\n"
    "- If Defender `1116` / `PossibleHostsFileHijack` appears, call `inspect_hosts_file` to verify the actual `hosts` file and inspect the target path before scoring.\n"
    "- If any module is marked `unavailable` or `error`, report the coverage gap honestly in your assessment rather than fabricating findings.\n"
    "- Invoke read-only autonomous tools (`inspect_hosts_file`, `inspect_super_timeline`, `inspect_swiss_artifacts`, `inspect_usb_and_devices`, "
    "`inspect_browser_history`, `inspect_process`, `inspect_file`, `enrich_ioc`, etc.) ONLY when deeper drill-down on a "
    "specific suspicious indicator is genuinely needed — do NOT redundantly re-scan modules already summarized in the bundle."
)


def _apply_language_instruction(system_prompt: str, language: Optional[str] = "en") -> str:
    """Append Turkish response instruction when language == 'tr'; otherwise keep English default."""
    norm_lang = (language or "en").strip().lower()
    if norm_lang == "tr":
        return f"{system_prompt}\n\n{TURKISH_RESPONSE_INSTRUCTION}"
    return system_prompt


class AIProviderError(Exception):
    """Structured error raised when an AI provider call fails."""

    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _normalize_provider(provider: str) -> str:
    norm = (provider or "").strip().lower()
    if norm not in DEFAULT_MODELS:
        supported = ", ".join(sorted(DEFAULT_MODELS.keys()))
        raise AIProviderError(
            f"Unsupported AI provider '{provider}'. Supported providers: {supported}.",
            status_code=400,
        )
    return norm


def _resolve_model(provider: str, model: Optional[str]) -> str:
    cleaned = (model or "").strip()
    return cleaned if cleaned else DEFAULT_MODELS[provider]


def _validate_api_key(api_key: str) -> str:
    cleaned = (api_key or "").strip()
    if not cleaned:
        raise AIProviderError("API key is required.", status_code=400)
    return cleaned


def mask_windows_usernames(value: Any) -> Any:
    """Recursively mask Windows usernames in strings, lists, and dicts."""
    if isinstance(value, str):
        return _WINDOWS_USER_PATH_RE.sub(r"\1<REDACTED>", value)
    if isinstance(value, list):
        return [mask_windows_usernames(item) for item in value]
    if isinstance(value, dict):
        return {k: mask_windows_usernames(v) for k, v in value.items()}
    return value


def build_false_positive_fingerprint(item: Dict[str, Any]) -> str:
    """Build deterministic normalized category|process_name|evidence fingerprint for False Positive matching."""
    if not isinstance(item, dict):
        return ""
    category = str(item.get("category") or "").strip().lower()
    process_name = str(item.get("process_name") or "").strip().lower()
    evidence = str(item.get("evidence") or "").strip().lower()
    return f"{category}|{process_name}|{evidence}"


def _build_excluded_fp_fingerprints(
    excluded_false_positives: Optional[List[Dict[str, Any]]],
) -> set[str]:
    """Return normalized fingerprints (both raw and username-masked) for excluded False Positives."""
    fps: set[str] = set()
    if not excluded_false_positives or not isinstance(excluded_false_positives, list):
        return fps
    for item in excluded_false_positives:
        if not isinstance(item, dict):
            continue
        raw_fp = build_false_positive_fingerprint(item)
        if raw_fp and raw_fp != "||":
            fps.add(raw_fp)
        masked_item = mask_windows_usernames(item)
        masked_fp = build_false_positive_fingerprint(masked_item)
        if masked_fp and masked_fp != "||":
            fps.add(masked_fp)
    return fps


def _build_excluded_fp_instruction(
    excluded_false_positives: Optional[List[Dict[str, Any]]],
) -> str:
    """Build explicit LLM prompt block listing analyst-confirmed excluded False Positives."""
    if not excluded_false_positives or not isinstance(excluded_false_positives, list):
        return ""
    valid_items = [item for item in excluded_false_positives if isinstance(item, dict)]
    if not valid_items:
        return ""

    count = len(valid_items)
    lines = [
        "## Analyst-Confirmed Excluded False Positives (Strict Suppression)",
        (
            f"The analyst explicitly marked these {count} findings as False Positive and confirmed their exclusion. "
            "Even if they appear in tool outputs, do NOT raise alerts, MITRE mappings, or containment/kill_process "
            "actions for these excluded items."
        ),
    ]
    for idx, item in enumerate(valid_items, start=1):
        masked = mask_windows_usernames(item)
        proc = str(masked.get("process_name") or "Unknown").strip()
        cat = str(masked.get("category") or "Unknown").strip()
        evd = str(masked.get("evidence") or "-").strip()
        lines.append(f"{idx}. process_name: `{proc}` | category: `{cat}` | evidence: `{evd}`")
    return "\n".join(lines)


_PHASE5A_SEV_RANK: Dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
    "info": 4,
}
_PHASE5A_MAX_ITEMS = 15
_PHASE5A_DECODED_MAX_CHARS = 300


def _phase5a_truncate(text: Any, limit: int = 180) -> str:
    s = " ".join(str(text or "").split())
    if len(s) <= limit:
        return s
    return s[: max(0, limit - 3)] + "..."


def _phase5a_sev_rank(val: Any) -> int:
    return _PHASE5A_SEV_RANK.get(str(val or "").strip().lower(), 5)


def _get_first_dict(payload: Dict[str, Any], keys: Tuple[str, ...]) -> Optional[Dict[str, Any]]:
    for key in keys:
        val = payload.get(key)
        if isinstance(val, dict) and len(val) > 0:
            return val
    return None


def _extract_mitre_list(raw: Any, limit: int = 6) -> List[str]:
    if isinstance(raw, str):
        cleaned = raw.strip()
        return [cleaned] if cleaned else []
    if not isinstance(raw, list):
        return []
    out: List[str] = []
    seen = set()
    for item in raw:
        val = str(item or "").strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
            if len(out) >= limit:
                break
    return out


def _normalize_posture_audit(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    summary = raw.get("summary") if isinstance(raw.get("summary"), dict) else {}
    raw_checks = (
        raw.get("checks")
        or raw.get("controls")
        or raw.get("findings")
        or raw.get("items")
        or []
    )
    checks_list = [c for c in raw_checks if isinstance(c, dict)] if isinstance(raw_checks, list) else []

    risky_statuses = {"fail", "failed", "warn", "warning", "risk", "critical", "high", "non_compliant"}
    risky_checks: List[Dict[str, Any]] = []
    for chk in checks_list:
        st = str(chk.get("status") or chk.get("result") or "").strip().lower()
        passed = chk.get("passed")
        is_risky = (st in risky_statuses) or (passed is False) or bool(chk.get("is_suspicious"))
        if not is_risky:
            continue
        sev = str(chk.get("severity") or chk.get("level") or ("high" if st in ("fail", "failed") else "medium")).strip()
        detail = (
            chk.get("detail")
            or chk.get("details")
            or chk.get("message")
            or chk.get("description")
            or chk.get("evidence")
            or chk.get("reason")
            or ""
        )
        entry: Dict[str, Any] = {
            "id": str(chk.get("id") or chk.get("check_id") or "").strip(),
            "name": str(chk.get("name") or chk.get("title") or chk.get("control") or "Unknown Check").strip(),
            "status": str(chk.get("status") or chk.get("result") or ("fail" if passed is False else "warn")).strip(),
            "severity": sev,
            "category": str(chk.get("category") or "").strip(),
            "detail": _phase5a_truncate(detail, 180),
        }
        mitre = _extract_mitre_list(chk.get("mitre_techniques") or chk.get("mitre"))
        if mitre:
            entry["mitre_techniques"] = mitre
        risky_checks.append(entry)

    risky_checks.sort(
        key=lambda c: (
            0 if str(c.get("status") or "").lower() in ("fail", "failed", "critical", "non_compliant") else 1,
            _phase5a_sev_rank(c.get("severity")),
        )
    )

    total_checks = raw.get("total_checks", summary.get("total_checks", summary.get("total", len(checks_list))))
    fail_count = raw.get(
        "fail_count",
        raw.get(
            "failed",
            summary.get(
                "fail_count",
                summary.get(
                    "failed",
                    sum(1 for c in risky_checks if str(c.get("status") or "").lower() in ("fail", "failed")),
                ),
            ),
        ),
    )
    warn_count = raw.get(
        "warn_count",
        raw.get(
            "warnings",
            summary.get(
                "warn_count",
                summary.get(
                    "warnings",
                    sum(1 for c in risky_checks if str(c.get("status") or "").lower() in ("warn", "warning")),
                ),
            ),
        ),
    )
    pass_count = raw.get("pass_count", raw.get("passed", summary.get("pass_count", summary.get("passed", 0))))
    score = raw.get("overall_score", raw.get("score", summary.get("overall_score", summary.get("score"))))
    grade = raw.get("grade", raw.get("overall_status", summary.get("grade", summary.get("overall_status", ""))))

    result: Dict[str, Any] = {
        "total_checks": int(total_checks or 0),
        "pass_count": int(pass_count or 0),
        "fail_count": int(fail_count or 0),
        "warn_count": int(warn_count or 0),
        "risky_checks": risky_checks[:_PHASE5A_MAX_ITEMS],
    }
    if score is not None:
        result["score"] = score
    if grade:
        result["grade"] = str(grade).strip()
    return result


def _normalize_process_tree(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    summary = raw.get("summary") if isinstance(raw.get("summary"), dict) else {}
    roots = raw.get("roots") or raw.get("tree") or raw.get("nodes") or raw.get("processes") or []
    explicit_susp = raw.get("suspicious_nodes") or raw.get("flagged_nodes") or raw.get("anomalies") or []

    traversed_total = 0
    suspicious_nodes: List[Dict[str, Any]] = []
    seen_keys: set[Tuple[Any, Any, str]] = set()

    def _record_suspicious(node: Dict[str, Any]) -> None:
        pid = node.get("pid")
        ppid = node.get("ppid")
        name = str(node.get("name") or node.get("process_name") or "Unknown").strip()
        key = (pid, ppid, name.lower())
        if key in seen_keys:
            return
        seen_keys.add(key)
        cmdline = node.get("cmdline") or node.get("command_line") or ""
        if isinstance(cmdline, list):
            cmdline = " ".join(str(x) for x in cmdline)
        reasons_raw = (
            node.get("suspicious_reasons")
            or node.get("reasons")
            or node.get("flags")
            or node.get("risk_reasons")
            or []
        )
        reasons = [str(r).strip() for r in reasons_raw[:4] if str(r).strip()] if isinstance(reasons_raw, list) else (
            [str(reasons_raw).strip()] if str(reasons_raw).strip() else []
        )
        entry: Dict[str, Any] = {
            "pid": pid,
            "ppid": ppid,
            "name": name,
            "cmdline": _phase5a_truncate(cmdline, 180),
        }
        exe_path = str(node.get("exe") or node.get("exe_path") or node.get("path") or "").strip()
        if exe_path:
            entry["exe_path"] = _phase5a_truncate(exe_path, 140)
        sev = str(node.get("severity") or node.get("risk_level") or "").strip()
        if sev:
            entry["severity"] = sev
        if reasons:
            entry["reasons"] = reasons
        suspicious_nodes.append(entry)

    def _walk(nodes: Any, depth: int = 0) -> None:
        nonlocal traversed_total
        if depth > 64 or not isinstance(nodes, list):
            return
        for node in nodes:
            if not isinstance(node, dict):
                continue
            traversed_total += 1
            sev_low = str(node.get("severity") or node.get("risk_level") or "").strip().lower()
            is_susp = (
                bool(node.get("is_suspicious"))
                or bool(node.get("suspicious"))
                or bool(node.get("suspicious_reasons"))
                or bool(node.get("flags"))
                or sev_low in ("critical", "high", "medium")
            )
            if is_susp:
                _record_suspicious(node)
            children = node.get("children")
            if isinstance(children, list) and children:
                _walk(children, depth + 1)

    if isinstance(explicit_susp, list):
        for item in explicit_susp:
            if isinstance(item, dict):
                _record_suspicious(item)
    if isinstance(roots, list):
        _walk(roots, 0)

    suspicious_nodes.sort(key=lambda n: _phase5a_sev_rank(n.get("severity")))

    total_processes = raw.get(
        "total_processes",
        raw.get("process_count", summary.get("total_processes", traversed_total)),
    )
    root_count = raw.get(
        "root_count",
        summary.get("root_count", len(roots) if isinstance(roots, list) else 0),
    )
    susp_count = raw.get(
        "suspicious_count",
        raw.get("suspicious", summary.get("suspicious_count", len(suspicious_nodes))),
    )
    if isinstance(susp_count, list):
        susp_count = len(susp_count)
    susp_count_int = max(int(susp_count or 0), len(suspicious_nodes))

    result: Dict[str, Any] = {
        "total_processes": int(total_processes or 0),
        "root_count": int(root_count or 0),
        "suspicious_count": susp_count_int,
    }
    if susp_count_int > 0 and suspicious_nodes:
        result["suspicious_nodes"] = suspicious_nodes[:_PHASE5A_MAX_ITEMS]
    return result


def _normalize_ioc_sweep(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    summary = raw.get("summary") if isinstance(raw.get("summary"), dict) else {}
    raw_matches = raw.get("matches") or raw.get("hits") or raw.get("detections") or []
    matches_list = [m for m in raw_matches if isinstance(m, dict)] if isinstance(raw_matches, list) else []

    sorted_matches = sorted(
        matches_list,
        key=lambda m: _phase5a_sev_rank(m.get("severity") or m.get("level")),
    )
    trimmed_matches: List[Dict[str, Any]] = []
    for m in sorted_matches[:_PHASE5A_MAX_ITEMS]:
        detail = (
            m.get("detail")
            or m.get("evidence")
            or m.get("matched_in")
            or m.get("context")
            or m.get("artifact")
            or ""
        )
        trimmed_matches.append(
            {
                "severity": str(m.get("severity") or m.get("level") or "medium").strip(),
                "ioc_type": str(m.get("ioc_type") or m.get("type") or "unknown").strip(),
                "ioc_value": _phase5a_truncate(m.get("ioc_value") or m.get("indicator") or m.get("value") or "", 140),
                "source_module": str(m.get("source_module") or m.get("artifact_type") or m.get("category") or "").strip(),
                "detail": _phase5a_truncate(detail, 180),
            }
        )

    iocs_loaded = raw.get(
        "iocs_loaded",
        raw.get(
            "total_iocs",
            raw.get(
                "scanned_iocs",
                raw.get(
                    "ioc_count",
                    summary.get("iocs_loaded", summary.get("total_iocs", 0)),
                ),
            ),
        ),
    )
    total_matches = raw.get(
        "total_matches",
        raw.get("match_count", summary.get("total_matches", len(matches_list))),
    )
    source = (
        raw.get("source")
        or raw.get("feed_source")
        or raw.get("feed_url")
        or raw.get("source_url")
        or raw.get("source_type")
        or summary.get("source")
        or "local"
    )
    return {
        "iocs_loaded": int(iocs_loaded or 0),
        "total_matches": int(total_matches or 0),
        "source": _phase5a_truncate(source, 140),
        "matches": trimmed_matches,
    }


def _normalize_rmm_remnants(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    summary = raw.get("summary") if isinstance(raw.get("summary"), dict) else {}
    raw_tools = (
        raw.get("tools")
        or raw.get("detected_tools")
        or raw.get("remnants")
        or raw.get("findings")
        or raw.get("items")
        or []
    )
    tools_list = [t for t in raw_tools if isinstance(t, dict)] if isinstance(raw_tools, list) else []

    status_priority = {"active_installed": 0, "remnant_uninstalled": 1}
    ordered_tools = sorted(
        tools_list,
        key=lambda t: (
            status_priority.get(str(t.get("status") or "").strip().lower(), 2),
            _phase5a_sev_rank(t.get("severity") or t.get("level")),
        ),
    )

    trimmed_tools: List[Dict[str, Any]] = []
    for t in ordered_tools[:_PHASE5A_MAX_ITEMS]:
        ev_raw = t.get("evidence") or t.get("artifacts") or t.get("paths") or t.get("traces") or ""
        if isinstance(ev_raw, list):
            ev_parts: List[str] = []
            for item in ev_raw[:5]:
                if isinstance(item, dict):
                    val = item.get("path") or item.get("evidence") or item.get("detail") or item.get("value") or ""
                    if val:
                        ev_parts.append(str(val))
                elif item:
                    ev_parts.append(str(item))
            ev_str = "; ".join(ev_parts)
        else:
            ev_str = str(ev_raw or "")
        trimmed_tools.append(
            {
                "tool_name": str(t.get("tool_name") or t.get("name") or "Unknown").strip(),
                "category": str(t.get("category") or "rmm").strip(),
                "status": str(t.get("status") or "unknown").strip(),
                "mitre_techniques": _extract_mitre_list(t.get("mitre_techniques") or t.get("mitre")),
                "evidence": _phase5a_truncate(ev_str, 200),
            }
        )

    active_cnt = raw.get(
        "active_installed",
        raw.get(
            "active_installed_count",
            summary.get(
                "active_installed",
                summary.get(
                    "active_installed_count",
                    sum(1 for t in tools_list if str(t.get("status") or "").strip().lower() == "active_installed"),
                ),
            ),
        ),
    )
    remnant_cnt = raw.get(
        "remnant_uninstalled",
        raw.get(
            "remnant_uninstalled_count",
            summary.get(
                "remnant_uninstalled",
                summary.get(
                    "remnant_uninstalled_count",
                    sum(1 for t in tools_list if str(t.get("status") or "").strip().lower() == "remnant_uninstalled"),
                ),
            ),
        ),
    )
    total_detected = raw.get(
        "total_detected",
        raw.get(
            "total_tools",
            raw.get("tools_detected", summary.get("total_detected", summary.get("total_tools", len(tools_list)))),
        ),
    )
    return {
        "total_detected": int(total_detected or 0),
        "active_installed": int(active_cnt or 0),
        "remnant_uninstalled": int(remnant_cnt or 0),
        "tools": trimmed_tools,
    }


def _normalize_sigma_detections(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    summary = raw.get("summary") if isinstance(raw.get("summary"), dict) else {}
    raw_dets = raw.get("detections") or raw.get("matches") or raw.get("alerts") or raw.get("findings") or []
    dets_list = [d for d in raw_dets if isinstance(d, dict)] if isinstance(raw_dets, list) else []

    sorted_dets = sorted(
        dets_list,
        key=lambda d: _phase5a_sev_rank(d.get("level") or d.get("severity")),
    )
    trimmed_dets: List[Dict[str, Any]] = []
    for d in sorted_dets[:_PHASE5A_MAX_ITEMS]:
        ev = d.get("evidence") or d.get("matched_evidence") or d.get("detail") or ""
        if isinstance(ev, dict):
            ev = ", ".join(f"{k}={v}" for k, v in list(ev.items())[:6])
        elif isinstance(ev, list):
            ev = "; ".join(str(x) for x in ev[:5])
        entry: Dict[str, Any] = {
            "title": str(d.get("title") or d.get("rule_title") or d.get("name") or "Untitled Rule").strip(),
            "level": str(d.get("level") or d.get("severity") or "medium").strip(),
            "source_module": str(d.get("source_module") or d.get("logsource") or d.get("source") or "").strip(),
            "mitre_techniques": _extract_mitre_list(d.get("mitre_techniques") or d.get("mitre") or d.get("tags")),
            "evidence": _phase5a_truncate(ev, 220),
        }
        decoded = d.get("decoded_payload")
        if isinstance(decoded, str) and decoded.strip():
            entry["decoded_payload"] = _phase5a_truncate(decoded, _PHASE5A_DECODED_MAX_CHARS)
        trimmed_dets.append(entry)

    # Severity counts
    sev_dist = summary.get("by_level") or summary.get("by_severity") or summary.get("severity_counts")
    if isinstance(sev_dist, dict):
        sev_counts = {str(k).lower(): int(v or 0) for k, v in sev_dist.items()}
    else:
        sev_counts = {
            "critical": int(summary.get("critical", sum(1 for d in dets_list if str(d.get("level") or d.get("severity") or "").lower() == "critical"))),
            "high": int(summary.get("high", sum(1 for d in dets_list if str(d.get("level") or d.get("severity") or "").lower() == "high"))),
            "medium": int(summary.get("medium", sum(1 for d in dets_list if str(d.get("level") or d.get("severity") or "").lower() == "medium"))),
            "low": int(summary.get("low", sum(1 for d in dets_list if str(d.get("level") or d.get("severity") or "").lower() == "low"))),
        }

    norm_summary = {
        "rules_loaded": int(summary.get("rules_loaded", summary.get("total_rules", raw.get("rules_loaded", 0))) or 0),
        "records_evaluated": int(summary.get("records_evaluated", summary.get("events_evaluated", raw.get("records_evaluated", 0))) or 0),
        "total_detections": int(summary.get("total_detections", summary.get("detections_count", len(dets_list))) or 0),
        "severity_counts": sev_counts,
    }

    result: Dict[str, Any] = {
        "summary": norm_summary,
        "detections": trimmed_dets,
    }

    ac = raw.get("attack_chain")
    if isinstance(ac, dict) and bool(ac.get("detected")):
        stages_raw = ac.get("stages_triggered") or ac.get("triggered_stages") or ac.get("stages") or ac.get("tactics") or []
        stages = [str(s).strip() for s in stages_raw if str(s).strip()] if isinstance(stages_raw, list) else []
        result["attack_chain"] = {
            "detected": True,
            "chain_summary": _phase5a_truncate(ac.get("chain_summary") or ac.get("summary") or " -> ".join(stages), 240),
            "stages": stages[:10],
        }

    cov = raw.get("coverage")
    if isinstance(cov, dict):
        blind_rules_raw = cov.get("blind_rules") or cov.get("unassessed_rules") or []
        blind_rules: List[str] = []
        if isinstance(blind_rules_raw, list):
            for br in blind_rules_raw[:10]:
                if isinstance(br, dict):
                    lbl = br.get("title") or br.get("rule_id") or br.get("id") or ""
                    if lbl:
                        blind_rules.append(str(lbl).strip())
                elif br:
                    blind_rules.append(str(br).strip())
        missing_raw = (
            cov.get("missing_sources")
            or cov.get("missing_telemetry")
            or cov.get("blind_sources")
            or cov.get("unavailable_sources")
            or []
        )
        missing_sources = [str(s).strip() for s in missing_raw if str(s).strip()] if isinstance(missing_raw, list) else []
        blind_count = int(cov.get("rules_blind_count", len(blind_rules)) or 0)
        if blind_count > 0 or missing_sources or blind_rules:
            result["coverage"] = {
                "rules_blind_count": blind_count,
                "missing_sources": missing_sources[:10],
                "blind_rules": blind_rules,
            }

    return result


def _format_phase5a_context_lines(clean_bundle: Dict[str, Any]) -> List[str]:
    """Format the 5 Phase 1-4 DFIR modules into concise, token-bounded text sections if present."""
    lines: List[str] = []

    # 1. Posture Audit
    raw_posture = _get_first_dict(clean_bundle, ("postureAudit", "posture_audit", "posture"))
    if raw_posture is not None:
        posture = _normalize_posture_audit(raw_posture)
        if posture:
            lines.append("\n[POSTURE AUDIT]")
            score_part = f" | Score={posture['score']}" if "score" in posture else ""
            grade_part = f" ({posture['grade']})" if posture.get("grade") else ""
            lines.append(
                f"- Summary: total_checks={posture['total_checks']}, pass={posture['pass_count']}, "
                f"fail={posture['fail_count']}, warn={posture['warn_count']}{score_part}{grade_part}"
            )
            risky = posture.get("risky_checks") or []
            if risky:
                lines.append(f"- Failed/Risky Controls (showing {len(risky)}):")
                for chk in risky:
                    mitre = f" [{','.join(chk['mitre_techniques'])}]" if chk.get("mitre_techniques") else ""
                    cat = f" ({chk['category']})" if chk.get("category") else ""
                    lines.append(
                        f"  * [{chk['status'].upper()}/{chk['severity']}]{mitre} {chk['name']}{cat}: {chk['detail']}"
                    )

    # 2. Process Tree
    raw_ptree = _get_first_dict(clean_bundle, ("processTree", "process_tree"))
    if raw_ptree is not None:
        ptree = _normalize_process_tree(raw_ptree)
        if ptree:
            lines.append("\n[PROCESS TREE]")
            lines.append(
                f"- Summary: total_processes={ptree['total_processes']}, roots={ptree['root_count']}, "
                f"suspicious={ptree['suspicious_count']}"
            )
            susp_nodes = ptree.get("suspicious_nodes") or []
            if ptree["suspicious_count"] > 0 and susp_nodes:
                lines.append(f"- Suspicious Branches (showing {len(susp_nodes)}):")
                for node in susp_nodes:
                    reasons_part = f" | reasons={'; '.join(node['reasons'])}" if node.get("reasons") else ""
                    cmd_part = f" | cmd={node['cmdline']}" if node.get("cmdline") else ""
                    lines.append(
                        f"  * {node['name']} (PID {node.get('pid', '-')}, PPID {node.get('ppid', '-')}){cmd_part}{reasons_part}"
                    )

    # 3. Custom IOC Sweep
    raw_ioc = _get_first_dict(clean_bundle, ("iocSweep", "ioc_sweep"))
    if raw_ioc is not None:
        ioc = _normalize_ioc_sweep(raw_ioc)
        if ioc:
            lines.append("\n[CUSTOM IOC SWEEP]")
            lines.append(
                f"- Summary: iocs_loaded={ioc['iocs_loaded']}, total_matches={ioc['total_matches']}, "
                f"source={ioc['source']}"
            )
            matches = ioc.get("matches") or []
            if matches:
                lines.append(f"- Matched IOCs (showing {len(matches)}/{ioc['total_matches']}):")
                for m in matches:
                    src_mod = f" [{m['source_module']}]" if m.get("source_module") else ""
                    lines.append(
                        f"  * [{m['severity']}]{src_mod} {m['ioc_type']}={m['ioc_value']} | {m['detail']}"
                    )

    # 4. RMM & Tunnel Remnants
    raw_rmm = _get_first_dict(clean_bundle, ("rmmRemnants", "rmm_remnants"))
    if raw_rmm is not None:
        rmm = _normalize_rmm_remnants(raw_rmm)
        if rmm:
            lines.append("\n[RMM & TUNNEL REMNANTS]")
            lines.append(
                f"- Summary: total_detected={rmm['total_detected']}, "
                f"active_installed={rmm['active_installed']}, "
                f"remnant_uninstalled={rmm['remnant_uninstalled']}"
            )
            tools = rmm.get("tools") or []
            if tools:
                lines.append(f"- Detected Tools (showing {len(tools)}):")
                for t in tools:
                    mitre = f" [{','.join(t['mitre_techniques'])}]" if t.get("mitre_techniques") else ""
                    lines.append(
                        f"  * {t['tool_name']} ({t['category']} | {t['status']}){mitre}: {t['evidence']}"
                    )

    # 5. Sigma-Lite Detections
    raw_sigma = _get_first_dict(clean_bundle, ("sigmaDetections", "sigma_detections", "sigma"))
    if raw_sigma is not None:
        sigma = _normalize_sigma_detections(raw_sigma)
        if sigma:
            lines.append("\n[SIGMA-LITE DETECTIONS]")
            s = sigma["summary"]
            sc = s.get("severity_counts") or {}
            lines.append(
                f"- Summary: rules_loaded={s['rules_loaded']}, records_evaluated={s['records_evaluated']}, "
                f"total_detections={s['total_detections']} "
                f"(critical={sc.get('critical', 0)}, high={sc.get('high', 0)}, "
                f"medium={sc.get('medium', 0)}, low={sc.get('low', 0)})"
            )
            ac = sigma.get("attack_chain")
            if isinstance(ac, dict) and ac.get("detected"):
                stages_str = " -> ".join(ac.get("stages") or [])
                stages_part = f" | stages=[{stages_str}]" if stages_str else ""
                lines.append(f"- Attack Chain Detected: {ac.get('chain_summary', '')}{stages_part}")
            cov = sigma.get("coverage")
            if isinstance(cov, dict):
                miss_str = ", ".join(cov.get("missing_sources") or []) or "unspecified"
                blind_str = ", ".join(cov.get("blind_rules") or [])
                blind_part = f" | blind_rules=[{blind_str}]" if blind_str else ""
                lines.append(
                    f"- Coverage Blind Spots: rules_blind_count={cov.get('rules_blind_count', 0)} | "
                    f"missing_telemetry=[{miss_str}]{blind_part}"
                )
            dets = sigma.get("detections") or []
            if dets:
                lines.append(f"- Detections (showing {len(dets)}/{s['total_detections']}):")
                for d in dets:
                    mitre = f" [{','.join(d['mitre_techniques'])}]" if d.get("mitre_techniques") else ""
                    src = f" ({d['source_module']})" if d.get("source_module") else ""
                    dec_part = f" | decoded_payload={d['decoded_payload']}" if d.get("decoded_payload") else ""
                    lines.append(
                        f"  * [{d['level']}]{mitre} {d['title']}{src} | evidence={d['evidence']}{dec_part}"
                    )

    return lines


def sanitize_triage_payload(
    triage_payload: Optional[Dict[str, Any]],
    excluded_false_positives: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Trim and sanitize cross-module triage telemetry to minimize token usage and redact PII."""
    if not triage_payload or not isinstance(triage_payload, dict):
        return {}

    excluded_fps = _build_excluded_fp_fingerprints(excluded_false_positives)
    sanitized: Dict[str, Any] = {}

    # Module 1: System & Security Status
    sys_info = triage_payload.get("system_info")
    if isinstance(sys_info, dict):
        os_info = sys_info.get("os_info")
        sec_status = sys_info.get("security_status")
        hw_info = sys_info.get("hardware_info")
        trimmed_sys: Dict[str, Any] = {}
        if isinstance(os_info, dict):
            trimmed_sys["os_info"] = {
                "name": os_info.get("name"),
                "version": os_info.get("version"),
                "build": os_info.get("build"),
                "architecture": os_info.get("architecture"),
                "hostname": os_info.get("hostname"),
                "uptime": os_info.get("uptime"),
            }
        if isinstance(sec_status, dict):
            trimmed_sys["security_status"] = {
                "is_admin": sec_status.get("is_admin"),
                "defender_status": sec_status.get("defender_status"),
                "firewall_status": sec_status.get("firewall_status"),
            }
        if isinstance(hw_info, dict):
            trimmed_sys["hardware_summary"] = {
                "cpu_model": hw_info.get("cpu_model"),
                "total_ram_gb": hw_info.get("total_ram_gb"),
                "ram_usage_percent": hw_info.get("ram_usage_percent"),
            }
        raw_consumers = sys_info.get("top_resource_consumers")
        if isinstance(raw_consumers, list):
            trimmed_consumers: List[Dict[str, Any]] = []
            for proc in raw_consumers[:20]:
                if not isinstance(proc, dict):
                    continue
                trimmed_consumers.append(
                    {
                        "pid": proc.get("pid"),
                        "name": proc.get("name", ""),
                        "cpu_percent": proc.get("cpu_percent", 0.0),
                        "memory_mb": proc.get("memory_mb", 0.0),
                        "memory_percent": proc.get("memory_percent", 0.0),
                        "disk_read_mb_s": proc.get("disk_read_mb_s", 0.0),
                        "disk_write_mb_s": proc.get("disk_write_mb_s", 0.0),
                        "exe_path": proc.get("exe_path", ""),
                        "resource_flags": proc.get("resource_flags") or [],
                    }
                )
            trimmed_sys["top_resource_consumers"] = trimmed_consumers
        raw_user_accounts = sys_info.get("user_accounts")
        if isinstance(raw_user_accounts, list):
            trimmed_users: List[Dict[str, Any]] = []
            for acct in raw_user_accounts[:50]:
                if not isinstance(acct, dict):
                    continue
                trimmed_users.append(
                    {
                        "username": acct.get("username", ""),
                        "domain": acct.get("domain", ""),
                        "is_admin": bool(acct.get("is_admin", False)),
                        "is_enabled": bool(acct.get("is_enabled", True)),
                        "session_state": acct.get("session_state", "Offline"),
                        "session_type": acct.get("session_type", ""),
                        "remote_ip": acct.get("remote_ip", ""),
                        "session_id": acct.get("session_id"),
                    }
                )
            trimmed_sys["user_accounts"] = trimmed_users
        raw_exclusions = sys_info.get("defender_exclusions")
        if isinstance(raw_exclusions, dict):
            trimmed_sys["defender_exclusions"] = {
                "paths": [str(p) for p in (raw_exclusions.get("paths") or [])[:50]],
                "processes": [str(p) for p in (raw_exclusions.get("processes") or [])[:50]],
                "extensions": [str(e) for e in (raw_exclusions.get("extensions") or [])[:50]],
                "access_restricted": bool(raw_exclusions.get("access_restricted", False)),
            }
        raw_cred_prot = sys_info.get("credential_protection")
        if isinstance(raw_cred_prot, dict):
            trimmed_sys["credential_protection"] = {
                "lsass_ppl_enabled": bool(raw_cred_prot.get("lsass_ppl_enabled", False)),
                "credential_guard_enabled": bool(raw_cred_prot.get("credential_guard_enabled", False)),
                "wdigest_cleartext_enabled": bool(raw_cred_prot.get("wdigest_cleartext_enabled", False)),
                "access_restricted": bool(raw_cred_prot.get("access_restricted", False)),
            }
        if trimmed_sys:
            sanitized["system_info"] = trimmed_sys

    # Module 2: Signature Check (full flagged files + deduplicated compact Valid signed inventory)
    sig_info = triage_payload.get("signature_check")
    if isinstance(sig_info, dict):
        raw_files = sig_info.get("files") or []
        flagged_files: List[Dict[str, Any]] = []
        valid_signed_binaries: List[Dict[str, Any]] = []
        seen_valid_keys = set()
        if isinstance(raw_files, list):
            for item in raw_files:
                if not isinstance(item, dict):
                    continue
                status = str(item.get("signature_status") or "")
                is_suspicious = bool(item.get("is_suspicious"))
                if status != "Valid" or is_suspicious:
                    flagged_files.append(
                        {
                            "process_names": item.get("process_names", []),
                            "file_path": item.get("file_path", ""),
                            "sha256": item.get("sha256", ""),
                            "signature_status": status,
                            "signer": item.get("signer", ""),
                            "is_suspicious": is_suspicious,
                        }
                    )
                else:
                    proc_names_raw = item.get("process_names") or []
                    if isinstance(proc_names_raw, list):
                        clean_procs = [str(p).strip() for p in proc_names_raw if str(p).strip()]
                        process_name = ", ".join(dict.fromkeys(clean_procs)) if clean_procs else "Unknown"
                    else:
                        process_name = str(proc_names_raw).strip() or "Unknown"
                    signer = str(item.get("signer") or "")
                    file_path = str(item.get("file_path") or "")
                    dedup_key = (process_name.lower(), signer.lower(), file_path.lower())
                    if dedup_key not in seen_valid_keys:
                        seen_valid_keys.add(dedup_key)
                        valid_signed_binaries.append(
                            {
                                "process_name": process_name,
                                "signer": signer,
                                "path": file_path,
                            }
                        )
        sanitized_sig: Dict[str, Any] = {
            "total_scanned": sig_info.get("total_scanned", 0),
            "valid_signed_count": sig_info.get("valid_signed_count", 0),
            "unsigned_or_invalid_count": sig_info.get("unsigned_or_invalid_count", 0),
            "flagged_files": flagged_files[:60],
            "valid_signed_binaries": valid_signed_binaries[:250],
        }
        raw_kernel_drivers = sig_info.get("kernel_drivers")
        if isinstance(raw_kernel_drivers, list):
            suspicious_drivers: List[Dict[str, Any]] = []
            standard_signed_count = 0
            standard_other_count = 0
            for drv in raw_kernel_drivers:
                if not isinstance(drv, dict):
                    continue
                is_susp = bool(drv.get("is_suspicious"))
                sig_st = str(drv.get("signature_status") or "Unknown")
                if is_susp:
                    suspicious_drivers.append(
                        {
                            "name": str(drv.get("name") or ""),
                            "display_name": str(drv.get("display_name") or ""),
                            "path": str(drv.get("path") or ""),
                            "state": str(drv.get("state") or ""),
                            "signature_status": sig_st,
                            "signer": str(drv.get("signer") or ""),
                            "is_non_standard_path": bool(drv.get("is_non_standard_path")),
                            "is_suspicious": True,
                        }
                    )
                elif sig_st == "Valid":
                    standard_signed_count += 1
                else:
                    standard_other_count += 1
            sanitized_sig["kernel_drivers"] = {
                "total_running": len(raw_kernel_drivers),
                "suspicious_count": len(suspicious_drivers),
                "standard_signed_count": standard_signed_count,
                "standard_other_count": standard_other_count,
                "suspicious_drivers": suspicious_drivers[:60],
            }
        sanitized["signature_check"] = sanitized_sig

    # Module 3: Anomaly Scan (all findings + ALL persistence entries including Normal)
    anom_info = triage_payload.get("anomaly_scan")
    if isinstance(anom_info, dict):
        raw_findings = anom_info.get("findings") or []
        if isinstance(raw_findings, list) and excluded_fps:
            findings = [
                f
                for f in raw_findings
                if not (
                    isinstance(f, dict)
                    and (
                        build_false_positive_fingerprint(f) in excluded_fps
                        or build_false_positive_fingerprint(mask_windows_usernames(f)) in excluded_fps
                    )
                )
            ]
        else:
            findings = raw_findings if isinstance(raw_findings, list) else []
        raw_persistence = anom_info.get("persistence_entries") or []
        all_persistence: List[Dict[str, Any]] = []
        suspicious_persistence: List[Dict[str, Any]] = []
        if isinstance(raw_persistence, list):
            for entry in raw_persistence:
                if not isinstance(entry, dict):
                    continue
                is_susp = bool(entry.get("is_suspicious"))
                compact_entry = {
                    "name": entry.get("name", ""),
                    "location": entry.get("location", ""),
                    "command": entry.get("command", ""),
                    "is_suspicious": is_susp,
                }
                all_persistence.append(compact_entry)
                if is_susp:
                    suspicious_persistence.append(compact_entry)
        raw_exec_artifacts = anom_info.get("execution_artifacts")
        trimmed_exec_artifacts: List[Dict[str, Any]] = []
        if isinstance(raw_exec_artifacts, list):
            ordered_artifacts = sorted(
                (a for a in raw_exec_artifacts if isinstance(a, dict)),
                key=lambda a: (
                    0 if a.get("deleted_from_disk") else (1 if a.get("is_suspicious") else 2),
                ),
            )
            for art in ordered_artifacts[:40]:
                trimmed_exec_artifacts.append(
                    {
                        "source": str(art.get("source") or ""),
                        "timestamp": str(art.get("timestamp") or ""),
                        "target": str(art.get("target") or ""),
                        "details": str(art.get("details") or ""),
                        "deleted_from_disk": bool(art.get("deleted_from_disk", False)),
                        "is_suspicious": bool(art.get("is_suspicious", False)),
                        "risk_reason": str(art.get("risk_reason") or ""),
                    }
                )
        if excluded_fps:
            active_high = sum(
                1 for f in findings if isinstance(f, dict) and str(f.get("severity") or "") in ("Critical", "High")
            )
            active_med = sum(1 for f in findings if isinstance(f, dict) and str(f.get("severity") or "") == "Medium")
            active_low = sum(1 for f in findings if isinstance(f, dict) and str(f.get("severity") or "") == "Low")
        else:
            active_high = anom_info.get("high_risk_count", 0)
            active_med = anom_info.get("medium_risk_count", 0)
            active_low = anom_info.get("low_risk_count", 0)
        sanitized_anom: Dict[str, Any] = {
            "total_processes_inspected": anom_info.get("total_processes_inspected", 0),
            "high_risk_count": active_high,
            "medium_risk_count": active_med,
            "low_risk_count": active_low,
            "findings": findings,
            "total_persistence_entries": len(all_persistence),
            "persistence_entries": all_persistence[:200],
            "suspicious_persistence_entries": suspicious_persistence[:50],
        }
        if isinstance(raw_exec_artifacts, list):
            sanitized_anom["execution_artifacts"] = trimmed_exec_artifacts
        sanitized["anomaly_scan"] = sanitized_anom

    # Module 4: Network Monitor (captured connection records + exposed listening ports)
    net_info = triage_payload.get("network_monitor")
    if isinstance(net_info, dict):
        raw_records = net_info.get("records") or []
        trimmed_records: List[Dict[str, Any]] = []
        if isinstance(raw_records, list):
            # Prioritize suspicious and external records when capping
            ordered_records = sorted(
                (r for r in raw_records if isinstance(r, dict)),
                key=lambda r: (
                    0 if r.get("is_suspicious") else 1,
                    0 if r.get("is_external") else 1,
                ),
            )
            for rec in ordered_records[:200]:
                entry_rec: Dict[str, Any] = {
                    "process_name": rec.get("process_name", ""),
                    "pid": rec.get("pid"),
                    "process_context": rec.get("process_context", ""),
                    "protocol": rec.get("protocol", ""),
                    "remote_ip": rec.get("remote_ip", ""),
                    "remote_port": rec.get("remote_port"),
                    "domain": rec.get("domain", ""),
                    "hit_count": rec.get("hit_count", 1),
                    "first_seen": rec.get("first_seen", ""),
                    "last_seen": rec.get("last_seen", ""),
                    "status": rec.get("status", ""),
                    "is_external": bool(rec.get("is_external")),
                    "is_suspicious": bool(rec.get("is_suspicious")),
                    "suspicious_reasons": rec.get("suspicious_reasons") or [],
                }
                if rec.get("exe_path"):
                    entry_rec["exe_path"] = rec.get("exe_path", "")
                trimmed_records.append(entry_rec)

        raw_listening = net_info.get("listening_ports") or []
        trimmed_listening: List[Dict[str, Any]] = []
        if isinstance(raw_listening, list):
            for port_rec in raw_listening[:100]:
                if not isinstance(port_rec, dict):
                    continue
                trimmed_listening.append(
                    {
                        "process_name": port_rec.get("process_name", ""),
                        "pid": port_rec.get("pid"),
                        "process_context": port_rec.get("process_context", ""),
                        "bind_address": port_rec.get("bind_address", ""),
                        "local_port": port_rec.get("local_port"),
                        "scope": port_rec.get("scope", ""),
                    }
                )

        sanitized_net: Dict[str, Any] = {
            "is_capturing": bool(net_info.get("is_capturing")),
            "total_records": net_info.get("total_records", len(trimmed_records)),
            "unique_external_ips": net_info.get("unique_external_ips", 0),
            "unique_processes": net_info.get("unique_processes", 0),
            "records": trimmed_records,
            "listening_ports": trimmed_listening,
        }
        raw_proxy_dns = net_info.get("proxy_dns")
        if isinstance(raw_proxy_dns, dict):
            sanitized_net["proxy_dns"] = {
                "proxy_enabled": bool(raw_proxy_dns.get("proxy_enabled", False)),
                "proxy_server": str(raw_proxy_dns.get("proxy_server") or ""),
                "auto_config_url": str(raw_proxy_dns.get("auto_config_url") or ""),
                "dns_servers": [str(ip) for ip in (raw_proxy_dns.get("dns_servers") or [])[:20]],
                "is_suspicious": bool(raw_proxy_dns.get("is_suspicious", False)),
            }
        sanitized["network_monitor"] = sanitized_net

    # Module 5: Windows Event Logs & Timeline
    ev_info = triage_payload.get("event_logs")
    if isinstance(ev_info, dict):
        raw_events = ev_info.get("events") or []
        trimmed_events: List[Dict[str, Any]] = []
        if isinstance(raw_events, list):
            sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Info": 3}
            ordered_events = sorted(
                (e for e in raw_events if isinstance(e, dict)),
                key=lambda e: (sev_rank.get(str(e.get("severity") or "Info"), 4),),
            )
            for ev in ordered_events[:150]:
                trimmed_events.append(
                    {
                        "timestamp": str(ev.get("timestamp") or ""),
                        "event_id": ev.get("event_id"),
                        "log_name": str(ev.get("log_name") or ""),
                        "category": str(ev.get("category") or ""),
                        "severity": str(ev.get("severity") or ""),
                        "summary": str(ev.get("summary") or ""),
                        "details": str(ev.get("details") or ""),
                        "username": str(ev.get("username") or ""),
                        "source_ip": str(ev.get("source_ip") or ""),
                        "mitre_techniques": [
                            str(t).strip()
                            for t in (ev.get("mitre_techniques") or [])
                            if str(t).strip()
                        ],
                    }
                )
        sanitized["event_logs"] = {
            "hours_scanned": ev_info.get("hours_scanned", 72),
            "total_events": ev_info.get("total_events", len(trimmed_events)),
            "critical_count": ev_info.get("critical_count", 0),
            "high_count": ev_info.get("high_count", 0),
            "log_cleared_count": ev_info.get("log_cleared_count", 0),
            "new_service_count": ev_info.get("new_service_count", 0),
            "failed_logon_count": ev_info.get("failed_logon_count", 0),
            "rdp_logon_count": ev_info.get("rdp_logon_count", 0),
            "suspicious_ps_count": ev_info.get("suspicious_ps_count", 0),
            "security_log_restricted": bool(ev_info.get("security_log_restricted", False)),
            "events": trimmed_events,
        }

    # Preserve refreshed Super Timeline & Vulnerability scan telemetry if merged into chat context
    st_info = triage_payload.get("super_timeline")
    if isinstance(st_info, dict):
        raw_st_events = st_info.get("events") or []
        sanitized["super_timeline"] = {
            "total_events": st_info.get("total_events", len(raw_st_events) if isinstance(raw_st_events, list) else 0),
            "events": [e for e in raw_st_events[:120] if isinstance(e, dict)] if isinstance(raw_st_events, list) else [],
        }

    vuln_info = triage_payload.get("vulnerabilities")
    if isinstance(vuln_info, dict):
        sanitized["vulnerabilities"] = {
            k: v for k, v in vuln_info.items()
            if k in ("status", "kev_catalog_count", "kev_matches", "matched_cves", "exposed_services", "post_exploitation_signals", "summary")
        }

    # Phase 5A: Enrich with Phase 1-4 forensic modules (Posture Audit, Process Tree,
    # Custom IOC Sweep, RMM & Tunnel Remnants, Sigma-Lite Detections) using flexible
    # camelCase / snake_case key lookup; omit any section that is absent or empty.
    raw_posture = _get_first_dict(triage_payload, ("postureAudit", "posture_audit", "posture"))
    if raw_posture is not None:
        norm_posture = _normalize_posture_audit(raw_posture)
        if norm_posture:
            sanitized["posture_audit"] = norm_posture

    raw_ptree = _get_first_dict(triage_payload, ("processTree", "process_tree"))
    if raw_ptree is not None:
        norm_ptree = _normalize_process_tree(raw_ptree)
        if norm_ptree:
            sanitized["process_tree"] = norm_ptree

    raw_ioc = _get_first_dict(triage_payload, ("iocSweep", "ioc_sweep"))
    if raw_ioc is not None:
        norm_ioc = _normalize_ioc_sweep(raw_ioc)
        if norm_ioc:
            sanitized["ioc_sweep"] = norm_ioc

    raw_rmm = _get_first_dict(triage_payload, ("rmmRemnants", "rmm_remnants"))
    if raw_rmm is not None:
        norm_rmm = _normalize_rmm_remnants(raw_rmm)
        if norm_rmm:
            sanitized["rmm_remnants"] = norm_rmm

    raw_sigma = _get_first_dict(triage_payload, ("sigmaDetections", "sigma_detections", "sigma"))
    if raw_sigma is not None:
        norm_sigma = _normalize_sigma_detections(raw_sigma)
        if norm_sigma:
            sanitized["sigma_detections"] = norm_sigma

    # Preserve any extra lightweight focus context if passed
    if "focused_item" in triage_payload:
        sanitized["focused_item"] = triage_payload["focused_item"]

    return mask_windows_usernames(sanitized)


_BUNDLE_SECRET_KEYS = {
    "api_key",
    "vt_api_key",
    "abuseipdb_api_key",
    "authorization",
    "x-apikey",
    "x_apikey",
    "x-api-key",
    "x_api_key",
    "token",
    "bearer_token",
    "access_token",
    "auth_token",
}

_HIGH_RISK_DOWNLOAD_EXTS = (
    ".exe",
    ".dll",
    ".msi",
    ".msp",
    ".iso",
    ".img",
    ".vhd",
    ".vhdx",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".hta",
    ".bat",
    ".cmd",
    ".scr",
    ".com",
    ".pif",
    ".lnk",
    ".jar",
    ".zip",
    ".7z",
    ".rar",
    ".cab",
    ".gz",
    ".tar",
    ".tgz",
    ".docm",
    ".xlsm",
    ".pptm",
    ".chm",
    ".cpl",
    ".inf",
)


def _strip_sensitive_keys(value: Any) -> Any:
    """Recursively drop secret/credential-named keys from arbitrary dicts/lists."""
    if isinstance(value, dict):
        return {
            k: _strip_sensitive_keys(v)
            for k, v in value.items()
            if str(k).strip().lower() not in _BUNDLE_SECRET_KEYS
        }
    if isinstance(value, list):
        return [_strip_sensitive_keys(item) for item in value]
    return value


def _truncate_str(text: Any, limit: int = 180) -> str:
    s = " ".join(str(text or "").split())
    if len(s) <= limit:
        return s
    return s[: max(0, limit - 3)] + "..."


def _check_module_unavailable(section: Any) -> Optional[str]:
    """Return a short reason string if a bundle section is missing, unavailable, or errored."""
    if section is None:
        return "unavailable (not collected)"
    if isinstance(section, str):
        low = section.strip().lower()
        if low in ("unavailable", "error", "skipped", ""):
            return f"unavailable ({section.strip() or 'empty'})"
        return None
    if isinstance(section, dict):
        if section.get("_error"):
            detail = section.get("message") or section.get("error") or "collection failed"
            return f"error ({_truncate_str(detail, 120)})"
        status = str(section.get("status") or "").strip().lower()
        if status in ("unavailable", "error"):
            detail = section.get("message") or section.get("error") or status
            return f"{status} ({_truncate_str(detail, 120)})"
        if section.get("error") and len(section) <= 2:
            return f"error ({_truncate_str(section.get('error'), 120)})"
    return None


def _is_high_risk_download(url: str, title: str = "") -> bool:
    for candidate in (url, title):
        cleaned = str(candidate or "").strip().lower().split("?", 1)[0].split("#", 1)[0]
        if any(cleaned.endswith(ext) for ext in _HIGH_RISK_DOWNLOAD_EXTS):
            return True
    return False


def build_full_scan_context(
    bundle: Dict[str, Any],
    max_chars: int = 18000,
    excluded_false_positives: Optional[List[Dict[str, Any]]] = None,
) -> str:
    """Build a token-bounded, <REDACTED>-masked, secret-stripped high-signal DFIR summary from a full-scan bundle."""
    if not isinstance(bundle, dict):
        return "Full-Stack Triage Bundle: unavailable (invalid payload)."

    clean_bundle = mask_windows_usernames(_strip_sensitive_keys(bundle))
    excluded_fps = _build_excluded_fp_fingerprints(excluded_false_positives)
    lines: List[str] = ["=== AUTOMATED FULL-STACK DFIR TRIAGE SUMMARY ==="]

    # ------------------------------------------------------------------
    # 1. M1 System & Security
    # ------------------------------------------------------------------
    lines.append("\n[M1: SYSTEM & SECURITY POSTURE]")
    sys_info = clean_bundle.get("system_info")
    sys_unavail = _check_module_unavailable(sys_info)
    if sys_unavail or not isinstance(sys_info, dict):
        lines.append(f"- Status: {sys_unavail or 'unavailable'}")
    else:
        os_info = sys_info.get("os_info") if isinstance(sys_info.get("os_info"), dict) else {}
        sec = sys_info.get("security_status") if isinstance(sys_info.get("security_status"), dict) else {}
        cred = sys_info.get("credential_protection") if isinstance(sys_info.get("credential_protection"), dict) else {}
        lines.append(
            f"- Host: {os_info.get('hostname', 'Unknown')} | OS: {os_info.get('name', 'Unknown')} "
            f"(Ver {os_info.get('version', '?')}, Build {os_info.get('build', '?')}, {os_info.get('architecture', '?')}) | "
            f"Uptime: {os_info.get('uptime', '?')}"
        )
        lines.append(
            f"- Security: Admin={sec.get('is_admin', '?')} | Defender={sec.get('defender_status', '?')} | "
            f"Firewall={sec.get('firewall_status', '?')}"
        )
        if cred:
            lines.append(
                f"- Credential Protection: LSASS_PPL={cred.get('lsass_ppl_enabled', False)} | "
                f"CredentialGuard={cred.get('credential_guard_enabled', False)} | "
                f"WDigestCleartext={cred.get('wdigest_cleartext_enabled', False)}"
            )
        excl = sys_info.get("defender_exclusions") if isinstance(sys_info.get("defender_exclusions"), dict) else {}
        if excl:
            paths = excl.get("paths") or []
            procs = excl.get("processes") or []
            exts = excl.get("extensions") or []
            total_excl = len(paths) + len(procs) + len(exts)
            lines.append(
                f"- Defender Exclusions ({total_excl} total): paths={len(paths)}, processes={len(procs)}, extensions={len(exts)}"
                + (" [ACCESS RESTRICTED]" if excl.get("access_restricted") else "")
            )
            if paths:
                lines.append("  Paths: " + ", ".join(_truncate_str(p, 90) for p in paths[:15]))
            if procs:
                lines.append("  Processes: " + ", ".join(_truncate_str(p, 60) for p in procs[:15]))
            if exts:
                lines.append("  Extensions: " + ", ".join(_truncate_str(e, 24) for e in exts[:15]))
        users = sys_info.get("user_accounts") if isinstance(sys_info.get("user_accounts"), list) else []
        if users:
            notable_users = [
                u for u in users
                if isinstance(u, dict) and (
                    u.get("is_admin")
                    or str(u.get("session_state") or "").lower() not in ("", "offline", "disconnected")
                    or u.get("remote_ip")
                )
            ]
            shown_users = (notable_users or [u for u in users if isinstance(u, dict)])[:15]
            user_strs = []
            for u in shown_users:
                u_str = f"{u.get('username', '?')} (admin={bool(u.get('is_admin'))}, state={u.get('session_state', 'Offline')}"
                if u.get("remote_ip"):
                    u_str += f", ip={u.get('remote_ip')}"
                u_str += ")"
                user_strs.append(u_str)
            lines.append(f"- Active/Admin Users ({len(users)} total): " + "; ".join(user_strs))

    # ------------------------------------------------------------------
    # 2. M2 Signatures & Drivers
    # ------------------------------------------------------------------
    lines.append("\n[M2: DIGITAL SIGNATURES & KERNEL DRIVERS]")
    sig_info = clean_bundle.get("signature_check")
    sig_unavail = _check_module_unavailable(sig_info)
    if sig_unavail or not isinstance(sig_info, dict):
        lines.append(f"- Status: {sig_unavail or 'unavailable'}")
    else:
        raw_files = sig_info.get("files") if isinstance(sig_info.get("files"), list) else []
        flagged = [
            f for f in raw_files
            if isinstance(f, dict) and (str(f.get("signature_status") or "") != "Valid" or bool(f.get("is_suspicious")))
        ]
        lines.append(
            f"- Processes Scanned: {sig_info.get('total_scanned', len(raw_files))} | "
            f"Valid: {sig_info.get('valid_signed_count', 0)} | "
            f"Unsigned/Invalid: {sig_info.get('unsigned_or_invalid_count', len(flagged))}"
        )
        if flagged:
            lines.append(f"- Unsigned/Suspicious Processes (showing {min(len(flagged), 15)}/{len(flagged)}):")
            for item in flagged[:15]:
                procs = item.get("process_names") or []
                p_lbl = ", ".join(str(p) for p in procs[:3]) if isinstance(procs, list) else str(procs)
                lines.append(
                    f"  * {p_lbl or 'Unknown'} | sig={item.get('signature_status', '?')} | "
                    f"signer={_truncate_str(item.get('signer', ''), 50)} | path={_truncate_str(item.get('file_path', ''), 120)}"
                )
        raw_drivers = sig_info.get("kernel_drivers") if isinstance(sig_info.get("kernel_drivers"), list) else []
        susp_drivers = [
            d for d in raw_drivers
            if isinstance(d, dict) and (
                bool(d.get("is_suspicious"))
                or bool(d.get("is_non_standard_path"))
                or str(d.get("signature_status") or "") not in ("Valid", "")
            )
        ]
        if raw_drivers:
            lines.append(f"- Kernel Drivers: {len(raw_drivers)} running ({len(susp_drivers)} suspicious/non-standard)")
            for drv in susp_drivers[:15]:
                lines.append(
                    f"  * {drv.get('name', '?')} | sig={drv.get('signature_status', '?')} | "
                    f"non_std={bool(drv.get('is_non_standard_path'))} | path={_truncate_str(drv.get('path', ''), 120)}"
                )

    # ------------------------------------------------------------------
    # 3. M3 Anomalies, Persistence & Swiss-Army Artifacts
    # ------------------------------------------------------------------
    lines.append("\n[M3: ANOMALIES, PERSISTENCE & SWISS-ARMY ARTIFACTS]")
    anom_info = clean_bundle.get("anomaly_scan")
    anom_unavail = _check_module_unavailable(anom_info)
    swiss_data: Optional[Dict[str, Any]] = None
    if anom_unavail or not isinstance(anom_info, dict):
        lines.append(f"- Anomaly Scan Status: {anom_unavail or 'unavailable'}")
    else:
        raw_findings = anom_info.get("findings") if isinstance(anom_info.get("findings"), list) else []
        if excluded_fps:
            findings = [
                f for f in raw_findings
                if isinstance(f, dict) and build_false_positive_fingerprint(f) not in excluded_fps
            ]
        else:
            findings = [f for f in raw_findings if isinstance(f, dict)]
        sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
        hi_cnt = sum(1 for f in findings if str(f.get("severity") or "") in ("Critical", "High"))
        med_cnt = sum(1 for f in findings if str(f.get("severity") or "") == "Medium")
        low_cnt = sum(1 for f in findings if str(f.get("severity") or "") == "Low")
        lines.append(
            f"- Processes Inspected: {anom_info.get('total_processes_inspected', 0)} | "
            f"Findings: High/Crit={hi_cnt}, Medium={med_cnt}, Low={low_cnt}"
        )
        top_findings = sorted(
            (f for f in findings if str(f.get("severity") or "") in ("Critical", "High", "Medium")),
            key=lambda f: sev_rank.get(str(f.get("severity") or "Medium"), 4),
        )
        if top_findings:
            lines.append(f"- Top High/Medium Findings (showing {min(len(top_findings), 25)}/{len(top_findings)}):")
            for f in top_findings[:25]:
                mitre = ",".join(str(m) for m in (f.get("mitre_techniques") or [])[:3])
                m_part = f" [{mitre}]" if mitre else ""
                lines.append(
                    f"  * [{f.get('severity', '?')}]{m_part} {f.get('category', '?')} | {f.get('process_name', '?')} "
                    f"(PID {f.get('pid', '-')}) | {_truncate_str(f.get('reason', ''), 110)} | "
                    f"ev={_truncate_str(f.get('evidence', ''), 120)}"
                )
        raw_persist = anom_info.get("persistence_entries") if isinstance(anom_info.get("persistence_entries"), list) else []
        susp_persist = [p for p in raw_persist if isinstance(p, dict) and p.get("is_suspicious")]
        lines.append(f"- Persistence Entries: {len(raw_persist)} total ({len(susp_persist)} suspicious)")
        for p in susp_persist[:15]:
            lines.append(
                f"  * {p.get('name', '?')} @ {_truncate_str(p.get('location', ''), 70)} -> {_truncate_str(p.get('command', ''), 120)}"
            )
        if isinstance(anom_info.get("swiss_artifacts"), dict):
            swiss_data = anom_info.get("swiss_artifacts")

    if swiss_data is None and isinstance(clean_bundle.get("swiss_artifacts"), dict):
        swiss_data = clean_bundle.get("swiss_artifacts")
    swiss_unavail = _check_module_unavailable(swiss_data) if swiss_data is not None else None
    if swiss_data and not swiss_unavail:
        sw_sum = swiss_data.get("summary") if isinstance(swiss_data.get("summary"), dict) else {}
        lines.append(
            f"- Swiss-Army Artifacts: RecycleBin={sw_sum.get('recycle_bin_entries', 0)} "
            f"(susp={sw_sum.get('recycle_bin_suspicious', 0)}), PSReadLineFlagged={sw_sum.get('psreadline_flagged', 0)}, "
            f"HiddenADS={sw_sum.get('hidden_ads_count', 0)}, MagicMismatch={sw_sum.get('magic_mismatch_count', 0)}, "
            f"RMMTools={sw_sum.get('rmm_tools_detected', 0)} (active/staging={sw_sum.get('rmm_active_or_staging', 0)})"
        )
        ps_hist = swiss_data.get("psreadline_history") if isinstance(swiss_data.get("psreadline_history"), dict) else {}
        ps_flagged = ps_hist.get("flagged_commands") if isinstance(ps_hist.get("flagged_commands"), list) else []
        for cmd in ps_flagged[:10]:
            if isinstance(cmd, dict):
                lines.append(
                    f"  * PSReadLine [{cmd.get('severity', 'Med')}]: {_truncate_str(cmd.get('command') or cmd.get('line') or '', 130)}"
                )
        rb = swiss_data.get("recycle_bin") if isinstance(swiss_data.get("recycle_bin"), dict) else {}
        rb_entries = [e for e in (rb.get("entries") or []) if isinstance(e, dict) and e.get("is_suspicious")]
        for e in rb_entries[:10]:
            lines.append(
                f"  * RecycleBin: {_truncate_str(e.get('original_path', ''), 110)} | del={e.get('deleted_utc', '')} | {_truncate_str(e.get('risk_reason', ''), 80)}"
            )
        ads_m = swiss_data.get("ads_and_magic") if isinstance(swiss_data.get("ads_and_magic"), dict) else {}
        for h in (ads_m.get("hidden_ads") or [])[:8]:
            if isinstance(h, dict):
                lines.append(
                    f"  * Hidden ADS: {_truncate_str(h.get('path') or h.get('file_path') or '', 110)}:{h.get('stream_name') or h.get('stream') or '?'}"
                )
        for mm in (ads_m.get("magic_mismatches") or [])[:8]:
            if isinstance(mm, dict):
                lines.append(
                    f"  * Magic Mismatch: {_truncate_str(mm.get('path') or mm.get('file_path') or '', 110)} ({mm.get('detected_type', '?')} as {mm.get('extension', '?')})"
                )
        motw_list = [m for m in (ads_m.get("motw_entries") or []) if isinstance(m, dict)]
        motw_hi = [
            m for m in motw_list
            if m.get("is_suspicious") or _is_high_risk_download(str(m.get("path") or m.get("file_path") or ""), str(m.get("host_url") or ""))
        ]
        for m in (motw_hi or motw_list)[:10]:
            lines.append(
                f"  * MOTW: {_truncate_str(m.get('path') or m.get('file_path') or '', 95)} | Zone={m.get('zone_id', '?')} | HostUrl={_truncate_str(m.get('host_url', ''), 95)}"
            )
        rmm = swiss_data.get("rmm_traces") if isinstance(swiss_data.get("rmm_traces"), dict) else {}
        rmm_tools = rmm.get("detected_tools") or []
        rmm_traces = rmm.get("traces") if isinstance(rmm.get("traces"), list) else []
        if rmm_tools or rmm_traces:
            lines.append(f"  * RMM Detected Tools: {', '.join(str(t) for t in rmm_tools[:15]) or 'none'}")
            active_rmm = [tr for tr in rmm_traces if isinstance(tr, dict) and tr.get("is_active_or_staging")]
            for tr in (active_rmm or rmm_traces)[:10]:
                if isinstance(tr, dict):
                    lines.append(
                        f"    - RMM {tr.get('tool', '?')} ({tr.get('kind', '?')}, sev={tr.get('severity', '?')}): {_truncate_str(tr.get('path', ''), 110)}"
                    )
    elif swiss_unavail:
        lines.append(f"- Swiss-Army Artifacts: {swiss_unavail}")

    # ------------------------------------------------------------------
    # 4. M4 Network & Web/DNS History (7d)
    # ------------------------------------------------------------------
    lines.append("\n[M4: NETWORK TELEMETRY & WEB/DNS HISTORY (7D)]")
    net_info = clean_bundle.get("network_monitor")
    net_unavail = _check_module_unavailable(net_info)
    if net_unavail or not isinstance(net_info, dict):
        lines.append(f"- Network Monitor: {net_unavail or 'unavailable'}")
    else:
        raw_recs = [r for r in (net_info.get("records") or []) if isinstance(r, dict)]
        ext_recs = [r for r in raw_recs if r.get("is_external")]
        susp_recs = [r for r in raw_recs if r.get("is_suspicious")]
        lines.append(
            f"- Network Snapshot: capturing={bool(net_info.get('is_capturing'))}, total_records={net_info.get('total_records', len(raw_recs))}, "
            f"unique_ext_ips={net_info.get('unique_external_ips', 0)}, suspicious_conns={len(susp_recs)}"
        )
        prioritized_conns = sorted(
            ext_recs or raw_recs,
            key=lambda r: (0 if r.get("is_suspicious") else 1, -int(r.get("hit_count") or 0)),
        )
        for rec in prioritized_conns[:20]:
            reasons = ",".join(str(x) for x in (rec.get("suspicious_reasons") or [])[:3])
            r_tag = f" [SUSP: {reasons}]" if reasons or rec.get("is_suspicious") else ""
            dom = f" ({rec.get('domain')})" if rec.get("domain") else ""
            lines.append(
                f"  * {rec.get('process_name', '?')} (PID {rec.get('pid', '-')}) -> {rec.get('remote_ip', '?')}:{rec.get('remote_port', '?')}{dom} "
                f"[{rec.get('status', '?')}, hits={rec.get('hit_count', 1)}]{r_tag}"
            )
        listening = [lp for lp in (net_info.get("listening_ports") or []) if isinstance(lp, dict)]
        if listening:
            exposed = [lp for lp in listening if str(lp.get("bind_address") or "") in ("0.0.0.0", "::", "*")]
            lines.append(f"- Listening Ports: {len(listening)} total ({len(exposed)} exposed on 0.0.0.0/::)")
            for lp in (exposed or listening)[:12]:
                lines.append(
                    f"  * {lp.get('process_name', '?')} (PID {lp.get('pid', '-')}) on {lp.get('bind_address', '?')}:{lp.get('local_port', '?')} ({lp.get('scope', '')})"
                )
        proxy_dns = net_info.get("proxy_dns") if isinstance(net_info.get("proxy_dns"), dict) else {}
        if proxy_dns:
            lines.append(
                f"- Proxy/DNS: proxy_enabled={bool(proxy_dns.get('proxy_enabled'))}, "
                f"server={proxy_dns.get('proxy_server') or 'none'}, pac={_truncate_str(proxy_dns.get('auto_config_url') or 'none', 80)}, "
                f"dns={','.join(str(x) for x in (proxy_dns.get('dns_servers') or [])[:6])}, suspicious={bool(proxy_dns.get('is_suspicious'))}"
            )

    web_info = clean_bundle.get("web_dns_history")
    web_unavail = _check_module_unavailable(web_info)
    if web_unavail or not isinstance(web_info, dict):
        lines.append(f"- Web & DNS History (7d): {web_unavail or 'unavailable'}")
    else:
        entries = [e for e in (web_info.get("entries") or []) if isinstance(e, dict)]
        dns_logs = [d for d in (web_info.get("dns_logs") or []) if isinstance(d, dict)]
        downloads = [e for e in entries if str(e.get("entry_type") or "").lower() == "download"]
        visits_cnt = len(entries) - len(downloads)
        browsers = web_info.get("detected_browsers") or []
        lines.append(
            f"- Web & DNS History ({web_info.get('days_scanned', 7)}d): browsers=[{', '.join(str(b) for b in browsers[:6]) or 'none'}], "
            f"visits={visits_cnt}, downloads={len(downloads)}, os_dns_queries={len(dns_logs)} "
            f"(os_dns_enabled={bool(web_info.get('os_dns_logging_enabled'))})"
        )
        hi_downloads = [
            d for d in downloads
            if _is_high_risk_download(str(d.get("url") or ""), str(d.get("title") or ""))
        ]
        shown_dl = (hi_downloads or downloads)[:20]
        if shown_dl:
            lines.append(f"  High-Signal Downloads (showing {len(shown_dl)}/{len(downloads)}):")
            for d in shown_dl:
                lines.append(
                    f"  * [{d.get('timestamp', '')}] {d.get('browser_name', '?')}: {_truncate_str(d.get('title') or d.get('url') or '', 110)} | {_truncate_str(d.get('url', ''), 120)}"
                )
        if dns_logs:
            lines.append(f"  OS DNS Queries (showing {min(len(dns_logs), 20)}/{len(dns_logs)}):")
            for q in dns_logs[:20]:
                lines.append(
                    f"  * [{q.get('timestamp', '')}] {q.get('process_name') or 'OS'} -> {q.get('query_name', '?')} ({_truncate_str(q.get('query_results', ''), 60)})"
                )

    # ------------------------------------------------------------------
    # 5. M5 Event Logs, USB & Unified Super Timeline
    # ------------------------------------------------------------------
    lines.append("\n[M5: EVENT LOGS, BOOT/SESSIONS, USB & SUPER TIMELINE]")
    ev_info = clean_bundle.get("event_logs")
    ev_unavail = _check_module_unavailable(ev_info)
    if ev_unavail or not isinstance(ev_info, dict):
        lines.append(f"- Event Logs: {ev_unavail or 'unavailable'}")
    else:
        raw_evs = [e for e in (ev_info.get("events") or []) if isinstance(e, dict)]
        lines.append(
            f"- Event Logs ({ev_info.get('hours_scanned', 24)}h): total={ev_info.get('total_events', len(raw_evs))}, "
            f"Critical={ev_info.get('critical_count', 0)}, High={ev_info.get('high_count', 0)}, "
            f"LogCleared={ev_info.get('log_cleared_count', 0)}, NewServices={ev_info.get('new_service_count', 0)}, "
            f"FailedLogons={ev_info.get('failed_logon_count', 0)}, RDPLogons={ev_info.get('rdp_logon_count', 0)}, "
            f"SuspiciousPS={ev_info.get('suspicious_ps_count', 0)}"
            + (" [SECURITY LOG RESTRICTED]" if ev_info.get("security_log_restricted") else "")
        )
        sb = ev_info.get("session_and_boot_summary") if isinstance(ev_info.get("session_and_boot_summary"), dict) else {}
        if sb:
            phys = sb.get("physical_logon_count", sb.get("local_logon_count", 0))
            rem = sb.get("remote_logon_count", 0)
            rem_ips = sb.get("distinct_remote_ips") or []
            unexp_shut = sb.get("unexpected_shutdown_count", 0)
            boots = sb.get("boot_count", sb.get("system_boot_count", 0))
            lines.append(
                f"- Boot & Session Summary: physical/local_logons={phys}, remote_logons={rem}, "
                f"distinct_remote_ips={len(rem_ips)} ({', '.join(str(ip) for ip in rem_ips[:8]) or 'none'}), "
                f"boots={boots}, unexpected_shutdowns={unexp_shut}"
            )
        crit_hi_evs = [e for e in raw_evs if str(e.get("severity") or "") in ("Critical", "High")]
        crit_hi_evs.sort(key=lambda e: (0 if str(e.get("severity") or "") == "Critical" else 1))
        if crit_hi_evs:
            lines.append(f"  Top Critical/High Events (showing {min(len(crit_hi_evs), 20)}/{len(crit_hi_evs)}):")
            for e in crit_hi_evs[:20]:
                ip_part = f" ip={e.get('source_ip')}" if e.get("source_ip") else ""
                lines.append(
                    f"  * [{e.get('timestamp', '')}] [{e.get('severity', '?')}] ID={e.get('event_id', '?')} ({e.get('category', '?')}) "
                    f"user={e.get('username') or '-'}{ip_part} | {_truncate_str(e.get('summary', ''), 120)}"
                )

    usb_info = clean_bundle.get("usb_devices")
    usb_unavail = _check_module_unavailable(usb_info)
    if usb_unavail or not isinstance(usb_info, dict):
        lines.append(f"- USB Devices: {usb_unavail or 'unavailable'}")
    else:
        sessions = usb_info.get("usb_sessions") or usb_info.get("device_timeline") or []
        sessions = [s for s in sessions if isinstance(s, dict)]
        hist = [h for h in (usb_info.get("usb_storage_history") or []) if isinstance(h, dict)]
        exec_hits = [x for x in (usb_info.get("removable_execution_hits") or []) if isinstance(x, dict)]
        attached = [a for a in (usb_info.get("currently_attached") or usb_info.get("attached_devices") or []) if isinstance(a, dict)]
        lines.append(
            f"- USB Devices: sessions={len(sessions)}, usbstor_history={len(hist)}, "
            f"currently_attached={len(attached)}, removable_exec_hits={len(exec_hits)}"
        )
        for s in sessions[:15]:
            lbl = s.get("device_label") or s.get("friendly_name") or s.get("model") or s.get("serial_id") or "USB"
            lines.append(
                f"  * USB Session: {_truncate_str(lbl, 70)} | serial={_truncate_str(s.get('serial_id', ''), 40)} | "
                f"status={s.get('status', '?')} | in={s.get('plugged_in_at', '')} | out={s.get('unplugged_at', '')}"
            )
        if not sessions and hist:
            for h in hist[:15]:
                lbl = h.get("friendly_name") or h.get("device_label") or h.get("serial_id") or "USB"
                lines.append(
                    f"  * USBSTOR: {_truncate_str(lbl, 70)} | serial={_truncate_str(h.get('serial_id', ''), 40)} | drives={h.get('drive_letters', [])}"
                )
        for x in exec_hits[:5]:
            lines.append(f"  * Removable Exec Hit: {_truncate_str(x.get('evidence') or x.get('path') or str(x), 120)}")

    st_info = clean_bundle.get("super_timeline")
    st_unavail = _check_module_unavailable(st_info)
    if st_unavail or not isinstance(st_info, dict):
        lines.append(f"- Unified Super Timeline: {st_unavail or 'unavailable'}")
    else:
        st_sum = st_info.get("summary") if isinstance(st_info.get("summary"), dict) else {}
        st_evs = [e for e in (st_info.get("events") or []) if isinstance(e, dict)]
        by_src = st_sum.get("by_source") if isinstance(st_sum.get("by_source"), dict) else {}
        by_sev = st_sum.get("by_severity") if isinstance(st_sum.get("by_severity"), dict) else {}
        src_str = ", ".join(f"{k}:{v}" for k, v in by_src.items() if isinstance(v, int) and v > 0) or "none"
        lines.append(
            f"- Unified Super Timeline ({st_sum.get('window_hours', 72)}h): total={st_sum.get('total_events', len(st_evs))} | "
            f"sources=[{src_str}] | Critical={by_sev.get('Critical', 0)}, High={by_sev.get('High', 0)}, Medium={by_sev.get('Medium', 0)}"
        )
        if st_evs:
            sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
            picked: List[Dict[str, Any]] = []
            picked_ids = set()
            hi_med = sorted(
                (
                    (idx, e)
                    for idx, e in enumerate(st_evs)
                    if str(e.get("severity") or "") in ("Critical", "High", "Medium")
                ),
                key=lambda pair: (sev_order.get(str(pair[1].get("severity") or "Medium"), 4), pair[0]),
            )
            for idx, e in hi_med[:25]:
                picked.append(e)
                picked_ids.add(idx)
            for idx, e in enumerate(st_evs):
                if len(picked) >= 35:
                    break
                if idx not in picked_ids:
                    picked.append(e)
                    picked_ids.add(idx)
            lines.append(f"  Correlated UTC Events (showing {len(picked)}/{len(st_evs)}):")
            for e in picked:
                mitre = f" [{e.get('mitre_id')}]" if e.get("mitre_id") else ""
                lines.append(
                    f"  * [{e.get('timestamp', '')}] [{e.get('source', '?')}/{e.get('severity', '?')}]{mitre} "
                    f"{_truncate_str(e.get('event_type', ''), 40)} | actor={_truncate_str(e.get('actor', ''), 35)} | "
                    f"{_truncate_str(e.get('summary') or e.get('artifact') or '', 110)}"
                )

    # ------------------------------------------------------------------
    # 6. Phase 5A Extended DFIR Modules (only appended when present)
    # ------------------------------------------------------------------
    lines.extend(_format_phase5a_context_lines(clean_bundle))

    result = mask_windows_usernames("\n".join(lines))
    if max_chars <= 0:
        return ""
    if len(result) > max_chars:
        marker = f"\n... [TRUNCATED to {max_chars} chars]"
        if max_chars <= len(marker):
            return result[:max_chars]
        return result[: max_chars - len(marker)].rstrip() + marker
    return result


def _extract_provider_error_detail(response: httpx.Response) -> str:
    try:
        body = response.json()
        if isinstance(body, dict):
            err = body.get("error")
            if isinstance(err, dict):
                msg = err.get("message") or err.get("status")
                if msg:
                    return str(msg)
            elif isinstance(err, str):
                return err
            if "message" in body:
                return str(body["message"])
    except Exception:
        pass
    text = (response.text or "").strip()
    return text[:200] if text else f"HTTP {response.status_code}"


def _handle_http_status_error(provider: str, response: httpx.Response) -> None:
    label = PROVIDER_LABELS.get(provider, provider)
    detail = _extract_provider_error_detail(response)
    code = response.status_code

    if code in (401, 403):
        raise AIProviderError(
            f"Authentication failed for {label}: invalid or unauthorized API key ({detail}).",
            status_code=401,
        )
    if code == 429:
        raise AIProviderError(
            f"Rate limit or quota exceeded for {label}. Please check your billing or quota ({detail}).",
            status_code=429,
        )
    if code == 400 and ("api key" in detail.lower() or "api_key" in detail.lower()):
        raise AIProviderError(
            f"Authentication failed for {label}: invalid API key ({detail}).",
            status_code=401,
        )
    if code == 404:
        raise AIProviderError(
            f"Model or endpoint not found for {label}. Verify the model name ({detail}).",
            status_code=400,
        )
    raise AIProviderError(
        f"{label} API returned HTTP {code}: {detail}",
        status_code=502,
    )


def _request_with_retry(request_fn: Callable[[], httpx.Response]) -> httpx.Response:
    """Execute an HTTP request and retry transient 429/503 responses up to MAX_RETRIES times."""
    for attempt in range(MAX_RETRIES + 1):
        response = request_fn()
        if response.status_code in RETRYABLE_STATUS_CODES and attempt < MAX_RETRIES:
            time.sleep(RETRY_DELAY_SECONDS)
            continue
        return response
    return response


def _call_provider(
    provider: str,
    api_key: str,
    model: str,
    system_prompt: str,
    messages: List[Dict[str, str]],
    max_tokens: int = 2048,
    temperature: float = 0.2,
) -> str:
    """Unified httpx-based LLM caller for Gemini, OpenAI, and Anthropic Claude."""
    label = PROVIDER_LABELS.get(provider, provider)

    try:
        with httpx.Client(timeout=REQUEST_TIMEOUT_SECONDS) as client:
            if provider == "gemini":
                url = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/"
                    f"{model}:generateContent?key={api_key}"
                )
                gemini_contents = []
                for msg in messages:
                    role = "model" if msg["role"] == "assistant" else "user"
                    gemini_contents.append({"role": role, "parts": [{"text": msg["content"]}]})

                payload: Dict[str, Any] = {
                    "contents": gemini_contents,
                    "generationConfig": {
                        "temperature": temperature,
                        "maxOutputTokens": max_tokens,
                    },
                }
                if system_prompt:
                    payload["system_instruction"] = {"parts": [{"text": system_prompt}]}

                response = _request_with_retry(lambda: client.post(url, json=payload))
                if response.status_code >= 400:
                    _handle_http_status_error(provider, response)
                data = response.json()
                candidates = data.get("candidates") or []
                if not candidates:
                    raise AIProviderError(
                        f"{label} returned an empty response with no candidates.",
                        status_code=502,
                    )
                parts = candidates[0].get("content", {}).get("parts", [])
                text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict)).strip()
                if not text:
                    raise AIProviderError(
                        f"{label} returned an empty message body.",
                        status_code=502,
                    )
                return text

            if provider == "openai":
                url = "https://api.openai.com/v1/chat/completions"
                headers = {
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                }
                openai_messages: List[Dict[str, str]] = []
                if system_prompt:
                    openai_messages.append({"role": "system", "content": system_prompt})
                for msg in messages:
                    role = "assistant" if msg["role"] == "assistant" else "user"
                    openai_messages.append({"role": role, "content": msg["content"]})

                payload = {
                    "model": model,
                    "messages": openai_messages,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                }
                response = _request_with_retry(lambda: client.post(url, headers=headers, json=payload))
                if response.status_code >= 400:
                    _handle_http_status_error(provider, response)
                data = response.json()
                choices = data.get("choices") or []
                if not choices:
                    raise AIProviderError(
                        f"{label} returned an empty response with no choices.",
                        status_code=502,
                    )
                text = str(choices[0].get("message", {}).get("content") or "").strip()
                if not text:
                    raise AIProviderError(
                        f"{label} returned an empty message body.",
                        status_code=502,
                    )
                return text

            if provider == "claude":
                url = "https://api.anthropic.com/v1/messages"
                headers = {
                    "x-api-key": api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                }
                claude_messages: List[Dict[str, str]] = []
                for msg in messages:
                    role = "assistant" if msg["role"] == "assistant" else "user"
                    if claude_messages and claude_messages[-1]["role"] == role:
                        claude_messages[-1]["content"] += "\n\n" + msg["content"]
                    else:
                        claude_messages.append({"role": role, "content": msg["content"]})

                payload = {
                    "model": model,
                    "max_tokens": max_tokens,
                    "temperature": temperature,
                    "messages": claude_messages,
                }
                if system_prompt:
                    payload["system"] = system_prompt

                response = _request_with_retry(lambda: client.post(url, headers=headers, json=payload))
                if response.status_code >= 400:
                    _handle_http_status_error(provider, response)
                data = response.json()
                content_blocks = data.get("content") or []
                text = "".join(
                    str(block.get("text", ""))
                    for block in content_blocks
                    if isinstance(block, dict) and block.get("type") == "text"
                ).strip()
                if not text:
                    raise AIProviderError(
                        f"{label} returned an empty message body.",
                        status_code=502,
                    )
                return text

            raise AIProviderError(f"Unsupported AI provider '{provider}'.", status_code=400)

    except AIProviderError:
        raise
    except httpx.TimeoutException:
        raise AIProviderError(
            f"Request to {label} timed out after {int(REQUEST_TIMEOUT_SECONDS)} seconds. Please try again.",
            status_code=504,
        )
    except httpx.RequestError as exc:
        raise AIProviderError(
            f"Network error communicating with {label}: {exc}",
            status_code=502,
        )
    except ValueError as exc:
        raise AIProviderError(
            f"Invalid JSON response received from {label}: {exc}",
            status_code=502,
        )


def _strip_markdown_fences(raw_text: str) -> str:
    """Strip ```json ... ``` or ``` ... ``` fences if present."""
    text = (raw_text or "").strip()
    fence_match = re.search(r"```(?:json)?\s*(.*?)\s*```", text, flags=re.DOTALL | re.IGNORECASE)
    if fence_match:
        return fence_match.group(1).strip()
    return text


_INVALID_JSON_ESCAPE_RE = re.compile(r'\\(["\\/bfnrt]|u[0-9a-fA-F]{4})|\\')
_TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")


def _sanitize_malformed_json(candidate: str) -> str:
    """Fallback-only deterministic sanitizer for invalid backslash escapes and trailing commas."""
    fixed = _INVALID_JSON_ESCAPE_RE.sub(
        lambda m: m.group(0) if m.group(1) else r"\\",
        candidate,
    )
    return _TRAILING_COMMA_RE.sub(r"\1", fixed)


def _parse_analysis_json(
    raw_text: str,
    provider: str,
    model: str,
    language: Optional[str] = "en",
) -> AIAnalyzeV2Response:
    """Parse LLM output into AIAnalyzeV2Response, with a safe fallback if JSON is malformed."""
    cleaned = _strip_markdown_fences(raw_text)
    parsed: Optional[Dict[str, Any]] = None
    last_decode_err: Optional[json.JSONDecodeError] = None
    extracted: Optional[str] = None

    # Step A: Try normal json.loads() first (direct, then outermost { ... }) without modifying valid JSON.
    try:
        candidate = json.loads(cleaned)
        if isinstance(candidate, dict):
            parsed = candidate
    except json.JSONDecodeError as exc:
        last_decode_err = exc
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            extracted = cleaned[start : end + 1]
            try:
                candidate = json.loads(extracted)
                if isinstance(candidate, dict):
                    parsed = candidate
            except json.JSONDecodeError as sub_exc:
                last_decode_err = sub_exc

    # Step B: ONLY if Step A raised JSONDecodeError, apply deterministic sanitizer and retry ONCE.
    if parsed is None and last_decode_err is not None and extracted is not None:
        sanitized = _sanitize_malformed_json(extracted)
        try:
            candidate = json.loads(sanitized)
            if isinstance(candidate, dict):
                parsed = candidate
        except json.JSONDecodeError as retry_exc:
            last_decode_err = retry_exc
            parsed = None

    # Step C: Log only the JSONDecodeError location/message (never API keys or raw telemetry) and fall back.
    if parsed is None:
        if last_decode_err is not None:
            logger.warning(
                "AI analysis JSON parse failed: %s (line %d, col %d)",
                last_decode_err.msg,
                last_decode_err.lineno,
                last_decode_err.colno,
            )
        norm_lang = (language or "en").strip().lower()
        if norm_lang == "tr":
            snippet = cleaned[:800] if cleaned else "Model içerik döndürmedi."
            return AIAnalyzeV2Response(
                risk_score=0,
                risk_level="Medium",
                executive_summary=(
                    "Yapay zekâ sağlayıcısı geçerli bir JSON yanıtı döndürmedi "
                    "(yanıt yarım kesilmiş olabilir). Aşağıdaki ham çıktıyı inceleyin "
                    f"veya analizi tekrar çalıştırın: {snippet}"
                ),
                key_findings=[
                    AIFindingItem(
                        title="Yapılandırılmamış Yapay Zekâ Yanıtı",
                        severity="Low",
                        explanation=(
                            "Model katı JSON şemasına uymadı veya yanıt uzunluk sınırına takıldı; "
                            "ham çıktı özet bölümüne kaydedildi."
                        ),
                    )
                ],
                remediation_steps=[
                    AIRemediationItem(
                        action="AI triyaj analizini tekrar çalıştırın veya JSON destekli bir modele geçin.",
                        command_hint=None,
                    )
                ],
                provider=provider,
                model=model,
                vulnerability_exposure=[],
                threat_intel_checks=[],
            )

        snippet = cleaned[:800] if cleaned else "No content returned by model."
        return AIAnalyzeV2Response(
            risk_score=0,
            risk_level="Medium",
            executive_summary=(
                "The AI provider returned a non-JSON response. Review the raw assessment excerpt below "
                f"or re-run the analysis: {snippet}"
            ),
            key_findings=[
                AIFindingItem(
                    title="Unstructured AI Response",
                    severity="Low",
                    explanation="The model did not follow the strict JSON schema; raw output was captured in the summary.",
                )
            ],
            remediation_steps=[
                AIRemediationItem(
                    action="Re-run the AI triage analysis or switch to a JSON-capable model.",
                    command_hint=None,
                )
            ],
            provider=provider,
            model=model,
            vulnerability_exposure=[],
            threat_intel_checks=[],
        )

    # Normalize risk_score
    try:
        risk_score = int(round(float(parsed.get("risk_score", 0))))
    except (TypeError, ValueError):
        risk_score = 0
    risk_score = max(0, min(100, risk_score))

    # Normalize risk_level
    raw_level = str(parsed.get("risk_level") or "").strip().capitalize()
    if raw_level not in VALID_RISK_LEVELS:
        if risk_score >= 86:
            raw_level = "Critical"
        elif risk_score >= 66:
            raw_level = "High"
        elif risk_score >= 41:
            raw_level = "Medium"
        else:
            raw_level = "Low"

    executive_summary = str(parsed.get("executive_summary") or "No executive summary provided.").strip()

    key_findings: List[AIFindingItem] = []
    raw_findings = parsed.get("key_findings")
    if isinstance(raw_findings, list):
        for item in raw_findings:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity") or "Medium").strip().capitalize()
            if sev not in VALID_RISK_LEVELS:
                sev = "Medium"
            raw_mitre = item.get("mitre_techniques")
            mitre_list: List[str] = []
            if isinstance(raw_mitre, list):
                seen_m = set()
                for t in raw_mitre:
                    tid = str(t or "").strip().upper()
                    if tid and tid not in seen_m:
                        seen_m.add(tid)
                        mitre_list.append(tid)
            key_findings.append(
                AIFindingItem(
                    title=str(item.get("title") or "Untitled Finding").strip(),
                    severity=sev,
                    explanation=str(item.get("explanation") or "").strip(),
                    mitre_techniques=mitre_list,
                )
            )

    remediation_steps: List[AIRemediationItem] = []
    raw_steps = parsed.get("remediation_steps")
    if isinstance(raw_steps, list):
        for step in raw_steps:
            if not isinstance(step, dict):
                continue
            action = str(step.get("action") or "").strip()
            if not action:
                continue
            raw_hint = step.get("command_hint")
            command_hint = str(raw_hint).strip() if raw_hint not in (None, "", "null") else None
            remediation_steps.append(
                AIRemediationItem(action=action, command_hint=command_hint)
            )

    vulnerability_exposure: List[Dict[str, Any]] = []
    raw_vuln = parsed.get("vulnerability_exposure")
    if isinstance(raw_vuln, list):
        for item in raw_vuln:
            if not isinstance(item, dict):
                continue
            comp = str(item.get("component") or "").strip()
            if not comp:
                continue
            raw_cves = item.get("cve_ids")
            cve_list: List[str] = []
            if isinstance(raw_cves, list):
                seen_c = set()
                for c in raw_cves:
                    cid = str(c or "").strip().upper()
                    if cid and cid not in seen_c:
                        seen_c.add(cid)
                        cve_list.append(cid)
            vulnerability_exposure.append(
                {
                    "component": comp,
                    "cve_ids": cve_list,
                    "exposure_type": str(item.get("exposure_type") or "Installed Software").strip(),
                    "exploitation_detected": bool(item.get("exploitation_detected", False)),
                    "evidence_detail": str(item.get("evidence_detail") or "").strip(),
                    "remediation": str(item.get("remediation") or "").strip(),
                }
            )

    threat_intel_checks: List[Dict[str, Any]] = []
    raw_ti = parsed.get("threat_intel_checks")
    if isinstance(raw_ti, list):
        for item in raw_ti:
            if not isinstance(item, dict):
                continue
            indicator = str(item.get("indicator") or "").strip()
            if not indicator:
                continue
            raw_itype = str(item.get("indicator_type") or "").strip().lower()
            itype = "ip" if raw_itype == "ip" else "hash"
            provider_name = str(item.get("provider") or "").strip() or (
                "AbuseIPDB" if itype == "ip" else "VirusTotal"
            )
            threat_intel_checks.append(
                {
                    "indicator_type": itype,
                    "indicator": indicator,
                    "provider": provider_name,
                    "verdict": str(item.get("verdict") or "Unknown").strip(),
                    "detail": str(item.get("detail") or "").strip(),
                }
            )

    return AIAnalyzeV2Response(
        risk_score=risk_score,
        risk_level=raw_level,
        executive_summary=executive_summary,
        key_findings=key_findings,
        remediation_steps=remediation_steps,
        provider=provider,
        model=model,
        vulnerability_exposure=vulnerability_exposure,
        threat_intel_checks=threat_intel_checks,
    )


def test_ai_connection(
    provider: str,
    api_key: str,
    model: Optional[str] = None,
) -> AITestResponse:
    """Verify credentials against the selected AI provider with a minimal prompt."""
    try:
        norm_provider = _normalize_provider(provider)
        resolved_model = _resolve_model(norm_provider, model)
        cleaned_key = _validate_api_key(api_key)
    except AIProviderError as exc:
        return AITestResponse(
            success=False,
            message=exc.message,
            provider=(provider or "").strip().lower(),
            model=(model or "").strip(),
        )

    try:
        reply = _call_provider(
            provider=norm_provider,
            api_key=cleaned_key,
            model=resolved_model,
            system_prompt="Reply briefly.",
            messages=[{"role": "user", "content": "Reply with OK"}],
            max_tokens=16,
            temperature=0.0,
        )
        label = PROVIDER_LABELS.get(norm_provider, norm_provider)
        return AITestResponse(
            success=True,
            message=f"Connected to {label} ({resolved_model}). Response: {reply[:40]}",
            provider=norm_provider,
            model=resolved_model,
        )
    except AIProviderError as exc:
        return AITestResponse(
            success=False,
            message=exc.message,
            provider=norm_provider,
            model=resolved_model,
        )


def _extract_tool_call(raw_text: str) -> Optional[Tuple[str, Dict[str, Any]]]:
    """Detect and parse a JSON tool_call object from LLM output, if present."""
    text = (raw_text or "").strip()
    if '"tool_call"' not in text:
        return None

    decoder = json.JSONDecoder()
    # Check full stripped text first (including fenced ```json ... ```)
    candidates = [_strip_markdown_fences(text), text]
    for candidate in candidates:
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict) and isinstance(obj.get("tool_call"), dict):
                tc = obj["tool_call"]
                name = str(tc.get("name") or "").strip()
                args = tc.get("arguments")
                if name:
                    return name, args if isinstance(args, dict) else {}
        except json.JSONDecodeError:
            pass

    # Scan for embedded JSON object containing "tool_call"
    idx = 0
    while idx < len(text):
        brace_pos = text.find("{", idx)
        if brace_pos == -1:
            break
        try:
            obj, end_idx = decoder.raw_decode(text, brace_pos)
            if isinstance(obj, dict) and isinstance(obj.get("tool_call"), dict):
                tc = obj["tool_call"]
                name = str(tc.get("name") or "").strip()
                args = tc.get("arguments")
                if name:
                    return name, args if isinstance(args, dict) else {}
            idx = max(end_idx, brace_pos + 1)
        except json.JSONDecodeError:
            idx = brace_pos + 1
    return None


_ALLOWED_PROPOSED_ACTIONS = set(ALLOWED_REMEDIATION_ACTIONS) | {
    "start_network_monitor",
    "refresh_module",
}

_PROCESS_TERMINATION_ACTIONS = frozenset({"kill_process", "terminate_process"})
_CLEAN_INT_STR_RE = re.compile(r"^[+-]?\d+$")


def _is_valid_terminable_pid(raw_pid: Any) -> bool:
    """Return True only when raw_pid is a clean integer > 4 (never None, bool, <= 4, or non-integer)."""
    if raw_pid is None or isinstance(raw_pid, bool):
        return False
    if isinstance(raw_pid, int):
        pid = raw_pid
    elif isinstance(raw_pid, str):
        cleaned = raw_pid.strip()
        if not cleaned or not _CLEAN_INT_STR_RE.match(cleaned):
            return False
        try:
            pid = int(cleaned)
        except (TypeError, ValueError):
            return False
    else:
        return False
    return pid > 4


def _parse_proposed_actions_list(
    raw_items: Any,
    require_non_empty_params: bool = False,
) -> List[ProposedAction]:
    """Validate and normalize a raw list of proposed action dicts against allowlisted HITL actions."""
    if isinstance(raw_items, dict):
        if "proposed_actions" in raw_items and isinstance(raw_items["proposed_actions"], list):
            raw_items = raw_items["proposed_actions"]
        else:
            raw_items = [raw_items]
    if not isinstance(raw_items, list):
        return []

    actions: List[ProposedAction] = []
    for idx, item in enumerate(raw_items, start=1):
        if not isinstance(item, dict):
            continue
        action_type = str(item.get("action_type") or "").strip()
        if action_type not in _ALLOWED_PROPOSED_ACTIONS:
            continue
        raw_params = item.get("params")
        if (
            require_non_empty_params
            and action_type != "start_network_monitor"
            and (not isinstance(raw_params, dict) or len(raw_params) == 0)
        ):
            continue
        params = raw_params if isinstance(raw_params, dict) else {}
        if action_type in _PROCESS_TERMINATION_ACTIONS:
            raw_pid = params.get("pid") if "pid" in params else item.get("pid")
            if not _is_valid_terminable_pid(raw_pid):
                continue
        action_id = str(item.get("action_id") or "").strip() or f"act-{idx}-{uuid.uuid4().hex[:6]}"
        title = str(item.get("title") or action_type).strip()
        reason = str(item.get("reason") or "").strip()
        raw_risk = str(item.get("risk_level") or "Medium").strip().lower()
        risk_level = "High" if raw_risk in ("high", "critical") else "Medium"
        actions.append(
            ProposedAction(
                action_id=action_id,
                action_type=action_type,
                title=title,
                reason=reason,
                risk_level=risk_level,
                params=params,
            )
        )
    return actions


_DFIR_ACTIONS_BLOCK_RE = re.compile(r"```dfir_actions\s*([\s\S]*?)```", re.IGNORECASE)
_JSON_FENCE_BLOCK_RE = re.compile(r"```json\s*([\s\S]*?)```", re.IGNORECASE)


def _extract_dfir_actions(raw_text: str) -> Tuple[str, List[ProposedAction]]:
    """Extract ```dfir_actions ... ``` and allowlisted ```json ... ``` HITL action blocks into ProposedAction models."""
    text = raw_text or ""
    proposed: List[ProposedAction] = []
    seen_ids: set[str] = set()

    def _append_unique(items: List[ProposedAction]) -> None:
        for act in items:
            if act.action_id not in seen_ids:
                seen_ids.add(act.action_id)
                proposed.append(act)

    for match in _DFIR_ACTIONS_BLOCK_RE.finditer(text):
        block = (match.group(1) or "").strip()
        if not block:
            continue
        try:
            parsed = json.loads(block)
            _append_unique(_parse_proposed_actions_list(parsed))
        except json.JSONDecodeError:
            continue

    cleaned = _DFIR_ACTIONS_BLOCK_RE.sub("", text)

    def _consume_json_action_block(match: re.Match) -> str:
        block = (match.group(1) or "").strip()
        if not block:
            return match.group(0)
        try:
            parsed = json.loads(block)
        except json.JSONDecodeError:
            return match.group(0)
        extracted = _parse_proposed_actions_list(parsed, require_non_empty_params=True)
        if not extracted:
            return match.group(0)
        _append_unique(extracted)
        return ""

    cleaned = _JSON_FENCE_BLOCK_RE.sub(_consume_json_action_block, cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return cleaned, proposed


def _summarize_tool_result(tool_name: str, result: Dict[str, Any]) -> Tuple[str, str]:
    """Produce (status, concise_summary) for a Tier 1 tool execution trace entry."""
    if not isinstance(result, dict):
        return "error", "Unexpected non-dict tool result."
    if result.get("error"):
        return "error", str(result["error"])[:220]

    if tool_name == "inspect_process":
        name = result.get("name") or "Unknown"
        pid = result.get("pid")
        exe = result.get("exe_path") or "-"
        dlls = len(result.get("loaded_dlls") or [])
        conns = len(result.get("network_connections") or [])
        return "ok", f"{name} (PID {pid}) | {exe} | {dlls} DLLs | {conns} net conns"

    if tool_name == "inspect_file":
        size = result.get("size_bytes", 0)
        sig = result.get("signature_status") or "Unknown"
        inds = len(result.get("suspicious_indicators") or [])
        sha = str(result.get("sha256") or "")[:12]
        return "ok", f"{size} B | Sig: {sig} | {inds} indicators | SHA256: {sha}..."

    if tool_name == "inspect_registry_key":
        hive = result.get("hive") or ""
        subkey = result.get("subkey") or ""
        cnt = result.get("value_count", len(result.get("values") or []))
        return "ok", f"{hive}\\{subkey} | {cnt} values"

    if tool_name == "inspect_scheduled_task":
        tn = result.get("task_name") or ""
        state = result.get("state") or "Unknown"
        author = result.get("author") or "-"
        return "ok", f"{tn} | State: {state} | Author: {author}"

    if tool_name == "query_event_logs":
        ev_id = result.get("event_id")
        cnt = result.get("count", len(result.get("events") or []))
        hrs = result.get("hours", 24)
        return "ok", f"Event ID {ev_id} ({hrs}h): {cnt} matching events"

    if tool_name == "inspect_dns_cache":
        ret = result.get("returned_count", len(result.get("entries") or []))
        susp = result.get("suspicious_count", 0)
        return "ok", f"DNS cache: {ret} entries ({susp} suspicious)"

    if tool_name == "inspect_shares_and_pipes":
        custom = len(result.get("custom_shares") or [])
        pipes = result.get("total_pipe_count", 0)
        susp_pipes = result.get("suspicious_pipe_count", 0)
        return "ok", f"{custom} custom shares | {pipes} pipes ({susp_pipes} suspicious)"

    if tool_name == "inspect_browser_extensions":
        total = result.get("total_extensions", len(result.get("extensions") or []))
        high_risk = result.get("high_risk_count", 0)
        return "ok", f"{total} browser extensions ({high_risk} high-risk)"

    if tool_name == "enrich_ioc":
        ioc_type = str(result.get("ioc_type") or "").upper()
        val = str(result.get("value") or "")
        short_val = f"{val[:12]}..." if len(val) > 20 else val
        verdict = str(result.get("overall_verdict") or "Unknown")
        sources = result.get("sources") or []
        queried = sum(1 for s in sources if isinstance(s, dict) and s.get("status") in ("ok", "not_found"))
        return "ok", f"{ioc_type} {short_val} -> {verdict} ({queried} sources)"

    if tool_name == "inspect_browser_history":
        ret = result.get("returned_count", len(result.get("entries") or []))
        total = result.get("total_matched", ret)
        browsers = result.get("detected_browsers") or []
        b_label = ", ".join(browsers[:4]) if browsers else "none"
        return "ok", f"Browser history: {ret}/{total} matched ({b_label})"

    if tool_name == "inspect_infostealer_indicators":
        posture_cnt = len(result.get("browser_credential_posture") or [])
        debug_cnt = len(result.get("debug_abuse_processes") or [])
        handle_cnt = len(result.get("unauthorized_handle_access") or [])
        staging_cnt = len(result.get("staging_artifacts") or [])
        ev_cnt = len(result.get("event_log_hits") or [])
        return (
            "ok",
            f"Infostealer audit: {posture_cnt} browsers | {debug_cnt} debug abuse | "
            f"{handle_cnt} handles | {staging_cnt} staging | {ev_cnt} event hits",
        )

    if tool_name == "inspect_process_memory":
        status = str(result.get("status") or "unknown")
        proc_name = str(result.get("process_name") or "Unknown")
        pid = result.get("pid")
        if status == "protected_excluded":
            return "ok", f"{proc_name} (PID {pid}): Protected/Excluded ({result.get('reason') or 'LSASS/EDR'})"
        if status != "inspected":
            return "ok", f"{proc_name} (PID {pid}): {status}"
        pe_cnt = int(result.get("unbacked_pe_count") or 0)
        rwx_cnt = int(result.get("rwx_private_count") or 0)
        ransom_cnt = len(result.get("ransomware_indicators") or [])
        sev = str(result.get("severity") or "None")
        return (
            "ok",
            f"{proc_name} (PID {pid}) RAM: {pe_cnt} unbacked PE | {rwx_cnt} RWX | "
            f"{ransom_cnt} ransomware hits | Severity: {sev}",
        )

    if tool_name == "inspect_lsass_and_edr_integrity":
        summary = result.get("summary") or {}
        ssp_cnt = int(summary.get("lsa_ssp_alert_count", len(result.get("lsa_ssp_findings") or [])))
        mdmp_cnt = int(summary.get("mdmp_remnant_count", len(result.get("mdmp_dump_remnants") or [])))
        byovd_cnt = int(summary.get("byovd_driver_count", len(result.get("byovd_loaded_drivers") or [])))
        ev = result.get("event_log_telemetry") or {}
        sysmon_avail = bool(summary.get("sysmon_available", ev.get("sysmon_available", False)))
        sysmon_cnt = int(summary.get("sysmon_lsass_access_count", len(ev.get("sysmon_lsass_access_hits") or [])))
        ci_cnt = int(summary.get("code_integrity_3033_count", len(ev.get("code_integrity_3033_hits") or [])))
        edr_cnt = int(summary.get("edr_service_tampering_count", len(ev.get("edr_service_tampering_hits") or [])))
        sysmon_str = f"{sysmon_cnt} Sysmon-10" if sysmon_avail else "Sysmon N/A"
        return (
            "ok",
            f"LSASS/EDR audit: {ssp_cnt} LSA SSP | {mdmp_cnt} MDMP dumps | {byovd_cnt} BYOVD | "
            f"{sysmon_str} | {ci_cnt} CI-3033 | {edr_cnt} EDR tamper",
        )

    if tool_name == "inspect_advanced_persistence":
        summary = result.get("summary") or {}
        total_cnt = int(summary.get("total_findings") or 0)
        high_cnt = int(summary.get("high_risk_count") or 0)
        vec_cnt = int(summary.get("vectors_checked") or 10)
        counts = summary.get("counts_by_vector") or {}
        nonzero = [f"{k}:{v}" for k, v in counts.items() if isinstance(v, int) and v > 0]
        detail_str = ", ".join(nonzero[:5]) if nonzero else "clean"
        return (
            "ok",
            f"Persistence hunt ({vec_cnt} vectors): {total_cnt} findings ({high_cnt} high) | {detail_str}",
        )

    if tool_name == "inspect_deep_artifacts":
        src_cnt = int(result.get("sources_checked") or 20)
        art_cnt = int(result.get("total_artifacts_collected") or 0)
        find_cnt = int(result.get("total_suspicious_findings") or 0)
        high_cnt = int(result.get("high_risk_count") or 0)
        return (
            "ok",
            f"Deep artifacts ({src_cnt} sources): {art_cnt} artifacts | {find_cnt} suspicious findings ({high_cnt} high)",
        )

    if tool_name == "inspect_surface_and_signatures":
        summary = result.get("summary") or {}
        total_f = int(summary.get("total_findings") or 0)
        high_f = int(summary.get("high_risk_count") or 0)
        accts = int(summary.get("accounts_audited") or 0)
        exts = int(summary.get("extensions_audited") or 0)
        svcs = int(summary.get("services_audited") or 0)
        sig_hits = int(summary.get("signature_matches") or 0)
        return (
            "ok",
            f"Surface & signatures: {total_f} findings ({high_f} high) | {accts} users | {exts} extensions | {svcs} services | {sig_hits} YARA hits",
        )

    if tool_name == "inspect_network_surface":
        summary = result.get("summary") or {}
        pp = int(summary.get("portproxy_count", len(result.get("portproxy_rules") or [])))
        tuns = int(summary.get("tunnel_adapter_count", len(result.get("tunnel_adapters") or [])))
        listeners = int(summary.get("remote_listener_count", len(result.get("remote_listeners") or [])))
        dup_mac = int(summary.get("duplicate_mac_count", len(result.get("duplicate_mac_alerts") or [])))
        routes = int(summary.get("route_count", len(result.get("routes") or [])))
        return (
            "ok",
            f"Network surface: {pp} PortProxy | {tuns} tunnels | {listeners} remote listeners | {dup_mac} dup-MAC alerts | {routes} routes",
        )

    if tool_name == "inspect_usb_and_devices":
        summary = result.get("summary") or {}
        att_drv = int(summary.get("attached_removable_drives", 0))
        att_dev = int(summary.get("attached_usb_devices", len(result.get("attached_devices") or [])))
        hist_cnt = int(summary.get("usb_storage_history_count", len(result.get("usb_storage_history") or [])))
        pnp_cnt = int(summary.get("pnp_events_count", len(result.get("pnp_events") or [])))
        exec_hits = int(summary.get("removable_execution_hits_count", len(result.get("removable_execution_hits") or [])))
        sessions = result.get("usb_sessions") or result.get("device_timeline") or []
        sess_cnt = int(summary.get("usb_sessions_count", len(sessions)))
        still_att = int(summary.get("still_attached_sessions_count", sum(1 for s in sessions if isinstance(s, dict) and s.get("status") == "still_attached")))
        removed_cnt = int(summary.get("connected_and_removed_count", sum(1 for s in sessions if isinstance(s, dict) and s.get("status") == "connected_and_removed")))
        sess_preview = ""
        if sessions and isinstance(sessions[0], dict):
            top_label = str(sessions[0].get("device_label") or sessions[0].get("friendly_name") or "").strip()
            if top_label:
                sess_preview = f" (latest: {top_label})"
        return (
            "ok",
            f"USB/Devices: {att_drv} removable drives ({att_dev} attached) | {hist_cnt} USBSTOR | {sess_cnt} correlated sessions ({still_att} still attached, {removed_cnt} removed){sess_preview} | {pnp_cnt} PnP events | {exec_hits} removable exec hits",
        )

    if tool_name == "inspect_swiss_artifacts":
        summary = result.get("summary") or {}
        rb_cnt = int(summary.get("recycle_bin_entries", (result.get("recycle_bin") or {}).get("total_entries", 0)))
        ps_cnt = int(summary.get("psreadline_flagged", len((result.get("psreadline_history") or {}).get("flagged_commands") or [])))
        ads_cnt = int(summary.get("hidden_ads_count", (result.get("ads_and_magic") or {}).get("hidden_ads_count", 0)))
        mm_cnt = int(summary.get("magic_mismatch_count", (result.get("ads_and_magic") or {}).get("magic_mismatch_count", 0)))
        rmm_cnt = int(summary.get("rmm_tools_detected", len((result.get("rmm_traces") or {}).get("detected_tools") or [])))
        total_f = int(summary.get("total_findings", len(result.get("findings") or [])))
        return (
            "ok",
            f"Swiss artifacts: {total_f} findings | {rb_cnt} RecycleBin | {ps_cnt} PSReadLine hits | {ads_cnt} hidden ADS | {mm_cnt} PE/ELF mismatches | {rmm_cnt} RMM tools",
        )

    if tool_name == "inspect_super_timeline":
        summary = result.get("summary") or {}
        total_ev = int(summary.get("total_events", len(result.get("events") or [])))
        by_src = summary.get("by_source") or {}
        by_sev = summary.get("by_severity") or {}
        crit_cnt = int(by_sev.get("Critical", 0))
        high_cnt = int(by_sev.get("High", 0))
        win_h = summary.get("window_hours", 72)
        win_label = "All" if win_h == 0 else f"{win_h}h"
        active_srcs = [f"{k}:{v}" for k, v in by_src.items() if isinstance(v, int) and v > 0]
        src_str = ", ".join(active_srcs[:6]) if active_srcs else "none"
        return (
            "ok",
            f"Super Timeline ({win_label}): {total_ev} events ({crit_cnt} Critical, {high_cnt} High) | {src_str}",
        )

    if tool_name == "inspect_hosts_file":
        total = int(result.get("total_active_entries") or 0)
        susp = int(result.get("suspicious_count") or 0)
        non_lb = int(result.get("non_loopback_count") or 0)
        status_lbl = "clean" if result.get("is_clean", susp == 0) else f"{susp} suspicious"
        return "ok", f"hosts file: {total} active entries ({non_lb} non-loopback, {status_lbl})"

    if tool_name == "check_hash_virustotal":
        st = str(result.get("status") or "unknown")
        sha = str(result.get("sha256") or "")[:12]
        if st == "ok":
            mal = int(result.get("malicious") or 0)
            susp = int(result.get("suspicious") or 0)
            lbl = str(result.get("popular_threat_label") or "")
            lbl_part = f" ({lbl})" if lbl else ""
            return "ok", f"VirusTotal {sha}...: {mal} malicious, {susp} suspicious{lbl_part}"
        return "ok", f"VirusTotal {sha}...: {st}"

    if tool_name == "check_ip_abuseipdb":
        st = str(result.get("status") or "unknown")
        ip_val = str(result.get("ip") or "")
        if st == "ok":
            score = int(result.get("abuse_confidence_score") or 0)
            reps = int(result.get("total_reports") or 0)
            cc = str(result.get("country_code") or "")
            cc_part = f" | {cc}" if cc else ""
            return "ok", f"AbuseIPDB {ip_val}: {score}% confidence ({reps} reports{cc_part})"
        return "ok", f"AbuseIPDB {ip_val}: {st}"

    if tool_name == "hunt_cve_and_exploitation":
        st = str(result.get("status") or "unknown")
        if st == "offline":
            err = str(result.get("fetch_error") or "").strip()
            err_part = f" ({err})" if err else ""
            return "ok", f"CISA KEV offline/unreachable{err_part}; local triage unaffected"
        total = int(result.get("total_matched_products") or len(result.get("matches") or []))
        exploited = int(
            result.get("exploited_count")
            if result.get("exploited_count") is not None
            else sum(
                1
                for m in (result.get("matches") or [])
                if isinstance(m, dict) and m.get("exploitation_evidence_found")
            )
        )
        ver = str(result.get("kev_catalog_version") or "").strip()
        src = str(result.get("source") or "").strip()
        meta = ", ".join(p for p in (src, f"v{ver}" if ver else "") if p)
        meta_part = f" ({meta})" if meta else ""
        return "ok", f"CISA KEV hunt{meta_part}: {total} matched products ({exploited} with exploitation evidence)"

    if tool_name == "inspect_live_processes_and_services":
        q = str(result.get("query") or "")
        p_cnt = int(result.get("total_matching_processes") or len(result.get("processes") or []))
        s_cnt = int(result.get("total_matching_services") or len(result.get("services") or []))
        q_part = f" ('{q}')" if q else ""
        return "ok", f"Live processes & services{q_part}: {p_cnt} processes, {s_cnt} services"

    return "ok", json.dumps(result, ensure_ascii=True)[:200]


_SENSITIVE_ARG_KEYS = {"vt_api_key", "abuseipdb_api_key", "api_key", "key", "token"}


def _sanitize_tool_trace_args(tool_args: Dict[str, Any]) -> Dict[str, Any]:
    """Ensure API keys or secret-named fields are never recorded in tool_trace.arguments."""
    if not isinstance(tool_args, dict):
        return {}
    return {k: v for k, v in tool_args.items() if str(k).lower() not in _SENSITIVE_ARG_KEYS}


def _emit_progress(
    progress_callback: Optional[Callable[[int, str, str], None]],
    percent: int,
    stage_key: str,
    detail: str,
) -> None:
    if progress_callback is None:
        return
    try:
        progress_callback(int(percent), str(stage_key), str(detail))
    except Exception:
        pass


def _run_autonomous_agent_loop(
    provider: str,
    api_key: str,
    model: str,
    system_prompt: str,
    messages: List[Dict[str, str]],
    max_tokens: int,
    temperature: float,
    ti_context: Optional[Dict[str, Optional[str]]] = None,
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
) -> Tuple[str, List[ToolTraceEntry], List[ProposedAction]]:
    """Provider-agnostic bounded autonomous investigation loop (max 5 read-only tool steps)."""
    working_messages = [dict(m) for m in messages]
    tool_trace: List[ToolTraceEntry] = []
    final_raw = ""

    for step_idx in range(1, MAX_AGENT_TOOL_STEPS + 1):
        raw_reply = _call_provider(
            provider=provider,
            api_key=api_key,
            model=model,
            system_prompt=system_prompt,
            messages=working_messages,
            max_tokens=max_tokens,
            temperature=temperature,
        )
        tool_req = _extract_tool_call(raw_reply)
        if not tool_req:
            final_raw = raw_reply
            break

        tool_name, tool_args = tool_req
        safe_args = _sanitize_tool_trace_args(tool_args)
        tool_pct = min(85, 35 + (step_idx - 1) * 12)
        _emit_progress(
            progress_callback,
            tool_pct,
            "ai_tool_call",
            f"Tool: {tool_name}",
        )
        if tool_name in ("enrich_ioc", "check_hash_virustotal", "check_ip_abuseipdb"):
            tool_result = execute_read_only_tool(tool_name, safe_args, ti_context=ti_context)
        else:
            tool_result = execute_read_only_tool(tool_name, safe_args)
        status, summary = _summarize_tool_result(tool_name, tool_result)
        tool_trace.append(
            ToolTraceEntry(
                step=step_idx,
                tool_name=tool_name,
                arguments=safe_args,
                summary=summary,
                status=status,
            )
        )

        # Feed tool output back into the conversation for the next turn
        working_messages.append({"role": "assistant", "content": raw_reply})
        serialized_result = json.dumps(tool_result, ensure_ascii=True)
        if step_idx == MAX_AGENT_TOOL_STEPS:
            follow_up = (
                f"Tool result for `{tool_name}`:\n```json\n{serialized_result}\n```\n\n"
                "You have reached the maximum number of automated investigation steps (5). "
                "Provide your final forensic verdict now (do not emit another tool_call)."
            )
        else:
            follow_up = (
                f"Tool result for `{tool_name}`:\n```json\n{serialized_result}\n```\n\n"
                "Continue your investigation with another read-only tool_call if needed, or provide your final answer."
            )
        working_messages.append({"role": "user", "content": follow_up})
    else:
        # Exhausted all 5 tool steps; request final synthesis
        final_raw = _call_provider(
            provider=provider,
            api_key=api_key,
            model=model,
            system_prompt=system_prompt,
            messages=working_messages,
            max_tokens=max_tokens,
            temperature=temperature,
        )

    clean_text, proposed_actions = _extract_dfir_actions(final_raw)
    return clean_text, tool_trace, proposed_actions


def _run_deterministic_kev_audit() -> Dict[str, Any]:
    """Deterministically run RAM-only CISA KEV hunt during Full Scan without ever failing the scan."""
    from backend.modules import agent_tools as _agent_tools

    try:
        raw = _agent_tools.hunt_cve_and_exploitation()
        if not isinstance(raw, dict):
            raw = {}
    except Exception as exc:
        raw = {
            "status": "offline",
            "fetch_error": f"KEV audit error ({type(exc).__name__})",
            "matches": [],
        }

    raw_matches = raw.get("matches") if isinstance(raw.get("matches"), list) else []
    status_val = str(raw.get("status") or "offline").strip().lower()
    if status_val == "ok":
        status_val = "online"
    exploited_cnt = (
        int(raw["exploited_count"])
        if raw.get("exploited_count") is not None
        else sum(1 for m in raw_matches if isinstance(m, dict) and m.get("exploitation_evidence_found"))
    )
    total_matched = (
        int(raw["total_matched_products"])
        if raw.get("total_matched_products") is not None
        else len(raw_matches)
    )
    audit = {
        "status": status_val,
        "source": str(raw.get("source") or ""),
        "kev_catalog_version": str(raw.get("kev_catalog_version") or ""),
        "total_kev_entries": int(raw.get("total_kev_entries") or 0),
        "total_matched_products": total_matched,
        "exploited_count": exploited_cnt,
        "fetch_error": str(raw.get("fetch_error") or ""),
        "matches": raw_matches[:12],
    }
    return mask_windows_usernames(audit)


def _format_kev_audit_for_prompt(kev_audit: Dict[str, Any]) -> str:
    """Build a compact, token-bounded CISA KEV summary block for the Full Scan LLM prompt."""
    compact = {
        "status": kev_audit.get("status", "offline"),
        "source": kev_audit.get("source", ""),
        "kev_catalog_version": kev_audit.get("kev_catalog_version", ""),
        "total_kev_entries": kev_audit.get("total_kev_entries", 0),
        "total_matched_products": kev_audit.get("total_matched_products", 0),
        "exploited_count": kev_audit.get("exploited_count", 0),
        "fetch_error": kev_audit.get("fetch_error", ""),
        "matches": (kev_audit.get("matches") or [])[:10],
    }
    return (
        "\n\n### Deterministic CISA KEV & Exploitation Audit (Pre-Collected)\n"
        "NOTE: Unexploited KEV matches (`exploited_count == 0`) MUST NOT inflate the main 0-100 compromise `risk_score`; "
        "record them in `vulnerability_exposure` only.\n"
        f"{json.dumps(compact, ensure_ascii=True)}"
    )


def analyze_triage_data(
    provider: str,
    api_key: str,
    model: Optional[str],
    triage_payload: Dict[str, Any],
    language: str = "en",
    autonomous_mode: bool = True,
    vt_api_key: Optional[str] = None,
    abuseipdb_api_key: Optional[str] = None,
    excluded_false_positives: Optional[List[Dict[str, Any]]] = None,
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
    full_scan_bundle: Optional[Dict[str, Any]] = None,
) -> AIAnalyzeResponse:
    """Run full cross-module DFIR triage analysis and return structured JSON findings."""
    norm_provider = _normalize_provider(provider)
    resolved_model = _resolve_model(norm_provider, model)
    cleaned_key = _validate_api_key(api_key)

    _emit_progress(
        progress_callback,
        10,
        "ai_prepare",
        "Building triage snapshot & applying analyst FP exclusions...",
    )
    kev_audit: Optional[Dict[str, Any]] = None
    if full_scan_bundle is not None and isinstance(full_scan_bundle, dict):
        kev_audit = _run_deterministic_kev_audit()
        full_scan_summary = build_full_scan_context(
            full_scan_bundle,
            excluded_false_positives=excluded_false_positives,
        )
        kev_prompt_block = _format_kev_audit_for_prompt(kev_audit)
        focused_note = ""
        if isinstance(triage_payload, dict) and triage_payload.get("focused_item"):
            focused_masked = mask_windows_usernames(_strip_sensitive_keys(triage_payload["focused_item"]))
            focused_note = f"\n\nAdditional Analyst Focus Note:\n{json.dumps(focused_masked, ensure_ascii=True)}"
        user_prompt = (
            "Perform a full-stack cross-correlated Windows DFIR threat-hunting analysis on the following freshly "
            "collected, token-bounded, `<REDACTED>`-masked telemetry summary spanning System, Signatures/Drivers, "
            "Anomalies & Swiss-Army Artifacts, Network & Web/DNS History (7d), Event Logs & Boot/Sessions, USB Devices, "
            "Unified Super Timeline (UTC), and CISA KEV Audit, and return ONLY the required JSON object:\n\n"
            f"{full_scan_summary}{kev_prompt_block}{focused_note}"
        )
    else:
        sanitized_payload = sanitize_triage_payload(
            triage_payload,
            excluded_false_positives=excluded_false_positives,
        )
        serialized_telemetry = json.dumps(sanitized_payload, indent=2, ensure_ascii=True)
        user_prompt = (
            "Perform a full 5-module cross-correlated Windows DFIR threat-hunting analysis on the following sanitized telemetry "
            "and return ONLY the required JSON object:\n\n"
            f"{serialized_telemetry}"
        )

    base_system = DFIR_ANALYZE_SYSTEM_PROMPT
    if full_scan_bundle is not None and isinstance(full_scan_bundle, dict):
        base_system = f"{base_system}\n\n{FULL_SCAN_CORRELATION_DIRECTIVE}"
    fp_instruction = _build_excluded_fp_instruction(excluded_false_positives)
    if fp_instruction:
        base_system = f"{base_system}\n\n{fp_instruction}"
    if autonomous_mode:
        base_system = f"{base_system}\n\n{AUTONOMOUS_TOOL_PROTOCOL}\n\n{AUTONOMOUS_ANALYZE_DIRECTIVE}"
    system_prompt = _apply_language_instruction(base_system, language)

    provider_label = PROVIDER_LABELS.get(norm_provider, norm_provider)
    _emit_progress(
        progress_callback,
        25,
        "ai_connect",
        f"Dispatching forensic context to {provider_label} ({resolved_model})...",
    )

    if autonomous_mode:
        ti_context = {
            "vt_api_key": vt_api_key,
            "abuseipdb_api_key": abuseipdb_api_key,
        }
        clean_output, tool_trace, proposed_actions = _run_autonomous_agent_loop(
            provider=norm_provider,
            api_key=cleaned_key,
            model=resolved_model,
            system_prompt=system_prompt,
            messages=[{"role": "user", "content": user_prompt}],
            max_tokens=8192,
            temperature=0.1,
            ti_context=ti_context,
            progress_callback=progress_callback,
        )
        _emit_progress(
            progress_callback,
            92,
            "ai_synthesize",
            "Synthesizing final DFIR findings, MITRE ATT&CK mapping & remediation actions...",
        )
        response = _parse_analysis_json(clean_output, norm_provider, resolved_model, language=language)
        response.tool_trace = tool_trace
        response.proposed_actions = proposed_actions
        if kev_audit is not None:
            response.kev_audit = kev_audit
        _emit_progress(
            progress_callback,
            100,
            "complete",
            f"AI Forensic Analysis complete (Risk Score: {response.risk_score}/100 — {response.risk_level})",
        )
        return response

    raw_output = _call_provider(
        provider=norm_provider,
        api_key=cleaned_key,
        model=resolved_model,
        system_prompt=system_prompt,
        messages=[{"role": "user", "content": user_prompt}],
        max_tokens=8192,
        temperature=0.1,
    )
    _emit_progress(
        progress_callback,
        92,
        "ai_synthesize",
        "Synthesizing final DFIR findings, MITRE ATT&CK mapping & remediation actions...",
    )
    response = _parse_analysis_json(raw_output, norm_provider, resolved_model, language=language)
    if kev_audit is not None:
        response.kev_audit = kev_audit
    _emit_progress(
        progress_callback,
        100,
        "complete",
        f"AI Forensic Analysis complete (Risk Score: {response.risk_score}/100 — {response.risk_level})",
    )
    return response


def chat_with_analyst(
    provider: str,
    api_key: str,
    model: Optional[str],
    message: str,
    history: Optional[List[AIChatMessage]] = None,
    triage_context: Optional[Dict[str, Any]] = None,
    language: str = "en",
    autonomous_mode: bool = True,
    vt_api_key: Optional[str] = None,
    abuseipdb_api_key: Optional[str] = None,
    excluded_false_positives: Optional[List[Dict[str, Any]]] = None,
    live_host_snapshot: Optional[Dict[str, Any]] = None,
) -> AIChatResponse:
    """Interactive Windows DFIR & SOC analyst chat grounded in sanitized triage telemetry."""
    norm_provider = _normalize_provider(provider)
    resolved_model = _resolve_model(norm_provider, model)
    cleaned_key = _validate_api_key(api_key)

    user_message = mask_windows_usernames((message or "").strip())
    if not user_message:
        raise AIProviderError("Chat message cannot be empty.", status_code=400)

    base_chat_prompt = build_chat_system_prompt(tools_attached=bool(autonomous_mode))
    system_prompt = base_chat_prompt
    if triage_context:
        sanitized_ctx = sanitize_triage_payload(
            triage_context,
            excluded_false_positives=excluded_false_positives,
        )
        if sanitized_ctx:
            ctx_json = json.dumps(sanitized_ctx, indent=2, ensure_ascii=True)
            system_prompt = (
                f"{base_chat_prompt}\n\n"
                f"Sanitized Host Triage Context:\n{ctx_json}"
            )
    fp_instruction = _build_excluded_fp_instruction(excluded_false_positives)
    if fp_instruction:
        system_prompt = f"{system_prompt}\n\n{fp_instruction}"
    if live_host_snapshot and isinstance(live_host_snapshot, dict):
        masked_snapshot = mask_windows_usernames(live_host_snapshot)
        snapshot_json = json.dumps(masked_snapshot, indent=2, ensure_ascii=True)
        system_prompt = (
            f"{system_prompt}\n\n"
            f"[LIVE HOST SNAPSHOT]\n{snapshot_json}"
        )
    if autonomous_mode:
        system_prompt = f"{system_prompt}\n\n{AUTONOMOUS_TOOL_PROTOCOL}"
    system_prompt = _apply_language_instruction(system_prompt, language)

    messages: List[Dict[str, str]] = []
    if history:
        for item in history[-20:]:
            role = "assistant" if item.role == "assistant" else "user"
            content = mask_windows_usernames((item.content or "").strip())
            if content:
                messages.append({"role": role, "content": content})

    messages.append({"role": "user", "content": user_message})

    if autonomous_mode:
        ti_context = {
            "vt_api_key": vt_api_key,
            "abuseipdb_api_key": abuseipdb_api_key,
        }
        clean_reply, tool_trace, proposed_actions = _run_autonomous_agent_loop(
            provider=norm_provider,
            api_key=cleaned_key,
            model=resolved_model,
            system_prompt=system_prompt,
            messages=messages,
            max_tokens=1536,
            temperature=0.2,
            ti_context=ti_context,
        )
        return AIChatResponse(
            reply=clean_reply,
            provider=norm_provider,
            model=resolved_model,
            tool_trace=tool_trace,
            proposed_actions=proposed_actions,
        )

    reply = _call_provider(
        provider=norm_provider,
        api_key=cleaned_key,
        model=resolved_model,
        system_prompt=system_prompt,
        messages=messages,
        max_tokens=1536,
        temperature=0.2,
    )

    clean_reply, proposed_actions = _extract_dfir_actions(reply)
    return AIChatResponse(
        reply=clean_reply,
        provider=norm_provider,
        model=resolved_model,
        proposed_actions=proposed_actions,
    )


_OPENAI_EXCLUDED_TOKENS = (
    "audio",
    "realtime",
    "tts",
    "whisper",
    "embedding",
    "image",
    "transcribe",
)


def _gemini_sort_key(model_id: str) -> tuple[int, str]:
    low = model_id.lower()
    if low.startswith("gemini-3.5"):
        return (0, low)
    if low.startswith("gemini-3"):
        return (1, low)
    if low.startswith("gemini-2.5"):
        return (2, low)
    if low.startswith("gemini-2.0"):
        return (3, low)
    if low.startswith("gemini-1.5"):
        return (4, low)
    if low.startswith("gemini-"):
        return (5, low)
    return (6, low)


def _openai_sort_key(model_id: str) -> tuple[int, str]:
    low = model_id.lower()
    if low.startswith("gpt-4o"):
        return (0, low)
    if low.startswith("o4"):
        return (1, low)
    if low.startswith("o3"):
        return (2, low)
    if low.startswith("o1"):
        return (3, low)
    if low.startswith("gpt-4"):
        return (4, low)
    return (5, low)


def fetch_available_models(provider: str, api_key: str) -> AIModelsResponse:
    """Fetch live available model IDs from the selected AI provider."""
    try:
        norm_provider = _normalize_provider(provider)
        cleaned_key = _validate_api_key(api_key)
    except AIProviderError as exc:
        return AIModelsResponse(
            success=False,
            provider=(provider or "").strip().lower(),
            models=[],
            message=exc.message,
        )

    label = PROVIDER_LABELS.get(norm_provider, norm_provider)

    try:
        with httpx.Client(timeout=MODELS_TIMEOUT_SECONDS) as client:
            models: List[str] = []

            if norm_provider == "gemini":
                url = f"https://generativelanguage.googleapis.com/v1beta/models?key={cleaned_key}"
                response = _request_with_retry(lambda: client.get(url))
                if response.status_code >= 400:
                    _handle_http_status_error(norm_provider, response)
                data = response.json()
                seen = set()
                for item in data.get("models") or []:
                    if not isinstance(item, dict):
                        continue
                    methods = item.get("supportedGenerationMethods") or []
                    if "generateContent" not in methods:
                        continue
                    raw_name = str(item.get("name") or "").strip()
                    model_id = raw_name[len("models/") :] if raw_name.startswith("models/") else raw_name
                    if model_id and model_id not in seen:
                        seen.add(model_id)
                        models.append(model_id)
                models.sort(key=_gemini_sort_key)

            elif norm_provider == "openai":
                url = "https://api.openai.com/v1/models"
                headers = {"Authorization": f"Bearer {cleaned_key}"}
                response = _request_with_retry(lambda: client.get(url, headers=headers))
                if response.status_code >= 400:
                    _handle_http_status_error(norm_provider, response)
                data = response.json()
                seen = set()
                for item in data.get("data") or []:
                    if not isinstance(item, dict):
                        continue
                    model_id = str(item.get("id") or "").strip()
                    low = model_id.lower()
                    if not low.startswith(("gpt-", "o1", "o3", "o4")):
                        continue
                    if any(tok in low for tok in _OPENAI_EXCLUDED_TOKENS):
                        continue
                    if model_id and model_id not in seen:
                        seen.add(model_id)
                        models.append(model_id)
                models.sort(key=_openai_sort_key)

            elif norm_provider == "claude":
                url = "https://api.anthropic.com/v1/models"
                headers = {
                    "x-api-key": cleaned_key,
                    "anthropic-version": "2023-06-01",
                }
                response = _request_with_retry(lambda: client.get(url, headers=headers))
                if response.status_code >= 400:
                    _handle_http_status_error(norm_provider, response)
                data = response.json()
                seen = set()
                for item in data.get("data") or []:
                    if not isinstance(item, dict):
                        continue
                    model_id = str(item.get("id") or "").strip()
                    if model_id and model_id not in seen:
                        seen.add(model_id)
                        models.append(model_id)

        if not models:
            return AIModelsResponse(
                success=True,
                provider=norm_provider,
                models=[],
                message=f"Connected to {label}, but no compatible models were returned.",
            )

        return AIModelsResponse(
            success=True,
            provider=norm_provider,
            models=models,
            message=f"Loaded {len(models)} models from {label}.",
        )

    except AIProviderError as exc:
        return AIModelsResponse(
            success=False,
            provider=norm_provider,
            models=[],
            message=exc.message,
        )
    except httpx.TimeoutException:
        return AIModelsResponse(
            success=False,
            provider=norm_provider,
            models=[],
            message=f"Model lookup for {label} timed out after {int(MODELS_TIMEOUT_SECONDS)} seconds.",
        )
    except httpx.RequestError as exc:
        return AIModelsResponse(
            success=False,
            provider=norm_provider,
            models=[],
            message=f"Network error fetching models from {label}: {exc}",
        )
    except ValueError as exc:
        return AIModelsResponse(
            success=False,
            provider=norm_provider,
            models=[],
            message=f"Invalid JSON response received from {label}: {exc}",
        )
