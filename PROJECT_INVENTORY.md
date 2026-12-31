# Windows DFIR Triage — Project Inventory & Architectural Reference

> **Purpose:** Authoritative, read-only codebase inventory for future planning sessions. Every capability, endpoint, UI element, safeguard, and constraint listed below was directly verified in source files.

---

## 1. Project Overview & Architecture

- **Stack & Versions:** Python 3.12+ / FastAPI (`app.version = "0.1.0"` in `backend/main.py`; `TOOL_VERSION = "2.7.0"` in `evidence_export.py` & `html_report.py`), Uvicorn, Pydantic v2, `psutil`, `httpx`, `pytest` (`backend/requirements.txt`). Single-file vanilla JS + HTML frontend (`frontend/index.html`).
- **Native Windows Integration:** Pure Python + built-in Win32 APIs (`winreg`, `ctypes` via `kernel32`, `wtsapi32`, `dbghelp`, `advapi32`, `netapi32`, `ntdll`), `sqlite3`, and timeout-guarded `subprocess.run(..., shell=False)` calls to PowerShell / `wevtutil` / `tasklist` / `netsh` / `schtasks` / `sc`. Zero compiled third-party C extensions beyond standard wheels.
- **RAM-Only & Privacy (`<REDACTED>`) Guarantees:**
  - **Ephemeral Secrets:** LLM (Gemini/OpenAI/Anthropic), VirusTotal, and AbuseIPDB API keys are held strictly in RAM, never written to disk, stripped recursively from exports (`_SECRET_KEYS`: `api_key`, `vt_api_key`, `abuseipdb_api_key`, `authorization`, `x-apikey`, `token`), and redacted from error strings and `tool_trace.arguments`.
  - **In-Memory State:** `_MODULE_FRESHNESS`, `_REFRESHED_MODULE_CACHE`, `_CISA_KEV_RAM_CACHE`, and `NetworkMonitorService` connection/DNS/proxy caches exist exclusively in RAM. Evidence ZIP and HTML report generation run entirely in `io.BytesIO` / RAM.
  - **Username Redaction:** Regex masking converts `C:\Users\<user>\` and `\Device\HarddiskVolume*\Users\<user>\` to `<REDACTED>` before sending telemetry/tool outputs to LLMs (and optionally on ZIP/HTML export via `mask_paths=True`), while preserving built-in folders (`Public`, `Default`, `Default User`, `All Users`).
  - **Forensic Read-Only Safety:** Browser SQLite DBs (`History`, `places.sqlite` + `-wal`/`-shm`) are copied to a temp dir, opened `mode=ro&immutable=1`, and deleted in `finally`. Never opens kernel-locked `Amcache.hve` or `SRUDB.dat`, never opens `lsass.exe` or EDR processes, and never decrypts browser credentials.
- **Server & Browser Launch (`run.py`):**
  - Binds strictly to `127.0.0.1`.
  - Dynamic port selection (`find_available_port`): tries `(8000, 8080, 8765, 8888)`, then scans `8001–8099` (catching `OSError` / Windows `WinError 10013` & `10048`), with OS ephemeral port (`0`) fallback.
  - Opens `http://127.0.0.1:<port>` in default browser via 1.0s daemon `threading.Timer`, then runs `uvicorn.run("backend.main:app", host="127.0.0.1", port=port, reload=False)`.
- **Smart Launcher Lifecycle (`start_dfir.bat`):**
  1. Checks Admin via `net session`; if non-Admin, requests UAC elevation (`Start-Process -Verb RunAs`). If cancelled/unavailable, continues in **Restricted Mode**.
  2. Detects `python` or `py -3`; if missing, installs `Python.Python.3.12` via PowerShell `winget` and refreshes `PATH` from Windows Registry.
  3. Fast import check (`fastapi, psutil, uvicorn`); if missing, runs `pip install -r` against `requirements.txt` or `backend\requirements.txt`.
  4. Launches `%PYTHON_CMD% run.py`.

---

## 2. Implemented Forensic & Core Modules (`backend/modules/`)

| Module File | Core Capabilities | Windows Artifacts Inspected | Privilege Req. | External APIs |
| :--- | :--- | :--- | :--- | :--- |
| `system_info.py` | OS/hardware/disk inventory, top-20 CPU/RAM/Disk I/O consumers (with lightweight tool RAM anomaly flag), local accounts & live WTS sessions (Active/Locked/Disconnected/RDP), Defender status/exclusions, Firewall profiles, LSASS PPL / Credential Guard / WDigest posture. | `winreg` (CPU, Defender Exclusions, `Control\Lsa`, `DeviceGuard`, `WDigest`), `wtsapi32.dll`, `kernel32.dll` (`ProcessIdToSessionId`), `psutil`, PowerShell (`Get-MpComputerStatus`, `Get-MpPreference`, `Get-NetFirewallProfile`, `Get-LocalUser`, `Get-LocalGroupMember`, `Win32_DeviceGuard`). | Standard (Admin for Defender Exclusions & full process paths) | None |
| `signature_check.py` | SHA-256 hashing & batch Authenticode signature verification of unique running process binaries + running `.sys` kernel drivers (BYOVD / non-standard path detection); clean `KernelProcess` & `ProtectedProcess` (PPL) classification. | `psutil`, Win32 `QueryFullProcessImageNameW`, `tasklist /FO CSV`, PowerShell `Get-AuthenticodeSignature` & `Win32_SystemDriver`. | Standard (Admin improves PPL visibility) | None |
| `anomaly_scan.py` | Process IOA parent-child & LOLBin command-line heuristics, masquerading/staging paths, persistence orchestration (Run keys, Startup, Tasks, COM, WMI, IFEO, Winlogon), execution artifacts (BAM/DAM, PSReadLine, MOTW), orchestrates `persistence_hunt`, `deep_artifacts`, `swiss_artifacts`, `surface_hunt`, `infostealer_scan`, `lsass_edr_audit`, and opt-in `memory_scan`. | Live process tree/cmdlines, Registry Run/IFEO/Winlogon, Scheduled Tasks, WMI `root\subscription`, `hosts`, BAM/DAM, PSReadLine, MOTW, plus sub-module artifacts. | Standard (Admin for full cmdlines, WMI, HKLM/System32 tasks) | None |
| `persistence_hunt.py` | 10-vector stealth persistence hunt (Vectors 1–8 fast in Module 3; all 10 in Agent Tool #14): IFEO/SilentProcessExit, Winlogon, AppInit/AppCert DLLs, Scheduled Task XMLs, HKCU COM hijacking, PS profiles, UserInitMprLogonScript/Active Setup, Netsh/Print Monitor/Time Provider DLLs, WMI Event Subscriptions, BITS Jobs. | `HKLM`/`HKCU` registry keys, `C:\Windows\System32\Tasks` XMLs, PowerShell profile `.ps1` files, WMI `root\subscription`, BITS (`Get-BitsTransfer` / `bitsadmin`). | Standard (Admin for full Tasks/WMI/BITS/HKLM) | None |
| `deep_artifacts.py` | 20-source read-only deep forensic artifact collector (never opens locked `Amcache.hve`/`SRUDB.dat`): Prefetch (`MAM\x04`/SCCA), Shimcache (`10ts`), UserAssist ROT13, Recent `.lnk`/JumpLists, RunMRU (ClickFix)/TypedPaths, PSReadLine, PCA/MUICache, Outbound RDP & MountPoints2, MOTW, Defender Exclusions, Recycle Bin `$I`, Firewall Rules, WER Crash Reports, USBSTOR, Proxy/PAC, `hosts`, RDP Bitmap Cache, Shell MRU/WordWheelQuery, Env/PATH hijacking. | `C:\Windows\Prefetch`, `AppCompatCache`, `UserAssist`, `Recent`/`AutomaticDestinations`, `RunMRU`, `PSReadLine`, `$Recycle.Bin`, `WER`, `USBSTOR`, `hosts`, `ntdll.dll` (`RtlDecompressBufferEx`). | Standard (Admin for Prefetch, Shimcache, Defender, Firewall) | None |
| `swiss_artifacts.py` | 5-family hardened artifact suite: `$Recycle.Bin` `$I` v1/v2 parser, tiered word-boundary PSReadLine audit, BAM/DAM & UserAssist provenance, NTFS ADS (`Zone.Identifier` + hidden streams via Win32 `FindFirstStreamW`, skipping OneDrive cloud placeholders) & PE/ELF magic-byte mismatch, dual-use RMM tool traces (AnyDesk, TeamViewer, RustDesk, ScreenConnect, Splashtop, MeshAgent, Atera, ngrok/cloudflared). | `$Recycle.Bin\$I*`, `ConsoleHost_history.txt`, BAM/DAM/UserAssist registry, NTFS ADS (`FindFirstStreamW`), file headers, RMM paths/services/processes. | Standard (Admin for BAM/DAM & other users' Recycle Bins) | None |
| `surface_hunt.py` | Locale-independent (SID `S-1-5-32-544`/`555`) local accounts & privileged groups audit, custom SMB shares, full Chromium/Gecko browser extension inventory & sideloading detection, Windows Services & `svchost` `ServiceDll` audit, and YARA-style multi-indicator staging signature scan (CobaltStrike, Sliver, Mimikatz, Webshell, Ransomware/Infostealer droppers). | `netapi32`/`advapi32` (Win32 SID/account/share APIs), `HKLM\SYSTEM\CurrentControlSet\Services`, Chromium/Firefox extension manifests & `Preferences`, staging dirs. | Standard (Admin for full services/shares) | None |
| `infostealer_scan.py` | Browser credential-theft & infostealer audit (zero decryption): Chromium App-Bound Encryption (ABE) `os_crypt` posture, headless/`--remote-debugging-port`/`--load-extension` abuse, unauthorized open handles to credential stores, staging archive artifacts, PowerShell 4104 & Security 4663 hits. | Browser `Local State` (boolean key check only), live process cmdlines & open files, Temp/ProgramData staging, Event Logs (4104, 4663). | Standard (Admin for Security 4663 & cross-process handles) | None |
| `memory_scan.py` | Opt-in live process memory forensics (`include_memory_scan=True` or targeted tool): detects unbacked `MEM_PRIVATE` RWX/RX regions, reflective `MZ`/`PE` headers, in-memory ransomware/extortion & `.onion` C2 strings, plus targeted `MiniDumpWriteDump` (`dbghelp.dll`). Hard-excludes LSASS, core OS, EDR/AV, PID `<= 4`, self PID; caps at 256 regions / 8 MB per process & 10s global budget. | Win32 `kernel32.dll` (`VirtualQueryEx`, `ReadProcessMemory`), `dbghelp.dll` (`MiniDumpWriteDump`). | Admin recommended (for cross-process `PROCESS_VM_READ`) | None |
| `lsass_edr_audit.py` | LSASS & EDR integrity audit without opening `lsass.exe`/EDR: HKLM LSA SSP/AP/Notification package persistence, shallow `MDMP` magic-header dump remnant scan (Temp/Public), loaded BYOVD/EDR-killer `.sys` blocklist (20 drivers), and `wevtutil` queries for Sysmon 10, CodeIntegrity 3033, System 7036/7040. | `Control\Lsa` registry, Temp/Public files (`MDMP`), loaded drivers, `wevtutil` (Sysmon 10, CodeIntegrity 3033, System 7036/7040). | Standard (Admin for CodeIntegrity/Sysmon & driver paths) | None |
| `network_monitor.py` | Background 1s-polling connection monitor (`NetworkMonitorService`) with optional auto-stop timer, reverse-DNS worker pool, `svchost`/wrapper `process_context` resolution, outbound LOLBin/staging/SYN_SENT/C2-port heuristics, exposed `LISTEN` ports, System Proxy/PAC/DNS config, and `collect_network_surface()` (netsh `portproxy`, TUN/TAP/VPN adapters, IPv4 routes, ARP duplicate-MAC MITM alerts, remote management listeners). | `psutil.net_connections`, `winreg` (`Internet Settings`), PowerShell DNS/network queries, `netsh interface portproxy`, ARP/route tables. | Standard (Admin for full PID-to-socket mapping & `portproxy`) | None (local DNS only) |
| `browser_history.py` | Engine-agnostic browser history & download collector across Chromium (`History`) and Gecko (`places.sqlite`) profiles (safe copy + `mode=ro&immutable=1`), plus OS-level DNS logs (Sysmon EID 22, DNS-Client Operational 3006/3008). | `%LOCALAPPDATA%` & `%APPDATA%` browser SQLite DBs, PowerShell `Get-WinEvent` (Sysmon 22, DNS-Client 3006/3008). | Standard (Admin for Sysmon/DNS-Client operational logs) | None |
| `event_logs.py` | Locale-independent XML parser (`Get-WinEvent`) for Security, System, RDP (`1149`/`21`/`24`/`25`), Defender (`1116`/`1117`/`5001`/`5007`), TaskScheduler (`106`), WinRM (`6`/`91`), PowerShell (`4104`), Log Clears (`1102`/`104`), New Services (`7045`/`4697`), Logons (`4624`/`4625`/`4634`/`4647`/`4800`/`4801`), Account/Group (`4720`/`4722`/`4728`/`4732`), Boot/Shutdown (`12`/`13`/`41`/`6005`/`6006`/`6008`), plus custom Event ID/channel queries. | Windows Event Logs via PowerShell `Get-WinEvent` XML. | **Admin required for Security log** (graceful `security_log_restricted` fallback) | None |
| `usb_device_audit.py` | Currently attached removable drives, `USBSTOR` serial/friendly-name history correlated with `MountedDevices` & `MountPoints2`, Kernel-PnP & DriverFrameworks-UserMode plug/unplug sessions (`400`/`410`/`420`/`430`/`2003`–`2901`/`20001`/`20003`/`24576`–`24579`), and removable-media execution hits (`T1091`). | `winreg` (`USBSTOR`, `MountedDevices`, `MountPoints2`), `psutil` partitions, `wevtutil` PnP/DriverFrameworks XML. | Standard (Admin for full PnP/DriverFrameworks logs) | None |
| `super_timeline.py` | Unified Plaso-Lite UTC chronological timeline correlating 6 sources (`event_log`, `usb`, `execution`, `recycle_bin`, `ads_file`, `rmm`), default 72h window, capped 1500 (max 5000) events, `<REDACTED>` masked. | Aggregates in-memory outputs from `event_logs`, `usb_device_audit`, `swiss_artifacts`, `deep_artifacts`. | Inherits from underlying collectors | None |
| `ioc_enrichment.py` | On-demand SHA-256 hash & public IPv4/IPv6 Threat Intel enrichment + live API key validation (`test_ti_api_key`). Blocks private/loopback/reserved IPs; strict 64-hex SHA-256 validation; secret redaction. | None (pure HTTP client). | Standard | **VirusTotal v3** (`virustotal.com/api/v3`), **AbuseIPDB v2** (`api.abuseipdb.com/api/v2`) |
| `ai_analyst.py` | Multi-provider LLM triage engine (`analyze_triage_data`, `chat_with_analyst`, `test_ai_connection`, `fetch_available_models`), payload sanitization & FP exclusion, Full-Stack bundle builder, deterministic CISA KEV audit, bounded 5-step autonomous tool loop, HITL `dfir_actions` extraction & PID `> 4` filter. | None directly (delegates to `agent_tools.py`). | Standard | **Google Gemini** (`generativelanguage.googleapis.com`), **OpenAI** (`api.openai.com`), **Anthropic** (`api.anthropic.com`) |
| `agent_tools.py` | 2-tier agent engine: **25 Tier-1 read-only forensic/TI tools** (`READ_ONLY_TOOL_REGISTRY`), keyless RAM-only CISA KEV catalog fetcher & exploit hunter (`hunt_cve_and_exploitation`), plus **Tier-2 allowlisted remediation & HITL executors** with strict input/PID/service guardrails. | Live host processes, files, `HKLM`/`HKCU` registry, tasks, event logs, DNS cache, shares/pipes, browsers, `hosts`, installed software, plus all forensic modules. | Standard (Admin for remediation & restricted collectors) | **CISA KEV** (`cisa.gov` + `raw.githubusercontent.com/cisagov/kev-data` mirror), **VirusTotal v3**, **AbuseIPDB v2** |
| `evidence_export.py` | In-memory forensic evidence `.zip` builder (`build_evidence_zip`) & HTML report wrapper (`build_html_report`): strips secrets, optional `<REDACTED>` path masking, RFC-4180 UTF-8 BOM Super Timeline CSV, `00_manifest.json` + `hashes_sha256.txt` Chain of Custody (zero circular self-hash). | None (pure RAM serialization + optional USB/Super Timeline fallback collection). | Standard | None |
| `html_report.py` | 100% offline, self-contained single-file bilingual (`EN`/`TR`) Executive & Technical HTML report renderer with inline JSON search/filter/sort, XSS-escaped output, and `@media print` PDF styling. | None (pure RAM HTML rendering). | Standard | **None (100% offline)** |

---

## 3. AI Forensics Analyst, Agent Tools & HITL Safeguards

### Supported Providers & Models (`backend/modules/ai_analyst.py`)
- **Providers & Default Models:** `gemini` (`gemini-3.5-flash-lite`), `openai` (`gpt-4o-mini`), `claude` (`claude-3-5-sonnet-latest`).
- **Features:** Dynamic model listing (`/api/v1/ai/models`), HTTP `429`/`503` retry (max 2 retries, 2s delay), bilingual `en`/`tr` prompt switching, analyst-confirmed False Positive suppression fingerprints, and **Compromise vs. Vulnerability Scoring Separation** (deterministic CISA KEV audit populates `kev_audit` & `vulnerability_exposure` without inflating the 0–100 compromise `risk_score` unless `exploitation_detected: true`).

### Interactive Chat & 3-Tier Freshness Protocol (`backend/main.py` + `ai_analyst.py`)
1. **Tier 1 — `[LIVE HOST SNAPSHOT]`:** Built read-only on every `/api/v1/ai/chat` turn (`_build_live_host_snapshot`). Captures live running processes (capped at 60 unique names, prioritized by user query tokens), live Windows services (capped at 50, prioritized by query tokens & `running` state), and Network Monitor state (`running`/`stopped`, cached count, up to 40 live connections **only when running** — never silently calls `psutil.net_connections` when stopped).
2. **Tier 2 — Silent `module_freshness`:** RAM-only `_MODULE_FRESHNESS` ISO timestamps per module are embedded in the snapshot. The LLM treats them as silent internal context and only surfaces staleness when the user asks for live/recent data from an outdated module or stopped Network Monitor.
3. **Tier 3 — On-Demand Single-Module Refresh / Monitor Start:** The LLM can emit HITL cards for `refresh_module` (`system_info`, `signature_check`, `anomaly_scan`, `event_logs`, `super_timeline`, `vulnerabilities`, `network_monitor`; aliases `processes`, `persistence`, `timeline`) or `start_network_monitor`. Approved refreshes update `_REFRESHED_MODULE_CACHE` in RAM and merge into subsequent chat turns without running a Full Scan or spending TI quotas.

### Tier-1 Read-Only Agent Tools (`READ_ONLY_TOOL_REGISTRY` in `agent_tools.py` — 25 Tools)
When `autonomous_mode=True`, `_run_autonomous_agent_loop` executes up to **`MAX_AGENT_TOOL_STEPS = 5`** sequential tool calls (all outputs `<REDACTED>`-masked; zero write/shell execution tools exposed to the LLM):

1. `inspect_process(pid)` — cmdline, exe path, parent/children, net conns, loaded DLLs (cap 30), SHA-256
2. `inspect_live_processes_and_services(query)` — live running processes & Windows services (true `name` vs `display_name`)
3. `inspect_file(path)` — size, UTC timestamps, SHA-256, Authenticode signature, ASCII/UTF-16LE URL/IP/domain/PS indicators
4. `inspect_registry_key(hive, subkey)` — read-only `HKLM` / `HKCU` only (cap 30 values, 20 subkeys)
5. `inspect_scheduled_task(task_name)` — PowerShell CIM scheduled task actions, triggers, author, state
6. `query_event_logs(event_id, hours, keyword)` — targeted `Get-WinEvent` across 8 DFIR channels (cap 15)
7. `inspect_dns_cache(keyword)` — `Get-DnsClientCache` / `ipconfig /displaydns` with TLD, DDNS, & Shannon entropy DGA heuristics
8. `inspect_shares_and_pipes(keyword)` — SMB shares (custom vs admin) & Named Pipes (C2/lateral-movement regex)
9. `inspect_browser_extensions(browser)` — Chrome/Edge extension audit & high-risk permission flagging
10. `enrich_ioc(ioc_type, value)` — VirusTotal / AbuseIPDB enrichment (delegates to `ioc_enrichment.py`)
11. `inspect_browser_history(keyword, entry_type, days)` — Chromium/Gecko visits & downloads lookup
12. `inspect_infostealer_indicators(hours)` — ABE posture, debug abuse, credential handles, staging, 4104/4663 hits
13. `inspect_process_memory(pid)` — unbacked `MEM_PRIVATE` RWX/RX, reflective PE, ransomware/C2 strings (LSASS/OS/EDR excluded)
14. `inspect_lsass_and_edr_integrity(hours)` — LSA SSPs, `MDMP` remnants, BYOVD drivers, Sysmon 10 / CI 3033 / EDR tamper logs
15. `inspect_advanced_persistence()` — all 10 stealth persistence vectors
16. `inspect_deep_artifacts()` — 20-source deep forensic artifacts audit
17. `inspect_surface_and_signatures()` — local accounts/SIDs, SMB shares, extensions, services/`ServiceDll`, YARA-style staging scan
18. `inspect_network_surface()` — `portproxy`, TUN/TAP/VPN tunnels, IPv4 routes, ARP duplicate-MAC, remote management listeners
19. `inspect_usb_and_devices(hours)` — attached drives, `USBSTOR`/`MountedDevices`/`MountPoints2`, PnP sessions, removable exec hits
20. `inspect_swiss_artifacts()` — Recycle Bin `$I`, PSReadLine, BAM/DAM/UserAssist, NTFS ADS/magic mismatch, RMM traces
21. `inspect_super_timeline(hours, limit)` — unified 6-source UTC timeline
22. `inspect_hosts_file()` — reads `C:\Windows\System32\drivers\etc\hosts`, flags non-loopback & security-domain redirections
23. `check_hash_virustotal(sha256)` — hash-only VT v3 lookup (max 5/run, ephemeral key)
24. `check_ip_abuseipdb(ip)` — public-IP-only AbuseIPDB v2 lookup (max 5/run, ephemeral key)
25. `hunt_cve_and_exploitation()` — keyless RAM-only CISA KEV matching + post-exploitation crash/shell/network hunt

**Frontend Smart Autopilot:** Default `OFF` (`smartAutopilotEnabled = false`); toggling `ON` requires confirming `dfir-autopilot-modal`. Auto-executes **only** PowerShell blocks passing `isStrictReadOnlyCommand()`; mutating commands and HITL remediation cards always require explicit click approval.

### HITL Action Allowlists & Built-In Safety Guards
- **`POST /api/v1/ai/execute-approved-action`** (`approved=True` strictly required -> HTTP 400 otherwise):
  - `start_network_monitor` — starts `NetworkMonitorService` capture and updates freshness cache.
  - `refresh_module` — refreshes a single allowlisted module (`CANONICAL_REFRESHABLE_MODULES` + aliases) in RAM.
  - `terminate_process` — validated by `_is_valid_terminable_pid()` (rejects `None`, `bool`, non-int, `pid <= 4`), rejects `os.getpid()`, `os.getppid()`, and `HITL_PROTECTED_PROCESSES` (`system`, `registry`, `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`).
  - `block_ip_firewall` — validates IPv4/IPv6, rejects shell metacharacters & loopback/unspecified/multicast IPs, adds outbound `netsh advfirewall` rule `DFIR_Triage_Block_<ip>`.
  - `disable_scheduled_task` — rejects empty, `> 200` chars, leading `-`, `..`, or `_HITL_TASK_UNSAFE_RE`; executes `schtasks /Change /TN <task> /DISABLE` (`shell=False`).
- **`POST /api/v1/ai/execute-action`** (`execute_remediation_action` allowlist):
  - `kill_process` (requires matching `process_name`, rejects `pid <= 4`, self PID, and `PROTECTED_PROCESSES` incl. `svchost.exe`, `explorer.exe`).
  - `dump_process_memory` (requires matching `process_name`, enforces `is_hard_excluded_process` blocking LSASS/OS/EDR).
  - `block_ip_firewall` (supports `in`/`out`, rejects loopback/unspecified/multicast).
  - `disable_scheduled_task` & `stop_service` (resolves DisplayName -> internal Name; blocks `PROTECTED_SERVICES`: `winlogon`, `lsass`, `rpcss`, `dcomlaunch`, `bfe`, `mpssvc`, `windefend`, `eventlog`, `dhcp`, `dnscache`).
- **`POST /api/v1/ai/execute-approved-powershell`**: User-only UI-approved executor (never registered in `agent_tools.py` or callable by LLM). Requires `approved=True`, max 4,000-char command, 30s timeout, 20,000-char stdout/stderr truncation, `shell=False`.
- **LLM Proposal Filter:** `_parse_proposed_actions_list()` in `ai_analyst.py` strips any `kill_process`/`terminate_process` proposal with invalid or `pid <= 4` PID before it reaches the UI.

---

## 4. Backend API Endpoints (`backend/main.py`)

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | Serve `frontend/index.html` (excluded from OpenAPI schema) |
| `GET` | `/health` | Health check (`{"status": "ok"}`) |
| `GET` | `/api/v1/system-info` | System/hardware/security/accounts/exclusions/credential posture (`SystemInventoryResponse`) |
| `GET` | `/api/v1/system-info/stream` | SSE progress stream + final `SystemInventoryResponse` |
| `GET` | `/api/v1/signature-check` | Running process SHA-256/Authenticode + kernel drivers (`SignatureScanResponse`) |
| `GET` | `/api/v1/signature-check/stream` | SSE progress stream + final `SignatureScanResponse` |
| `GET` | `/api/v1/anomaly-scan` | Process anomalies, persistence, execution & Swiss artifacts (`include_memory_scan: bool = False`) |
| `GET` | `/api/v1/anomalies` | Hidden legacy alias for `/api/v1/anomaly-scan` (`include_in_schema=False`) |
| `GET` | `/api/v1/anomaly-scan/stream` | SSE progress stream + final `AnomalyScanResponse` |
| `GET` | `/api/v1/network-monitor` | Snapshot of captured connections, listening ports & Proxy/DNS (`NetworkMonitorResponse`) |
| `POST` | `/api/v1/network-monitor/start` | Start live network capture (`auto_stop_seconds: Optional[int]`) |
| `POST` | `/api/v1/network-monitor/pause` | Pause live network capture |
| `POST` | `/api/v1/network-monitor/clear` | Clear in-memory network connection history |
| `GET` | `/api/v1/network/web-dns-history` | Browser visits/downloads + OS DNS logs (`days: int = 7`, `WebDnsHistoryResponse`) |
| `GET` | `/api/v1/network/surface` | Local network pivot/tunnel surface (`portproxy`, tunnels, routes, ARP, listeners) |
| `GET` | `/api/v1/event-logs` | DFIR Event Logs & boot/session summary (`hours=72`, optional custom `event_ids` & `channel`) |
| `GET` | `/api/v1/event-logs/stream` | SSE progress stream + final `EventLogResponse` |
| `GET` | `/api/v1/super-timeline` | Unified 6-source UTC Super Timeline (`hours=72`, `limit=1500`, `sort_order="desc"`) |
| `POST` | `/api/v1/ai/test-connection` | Validate LLM provider API key & model connectivity (`AITestResponse`) |
| `POST` | `/api/v1/ai/models` | Fetch available models from Gemini / OpenAI / Anthropic (`AIModelsResponse`) |
| `POST` | `/api/v1/ai/analyze` | Cross-module or Full-Stack AI forensic analysis (`AIAnalyzeV2Response`) |
| `POST` | `/api/v1/ai/analyze/stream` | SSE progress stream + final `AIAnalyzeV2Response` |
| `POST` | `/api/v1/ai/chat` | Interactive DFIR Analyst Chat with `[LIVE HOST SNAPSHOT]` & tool loop (`AIChatResponse`) |
| `POST` | `/api/v1/ioc/enrich` | On-demand SHA-256 / public IP enrichment via VT & AbuseIPDB (`IOCEnrichResponse`) |
| `POST` | `/api/v1/ioc/test-key` | Live connectivity & quota test for VirusTotal / AbuseIPDB keys (`IOCTestKeyResponse`) |
| `POST` | `/api/v1/ai/execute-action` | Execute allowlisted Tier-2 remediation (`ExecuteActionResponse`) |
| `POST` | `/api/v1/ai/execute-approved-action` | Execute HITL-approved action (`start_network_monitor`, `refresh_module`, `terminate_process`, `block_ip_firewall`, `disable_scheduled_task`) |
| `POST` | `/api/v1/ai/execute-approved-powershell` | Execute user-approved PowerShell block from UI (never callable by LLM) |
| `POST` | `/api/v1/export-evidence` | Download RAM-built SHA-256 Chain-of-Custody forensic `.zip` archive |
| `POST` | `/api/v1/export/html-report` | Download standalone 100% offline `DFIR_Executive_Report.html` |

*Core Pydantic Schemas (`backend/schemas.py`):* `SystemInventoryResponse` (`OSInfo`, `HardwareInfo`, `DiskPartitionInfo`, `SecurityStatus`, `ProcessResourceEntry`, `UserAccountSessionEntry`, `DefenderExclusionsInfo`, `CredentialProtectionInfo`), `SignatureScanResponse` (`FileSignatureInfo`, `KernelDriverEntry`), `AnomalyScanResponse` (`AnomalyFinding`, `PersistenceEntry`, `ExecutionArtifactEntry`), `NetworkMonitorResponse` (`NetworkConnectionRecord`, `ListeningPortRecord`, `ProxyDnsConfig`), `WebDnsHistoryResponse` (`BrowserHistoryEntry`, `OsDnsLogEntry`), `EventLogResponse` (`EventLogEntry`), AI/HITL models (`AIConfigRequest`, `AITestResponse`, `AIAnalyzeRequest`/`Response`, `AIChatRequest`/`Response`, `AIModelsRequest`/`Response`, `ToolTraceEntry`, `ProposedAction`, `ExecuteActionRequest`/`Response`), IOC models (`IOCEnrichRequest`/`Response`, `IOCSourceResult`, `IOCTestKeyRequest`/`Response`), and `EvidenceExportRequest`.

---

## 5. Frontend UI & User-Facing Capabilities (`frontend/index.html`)

### Navigation Tabs & Key Widgets (6 Tabs)
1. **`tab-system` (System & Hardware):** OS Information, Security Posture (Admin/Defender/Firewall/LSASS PPL/Credential Guard/WDigest & Defender Exclusions), User Accounts & Active Sessions, Hardware Inventory, Disk Volumes, Live Process Resource Consumption.
2. **`tab-signature` (Signatures & Hashes):** Running Process Signature & SHA-256 table (with IOC enrich & Ask AI), Loaded Kernel Drivers table, full-path detail modal (`sig-path-modal`), SSE progress bar & cancel button.
3. **`tab-process` (Anomalies & Persistence):** Opt-in live memory scan toggle, Detected Anomalies & Findings table (with False Positive hiding & `anom-hidden-fp-modal`), Startup & Persistence Entries, Execution Artifacts (BAM/DAM, PSReadLine, MOTW), Swiss-Army Artifacts summary alert badge, detail modal (`anom-detail-modal`), SSE progress & cancel.
4. **`tab-network` (Network Monitor):** Live capture start/pause/clear/countdown banner, CSV export, Open Listening Ports (Exposed/LAN), Local Network & Tunnel Surface (PortProxy, VPN/TUN, routes, duplicate-MAC banner), Web & DNS History (7d/30d/All, cancelable).
5. **`tab-event-logs` (Event Logs & Timeline):** Windows Event Logs (standard + custom Event IDs/channels filter, Security log restricted banner, boot/session summary, detail modal `ev-detail-modal`), USB Devices & Removable Media Timeline, Unified Super Timeline (Plaso-Lite) with CSV export & cancel controls.
6. **`tab-ai` (AI Forensics Analyst):** AI Provider & TI Settings modal (`ai-config-modal`), Autonomous Mode toggle (`ai-autonomous-toggle-btn`), Full-Stack / Triage Analysis with SSE progress & cancel, Executive Summary, Key Findings, Recommended Remediation Steps, Vulnerability & Exposure Posture (CISA KEV), Autonomous TI Lookups, Autonomous Hunting Playbooks, HITL Approval Cards, Interactive DFIR Chat (Smart Autopilot toggle + modal `dfir-autopilot-modal`, PowerShell review/execute modal `dfir-cmd-modal`, IOC verdict modal `ioc-verdict-modal`, FP confirmation modal `ai-fp-confirm-modal`).

### Sortable Tables (`data-sort-table` IDs & Sortable Keys)

| `data-sort-table` ID | Sortable Keys (`data-sort-key` & `data-sort-type`) |
| :--- | :--- |
| `sigFiles` | `application` (string), `signature_status` (string), `signer` (string), `file_path` (string), `sha256` (string) |
| `sigDrivers` | `name` (string), `path` (string), `signature` (string), `status` (string) |
| `anomFindings` | `severity` (severity), `category` (string), `process` (string), `reason` (string), `evidence` (string) |
| `anomPersist` | `name` (string), `location` (string), `command` (string), `status` (string) |
| `anomExec` | `source` (string), `timestamp` (timestamp), `target` (string), `details` (string) |
| `webHistory` | `browser` (string), `timestamp` (timestamp), `title_url` (string), `type_visits` (number) |
| `evLogs` | `timestamp` (timestamp), `severity` (severity), `event_id` (number), `category` (string), `summary` (string), `user_ip` (string) |
| `evUsb` | `device` (string), `plugged_in_at` (timestamp), `unplugged_at` (timestamp), `status` (string) |
| `superTimeline` | `timestamp` (timestamp), `source` (string), `severity` (severity), `type_mitre` (string), `actor` (string), `summary` (string) |

### Built-In UX Safeguards, Exports & Localization
- **Privilege / Mode Warnings:** `admin-warning-banner`, `sec-admin-badge`, `def-excl-restricted-note`, `ev-restricted-banner`, `ev-custom-scan-banner`, `net-surface-dupmac-banner`.
- **Chat Safeguards & Export:** Clear Chat requires `window.confirm(t('aiClearChatConfirm'))`. Chat export supports **TXT** (`ai-chat-export-txt-btn`) and **JSON** (`ai-chat-export-json-btn`).
- **Evidence & Report Exports:** Global Evidence `.zip` (`export-evidence-btn`), Standalone HTML Report (`export-html-btn`), optional `<REDACTED>` path-masking checkbox (`export-mask-paths-cb`), AI Markdown export (`ai-export-report-btn`), Network CSV (`net-export-csv-btn`), Super Timeline CSV (`st-export-csv-btn`).
- **Bilingual `I18N`:** English default (`let currentLang = 'en';`), live `EN` / `TR` switcher (`lang-btn-en` / `lang-btn-tr`), **966 keys** in both `en` and `tr` dictionaries.

### External CDN / Internet Dependencies (`frontend/index.html`)
- **Active CDN Script:** `<script src="https://cdn.tailwindcss.com"></script>` (line 8) — requires internet access for live UI styling (NOT air-gap self-contained; by contrast, exported `DFIR_Executive_Report.html` from `html_report.py` has **zero** external links).
- **Optional User-Clicked Outbound Links:** `https://www.abuseipdb.com/check/<ip>`, `https://www.virustotal.com/gui/ip-address/<ip>`, `https://ipinfo.io/<ip>` (lines 15034–15044).

---

## 6. Packaging, Launcher & Test Coverage Status

- **Current Packaging & Launcher State:**
  - **Exists:** `start_dfir.bat` (UAC elevation + winget Python 3.12 + pip install + `run.py` launcher), `run.py` (dynamic port + browser launch), `backend/requirements.txt`, `.gitignore`, `AGENTS.md`.
  - **Not Implemented:** No `packaging/` directory, no `.ps1` build/packaging scripts, no root `requirements.txt`, no portable embeddable Python builder, no offline wheelhouse/vendored Tailwind bundle, and no PyInstaller/Nuitka executable builder.
- **Test Suite Summary (`backend/tests/`):**
  - **21 test files**, **259 test functions** (`def test_*`), all verified passing via `python -m pytest -q`:
    - Core & Collectors: `test_system_info.py` (9), `test_signature_check.py` (4), `test_anomaly_scan.py` (15), `test_persistence_hunt.py` (9), `test_deep_artifacts.py` (28), `test_swiss_artifacts.py` (6), `test_surface_hunt.py` (5), `test_infostealer_scan.py` (7), `test_memory_scan.py` (8), `test_lsass_edr_audit.py` (7), `test_network_monitor.py` (11), `test_browser_history.py` (6), `test_event_logs.py` (14), `test_usb_device_audit.py` (7), `test_super_timeline.py` (7).
    - AI, Agent Tools & TI: `test_ai_analyst.py` (67), `test_agent_tools.py` (23), `test_ioc_enrichment.py` (10).
    - Export & Frontend Contracts: `test_evidence_export.py` (7), `test_frontend_table_sorting.py` (4), `test_frontend_usb_and_cancel.py` (5).

---

## 7. Verified Technical Constraints & Known Gaps

- **Air-Gap UI Gap (Tailwind CDN):** `frontend/index.html` loads `https://cdn.tailwindcss.com`; on strictly offline/air-gapped hosts, the live web UI loses Tailwind CSS styling (only the exported `DFIR_Executive_Report.html` is 100% offline).
- **No Portable / Offline Packaging:** `start_dfir.bat` requires internet (`winget` + `pip`) if Python 3 or dependencies are missing; no embeddable Python or offline bundle builder exists yet.
- **Python Bytecode Footprint (`-B` Absent):** `start_dfir.bat` executes `%PYTHON_CMD% run.py` without `-B` (and does not set `PYTHONDONTWRITEBYTECODE=1`), so Python writes `__pycache__/*.pyc` files to the tool directory on disk.
- **Hardcoded Port Banner in Launcher:** `start_dfir.bat` prints `http://127.0.0.1:8000` even though `run.py` dynamically falls back to `8080`/`8765`/`8888`/`8001–8099`/ephemeral when port `8000` is unavailable.
- **Root `requirements.txt` Absent:** Only `backend/requirements.txt` exists (handled by `start_dfir.bat` fallback check, but root `pip install -r requirements.txt` will not work directly).
- **Version String Drift:** `backend/main.py` declares FastAPI `version="0.1.0"`, whereas `evidence_export.py` and `html_report.py` declare `TOOL_VERSION = "2.7.0"`.
- **Minor Code Mismatches Observed (Read-Only Audit):**
  - `agent_tools.py`: `terminate_process` is in `ALLOWED_REMEDIATION_ACTIONS` (line 65), but `execute_remediation_action()` only dispatches `kill_process` (`terminate_process` is handled via `execute_approved_hitl_action()` on `/api/v1/ai/execute-approved-action`).
  - `backend/main.py`: `_count_refreshed_items("signature_check", payload)` reads `payload.get("processes")` (line 678), whereas `SignatureScanResponse` stores entries under `files`.
- **Local-Only Security Model:** Server binds exclusively to `127.0.0.1` with no HTTP authentication middleware; intended strictly for single-analyst local triage.
