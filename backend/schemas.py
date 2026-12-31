from typing import Any, List, Optional
from pydantic import BaseModel, Field


class OSInfo(BaseModel):
    name: str
    version: str
    build: str
    architecture: str
    hostname: str
    uptime: str
    uptime_seconds: int


class DiskPartitionInfo(BaseModel):
    drive: str
    mountpoint: str
    filesystem: str
    total_gb: float
    free_gb: float
    used_gb: float
    usage_percent: float


class HardwareInfo(BaseModel):
    cpu_model: str
    physical_cores: int
    logical_cores: int
    total_ram_gb: float
    available_ram_gb: float
    ram_usage_percent: float
    disks: List[DiskPartitionInfo]


class SecurityStatus(BaseModel):
    is_admin: bool
    defender_status: str
    firewall_status: str


class ProcessResourceEntry(BaseModel):
    pid: int
    name: str
    cpu_percent: float
    memory_mb: float
    memory_percent: float
    disk_read_mb_s: float
    disk_write_mb_s: float
    exe_path: str = ""
    resource_flags: List[str] = Field(default_factory=list)


class UserAccountSessionEntry(BaseModel):
    username: str
    domain: str = ""
    is_admin: bool = False
    is_enabled: bool = True
    session_state: str = "Offline"
    session_type: str = ""
    remote_ip: str = ""
    session_id: Optional[int] = None


class DefenderExclusionsInfo(BaseModel):
    paths: List[str] = Field(default_factory=list)
    processes: List[str] = Field(default_factory=list)
    extensions: List[str] = Field(default_factory=list)
    access_restricted: bool = False


class CredentialProtectionInfo(BaseModel):
    lsass_ppl_enabled: bool = False
    credential_guard_enabled: bool = False
    wdigest_cleartext_enabled: bool = False
    access_restricted: bool = False


class SystemInventoryResponse(BaseModel):
    os_info: OSInfo
    hardware_info: HardwareInfo
    security_status: SecurityStatus
    top_resource_consumers: List[ProcessResourceEntry] = Field(default_factory=list)
    user_accounts: List[UserAccountSessionEntry] = Field(default_factory=list)
    defender_exclusions: DefenderExclusionsInfo = Field(default_factory=DefenderExclusionsInfo)
    credential_protection: CredentialProtectionInfo = Field(default_factory=CredentialProtectionInfo)


class FileSignatureInfo(BaseModel):
    process_names: List[str]
    file_path: str
    sha256: str
    signature_status: str
    signer: str
    is_suspicious: bool


class KernelDriverEntry(BaseModel):
    name: str
    display_name: str = ""
    path: str = ""
    state: str = ""
    signature_status: str = "Unknown"
    signer: str = ""
    is_non_standard_path: bool = False
    is_suspicious: bool = False


class SignatureScanResponse(BaseModel):
    total_scanned: int
    valid_signed_count: int
    unsigned_or_invalid_count: int
    scan_duration_seconds: float
    files: List[FileSignatureInfo]
    kernel_drivers: List[KernelDriverEntry] = Field(default_factory=list)


class AnomalyFinding(BaseModel):
    severity: str
    category: str
    process_name: str
    pid: int | None = None
    reason: str
    evidence: str
    mitre_techniques: List[str] = Field(default_factory=list)
    known_app_key: Optional[str] = None


class PersistenceEntry(BaseModel):
    name: str
    location: str
    command: str
    is_suspicious: bool


class ExecutionArtifactEntry(BaseModel):
    source: str
    timestamp: str = ""
    target: str
    details: str = ""
    deleted_from_disk: bool = False
    is_suspicious: bool = False
    risk_reason: str = ""


class AnomalyScanResponse(BaseModel):
    scan_duration_seconds: float
    total_processes_inspected: int
    high_risk_count: int
    medium_risk_count: int
    low_risk_count: int
    findings: List[AnomalyFinding]
    persistence_entries: List[PersistenceEntry]
    execution_artifacts: List[ExecutionArtifactEntry] = Field(default_factory=list)
    swiss_artifacts: dict[str, Any] = Field(default_factory=dict)


class AIConfigRequest(BaseModel):
    provider: str
    api_key: str
    model: str | None = None


class AITestResponse(BaseModel):
    success: bool
    message: str
    provider: str
    model: str


class AIAnalyzeRequest(BaseModel):
    provider: str
    api_key: str
    model: str | None = None
    triage_payload: dict[str, Any] = Field(default_factory=dict)
    language: str = "en"
    autonomous_mode: bool = True
    vt_api_key: Optional[str] = None
    abuseipdb_api_key: Optional[str] = None
    excluded_false_positives: List[dict[str, Any]] = Field(default_factory=list)


class AIFindingItem(BaseModel):
    title: str
    severity: str
    explanation: str
    mitre_techniques: List[str] = Field(default_factory=list)


class AIRemediationItem(BaseModel):
    action: str
    command_hint: str | None = None


class AIAnalyzeResponse(BaseModel):
    risk_score: int
    risk_level: str
    executive_summary: str
    key_findings: List[AIFindingItem]
    remediation_steps: List[AIRemediationItem]
    provider: str
    model: str
    tool_trace: List["ToolTraceEntry"] = Field(default_factory=list)
    proposed_actions: List["ProposedAction"] = Field(default_factory=list)


class AIChatMessage(BaseModel):
    role: str
    content: str


class AIChatRequest(BaseModel):
    provider: str
    api_key: str
    model: str | None = None
    message: str
    history: List[AIChatMessage] = Field(default_factory=list)
    triage_context: dict[str, Any] | None = None
    language: str = "en"
    autonomous_mode: bool = True
    vt_api_key: Optional[str] = None
    abuseipdb_api_key: Optional[str] = None
    excluded_false_positives: List[dict[str, Any]] = Field(default_factory=list)


class AIChatResponse(BaseModel):
    reply: str
    provider: str
    model: str
    tool_trace: List["ToolTraceEntry"] = Field(default_factory=list)
    proposed_actions: List["ProposedAction"] = Field(default_factory=list)


class AIModelsRequest(BaseModel):
    provider: str
    api_key: str


class AIModelsResponse(BaseModel):
    success: bool
    provider: str
    models: List[str] = Field(default_factory=list)
    message: str


class NetworkConnectionRecord(BaseModel):
    process_name: str
    pid: int | None = None
    exe_path: str = ""
    process_context: str = ""
    protocol: str
    remote_ip: str
    remote_port: int
    domain: str = ""
    status: str = ""
    is_external: bool
    is_suspicious: bool = False
    suspicious_reasons: List[str] = Field(default_factory=list)
    hit_count: int
    first_seen: str
    last_seen: str


class ListeningPortRecord(BaseModel):
    pid: int
    process_name: str
    process_context: str = ""
    protocol: str = "TCP"
    bind_address: str
    local_port: int
    scope: str


class ProxyDnsConfig(BaseModel):
    proxy_enabled: bool = False
    proxy_server: str = ""
    auto_config_url: str = ""
    dns_servers: List[str] = Field(default_factory=list)
    is_suspicious: bool = False


class NetworkMonitorResponse(BaseModel):
    is_capturing: bool
    total_records: int
    unique_external_ips: int
    unique_processes: int
    records: List[NetworkConnectionRecord] = Field(default_factory=list)
    listening_ports: List[ListeningPortRecord] = Field(default_factory=list)
    remaining_seconds: Optional[int] = None
    auto_stop_completed: bool = False
    proxy_dns: ProxyDnsConfig = Field(default_factory=ProxyDnsConfig)


class BrowserHistoryEntry(BaseModel):
    title: str = ""
    url: str
    domain: str = ""
    visit_count: int = 1
    timestamp: str
    browser_name: str
    profile_name: str
    entry_type: str = "visit"  # "visit" | "download"


class OsDnsLogEntry(BaseModel):
    timestamp: str
    process_name: str = ""
    query_name: str
    query_results: str = ""
    source: str


class WebDnsHistoryResponse(BaseModel):
    days_scanned: int = 7
    total_entries: int = 0
    detected_browsers: List[str] = Field(default_factory=list)
    skipped_profiles: List[str] = Field(default_factory=list)
    entries: List[BrowserHistoryEntry] = Field(default_factory=list)
    os_dns_logging_enabled: bool = False
    dns_logs: List[OsDnsLogEntry] = Field(default_factory=list)


class EventLogEntry(BaseModel):
    timestamp: str
    event_id: int
    log_name: str
    category: str
    severity: str
    summary: str
    details: str = ""
    username: str = ""
    source_ip: str = ""
    mitre_techniques: List[str] = Field(default_factory=list)
    access_mode: str = ""
    logon_type: str = ""
    workstation_name: str = ""
    target_logon_id: str = ""


class EventLogResponse(BaseModel):
    hours_scanned: int
    total_events: int
    critical_count: int
    high_count: int
    log_cleared_count: int
    new_service_count: int
    failed_logon_count: int
    rdp_logon_count: int
    suspicious_ps_count: int
    security_log_restricted: bool = False
    events: List[EventLogEntry] = Field(default_factory=list)
    session_and_boot_summary: dict[str, Any] = Field(default_factory=dict)


class EvidenceExportRequest(BaseModel):
    system_info: Optional[dict] = None
    signature_check: Optional[dict] = None
    anomaly_scan: Optional[dict] = None
    network_monitor: Optional[dict] = None
    event_logs: Optional[dict] = None
    ai_report_markdown: Optional[str] = None
    language: str = "en"


class ToolTraceEntry(BaseModel):
    step: int
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    summary: str
    status: str = "ok"


class ProposedAction(BaseModel):
    action_id: str
    action_type: str
    title: str
    reason: str
    risk_level: str = "Medium"
    params: dict[str, Any] = Field(default_factory=dict)


class ExecuteActionRequest(BaseModel):
    action_type: str
    params: dict[str, Any] = Field(default_factory=dict)


class ExecuteActionResponse(BaseModel):
    success: bool
    action_type: str
    message: str
    details: str = ""


class IOCEnrichRequest(BaseModel):
    ioc_type: str
    value: str
    vt_api_key: Optional[str] = None
    abuseipdb_api_key: Optional[str] = None


class IOCSourceResult(BaseModel):
    source: str
    status: str
    verdict: str
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    reference_url: str = ""


class IOCEnrichResponse(BaseModel):
    ioc_type: str
    value: str
    overall_verdict: str
    sources: List[IOCSourceResult] = Field(default_factory=list)
    checked_at_utc: str


class IOCTestKeyRequest(BaseModel):
    provider: str
    api_key: str


class IOCTestKeyResponse(BaseModel):
    provider: str
    ok: bool
    status_code: int = 0
    message: str
    quota_remaining: Optional[str] = None


AIAnalyzeResponse.model_rebuild()
AIChatResponse.model_rebuild()
