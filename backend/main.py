import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import threading
import time
from typing import Any, Callable, Iterator, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
import psutil
from pydantic import BaseModel

from backend.modules.agent_tools import (
    execute_approved_hitl_action,
    execute_remediation_action,
    hunt_cve_and_exploitation,
)
from backend.modules.ai_analyst import (
    AIAnalyzeV2Request,
    AIAnalyzeV2Response,
    AIProviderError,
    _is_valid_terminable_pid,
    analyze_triage_data,
    chat_with_analyst,
    fetch_available_models,
    test_ai_connection,
)
from backend.modules.anomaly_scan import run_anomaly_scan
from backend.modules.browser_history import collect_web_dns_history
from backend.modules.event_logs import (
    collect_custom_event_logs,
    collect_event_logs,
    parse_custom_event_ids,
    resolve_custom_channels,
)
from backend.modules.evidence_export import (
    EvidenceExportV2Request,
    build_evidence_zip,
    build_html_report,
)
from backend.modules.ioc_enrichment import enrich_ioc, test_ti_api_key
from backend.modules.ioc_sweep import (
    IOCFeedFetchError,
    run_ioc_sweep,
    run_ioc_sweep_from_url,
)
from backend.modules.network_monitor import (
    collect_network_surface,
    network_monitor_service,
)
from backend.modules.posture_audit import scan_posture_audit
from backend.modules.process_tree import build_process_tree
from backend.modules.rmm_remnants import scan_rmm_remnants
from backend.modules.sigma_lite import (
    MAX_CUSTOM_RULES_BYTES,
    evaluate_sigma_rules,
    list_builtin_rules,
)
from backend.modules.signature_check import scan_running_signatures
from backend.modules.super_timeline import build_super_timeline
from backend.modules.system_info import get_system_inventory
from backend.modules.usb_device_audit import (
    mask_windows_usernames as mask_usb_usernames,
    run_usb_device_audit,
)
from backend.schemas import (
    AIAnalyzeRequest,
    AIAnalyzeResponse,
    AIChatRequest,
    AIChatResponse,
    AIConfigRequest,
    AIModelsRequest,
    AIModelsResponse,
    AITestResponse,
    AnomalyScanResponse,
    EventLogResponse,
    EvidenceExportRequest,
    ExecuteActionRequest,
    ExecuteActionResponse,
    IOCEnrichRequest,
    IOCEnrichResponse,
    IOCTestKeyRequest,
    IOCTestKeyResponse,
    NetworkMonitorResponse,
    SignatureScanResponse,
    SystemInventoryResponse,
    WebDnsHistoryResponse,
)

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_INDEX = BASE_DIR / "frontend" / "index.html"
FRONTEND_VENDOR_DIR = BASE_DIR / "frontend" / "vendor"

app = FastAPI(
    title="Windows DFIR Triage",
    description="Windows Adli Bilişim (DFIR) Triage Çekirdek API",
    version="2.7.0",
)

if os.path.isdir(FRONTEND_VENDOR_DIR):
    app.mount("/vendor", StaticFiles(directory=str(FRONTEND_VENDOR_DIR)), name="vendor")


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    return FileResponse(FRONTEND_INDEX)


@app.get("/health")
def health_check() -> dict:
    return {"status": "ok"}


_FRESHNESS_LOCK = threading.Lock()
_MODULE_FRESHNESS: dict[str, str] = {}
_REFRESHED_MODULE_CACHE: dict[str, Any] = {}

CANONICAL_REFRESHABLE_MODULES = (
    "system_info",
    "signature_check",
    "anomaly_scan",
    "event_logs",
    "super_timeline",
    "vulnerabilities",
    "network_monitor",
)

_REFRESH_MODULE_ALIASES: dict[str, str] = {
    "system_info": "system_info",
    "signature_check": "signature_check",
    "anomaly_scan": "anomaly_scan",
    "event_logs": "event_logs",
    "super_timeline": "super_timeline",
    "vulnerabilities": "vulnerabilities",
    "network_monitor": "network_monitor",
    "processes": "signature_check",
    "persistence": "anomaly_scan",
    "timeline": "super_timeline",
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _record_module_scan(
    module_key: str,
    payload: Any = None,
    *,
    from_refresh: bool = False,
) -> str:
    """Update RAM-only freshness timestamp (and refresh cache when triggered by refresh_module)."""
    ts = _utc_now_iso()
    with _FRESHNESS_LOCK:
        _MODULE_FRESHNESS[module_key] = ts
        if from_refresh and payload is not None:
            _REFRESHED_MODULE_CACHE[module_key] = payload
        elif not from_refresh:
            _REFRESHED_MODULE_CACHE.pop(module_key, None)
    return ts


def _record_full_scan_freshness(full_scan_bundle: Optional[dict[str, Any]]) -> None:
    if not isinstance(full_scan_bundle, dict):
        return
    ts = _utc_now_iso()
    with _FRESHNESS_LOCK:
        for key in CANONICAL_REFRESHABLE_MODULES:
            val = full_scan_bundle.get(key)
            if isinstance(val, dict) and not val.get("_error"):
                _MODULE_FRESHNESS[key] = ts
                _REFRESHED_MODULE_CACHE.pop(key, None)


def _extract_query_tokens(user_message: str) -> list[str]:
    raw_tokens = re.findall(r"[a-zA-Z0-9_.-]{3,}", user_message or "")
    tokens: list[str] = []
    seen: set[str] = set()
    for tok in raw_tokens:
        low = tok.lower().strip("._-")
        if len(low) < 3:
            continue
        if low not in seen:
            seen.add(low)
            tokens.append(low)
        if low.endswith(".exe") and len(low) > 6:
            stem = low[:-4]
            if stem not in seen:
                seen.add(stem)
                tokens.append(stem)
    return tokens


def _build_live_host_snapshot(user_message: str = "") -> dict[str, Any]:
    """Build a fast, read-only, bounded live host micro-snapshot for AI chat turns."""
    query_tokens = _extract_query_tokens(user_message)

    # 1. Live running processes (grouped by name, capped at 60 unique names)
    grouped_procs: dict[str, list[int]] = {}
    total_process_count = 0
    try:
        for proc in psutil.process_iter(["pid", "name", "status"]):
            try:
                info = proc.info if isinstance(proc.info, dict) else {}
                pid = info.get("pid")
                name = str(info.get("name") or "").strip()
                if not name:
                    continue
                total_process_count += 1
                pids = grouped_procs.setdefault(name, [])
                if isinstance(pid, int):
                    pids.append(pid)
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                continue
            except Exception:
                continue
    except Exception:
        pass

    def _proc_matches(name: str) -> bool:
        if not query_tokens:
            return False
        low = name.lower()
        return any(tok in low for tok in query_tokens)

    sorted_proc_names = sorted(
        grouped_procs.keys(),
        key=lambda n: (0 if _proc_matches(n) else 1, n.lower()),
    )
    running_processes = [
        {"name": name, "pids": sorted(grouped_procs[name])}
        for name in sorted_proc_names[:60]
    ]

    # 2. Live Windows services (prioritize query matches + running services, capped at 50)
    raw_services: list[dict[str, str]] = []
    win_service_iter = getattr(psutil, "win_service_iter", None)
    if callable(win_service_iter):
        try:
            for svc in win_service_iter():
                try:
                    svc_name = str(svc.name() or "").strip()
                    if not svc_name:
                        continue
                    try:
                        display_name = str(svc.display_name() or "").strip()
                    except Exception:
                        display_name = ""
                    try:
                        status = str(svc.status() or "").strip().lower()
                    except Exception:
                        status = "unknown"
                    try:
                        start_type = str(svc.start_type() or "").strip().lower()
                    except Exception:
                        start_type = "unknown"
                    raw_services.append(
                        {
                            "name": svc_name,
                            "display_name": display_name,
                            "status": status,
                            "start_type": start_type,
                        }
                    )
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    continue
                except Exception:
                    continue
        except Exception:
            pass

    def _svc_priority(svc_item: dict[str, str]) -> tuple[int, int, str]:
        low_name = svc_item["name"].lower()
        low_disp = svc_item["display_name"].lower()
        matched = bool(query_tokens) and any(
            (tok in low_name or tok in low_disp) for tok in query_tokens
        )
        is_running = svc_item["status"] == "running"
        return (0 if matched else 1, 0 if is_running else 1, low_name)

    raw_services.sort(key=_svc_priority)
    services = raw_services[:50]

    # 3. Network Monitor state (NEVER silently call psutil.net_connections when stopped)
    is_net_running = bool(network_monitor_service.is_capturing)
    cached_count = 0
    latest_record_seen: Optional[str] = None
    live_connections: list[dict[str, Any]] = []
    try:
        with network_monitor_service._lock:
            records_values = list(network_monitor_service._records.values())
        cached_count = len(records_values)
        if records_values:
            sorted_recs = sorted(
                records_values,
                key=lambda item: (
                    bool(item.get("is_external", False)),
                    float(item.get("_last_seen_ts", 0.0)),
                    str(item.get("last_seen") or ""),
                ),
                reverse=True,
            )
            latest_record_seen = str(sorted_recs[0].get("last_seen") or "") or None
            if is_net_running:
                for item in sorted_recs[:40]:
                    live_connections.append(
                        {
                            "process_name": str(item.get("process_name") or ""),
                            "pid": item.get("pid"),
                            "protocol": str(item.get("protocol") or ""),
                            "remote_ip": str(item.get("remote_ip") or ""),
                            "remote_port": item.get("remote_port"),
                            "domain": str(item.get("domain") or ""),
                            "status": str(item.get("status") or ""),
                            "is_external": bool(item.get("is_external", False)),
                            "last_seen": str(item.get("last_seen") or ""),
                        }
                    )
    except Exception:
        live_connections = []

    with _FRESHNESS_LOCK:
        module_freshness = dict(_MODULE_FRESHNESS)

    net_last_updated = module_freshness.get("network_monitor") or latest_record_seen

    return {
        "snapshot_time": _utc_now_iso(),
        "running_processes": running_processes,
        "total_process_count": total_process_count,
        "services": services,
        "network_monitor": {
            "status": "running" if is_net_running else "stopped",
            "cached_connections_count": cached_count,
            "last_updated": net_last_updated,
            "live_connections": live_connections if is_net_running else [],
        },
        "module_freshness": module_freshness,
    }


def _make_sse_streaming_response(
    worker_fn: Callable[[Callable[[int, str, str], None]], Any],
    on_complete: Optional[Callable[[dict], None]] = None,
) -> StreamingResponse:
    """Run worker_fn(progress_cb) on a daemon thread and stream SSE progress/complete/error frames."""
    event_queue: "queue.Queue[Optional[tuple[str, dict]]]" = queue.Queue()

    def _progress_cb(percent: int, stage_key: str, detail: str) -> None:
        event_queue.put(
            (
                "progress",
                {
                    "percent": max(0, min(100, int(percent))),
                    "stage_key": str(stage_key),
                    "detail": str(detail),
                },
            )
        )

    def _worker() -> None:
        try:
            result = worker_fn(_progress_cb)
            payload = result.model_dump() if hasattr(result, "model_dump") else dict(result)
            if on_complete is not None:
                try:
                    on_complete(payload)
                except Exception:
                    pass
            event_queue.put(("complete", payload))
        except AIProviderError as exc:
            event_queue.put(("error", {"message": exc.message, "status_code": exc.status_code}))
        except Exception as exc:
            event_queue.put(("error", {"message": str(exc)}))
        finally:
            event_queue.put(None)

    threading.Thread(target=_worker, daemon=True).start()

    def _event_generator() -> Iterator[str]:
        while True:
            item = event_queue.get()
            if item is None:
                break
            ev_name, payload = item
            yield f"event: {ev_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/v1/system-info", response_model=SystemInventoryResponse)
def read_system_info() -> SystemInventoryResponse:
    result = get_system_inventory()
    _record_module_scan("system_info")
    return result


@app.get("/api/v1/system-info/stream")
def stream_system_info() -> StreamingResponse:
    """Stream real-time Server-Sent Events (SSE) progress updates and final SystemInventoryResponse."""
    return _make_sse_streaming_response(
        lambda cb: get_system_inventory(progress_callback=cb),
        on_complete=lambda _payload: _record_module_scan("system_info"),
    )


@app.get("/api/v1/signature-check", response_model=SignatureScanResponse)
def read_signature_check() -> SignatureScanResponse:
    result = scan_running_signatures()
    _record_module_scan("signature_check")
    return result


@app.get("/api/v1/signature-check/stream")
def stream_signature_check() -> StreamingResponse:
    """Stream real-time Server-Sent Events (SSE) progress updates and final SignatureScanResponse."""
    return _make_sse_streaming_response(
        lambda cb: scan_running_signatures(progress_callback=cb),
        on_complete=lambda _payload: _record_module_scan("signature_check"),
    )


@app.get("/api/v1/anomaly-scan", response_model=AnomalyScanResponse)
def read_anomaly_scan(include_memory_scan: bool = False) -> AnomalyScanResponse:
    result = run_anomaly_scan(include_memory_scan=include_memory_scan)
    _record_module_scan("anomaly_scan")
    return result


@app.get("/api/v1/anomalies", response_model=AnomalyScanResponse, include_in_schema=False)
def read_anomalies_alias(include_memory_scan: bool = False) -> AnomalyScanResponse:
    result = run_anomaly_scan(include_memory_scan=include_memory_scan)
    _record_module_scan("anomaly_scan")
    return result


@app.get("/api/v1/anomaly-scan/stream")
def stream_anomaly_scan(include_memory_scan: bool = False) -> StreamingResponse:
    """Stream real-time Server-Sent Events (SSE) progress updates and final AnomalyScanResponse."""
    return _make_sse_streaming_response(
        lambda cb: run_anomaly_scan(
            include_memory_scan=include_memory_scan,
            progress_callback=cb,
        ),
        on_complete=lambda _payload: _record_module_scan("anomaly_scan"),
    )


@app.get("/api/v1/network-monitor", response_model=NetworkMonitorResponse)
def read_network_monitor() -> NetworkMonitorResponse:
    result = network_monitor_service.get_snapshot()
    _record_module_scan("network_monitor")
    return result


@app.post("/api/v1/network-monitor/start", response_model=NetworkMonitorResponse)
def post_network_monitor_start(
    auto_stop_seconds: Optional[int] = None,
) -> NetworkMonitorResponse:
    result = network_monitor_service.start_capture(auto_stop_seconds=auto_stop_seconds)
    _record_module_scan("network_monitor")
    return result


@app.post("/api/v1/network-monitor/pause", response_model=NetworkMonitorResponse)
def post_network_monitor_pause() -> NetworkMonitorResponse:
    return network_monitor_service.pause()


@app.post("/api/v1/network-monitor/clear", response_model=NetworkMonitorResponse)
def post_network_monitor_clear() -> NetworkMonitorResponse:
    return network_monitor_service.clear_history()


@app.get("/api/v1/network/web-dns-history", response_model=WebDnsHistoryResponse)
def read_web_dns_history(days: int = 7) -> WebDnsHistoryResponse:
    return collect_web_dns_history(days=days)


@app.get("/api/v1/network/surface")
def read_network_surface() -> dict:
    return collect_network_surface()


@app.get("/api/v1/event-logs")
async def read_event_logs(
    hours: int = 72,
    event_ids: Optional[str] = None,
    channel: str = "all",
) -> dict:
    try:
        validated_channel, _ = resolve_custom_channels(channel)
        parsed_ids = parse_custom_event_ids(event_ids)
        if parsed_ids:
            return await asyncio.to_thread(
                collect_custom_event_logs,
                hours=hours,
                event_ids=parsed_ids,
                channel=validated_channel,
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    result = await asyncio.to_thread(collect_event_logs, hours=hours)
    payload = result.model_dump()
    payload["custom_scan"] = False
    _record_module_scan("event_logs")
    return payload


@app.get("/api/v1/event-logs/stream")
def stream_event_logs(hours: int = 72) -> StreamingResponse:
    """Stream real-time Server-Sent Events (SSE) progress updates and final EventLogResponse."""
    return _make_sse_streaming_response(
        lambda cb: collect_event_logs(hours=hours, progress_callback=cb),
        on_complete=lambda _payload: _record_module_scan("event_logs"),
    )


@app.get("/api/v1/usb-devices")
async def read_usb_devices(hours: int = 72) -> dict:
    """Run lightweight standalone read-only USB/Removable Media & PnP session audit."""
    if hours not in (0, 24, 72, 168):
        raise HTTPException(
            status_code=400,
            detail="Invalid hours parameter. Allowed values are 0 (All), 24, 72, or 168.",
        )

    started = time.perf_counter()
    audit = await asyncio.to_thread(run_usb_device_audit, hours=hours)
    sessions = audit.get("usb_sessions") or audit.get("device_timeline") or []
    masked_sessions = mask_usb_usernames(sessions)
    masked_attached = mask_usb_usernames(audit.get("attached_devices") or [])
    masked_history = mask_usb_usernames(audit.get("usb_storage_history") or [])
    masked_summary = mask_usb_usernames(audit.get("summary") or {})
    _record_module_scan("usb_devices")
    return {
        "status": "ok",
        "hours": hours,
        "usb_devices": masked_sessions,
        "usb_sessions": masked_sessions,
        "device_timeline": masked_sessions,
        "sessions": masked_sessions,
        "attached_devices": masked_attached,
        "usb_storage_history": masked_history,
        "summary": masked_summary,
        "total": len(masked_sessions),
        "scan_duration_sec": round(time.perf_counter() - started, 3),
    }


@app.get("/api/v1/super-timeline")
def read_super_timeline(
    hours: int = 72,
    limit: int = 1500,
    sort_order: str = "desc",
) -> dict:
    """Correlate timestamps across Event Logs, USB, Execution, Recycle Bin, ADS/File, and RMM traces."""
    result = build_super_timeline(hours=hours, max_events=limit, sort_order=sort_order)
    _record_module_scan("super_timeline")
    return result


@app.get("/api/v1/posture-audit")
def read_posture_audit() -> dict:
    """Run deep Windows security posture audit (Root CA, VSS/Recovery, PowerShell policies)."""
    return scan_posture_audit()


@app.get("/api/v1/process-tree")
def read_process_tree() -> dict:
    """Build hierarchical live process tree with suspicious parent-child and LOLBin flags."""
    return build_process_tree()


@app.get("/api/v1/rmm-remnants")
async def read_rmm_remnants() -> dict:
    """Run read-only 4-layer RMM & tunneling tool remnants scan without blocking the event loop."""
    return await asyncio.to_thread(scan_rmm_remnants)


class SigmaEvaluateRequest(BaseModel):
    scan_context: Optional[dict[str, Any]] = None
    custom_rules_text: Optional[str] = None
    include_builtin: bool = True
    include_live: bool = True


@app.get("/api/v1/sigma/rules")
def read_sigma_rules() -> dict:
    """Return metadata list of built-in high-signal Sigma-Lite DFIR rules."""
    rules = list_builtin_rules()
    return {
        "status": "ok",
        "total_rules": len(rules),
        "rules": rules,
    }


@app.post("/api/v1/sigma/evaluate")
async def post_sigma_evaluate(req: SigmaEvaluateRequest) -> dict:
    """Evaluate built-in and/or custom Sigma-Lite rules in RAM without blocking the event loop."""
    if req.custom_rules_text and len(req.custom_rules_text.encode("utf-8")) > MAX_CUSTOM_RULES_BYTES:
        raise HTTPException(
            status_code=400,
            detail="Custom rules payload exceeds maximum allowed size of 1 MB.",
        )
    try:
        return await asyncio.to_thread(
            evaluate_sigma_rules,
            scan_context=req.scan_context,
            custom_rules_text=req.custom_rules_text,
            include_builtin=req.include_builtin,
            include_live=req.include_live,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/ai/test-connection", response_model=AITestResponse)
def post_ai_test_connection(req: AIConfigRequest) -> AITestResponse:
    return test_ai_connection(
        provider=req.provider,
        api_key=req.api_key,
        model=req.model,
    )


@app.post("/api/v1/ai/models", response_model=AIModelsResponse)
def post_ai_models(req: AIModelsRequest) -> AIModelsResponse:
    return fetch_available_models(
        provider=req.provider,
        api_key=req.api_key,
    )


@app.post("/api/v1/ai/analyze", response_model=AIAnalyzeV2Response)
def post_ai_analyze(req: AIAnalyzeV2Request) -> AIAnalyzeV2Response:
    try:
        result = analyze_triage_data(
            provider=req.provider,
            api_key=req.api_key,
            model=req.model,
            triage_payload=req.triage_payload,
            language=req.language,
            autonomous_mode=req.autonomous_mode,
            vt_api_key=req.vt_api_key,
            abuseipdb_api_key=req.abuseipdb_api_key,
            excluded_false_positives=req.excluded_false_positives,
            full_scan_bundle=req.full_scan_bundle,
        )
        _record_full_scan_freshness(req.full_scan_bundle)
        return result
    except AIProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@app.post("/api/v1/ai/analyze/stream")
def stream_ai_analyze(req: AIAnalyzeV2Request) -> StreamingResponse:
    """Stream real-time Server-Sent Events (SSE) progress updates and final AIAnalyzeResponse over POST."""
    return _make_sse_streaming_response(
        lambda cb: analyze_triage_data(
            provider=req.provider,
            api_key=req.api_key,
            model=req.model,
            triage_payload=req.triage_payload,
            language=req.language,
            autonomous_mode=req.autonomous_mode,
            vt_api_key=req.vt_api_key,
            abuseipdb_api_key=req.abuseipdb_api_key,
            excluded_false_positives=req.excluded_false_positives,
            progress_callback=cb,
            full_scan_bundle=req.full_scan_bundle,
        ),
        on_complete=lambda _payload: _record_full_scan_freshness(req.full_scan_bundle),
    )


@app.post("/api/v1/ai/chat", response_model=AIChatResponse)
def post_ai_chat(req: AIChatRequest) -> AIChatResponse:
    try:
        merged_context: Optional[dict[str, Any]] = (
            dict(req.triage_context) if isinstance(req.triage_context, dict) else None
        )
        with _FRESHNESS_LOCK:
            refreshed_snapshot = dict(_REFRESHED_MODULE_CACHE)
        if refreshed_snapshot:
            if merged_context is None:
                merged_context = {}
            for mod_key, mod_payload in refreshed_snapshot.items():
                merged_context[mod_key] = mod_payload

        live_host_snapshot = _build_live_host_snapshot(user_message=req.message)

        return chat_with_analyst(
            provider=req.provider,
            api_key=req.api_key,
            model=req.model,
            message=req.message,
            history=req.history,
            triage_context=merged_context,
            language=req.language,
            autonomous_mode=req.autonomous_mode,
            vt_api_key=req.vt_api_key,
            abuseipdb_api_key=req.abuseipdb_api_key,
            excluded_false_positives=req.excluded_false_positives,
            live_host_snapshot=live_host_snapshot,
        )
    except AIProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@app.post("/api/v1/ioc/enrich", response_model=IOCEnrichResponse)
def post_ioc_enrich(req: IOCEnrichRequest) -> IOCEnrichResponse:
    try:
        return enrich_ioc(
            ioc_type=req.ioc_type,
            value=req.value,
            vt_api_key=req.vt_api_key,
            abuseipdb_api_key=req.abuseipdb_api_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/ioc/test-key", response_model=IOCTestKeyResponse)
def post_ioc_test_key(req: IOCTestKeyRequest) -> IOCTestKeyResponse:
    return test_ti_api_key(
        provider=req.provider,
        api_key=req.api_key,
    )


class IOCSweepRequest(BaseModel):
    raw_text: str = ""
    format_hint: str = "auto"
    include_live: bool = True
    scan_context: Optional[dict[str, Any]] = None


@app.post("/api/v1/ioc/sweep")
def post_ioc_sweep(req: IOCSweepRequest) -> dict:
    """Run RAM-only bulk Custom IOC Sweep across optional scan_context and live host telemetry."""
    return run_ioc_sweep(
        raw_text=req.raw_text,
        format_hint=req.format_hint,
        scan_context=req.scan_context,
        include_live=req.include_live,
    )


class IOCSweepUrlRequest(BaseModel):
    url: str
    format_hint: str = "auto"
    include_live: bool = True
    scan_context: Optional[dict[str, Any]] = None
    extra_raw_text: Optional[str] = None
    extra_format_hint: str = "auto"


@app.post("/api/v1/ioc/sweep-url")
def post_ioc_sweep_url(req: IOCSweepUrlRequest) -> dict:
    """Fetch a remote IOC feed into RAM with SSRF & 20 MB guards and run Custom IOC Sweep."""
    try:
        return run_ioc_sweep_from_url(
            url=req.url,
            format_hint=req.format_hint,
            scan_context=req.scan_context,
            include_live=req.include_live,
            extra_raw_text=req.extra_raw_text,
            extra_format_hint=req.extra_format_hint,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IOCFeedFetchError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"IOC feed fetch failed: {exc}") from exc


class ApprovedActionRequest(BaseModel):
    action_type: str
    target: Any
    approved: bool = False
    reason: Optional[str] = None


class ApprovedPowerShellRequest(BaseModel):
    command: str = ""
    approved: bool = False


_MAX_APPROVED_PS_COMMAND_LEN = 4000
_MAX_APPROVED_PS_OUTPUT_LEN = 20000


def _truncate_ps_output(text: Optional[str]) -> str:
    if not text:
        return ""
    if len(text) > _MAX_APPROVED_PS_OUTPUT_LEN:
        return text[:_MAX_APPROVED_PS_OUTPUT_LEN] + "\n... [truncated]"
    return text


@app.post("/api/v1/ai/execute-action", response_model=ExecuteActionResponse)
def post_ai_execute_action(req: ExecuteActionRequest) -> ExecuteActionResponse:
    result = execute_remediation_action(
        action_type=req.action_type,
        params=req.params,
    )
    return ExecuteActionResponse(**result)


def _count_refreshed_items(module_key: str, payload: dict[str, Any]) -> int:
    if not isinstance(payload, dict):
        return 0
    if module_key == "event_logs":
        return int(payload.get("total_events") or len(payload.get("events") or []))
    if module_key == "anomaly_scan":
        return len(payload.get("findings") or []) + len(payload.get("persistence_entries") or [])
    if module_key == "signature_check":
        files = payload.get("files")
        if isinstance(files, list):
            return len(files)
        processes = payload.get("processes")
        if isinstance(processes, list):
            return len(processes)
        return 0
    if module_key == "network_monitor":
        return int(payload.get("total_records") or len(payload.get("records") or []))
    if module_key == "super_timeline":
        return int(payload.get("total_events") or len(payload.get("events") or []))
    if module_key == "vulnerabilities":
        return len(payload.get("kev_matches") or payload.get("matched_cves") or [])
    if module_key == "system_info":
        return len(payload.get("user_accounts") or []) + len(payload.get("top_resource_consumers") or [])
    return 0


def _execute_single_module_refresh(canonical_module: str) -> dict[str, Any]:
    """Run ONLY the specified single read-only collector (never Full Scan, never external TI quotas)."""
    if canonical_module == "system_info":
        res = get_system_inventory()
    elif canonical_module == "signature_check":
        res = scan_running_signatures()
    elif canonical_module == "anomaly_scan":
        res = run_anomaly_scan(include_memory_scan=False)
    elif canonical_module == "event_logs":
        res = collect_event_logs(hours=72)
    elif canonical_module == "super_timeline":
        res = build_super_timeline(hours=72, max_events=1500, sort_order="desc")
    elif canonical_module == "network_monitor":
        res = network_monitor_service.get_snapshot()
    elif canonical_module == "vulnerabilities":
        res = hunt_cve_and_exploitation()
    else:
        raise ValueError(
            f"Unsupported module '{canonical_module}'. Allowed modules: {', '.join(CANONICAL_REFRESHABLE_MODULES)}."
        )
    return res.model_dump() if hasattr(res, "model_dump") else dict(res)


@app.post("/api/v1/ai/execute-approved-action")
def post_ai_execute_approved_action(req: ApprovedActionRequest) -> dict:
    action = (req.action_type or "").strip()

    if action == "start_network_monitor":
        if req.approved is not True:
            raise HTTPException(
                status_code=400,
                detail="Explicit human approval (approved=true) is required before execution.",
            )
        already_running = bool(network_monitor_service.is_capturing)
        snap = network_monitor_service.start_capture()
        snap_dict = snap.model_dump() if hasattr(snap, "model_dump") else dict(snap)
        refreshed_at = _record_module_scan("network_monitor", snap_dict, from_refresh=True)
        return {
            "success": True,
            "action_type": "start_network_monitor",
            "target": "network_monitor",
            "status": "running",
            "already_running": already_running,
            "refreshed_at": refreshed_at,
            "message": (
                "Network Monitor is already running."
                if already_running
                else "Network Monitor started successfully."
            ),
            "detail": f"status=running | cached_connections={snap_dict.get('total_records', 0)}",
            "refreshed_data": snap_dict,
        }

    if action == "refresh_module":
        if req.approved is not True:
            raise HTTPException(
                status_code=400,
                detail="Explicit human approval (approved=true) is required before execution.",
            )
        raw_target = req.target
        if isinstance(raw_target, dict):
            raw_module = str(raw_target.get("module") or raw_target.get("target") or "").strip().lower()
        else:
            raw_module = str(raw_target or "").strip().lower()

        canonical_module = _REFRESH_MODULE_ALIASES.get(raw_module)
        if not canonical_module:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Unsupported module '{raw_module}'. Allowed modules: "
                    f"{', '.join(CANONICAL_REFRESHABLE_MODULES)}."
                ),
            )
        try:
            payload = _execute_single_module_refresh(canonical_module)
        except Exception as exc:
            return {
                "success": False,
                "action_type": "refresh_module",
                "target": canonical_module,
                "module": canonical_module,
                "message": f"Failed to refresh module '{canonical_module}': {exc}",
                "detail": str(exc),
            }
        refreshed_at = _record_module_scan(canonical_module, payload, from_refresh=True)
        item_count = _count_refreshed_items(canonical_module, payload)
        return {
            "success": True,
            "action_type": "refresh_module",
            "target": canonical_module,
            "module": canonical_module,
            "refreshed_at": refreshed_at,
            "item_count": item_count,
            "message": f"Module '{canonical_module}' refreshed successfully ({item_count} items).",
            "detail": f"module={canonical_module} | items={item_count} | refreshed_at={refreshed_at}",
            "refreshed_data": payload,
        }

    if action in ("terminate_process", "kill_process"):
        if req.approved is not True:
            raise HTTPException(
                status_code=400,
                detail="Explicit human approval (approved=true) is required before execution.",
            )
        raw_pid = req.target.get("pid") if isinstance(req.target, dict) else req.target
        if not _is_valid_terminable_pid(raw_pid):
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Refused: Invalid or protected Windows system PID {raw_pid!r}. "
                    "Target PID must be an integer greater than 4."
                ),
            )

    try:
        return execute_approved_hitl_action(
            action_type=req.action_type,
            target=req.target,
            approved=req.approved,
            reason=req.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/ai/execute-approved-powershell")
def post_ai_execute_approved_powershell(req: ApprovedPowerShellRequest) -> dict:
    """User-only PowerShell executor gated by explicit UI approval.

    NEVER registered in agent_tools.py or callable by the LLM.
    """
    if req.approved is not True:
        raise HTTPException(
            status_code=400,
            detail="Explicit human approval (approved=true) is required before executing PowerShell.",
        )

    raw_command = req.command if isinstance(req.command, str) else ""
    command = raw_command.strip()
    if not command:
        raise HTTPException(status_code=400, detail="PowerShell command must not be empty.")
    if len(raw_command) > _MAX_APPROVED_PS_COMMAND_LEN or len(command) > _MAX_APPROVED_PS_COMMAND_LEN:
        raise HTTPException(
            status_code=400,
            detail=f"PowerShell command exceeds maximum allowed length of {_MAX_APPROVED_PS_COMMAND_LEN} characters.",
        )

    started = time.perf_counter()
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command,
            ],
            capture_output=True,
            text=True,
            timeout=30,
            shell=False,
            encoding="utf-8",
            errors="replace",
        )
        duration_ms = int(round((time.perf_counter() - started) * 1000))
        stdout = _truncate_ps_output(proc.stdout)
        stderr = _truncate_ps_output(proc.stderr)
        success = proc.returncode == 0
        message = (
            "PowerShell command completed successfully."
            if success
            else f"PowerShell command exited with code {proc.returncode}."
        )
        return {
            "success": success,
            "returncode": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": False,
            "duration_ms": duration_ms,
            "message": message,
        }
    except subprocess.TimeoutExpired as exc:
        duration_ms = int(round((time.perf_counter() - started) * 1000))
        raw_out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        raw_err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {
            "success": False,
            "returncode": None,
            "stdout": _truncate_ps_output(raw_out),
            "stderr": _truncate_ps_output(raw_err),
            "timed_out": True,
            "duration_ms": duration_ms,
            "message": "PowerShell command timed out after 30 seconds.",
        }
    except Exception as exc:
        duration_ms = int(round((time.perf_counter() - started) * 1000))
        return {
            "success": False,
            "returncode": None,
            "stdout": "",
            "stderr": _truncate_ps_output(str(exc)),
            "timed_out": False,
            "duration_ms": duration_ms,
            "message": f"PowerShell execution failed: {exc}",
        }


@app.post("/api/v1/export-evidence")
async def post_export_evidence(req: EvidenceExportV2Request) -> Response:
    zip_bytes, filename = await asyncio.to_thread(build_evidence_zip, req)
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


@app.post("/api/v1/export/html-report")
async def post_export_html_report(req: EvidenceExportV2Request) -> Response:
    html_bytes, filename = await asyncio.to_thread(build_html_report, req)
    return Response(
        content=html_bytes,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )
