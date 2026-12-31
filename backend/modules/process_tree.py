"""RAM-only hierarchical Windows Process Tree builder with deterministic DFIR suspicious-branch rules.

Security invariants:
- Pure psutil enumeration (zero subprocesses, zero disk writes).
- Per-process AccessDenied / NoSuchProcess / ZombieProcess isolation (never crashes).
- PID reuse protection (parent.create_time > child.create_time + 1s -> orphan root).
- Self-parent (pid == ppid) and cycle breaking (zero RecursionError).
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import psutil

# ---------------------------------------------------------------------------
# Deterministic Suspicious Branch Rule Definitions
# ---------------------------------------------------------------------------

OFFICE_PDF_BROWSER_PARENTS: Set[str] = {
    # Office & PDF
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrord32.exe",
    # Browsers
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
}

SERVICE_WMI_WEB_PARENTS: Set[str] = {
    "wmiprvse.exe",
    "w3wp.exe",
    "sqlservr.exe",
    "httpd.exe",
    "nginx.exe",
}

SHELL_LOLBIN_CHILDREN: Set[str] = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
}

POWERSHELL_NAMES: Set[str] = {
    "powershell.exe",
    "pwsh.exe",
}

STAGING_DIR_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\users\\public\\",
    "\\$recycle.bin\\",
)

_ENCODED_PS_RE = re.compile(r"(?i)(?:^|\s)[-/]enc(?:odedcommand)?(?:\s|$)")

_SEVERITY_RANK: Dict[str, int] = {
    "clean": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

MAX_CMDLINE_LEN = 500
PID_REUSE_TOLERANCE_SECONDS = 1.0


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _format_create_time(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    try:
        val = float(ts)
        if val < 0:
            return None
        return datetime.fromtimestamp(val, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError, TypeError):
        return None


def _safe_extract_process(proc: Any) -> Optional[Dict[str, Any]]:
    """Extract normalized process metadata from a psutil.Process (or mock) without raising."""
    info = getattr(proc, "info", None)
    if isinstance(info, dict):
        raw_pid = info.get("pid")
        raw_ppid = info.get("ppid")
        raw_name = info.get("name")
        raw_exe = info.get("exe")
        raw_cmdline = info.get("cmdline")
        raw_username = info.get("username")
        raw_ctime = info.get("create_time")
    else:
        try:
            raw_pid = proc.pid
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            return None

        raw_ppid = None
        try:
            raw_ppid = proc.ppid()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            pass

        raw_name = ""
        try:
            raw_name = proc.name()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            pass

        raw_exe = ""
        try:
            raw_exe = proc.exe()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            pass

        raw_cmdline = None
        try:
            raw_cmdline = proc.cmdline()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            pass

        raw_username = ""
        try:
            raw_username = proc.username()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            pass

        raw_ctime = None
        try:
            raw_ctime = proc.create_time()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            pass

    if raw_pid is None or isinstance(raw_pid, bool):
        return None
    try:
        pid = int(raw_pid)
    except (TypeError, ValueError):
        return None

    ppid = 0
    if raw_ppid is not None and not isinstance(raw_ppid, bool):
        try:
            ppid = int(raw_ppid)
        except (TypeError, ValueError):
            ppid = 0

    name = str(raw_name or "").strip() or f"PID-{pid}"
    exe = str(raw_exe or "").strip()

    if isinstance(raw_cmdline, (list, tuple)):
        cmdline = " ".join(str(part) for part in raw_cmdline if part).strip()
    elif isinstance(raw_cmdline, str):
        cmdline = raw_cmdline.strip()
    else:
        cmdline = ""
    if len(cmdline) > MAX_CMDLINE_LEN:
        cmdline = cmdline[:MAX_CMDLINE_LEN]

    username = str(raw_username or "").strip()

    ctime_ts: Optional[float] = None
    if raw_ctime is not None and not isinstance(raw_ctime, bool):
        try:
            ctime_ts = float(raw_ctime)
        except (TypeError, ValueError):
            ctime_ts = None

    return {
        "pid": pid,
        "ppid": ppid,
        "name": name,
        "exe": exe,
        "cmdline": cmdline,
        "username": username,
        "create_time": _format_create_time(ctime_ts),
        "_create_time_ts": ctime_ts,
    }


def _collect_process_map() -> Dict[int, Dict[str, Any]]:
    """Enumerate running processes safely via psutil.process_iter."""
    proc_map: Dict[int, Dict[str, Any]] = {}
    attrs = ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]

    try:
        iterator = psutil.process_iter(attrs)
    except Exception:
        return proc_map

    while True:
        try:
            proc = next(iterator)
        except StopIteration:
            break
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue
        except Exception:
            break

        try:
            record = _safe_extract_process(proc)
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            continue
        except Exception:
            continue

        if record is not None:
            proc_map[record["pid"]] = record

    return proc_map


def _resolve_valid_parents(proc_map: Dict[int, Dict[str, Any]]) -> Dict[int, Optional[int]]:
    """Resolve parent PIDs with PID-reuse protection, self-parent filtering, and cycle breaking."""
    valid_parent: Dict[int, Optional[int]] = {}

    # Pass 1: Existence, self-parent, and PID reuse (parent.create_time > child.create_time + 1s)
    for pid, info in proc_map.items():
        ppid = info["ppid"]
        if ppid == pid or ppid not in proc_map:
            valid_parent[pid] = None
            continue

        parent_info = proc_map[ppid]
        parent_ct = parent_info["_create_time_ts"]
        child_ct = info["_create_time_ts"]
        if (
            parent_ct is not None
            and child_ct is not None
            and (parent_ct - child_ct) > PID_REUSE_TOLERANCE_SECONDS
        ):
            # Parent was created significantly after child -> PID reuse, orphan the child
            valid_parent[pid] = None
            continue

        valid_parent[pid] = ppid

    # Pass 2: Iterative cycle detection and deterministic breaking (O(N), zero recursion)
    verified: Set[int] = set()
    for start_pid in sorted(proc_map.keys()):
        if start_pid in verified:
            continue

        path: List[int] = []
        path_index: Dict[int, int] = {}
        curr: Optional[int] = start_pid

        while curr is not None and curr not in verified:
            if curr in path_index:
                # Cycle detected: break at the smallest PID in the cycle deterministically
                cycle_nodes = path[path_index[curr] :]
                break_pid = min(cycle_nodes)
                valid_parent[break_pid] = None
                break
            path_index[curr] = len(path)
            path.append(curr)
            curr = valid_parent.get(curr)

        verified.update(path)

    return valid_parent


def _evaluate_flags(
    proc_info: Dict[str, Any],
    parent_info: Optional[Dict[str, Any]],
) -> List[Dict[str, str]]:
    """Apply deterministic DFIR suspicious-branch rules to a process node."""
    flags: List[Dict[str, str]] = []

    name = proc_info["name"]
    name_lower = name.lower()
    exe = proc_info["exe"]
    cmdline = proc_info["cmdline"]

    parent_name = parent_info["name"] if parent_info is not None else ""
    parent_lower = parent_name.lower()
    parent_pid = parent_info["pid"] if parent_info is not None else None

    if parent_info is not None and parent_lower:
        # Rule 1: Office / PDF / Browser -> Shell / LOLBin
        if parent_lower in OFFICE_PDF_BROWSER_PARENTS and name_lower in SHELL_LOLBIN_CHILDREN:
            mitre = "T1059.001" if name_lower in POWERSHELL_NAMES else "T1204"
            flags.append(
                {
                    "reason": (
                        f"Office/PDF/Browser process '{parent_name}' (PID {parent_pid}) "
                        f"spawned shell/LOLBin '{name}'."
                    ),
                    "severity": "high",
                    "mitre_technique": mitre,
                }
            )

        # Rule 2: Service / WMI / Web Server -> Shell / LOLBin
        if parent_lower in SERVICE_WMI_WEB_PARENTS and name_lower in SHELL_LOLBIN_CHILDREN:
            flags.append(
                {
                    "reason": (
                        f"Service/WMI/Web process '{parent_name}' (PID {parent_pid}) "
                        f"spawned shell/LOLBin '{name}'."
                    ),
                    "severity": "high",
                    "mitre_technique": "T1059",
                }
            )

        # Rule 3: Unexpected parent for critical system process (svchost.exe / lsass.exe)
        if name_lower == "svchost.exe" and parent_lower != "services.exe":
            flags.append(
                {
                    "reason": (
                        f"svchost.exe spawned by unexpected parent '{parent_name}' "
                        f"(PID {parent_pid}) instead of services.exe."
                    ),
                    "severity": "high",
                    "mitre_technique": "T1036",
                }
            )
        elif name_lower == "lsass.exe" and parent_lower != "wininit.exe":
            flags.append(
                {
                    "reason": (
                        f"lsass.exe spawned by unexpected parent '{parent_name}' "
                        f"(PID {parent_pid}) instead of wininit.exe."
                    ),
                    "severity": "high",
                    "mitre_technique": "T1036",
                }
            )

    # Rule 4: Execution from temporary / staging directory
    if exe:
        norm_exe = exe.replace("/", "\\").lower()
        for marker in STAGING_DIR_MARKERS:
            if marker in norm_exe:
                flags.append(
                    {
                        "reason": (
                            f"Executable running from staging directory ({marker.strip(chr(92))})."
                        ),
                        "severity": "medium",
                        "mitre_technique": "T1204",
                    }
                )
                break

    # Rule 5: Encoded PowerShell command line
    if name_lower in POWERSHELL_NAMES and cmdline and _ENCODED_PS_RE.search(cmdline):
        flags.append(
            {
                "reason": "Encoded PowerShell command line (-enc/-encodedcommand) detected.",
                "severity": "high",
                "mitre_technique": "T1059.001",
            }
        )

    return flags


def _compute_risk_level(flags: List[Dict[str, str]]) -> str:
    if not flags:
        return "clean"
    best = "clean"
    best_rank = 0
    for flag in flags:
        sev = str(flag.get("severity") or "low").lower()
        rank = _SEVERITY_RANK.get(sev, 1)
        if rank > best_rank:
            best_rank = rank
            best = sev
    return best


def build_process_tree() -> Dict[str, Any]:
    """Build a RAM-only hierarchical process tree with suspicious-branch flags and summary metrics."""
    proc_map = _collect_process_map()
    valid_parent = _resolve_valid_parents(proc_map)

    children_by_pid: Dict[int, List[int]] = {pid: [] for pid in proc_map}
    root_pids: List[int] = []

    for pid in sorted(proc_map.keys()):
        parent_pid = valid_parent.get(pid)
        if parent_pid is None:
            root_pids.append(pid)
        else:
            children_by_pid[parent_pid].append(pid)

    suspicious_count = 0
    max_depth = 0
    visited: Set[int] = set()

    def _build_node(pid: int, depth: int) -> Dict[str, Any]:
        nonlocal suspicious_count, max_depth
        visited.add(pid)
        if depth > max_depth:
            max_depth = depth

        info = proc_map[pid]
        parent_pid = valid_parent.get(pid)
        parent_info = proc_map.get(parent_pid) if parent_pid is not None else None

        flags = _evaluate_flags(info, parent_info)
        is_suspicious = bool(flags)
        if is_suspicious:
            suspicious_count += 1

        child_nodes: List[Dict[str, Any]] = []
        has_susp_descendant = False
        for child_pid in children_by_pid.get(pid, []):
            if child_pid in visited:
                continue
            child_node = _build_node(child_pid, depth + 1)
            if child_node["suspicious"] or child_node["has_suspicious_descendant"]:
                has_susp_descendant = True
            child_nodes.append(child_node)

        return {
            "pid": info["pid"],
            "ppid": info["ppid"],
            "name": info["name"],
            "exe": info["exe"],
            "cmdline": info["cmdline"],
            "username": info["username"],
            "create_time": info["create_time"],
            "suspicious": is_suspicious,
            "has_suspicious_descendant": has_susp_descendant,
            "risk_level": _compute_risk_level(flags),
            "flags": flags,
            "children": child_nodes,
        }

    roots: List[Dict[str, Any]] = []
    for rpid in root_pids:
        if rpid not in visited:
            roots.append(_build_node(rpid, 1))

    return {
        "timestamp": _utc_now_iso(),
        "summary": {
            "total_processes": len(proc_map),
            "root_count": len(roots),
            "suspicious_count": suspicious_count,
            "max_depth": max_depth,
        },
        "roots": roots,
    }
