import csv
import ctypes
import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
import time
from typing import Callable, Dict, List, Optional, Set, Tuple

import psutil

from backend.schemas import FileSignatureInfo, KernelDriverEntry, SignatureScanResponse

UNSIGNED_LABEL = "Unsigned"
VERIFIED_PUBLISHER_LABEL = "Verified Publisher"
UNREADABLE_LABEL = "Unreadable"

KERNEL_STATUS = "KernelProcess"
KERNEL_SIGNER = "Windows Kernel"
KERNEL_PATH_LABEL = "Virtual / No On-Disk Binary"

PROTECTED_STATUS = "ProtectedProcess"
PROTECTED_SIGNER = "Protected Process (PPL)"
PROTECTED_PATH_LABEL = "Access Restricted"

NON_SUSPICIOUS_STATUSES = {"Valid", KERNEL_STATUS, PROTECTED_STATUS}
KERNEL_PROCESS_NAMES = {
    "system",
    "system idle process",
    "idle",
    "registry",
    "memcompression",
    "memory compression",
    "secure system",
    "vmmem",
    "vmmemwsl",
}

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
POWERSHELL_TIMEOUT_SECONDS = 60
TASKLIST_TIMEOUT_SECONDS = 5
KERNEL_DRIVER_QUERY_TIMEOUT_SECONDS = 10
KERNEL_DRIVER_SIG_CHUNK_SIZE = 75
KERNEL_DRIVER_SIG_TIME_BUDGET_SECONDS = 45.0
STANDARD_DRIVER_PATH_MARKERS = (
    "\\windows\\system32\\drivers\\",
    "\\windows\\system32\\driverstore\\",
)
KNOWN_SYSTEM32_MICROSOFT_DRIVERS = (
    "\\windows\\system32\\cdd.dll",
)


def _normalize_path(path: str) -> str:
    """Normalize a non-empty Windows file path for reliable case-insensitive dict lookups."""
    return os.path.normcase(os.path.normpath(path))


def _is_kernel_process(pid: int, proc_name: str) -> bool:
    """Return True if process is a virtual/kernel Windows process without an on-disk exe."""
    return pid in (0, 4) or proc_name.strip().lower() in KERNEL_PROCESS_NAMES


def _query_process_image_path_ctypes(pid: int) -> Optional[str]:
    """Resolve full executable path for a PID using Win32 PROCESS_QUERY_LIMITED_INFORMATION."""
    if os.name != "nt" or pid <= 0:
        return None
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return None
        try:
            buf_len = ctypes.c_ulong(32768)
            buf = ctypes.create_unicode_buffer(buf_len.value)
            ok = kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len))
            if ok and buf.value and buf.value.strip():
                return buf.value.strip()
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        pass
    return None


def _get_tasklist_pid_map() -> Dict[int, str]:
    """Batch-resolve PID -> image name via Windows tasklist as a fallback for PPL processes."""
    pid_map: Dict[int, str] = {}
    if os.name != "nt":
        return pid_map
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=TASKLIST_TIMEOUT_SECONDS,
            creationflags=creationflags,
        )
        if completed.returncode == 0 and completed.stdout:
            reader = csv.reader(io.StringIO(completed.stdout))
            for row in reader:
                if len(row) >= 2:
                    name = row[0].strip()
                    try:
                        pid_val = int(row[1].strip())
                    except ValueError:
                        continue
                    if name:
                        pid_map[pid_val] = name
    except Exception:
        pass
    return pid_map


def _compute_sha256(file_path: str) -> Tuple[str, bool]:
    """Compute SHA-256 hash of a file.

    Returns (hex_digest_or_status, access_denied).
    """
    hasher = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                hasher.update(chunk)
        return hasher.hexdigest(), False
    except PermissionError:
        return "-", True
    except OSError:
        return UNREADABLE_LABEL, False


def _extract_signer_cn(subject: str) -> str:
    """Extract CN (Common Name) from an X.509 certificate Subject string."""
    if not subject or not subject.strip():
        return ""
    quoted_match = re.search(r'CN="([^"]+)"', subject)
    if quoted_match:
        return quoted_match.group(1).strip()
    plain_match = re.search(r"CN=([^,]+)", subject)
    if plain_match:
        return plain_match.group(1).strip()
    return subject.strip()


def _batch_check_signatures(file_paths: List[str]) -> Dict[str, Tuple[str, str]]:
    """Query Windows Authenticode signatures for all paths in a single PowerShell call.

    Uses temporary UTF-8 input/output files to avoid stdout encoding/truncation issues.
    Returns mapping of normalized path -> (signature_status, signer).
    """
    results: Dict[str, Tuple[str, str]] = {}
    valid_paths = [p for p in file_paths if p and p.strip() and os.path.isfile(p)]
    if not valid_paths:
        return results

    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$ErrorActionPreference = 'SilentlyContinue'; "
        "$paths = Get-Content -LiteralPath $env:DFIR_IN_FILE -Encoding UTF8; "
        "$out = @(); "
        "foreach ($p in $paths) { "
        "  $pathStr = $p.ToString().Trim(); "
        "  if ([string]::IsNullOrWhiteSpace($pathStr)) { continue }; "
        "  try { "
        "    $sig = Get-AuthenticodeSignature -LiteralPath $pathStr; "
        "    $st = if ($null -ne $sig -and $null -ne $sig.Status) { $sig.Status.ToString() } else { 'UnknownError' }; "
        "    $subj = if ($null -ne $sig -and $null -ne $sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }; "
        "    $out += @{ Path = $pathStr; Status = $st; Subject = $subj } "
        "  } catch { "
        "    $out += @{ Path = $pathStr; Status = 'UnknownError'; Subject = '' } "
        "  } "
        "}; "
        "if ($out.Count -eq 0) { '[]' | Out-File -LiteralPath $env:DFIR_OUT_FILE -Encoding UTF8 } "
        "else { $out | ConvertTo-Json -Depth 3 -Compress | Out-File -LiteralPath $env:DFIR_OUT_FILE -Encoding UTF8 }"
    )

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    in_tmp_path = None
    out_tmp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            encoding="utf-8",
            delete=False,
            newline="\n",
        ) as in_file:
            in_file.write("\n".join(valid_paths))
            in_tmp_path = in_file.name

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            encoding="utf-8",
            delete=False,
        ) as out_file:
            out_tmp_path = out_file.name

        env = os.environ.copy()
        env["DFIR_IN_FILE"] = in_tmp_path
        env["DFIR_OUT_FILE"] = out_tmp_path

        subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_script,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=POWERSHELL_TIMEOUT_SECONDS,
            creationflags=creationflags,
            env=env,
        )

        if out_tmp_path and os.path.exists(out_tmp_path):
            with open(out_tmp_path, "r", encoding="utf-8-sig", errors="replace") as f:
                raw_json = f.read().strip()
            if raw_json:
                parsed = json.loads(raw_json)
                if isinstance(parsed, dict):
                    parsed = [parsed]
                if isinstance(parsed, list):
                    for entry in parsed:
                        if not isinstance(entry, dict):
                            continue
                        path_val = str(entry.get("Path") or "").strip()
                        if not path_val:
                            continue
                        status_val = str(entry.get("Status") or "UnknownError")
                        subject_val = str(entry.get("Subject") or "")
                        signer_cn = _extract_signer_cn(subject_val)
                        if not signer_cn:
                            signer_cn = (
                                VERIFIED_PUBLISHER_LABEL
                                if status_val == "Valid"
                                else UNSIGNED_LABEL
                            )
                        results[_normalize_path(path_val)] = (status_val, signer_cn)
    except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError):
        pass
    finally:
        for tmp in (in_tmp_path, out_tmp_path):
            if tmp and os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    return results


def _normalize_driver_path(raw_path: str) -> str:
    """Normalize kernel driver paths by resolving \\??\\, \\SystemRoot\\, and relative System32\\ prefixes."""
    cleaned = (raw_path or "").strip().strip('"').strip()
    if not cleaned:
        return ""

    if cleaned.startswith("\\??\\"):
        cleaned = cleaned[4:]

    sys_root = os.environ.get("SystemRoot", r"C:\Windows").rstrip("\\/")
    lower = cleaned.lower()
    if lower.startswith("\\systemroot\\"):
        cleaned = f"{sys_root}\\{cleaned[len('\\systemroot\\'):]}"
    elif lower.startswith("system32\\"):
        cleaned = f"{sys_root}\\{cleaned}"

    return os.path.normpath(cleaned)


def _is_non_standard_driver_path(path: str) -> bool:
    """Return True if a non-empty driver path resides outside standard Windows driver directories."""
    if not path or not path.strip():
        return False
    norm = path.replace("/", "\\").lower()
    return not any(marker in norm for marker in STANDARD_DRIVER_PATH_MARKERS)


def _normalize_driver_sig_status(raw_status: str) -> str:
    """Map PowerShell Get-AuthenticodeSignature status strings to Valid/Unsigned/Invalid/Unknown."""
    status = (raw_status or "").strip()
    if not status:
        return "Unknown"
    if status == "Valid":
        return "Valid"
    if status in {"NotSigned", "Unsigned"}:
        return "Unsigned"
    if status in {"HashMismatch", "NotTrusted", "Incompatible", "NotSupportedFileFormat", "Invalid"}:
        return "Invalid"
    return "Unknown"


def _query_running_kernel_drivers_raw() -> List[Dict[str, object]]:
    """Query running Windows kernel drivers via a fast, timeout-protected PowerShell CIM call."""
    if os.name != "nt":
        return []

    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$ErrorActionPreference = 'SilentlyContinue'; "
        "$drivers = @(Get-CimInstance Win32_SystemDriver -Filter \"State='Running'\" | "
        "Select-Object Name, DisplayName, PathName, State); "
        "if ($drivers.Count -eq 0) { '[]' } else { $drivers | ConvertTo-Json -Compress }"
    )
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_script,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=KERNEL_DRIVER_QUERY_TIMEOUT_SECONDS,
            creationflags=creationflags,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError, OSError):
        return []

    stdout = (completed.stdout or "").strip()
    if completed.returncode != 0 or not stdout or stdout.lower() == "null":
        return []

    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        return []

    if isinstance(parsed, dict):
        return [parsed]
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    return []


def _collect_running_kernel_drivers() -> List[KernelDriverEntry]:
    """Collect running kernel drivers (.sys), audit paths & Authenticode signatures, and sort suspicious first."""
    raw_drivers = _query_running_kernel_drivers_raw()
    if not raw_drivers:
        return []

    prepared: List[Dict[str, object]] = []
    non_standard_paths: List[str] = []
    standard_paths: List[str] = []
    seen_verify_keys: Set[str] = set()

    for raw in raw_drivers:
        name = str(raw.get("Name") or "").strip()
        if not name:
            continue
        display_name = str(raw.get("DisplayName") or "").strip()
        state = str(raw.get("State") or "Running").strip()
        norm_path = _normalize_driver_path(str(raw.get("PathName") or ""))
        non_standard = _is_non_standard_driver_path(norm_path)

        prepared.append(
            {
                "name": name,
                "display_name": display_name,
                "path": norm_path,
                "state": state,
                "is_non_standard_path": non_standard,
            }
        )

        if norm_path:
            norm_key = _normalize_path(norm_path)
            if norm_key not in seen_verify_keys:
                seen_verify_keys.add(norm_key)
                if non_standard:
                    non_standard_paths.append(norm_path)
                else:
                    standard_paths.append(norm_path)

    paths_to_verify = non_standard_paths + standard_paths
    sig_results: Dict[str, Tuple[str, str]] = {}
    if paths_to_verify:
        deadline = time.monotonic() + KERNEL_DRIVER_SIG_TIME_BUDGET_SECONDS
        for start_idx in range(0, len(paths_to_verify), KERNEL_DRIVER_SIG_CHUNK_SIZE):
            if start_idx > 0 and time.monotonic() >= deadline:
                break
            chunk = paths_to_verify[start_idx : start_idx + KERNEL_DRIVER_SIG_CHUNK_SIZE]
            sig_results.update(_batch_check_signatures(chunk))

    entries: List[KernelDriverEntry] = []
    for item in prepared:
        path_val = str(item["path"])
        non_standard = bool(item["is_non_standard_path"])
        sig_status = "Unknown"
        signer = ""

        if path_val:
            sig_hit = sig_results.get(_normalize_path(path_val))
            if sig_hit is not None:
                raw_status, raw_signer = sig_hit
                sig_status = _normalize_driver_sig_status(raw_status)
                signer = raw_signer if raw_signer else ""

        norm_lower = path_val.replace("/", "\\").lower()
        if (
            non_standard
            and sig_status == "Valid"
            and "microsoft" in signer.lower()
            and any(norm_lower.endswith(sfx) for sfx in KNOWN_SYSTEM32_MICROSOFT_DRIVERS)
        ):
            non_standard = False

        is_suspicious = non_standard or (sig_status in {"Unsigned", "Invalid"})
        entries.append(
            KernelDriverEntry(
                name=str(item["name"]),
                display_name=str(item["display_name"]),
                path=path_val,
                state=str(item["state"]),
                signature_status=sig_status,
                signer=signer,
                is_non_standard_path=non_standard,
                is_suspicious=is_suspicious,
            )
        )

    entries.sort(key=lambda d: (0 if d.is_suspicious else 1, d.name.lower()))
    return entries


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


def scan_running_signatures(
    progress_callback: Optional[Callable[[int, str, str], None]] = None,
) -> SignatureScanResponse:
    """Scan unique running process executables for SHA-256 hashes and Authenticode signatures."""
    start_time = time.perf_counter()
    _emit_progress(
        progress_callback,
        10,
        "sig_enumerate",
        "Enumerating running processes & unique executable paths...",
    )

    # norm_path -> {"path": original_path, "processes": set[str]}
    unique_exes: Dict[str, Dict[str, object]] = {}
    # proc_name_lower -> original_name
    kernel_processes: Dict[str, str] = {}
    protected_processes: Dict[str, str] = {}
    # Unresolved protected PIDs to try batch tasklist lookup once
    unresolved_pids: List[int] = []

    for proc in psutil.process_iter(["pid", "name"]):
        try:
            pid = proc.pid
            raw_name = proc.info.get("name")
            proc_name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else ""
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue

        if proc_name and _is_kernel_process(pid, proc_name):
            kernel_processes[proc_name.lower()] = proc_name
            continue
        if pid in (0, 4):
            label = proc_name or ("System Idle Process" if pid == 0 else "System")
            kernel_processes[label.lower()] = label
            continue

        exe_path: Optional[str] = None
        try:
            exe_path = proc.exe()
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        except (psutil.AccessDenied, OSError):
            # Fallback 1: Win32 PROCESS_QUERY_LIMITED_INFORMATION
            exe_path = _query_process_image_path_ctypes(pid)

        if not exe_path or not exe_path.strip():
            # Try ctypes once more if psutil returned empty string without exception
            exe_path = _query_process_image_path_ctypes(pid)

        if exe_path and exe_path.strip():
            cleaned_path = exe_path.strip()
            if not proc_name:
                proc_name = os.path.basename(cleaned_path)

            if _is_kernel_process(pid, proc_name):
                kernel_processes[proc_name.lower()] = proc_name
                continue

            if not os.path.isfile(cleaned_path):
                abs_candidate = os.path.abspath(cleaned_path) if os.path.isabs(cleaned_path) else ""
                if abs_candidate and os.path.isfile(abs_candidate):
                    cleaned_path = abs_candidate
                else:
                    if proc_name:
                        protected_processes[proc_name.lower()] = proc_name
                    else:
                        unresolved_pids.append(pid)
                    continue

            norm_key = _normalize_path(cleaned_path)
            if norm_key not in unique_exes:
                unique_exes[norm_key] = {
                    "path": cleaned_path,
                    "processes": {proc_name},
                }
            else:
                procs_set: Set[str] = unique_exes[norm_key]["processes"]  # type: ignore[assignment]
                procs_set.add(proc_name)
        else:
            if proc_name:
                protected_processes[proc_name.lower()] = proc_name
            else:
                unresolved_pids.append(pid)

    # Fallback 2: Batch tasklist lookup for any PPL PIDs whose name was not resolved
    if unresolved_pids:
        tasklist_map = _get_tasklist_pid_map()
        for pid in unresolved_pids:
            resolved_name = tasklist_map.get(pid, "").strip()
            if resolved_name:
                if _is_kernel_process(pid, resolved_name):
                    kernel_processes[resolved_name.lower()] = resolved_name
                else:
                    protected_processes[resolved_name.lower()] = resolved_name
            else:
                fallback_label = f"Protected Process (PID-{pid})"
                protected_processes[fallback_label.lower()] = fallback_label

    # Compute SHA-256 for accessible on-disk files and collect paths for batch verification
    hashes_by_key: Dict[str, str] = {}
    access_denied_keys: Set[str] = set()
    paths_to_verify: List[str] = []

    total_unique = len(unique_exes)
    hash_step = max(1, total_unique // 12) if total_unique > 0 else 1
    for idx, (norm_key, meta) in enumerate(unique_exes.items(), start=1):
        orig_path = str(meta["path"])
        if not os.path.isfile(orig_path):
            hashes_by_key[norm_key] = "-"
            access_denied_keys.add(norm_key)
            continue

        sha256_val, is_denied = _compute_sha256(orig_path)
        hashes_by_key[norm_key] = sha256_val
        if is_denied:
            access_denied_keys.add(norm_key)
        else:
            paths_to_verify.append(orig_path)

        if progress_callback is not None and (idx == 1 or idx % hash_step == 0 or idx == total_unique):
            pct = 20 + int((idx / max(total_unique, 1)) * 30)
            fname = os.path.basename(orig_path) or orig_path
            _emit_progress(
                progress_callback,
                min(50, pct),
                "sig_verify",
                f"SHA-256 hashed {idx} / {total_unique} binaries ({fname})",
            )

    sig_results: Dict[str, Tuple[str, str]] = {}
    total_to_verify = len(paths_to_verify)
    if progress_callback is not None and total_to_verify > 20:
        batch_size = max(15, (total_to_verify + 4) // 5)
        verified_so_far = 0
        for start_idx in range(0, total_to_verify, batch_size):
            batch = paths_to_verify[start_idx : start_idx + batch_size]
            batch_res = _batch_check_signatures(batch)
            sig_results.update(batch_res)
            verified_so_far = min(total_to_verify, start_idx + len(batch))
            last_fname = os.path.basename(batch[-1]) if batch else ""
            pct = 52 + int((verified_so_far / total_to_verify) * 36)
            _emit_progress(
                progress_callback,
                min(88, pct),
                "sig_verify",
                f"Verified {verified_so_far} / {total_to_verify} binaries ({last_fname})",
            )
    else:
        if total_to_verify > 0:
            _emit_progress(
                progress_callback,
                60,
                "sig_verify",
                f"Verifying Authenticode signatures for {total_to_verify} binaries...",
            )
        sig_results = _batch_check_signatures(paths_to_verify)
        if total_to_verify > 0:
            last_fname = os.path.basename(paths_to_verify[-1])
            _emit_progress(
                progress_callback,
                88,
                "sig_verify",
                f"Verified {total_to_verify} / {total_to_verify} binaries ({last_fname})",
            )

    _emit_progress(
        progress_callback,
        95,
        "sig_summarize",
        "Aggregating unsigned/suspicious binaries & auditing loaded kernel drivers...",
    )

    items: List[FileSignatureInfo] = []

    for norm_key, meta in unique_exes.items():
        orig_path = str(meta["path"])
        proc_names = sorted(meta["processes"])  # type: ignore[arg-type]
        sha256_val = hashes_by_key[norm_key]

        if norm_key in access_denied_keys:
            sig_status = PROTECTED_STATUS
            signer = PROTECTED_SIGNER
        else:
            sig_status, signer = sig_results.get(
                _normalize_path(orig_path),
                ("UnknownError", UNSIGNED_LABEL),
            )

        is_suspicious = sig_status not in NON_SUSPICIOUS_STATUSES
        items.append(
            FileSignatureInfo(
                process_names=proc_names,
                file_path=orig_path,
                sha256=sha256_val,
                signature_status=sig_status,
                signer=signer,
                is_suspicious=is_suspicious,
            )
        )

    # Report protected PPL processes safely
    for proc_name in sorted(protected_processes.values(), key=str.lower):
        items.append(
            FileSignatureInfo(
                process_names=[proc_name],
                file_path=PROTECTED_PATH_LABEL,
                sha256="-",
                signature_status=PROTECTED_STATUS,
                signer=PROTECTED_SIGNER,
                is_suspicious=False,
            )
        )

    # Report virtual/kernel Windows processes cleanly without inflating suspicious count
    for proc_name in sorted(kernel_processes.values(), key=str.lower):
        items.append(
            FileSignatureInfo(
                process_names=[proc_name],
                file_path=KERNEL_PATH_LABEL,
                sha256="-",
                signature_status=KERNEL_STATUS,
                signer=KERNEL_SIGNER,
                is_suspicious=False,
            )
        )

    # Sort: truly suspicious first, then ProtectedProcess, then KernelProcess, then Valid
    def _sort_rank(info: FileSignatureInfo) -> int:
        if info.is_suspicious:
            return 0
        if info.signature_status == PROTECTED_STATUS:
            return 1
        if info.signature_status == KERNEL_STATUS:
            return 2
        return 3

    items.sort(
        key=lambda x: (
            _sort_rank(x),
            x.process_names[0].lower() if x.process_names else "",
            x.file_path.lower(),
        )
    )

    kernel_drivers = _collect_running_kernel_drivers()

    total_scanned = len(items)
    valid_signed_count = sum(1 for item in items if item.signature_status == "Valid")
    unsigned_or_invalid_count = sum(1 for item in items if item.is_suspicious)
    scan_duration = round(time.perf_counter() - start_time, 2)

    response = SignatureScanResponse(
        total_scanned=total_scanned,
        valid_signed_count=valid_signed_count,
        unsigned_or_invalid_count=unsigned_or_invalid_count,
        scan_duration_seconds=scan_duration,
        files=items,
        kernel_drivers=kernel_drivers,
    )
    _emit_progress(
        progress_callback,
        100,
        "complete",
        f"Signature & hash verification complete ({total_scanned} binaries, {unsigned_or_invalid_count} flagged)",
    )
    return response
