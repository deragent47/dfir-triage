"""RAM-only Bulk Custom IOC Sweep Engine.

Security invariants:
- Zero disk writes (no tempfile, no write-mode open).
- Read-only ("rb") 64 KB chunked hashing ONLY for unique running process executables
  when hash IOCs are present (max 250 files, max 100 MB per file).
- Strict false-positive boundary guards for IPs, domains, hashes, filenames, and JSON keys.
- Per-process / per-connection AccessDenied / NoSuchProcess / ZombieProcess isolation.
"""

from __future__ import annotations

from collections import OrderedDict
import csv
from datetime import datetime, timezone
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.error
from urllib.parse import urljoin, urlparse
import urllib.request

import psutil

# ---------------------------------------------------------------------------
# Constants & Guardrails
# ---------------------------------------------------------------------------

MAX_IOCS = 100000
MAX_JSON_DEPTH = 10
MAX_LIVE_HASH_FILES = 250
MAX_LIVE_HASH_FILE_BYTES = 100 * 1024 * 1024  # 100 MB
HASH_CHUNK_BYTES = 64 * 1024  # 64 KB

# URL Feed Fetcher Guardrails (Phase 3C, RAM-Only, SSRF-Protected)
IOC_URL_MAX_BYTES = 20 * 1024 * 1024  # 20 MB streaming cap
IOC_URL_CHUNK_BYTES = 64 * 1024  # 64 KB chunks
IOC_URL_TIMEOUT_SECONDS = 10
IOC_URL_MAX_REDIRECTS = 3
IOC_URL_USER_AGENT = "DFIR-Triage-IOC-Fetcher/1.0"
IOC_URL_CACHE_TTL_SECONDS = 600  # 10 minutes
IOC_URL_CACHE_MAX_ENTRIES = 5

_STDLIB_URLOPEN = urllib.request.urlopen
_URL_FEED_CACHE: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
_URL_FEED_CACHE_LOCK = threading.Lock()


class IOCFeedFetchError(RuntimeError):
    """Raised when an upstream IOC feed URL cannot be reached or fails during transfer."""

KNOWN_EXECUTABLE_EXTENSIONS = frozenset(
    {
        ".exe",
        ".dll",
        ".sys",
        ".ps1",
        ".bat",
        ".cmd",
        ".vbs",
        ".js",
        ".hta",
        ".msi",
        ".scr",
    }
)

_JSON_INDICATOR_KEYS = frozenset(
    {
        "indicator",
        "value",
        "ioc",
        "hash",
        "sha256",
        "sha1",
        "md5",
        "ip",
        "ipv4",
        "ipv6",
        "domain",
        "hostname",
        "url",
        "filename",
        "pattern",
        "hashes",
        "ips",
        "domains",
        "filenames",
    }
)

_CSV_HEADER_WORDS = frozenset(
    {
        "ioc",
        "iocs",
        "indicator",
        "indicators",
        "value",
        "values",
        "type",
        "ioc_type",
        "indicator_type",
        "category",
        "hash",
        "hashes",
        "sha256",
        "sha-256",
        "sha1",
        "sha-1",
        "md5",
        "ip",
        "ips",
        "ipv4",
        "ipv6",
        "ip_address",
        "domain",
        "domains",
        "hostname",
        "url",
        "filename",
        "file",
        "description",
        "comment",
        "comments",
        "note",
        "notes",
        "source",
        "confidence",
        "severity",
        "tags",
        "first_seen",
        "last_seen",
        "timestamp",
        "date",
        "threat",
        "malware",
        "family",
    }
)

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_HASH_PREFIX_RE = re.compile(r"^(?:sha256|sha-256|sha1|sha-1|md5)\s*:\s*", re.IGNORECASE)

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$")
_FILENAME_VALID_RE = re.compile(r"^[A-Za-z0-9._\-()\[\] ]+$")

_STIX_VALUE_RE = re.compile(r"=\s*['\"]([^'\"]+)['\"]")

# Free-text extraction patterns with strict boundary protections
_TEXT_IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
_TEXT_URL_RE = re.compile(r"(?i)(?:https?|ftp)://[^\s\"'<>|]+")
_TEXT_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9._-])((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(?![A-Za-z0-9._-])"
)
_TEXT_HEX_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?![0-9a-fA-F])")

_SEVERITY_RANK: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "clean": 0,
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Normalization & Classification Helpers
# ---------------------------------------------------------------------------


def _defang_normalize(text: str) -> str:
    """Normalize common defanged IOC notations ([.], (.), [:], hxxp://, hxxps://)."""
    s = (text or "").strip()
    if not s:
        return ""
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    s = re.sub(r"(?i)\bhxxps://", "https://", s)
    s = re.sub(r"(?i)\bhxxp://", "http://", s)
    return s.strip()


def _extract_basename_lower(path_or_name: str) -> str:
    """Extract lowercase basename from a Windows or POSIX path or bare filename."""
    s = (path_or_name or "").strip().strip('"').strip("'")
    if not s:
        return ""
    s = s.replace("\\", "/")
    return s.rsplit("/", 1)[-1].strip().lower()


def _try_parse_ip(candidate: str) -> Optional[str]:
    """Validate an IPv4/IPv6 string (including optional :port or [ipv6]:port) and return canonical form."""
    s = (candidate or "").strip()
    if not s:
        return None
    # Strip brackets if [ipv6] or [ipv6]:port
    if s.startswith("["):
        end_bracket = s.find("]")
        if end_bracket > 1:
            inner = s[1:end_bracket]
            rest = s[end_bracket + 1 :]
            if not rest or (rest.startswith(":") and rest[1:].isdigit()):
                s = inner
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        pass

    # Check IPv4:port
    if s.count(":") == 1:
        host_part, port_part = s.rsplit(":", 1)
        if port_part.isdigit() and 1 <= int(port_part) <= 65535:
            try:
                return str(ipaddress.ip_address(host_part))
            except ValueError:
                pass
    return None


def _is_valid_domain(host: str) -> bool:
    """Validate domain syntax (rejects numeric TLDs like software versions and executable filenames)."""
    h = (host or "").strip().lower().rstrip(".")
    if not h or len(h) > 253 or "." not in h:
        return False
    # Reject known executable/script extensions
    for ext in KNOWN_EXECUTABLE_EXTENSIONS:
        if h.endswith(ext):
            return False
    labels = h.split(".")
    if len(labels) < 2:
        return False
    if not _TLD_RE.match(labels[-1]):
        return False
    return all(_DOMAIN_LABEL_RE.match(lbl) for lbl in labels)


def _classify_indicator(raw_token: str) -> Optional[Tuple[str, str]]:
    """Classify a single candidate token into (category, normalized_value).

    Categories: 'sha256', 'sha1', 'md5', 'ip', 'domain', 'filename'.
    Returns None if the token is not a recognized valid IOC.
    """
    token = _defang_normalize(raw_token)
    if not token:
        return None

    # Strip surrounding quotes or angle brackets
    token = token.strip("\"'<>()[] ")
    if not token:
        return None

    # 1. Hash check (with optional algorithm prefix like sha256:...)
    hash_cand = _HASH_PREFIX_RE.sub("", token).strip()
    if _SHA256_RE.match(hash_cand):
        return ("sha256", hash_cand.lower())
    if _SHA1_RE.match(hash_cand):
        return ("sha1", hash_cand.lower())
    if _MD5_RE.match(hash_cand):
        return ("md5", hash_cand.lower())

    # 2. Direct IP check (IPv4, IPv6, IPv4:port, [IPv6]:port)
    parsed_ip = _try_parse_ip(token)
    if parsed_ip is not None:
        return ("ip", parsed_ip)

    # 3. URL check (extract host -> IP or domain)
    if re.match(r"(?i)^(?:https?|ftp)://", token):
        try:
            parsed_url = urlparse(token)
            host = (parsed_url.hostname or "").strip().lower().rstrip(".")
        except ValueError:
            host = ""
        if host:
            host_ip = _try_parse_ip(host)
            if host_ip is not None:
                return ("ip", host_ip)
            if _is_valid_domain(host):
                return ("domain", host)
        return None

    # 4. Executable/script filename check (bare filename or local path, NOT URL)
    if "://" not in token:
        base = _extract_basename_lower(token)
        if base and _FILENAME_VALID_RE.match(base):
            _, ext = os.path.splitext(base)
            if ext in KNOWN_EXECUTABLE_EXTENSIONS and len(base) > len(ext):
                # Make sure a path-like token with slashes isn't actually a domain/path URL
                # e.g. evil.com/payload.exe -> domain is evil.com, not filename
                if "/" in token and "\\" not in token and not token.startswith("/"):
                    first_seg = token.split("/", 1)[0]
                    first_ip = _try_parse_ip(first_seg)
                    if first_ip is not None:
                        return ("ip", first_ip)
                    if _is_valid_domain(first_seg.split(":", 1)[0]):
                        return ("domain", first_seg.split(":", 1)[0].lower().rstrip("."))
                return ("filename", base)

    # 5. Domain or host:port or domain/path check
    if "\\" not in token and " " not in token:
        host_part = token.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in host_part:
            h_only, p_only = host_part.rsplit(":", 1)
            if p_only.isdigit():
                host_part = h_only
        host_ip = _try_parse_ip(host_part)
        if host_ip is not None:
            return ("ip", host_ip)
        if _is_valid_domain(host_part):
            return ("domain", host_part.lower().rstrip("."))

    return None


class _IOCCollector:
    """Deduplicating, bounded (MAX_IOCS) RAM-only IOC accumulator."""

    def __init__(self, max_iocs: int = MAX_IOCS) -> None:
        self.max_iocs = max_iocs
        self.sha256: List[str] = []
        self.sha1: List[str] = []
        self.md5: List[str] = []
        self.ips: List[str] = []
        self.domains: List[str] = []
        self.filenames: List[str] = []
        self._seen: Set[Tuple[str, str]] = set()
        self.invalid_lines = 0
        self.truncated = False

    @property
    def total_iocs(self) -> int:
        return len(self._seen)

    def add_candidate(self, raw_token: str) -> bool:
        """Classify and add a single token. Returns True if valid (even if duplicate/capped)."""
        classified = _classify_indicator(raw_token)
        if classified is None:
            return False
        cat, val = classified
        key = (cat, val)
        if key in self._seen:
            return True
        if len(self._seen) >= self.max_iocs:
            self.truncated = True
            return True
        self._seen.add(key)
        if cat == "sha256":
            self.sha256.append(val)
        elif cat == "sha1":
            self.sha1.append(val)
        elif cat == "md5":
            self.md5.append(val)
        elif cat == "ip":
            self.ips.append(val)
        elif cat == "domain":
            self.domains.append(val)
        elif cat == "filename":
            self.filenames.append(val)
        return True

    def add_stix_pattern(self, pattern_str: str) -> bool:
        """Extract quoted values from a STIX 2.1 pattern string."""
        found_any = False
        for match in _STIX_VALUE_RE.finditer(pattern_str or ""):
            if self.add_candidate(match.group(1)):
                found_any = True
        return found_any

    def to_dict(self, format_detected: str) -> Dict[str, Any]:
        all_hashes = self.sha256 + self.sha1 + self.md5
        return {
            "hashes": all_hashes,
            "hashes_by_type": {
                "sha256": list(self.sha256),
                "sha1": list(self.sha1),
                "md5": list(self.md5),
            },
            "ips": list(self.ips),
            "domains": list(self.domains),
            "filenames": list(self.filenames),
            "invalid_lines": self.invalid_lines,
            "truncated": self.truncated,
            "total_iocs": self.total_iocs,
            "format_detected": format_detected,
        }


# ---------------------------------------------------------------------------
# Format-Specific Parsers (JSON, CSV, TXT)
# ---------------------------------------------------------------------------


def _extract_from_json_node(
    node: Any,
    collector: _IOCCollector,
    *,
    depth: int = 0,
    allow_bare_strings: bool = False,
    is_pattern_key: bool = False,
) -> None:
    """Recursively extract IOCs from JSON using strict known-key allowlist (max depth 10)."""
    if depth > MAX_JSON_DEPTH or collector.truncated:
        return

    if isinstance(node, str):
        if not allow_bare_strings:
            return
        if is_pattern_key or (node.strip().startswith("[") and "=" in node):
            if collector.add_stix_pattern(node):
                return
        collector.add_candidate(node)
        return

    if isinstance(node, list):
        for item in node:
            if collector.truncated:
                break
            if isinstance(item, str):
                if allow_bare_strings:
                    _extract_from_json_node(
                        item,
                        collector,
                        depth=depth + 1,
                        allow_bare_strings=True,
                        is_pattern_key=is_pattern_key,
                    )
            elif isinstance(item, (dict, list)):
                _extract_from_json_node(
                    item,
                    collector,
                    depth=depth + 1,
                    allow_bare_strings=allow_bare_strings,
                    is_pattern_key=False,
                )
        return

    if isinstance(node, dict):
        for key, val in node.items():
            if collector.truncated:
                break
            key_lower = str(key or "").strip().lower()
            is_known = key_lower in _JSON_INDICATOR_KEYS
            if isinstance(val, str):
                if is_known:
                    _extract_from_json_node(
                        val,
                        collector,
                        depth=depth + 1,
                        allow_bare_strings=True,
                        is_pattern_key=(key_lower == "pattern"),
                    )
            elif isinstance(val, (dict, list)):
                _extract_from_json_node(
                    val,
                    collector,
                    depth=depth + 1,
                    allow_bare_strings=is_known,
                    is_pattern_key=(key_lower == "pattern"),
                )


def _is_csv_header_row(cells: List[str]) -> bool:
    non_empty = [c.strip().lower() for c in cells if c.strip()]
    if not non_empty:
        return False
    # If any cell is already a valid IOC, it's data, not a header
    if any(_classify_indicator(c) is not None for c in non_empty):
        return False
    matched_headers = sum(1 for c in non_empty if c in _CSV_HEADER_WORDS)
    return matched_headers >= 1 and matched_headers >= (len(non_empty) / 2)


def _detect_csv_delimiter(lines: List[str]) -> Optional[str]:
    sample = lines[:10]
    if not sample:
        return None
    # Do not misclassify NDJSON or malformed JSON objects/arrays as CSV
    if any(line.startswith("{") or line.startswith("[") for line in sample):
        return None
    for delim in (",", ";", "\t"):
        counts = [line.count(delim) for line in sample if line.strip()]
        if counts and sum(1 for c in counts if c >= 1) >= max(1, len(counts) // 2):
            if len(sample) >= 2 and all(c >= 1 for c in counts[: min(3, len(counts))]):
                return delim
            if len(sample) >= 1 and counts[0] >= 1 and _is_csv_header_row(sample[0].split(delim)):
                return delim
    return None


def _parse_csv_lines(lines: List[str], collector: _IOCCollector, delimiter: str) -> None:
    reader = csv.reader(io.StringIO("\n".join(lines)), delimiter=delimiter)
    first_data_seen = False
    for row in reader:
        if collector.truncated:
            break
        cleaned = [cell.strip() for cell in row]
        if not any(cleaned):
            continue
        if not first_data_seen:
            first_data_seen = True
            if _is_csv_header_row(cleaned):
                continue
        row_valid = False
        for cell in cleaned:
            if not cell:
                continue
            if cell.startswith("[") and "=" in cell:
                if collector.add_stix_pattern(cell):
                    row_valid = True
                    continue
            if collector.add_candidate(cell):
                row_valid = True
        if not row_valid:
            collector.invalid_lines += 1


def _parse_txt_lines(lines: List[str], collector: _IOCCollector) -> None:
    for raw_line in lines:
        if collector.truncated:
            break
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue

        # NDJSON line support: try safe JSON parsing on single-line JSON objects
        if line.startswith("{") and line.endswith("}"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    before = collector.total_iocs
                    _extract_from_json_node(obj, collector, depth=0, allow_bare_strings=False)
                    if collector.total_iocs == before and not collector.truncated:
                        collector.invalid_lines += 1
                    continue
            except (json.JSONDecodeError, ValueError):
                pass

        # STIX pattern line
        if line.startswith("[") and "=" in line and _STIX_VALUE_RE.search(line):
            if not collector.add_stix_pattern(line):
                collector.invalid_lines += 1
            continue

        # Strip inline comment preceded by whitespace (preserve URL fragments)
        if not re.match(r"(?i)^(?:https?|hxxps?|ftp)://", line):
            line = re.split(r"\s+(?:#|//)", line, maxsplit=1)[0].strip()
        if not line:
            continue

        # Support comma/semicolon/tab separated tokens on a line
        if any(sep in line for sep in (",", ";", "\t")):
            parts = [p.strip() for p in re.split(r"[,;\t]+", line) if p.strip()]
            line_valid = False
            for part in parts:
                if collector.add_candidate(part):
                    line_valid = True
            if not line_valid:
                collector.invalid_lines += 1
            continue

        if not collector.add_candidate(line):
            collector.invalid_lines += 1


def parse_iocs(raw_text: str, format_hint: str = "auto") -> Dict[str, Any]:
    """Parse IOCs from TXT, CSV, or JSON (with defang normalization, dedup, and 100,000 cap)."""
    collector = _IOCCollector(max_iocs=MAX_IOCS)
    text = raw_text if isinstance(raw_text, str) else ""
    stripped = text.strip()
    if not stripped:
        return collector.to_dict("empty")

    hint = (format_hint or "auto").strip().lower()

    # 1. JSON attempt
    if hint == "json" or (hint == "auto" and stripped[0] in ("{", "[")):
        try:
            parsed_json = json.loads(stripped)
            if isinstance(parsed_json, list):
                _extract_from_json_node(parsed_json, collector, depth=0, allow_bare_strings=True)
                return collector.to_dict("json")
            if isinstance(parsed_json, dict):
                _extract_from_json_node(parsed_json, collector, depth=0, allow_bare_strings=False)
                return collector.to_dict("json")
        except (json.JSONDecodeError, ValueError):
            # Fallback to line-based text parser on malformed JSON or NDJSON
            pass

    # Filter out blank and comment lines for CSV / TXT detection
    non_comment_lines = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("//")
    ]
    if not non_comment_lines:
        return collector.to_dict("txt")

    # 2. CSV attempt
    if hint == "csv":
        delim = _detect_csv_delimiter(non_comment_lines) or ","
        _parse_csv_lines(non_comment_lines, collector, delimiter=delim)
        return collector.to_dict("csv")

    if hint == "auto":
        delim = _detect_csv_delimiter(non_comment_lines)
        if delim is not None:
            _parse_csv_lines(non_comment_lines, collector, delimiter=delim)
            return collector.to_dict("csv")

    # 3. Line-based TXT fallback
    _parse_txt_lines(non_comment_lines, collector)
    return collector.to_dict("txt")


# ---------------------------------------------------------------------------
# Boundary-Safe Matchers
# ---------------------------------------------------------------------------


def _match_domain_exact_or_subdomain(target: str, ioc_domains: Set[str]) -> Optional[str]:
    """Match exact domain or proper subdomain boundary (evil.com != notevil.com)."""
    if not ioc_domains or not target:
        return None
    t = target.strip().lower().rstrip(".")
    if not t:
        return None
    if t in ioc_domains:
        return t
    parts = t.split(".")
    for idx in range(1, len(parts) - 1):
        suffix = ".".join(parts[idx:])
        if suffix in ioc_domains:
            return suffix
    return None


def _extract_host_from_url_or_host(value: str) -> str:
    s = (value or "").strip()
    if not s:
        return ""
    if "://" in s:
        try:
            return (urlparse(s).hostname or "").strip().lower().rstrip(".")
        except ValueError:
            return ""
    host = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in host and not host.startswith("["):
        h, p = host.rsplit(":", 1)
        if p.isdigit():
            host = h
    return host.strip().lower().rstrip(".")


def _scan_text_for_iocs(
    text: str,
    *,
    ip_set: Set[str],
    domain_set: Set[str],
    filename_set: Set[str],
    hash_sets: Dict[str, Set[str]],
) -> List[Tuple[str, str]]:
    """Scan a free-text string (e.g. cmdline/detail) with strict boundary checks."""
    hits: List[Tuple[str, str]] = []
    if not text:
        return hits

    if ip_set:
        for m in _TEXT_IPV4_RE.finditer(text):
            ip_norm = _try_parse_ip(m.group(1))
            if ip_norm and ip_norm in ip_set:
                hits.append(("ip", ip_norm))

    if domain_set:
        for m in _TEXT_URL_RE.finditer(text):
            host = _extract_host_from_url_or_host(m.group(0))
            matched = _match_domain_exact_or_subdomain(host, domain_set)
            if matched:
                hits.append(("domain", matched))
            elif ip_set:
                ip_norm = _try_parse_ip(host)
                if ip_norm and ip_norm in ip_set:
                    hits.append(("ip", ip_norm))

        for m in _TEXT_DOMAIN_RE.finditer(text):
            matched = _match_domain_exact_or_subdomain(m.group(1), domain_set)
            if matched:
                hits.append(("domain", matched))

    if filename_set:
        # Tokenize by whitespace and quotes, check basename exact match
        for raw_tok in re.split(r"[\s\"'<>|,;()]+", text):
            if not raw_tok:
                continue
            base = _extract_basename_lower(raw_tok)
            if base and base in filename_set:
                hits.append(("filename", base))

    if any(hash_sets.values()):
        for m in _TEXT_HEX_RE.finditer(text):
            hv = m.group(1).lower()
            hlen = len(hv)
            if hlen == 64 and hv in hash_sets["sha256"]:
                hits.append(("sha256", hv))
            elif hlen == 40 and hv in hash_sets["sha1"]:
                hits.append(("sha1", hv))
            elif hlen == 32 and hv in hash_sets["md5"]:
                hits.append(("md5", hv))

    return hits


def _hash_file_readonly(
    file_path: str,
    *,
    need_sha256: bool,
    need_sha1: bool,
    need_md5: bool,
) -> Optional[Dict[str, str]]:
    """Compute only requested hashes of an existing file using 64 KB read-only chunks."""
    if not file_path:
        return None
    try:
        size = os.path.getsize(file_path)
    except OSError:
        return None
    if size <= 0 or size > MAX_LIVE_HASH_FILE_BYTES:
        return None

    hashers: Dict[str, Any] = {}
    if need_sha256:
        hashers["sha256"] = hashlib.sha256()
    if need_sha1:
        hashers["sha1"] = hashlib.sha1()
    if need_md5:
        hashers["md5"] = hashlib.md5()
    if not hashers:
        return None

    try:
        with open(file_path, "rb") as fh:
            while True:
                chunk = fh.read(HASH_CHUNK_BYTES)
                if not chunk:
                    break
                for h in hashers.values():
                    h.update(chunk)
    except (OSError, PermissionError):
        return None

    return {algo: h.hexdigest().lower() for algo, h in hashers.items()}


def _safe_extract_live_proc(proc: Any) -> Optional[Dict[str, Any]]:
    """Extract pid, name, exe, cmdline safely from psutil.Process or mock."""
    info = getattr(proc, "info", None)
    if isinstance(info, dict):
        pid = info.get("pid")
        name = str(info.get("name") or "").strip()
        exe = str(info.get("exe") or "").strip()
        raw_cmd = info.get("cmdline")
    else:
        try:
            pid = proc.pid
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            return None
        try:
            name = str(proc.name() or "").strip()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            name = ""
        try:
            exe = str(proc.exe() or "").strip()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            exe = ""
        try:
            raw_cmd = proc.cmdline()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            raw_cmd = None

    if isinstance(raw_cmd, (list, tuple)):
        cmdline = " ".join(str(x) for x in raw_cmd if x).strip()
    elif isinstance(raw_cmd, str):
        cmdline = raw_cmd.strip()
    else:
        cmdline = ""

    return {"pid": pid, "name": name, "exe": exe, "cmdline": cmdline}


# ---------------------------------------------------------------------------
# Cross-Sweep Engine
# ---------------------------------------------------------------------------


def _merge_parsed_iocs(
    primary: Dict[str, Any],
    secondary: Dict[str, Any],
    max_iocs: Optional[int] = None,
) -> Dict[str, Any]:
    """Merge two separately parsed IOC dictionaries with deduplication and MAX_IOCS cap."""
    cap = MAX_IOCS if max_iocs is None else max_iocs
    sha256: List[str] = []
    sha1: List[str] = []
    md5: List[str] = []
    ips: List[str] = []
    domains: List[str] = []
    filenames: List[str] = []
    seen: Set[Tuple[str, str]] = set()
    truncated = bool(primary.get("truncated")) or bool(secondary.get("truncated"))
    invalid_lines = int(primary.get("invalid_lines") or 0) + int(secondary.get("invalid_lines") or 0)

    def _add(cat: str, val: str, dest: List[str]) -> None:
        nonlocal truncated
        key = (cat, val)
        if key in seen:
            return
        if len(seen) >= cap:
            truncated = True
            return
        seen.add(key)
        dest.append(val)

    for src in (primary, secondary):
        hashes_by_type = src.get("hashes_by_type") or {}
        for h in hashes_by_type.get("sha256", []):
            _add("sha256", h, sha256)
        for h in hashes_by_type.get("sha1", []):
            _add("sha1", h, sha1)
        for h in hashes_by_type.get("md5", []):
            _add("md5", h, md5)
        for ip in src.get("ips", []):
            _add("ip", ip, ips)
        for dom in src.get("domains", []):
            _add("domain", dom, domains)
        for fn in src.get("filenames", []):
            _add("filename", fn, filenames)

    all_hashes = sha256 + sha1 + md5
    return {
        "hashes": all_hashes,
        "hashes_by_type": {
            "sha256": sha256,
            "sha1": sha1,
            "md5": md5,
        },
        "ips": ips,
        "domains": domains,
        "filenames": filenames,
        "invalid_lines": invalid_lines,
        "truncated": truncated,
        "total_iocs": len(seen),
        "format_detected": primary.get("format_detected", "auto"),
    }


def _sweep_parsed_iocs(
    parsed: Dict[str, Any],
    scan_context: Optional[Dict[str, Any]] = None,
    include_live: bool = True,
) -> Dict[str, Any]:
    """Run the RAM-only Custom IOC Sweep engine on an already-parsed IOC dictionary."""
    hashes_by_type = parsed["hashes_by_type"]
    hash_sets: Dict[str, Set[str]] = {
        "sha256": set(hashes_by_type["sha256"]),
        "sha1": set(hashes_by_type["sha1"]),
        "md5": set(hashes_by_type["md5"]),
    }
    ip_set: Set[str] = set(parsed["ips"])
    domain_set: Set[str] = set(parsed["domains"])
    filename_set: Set[str] = set(parsed["filenames"])

    parsed_summary = {
        "total_iocs": parsed["total_iocs"],
        "hashes": len(parsed["hashes"]),
        "ips": len(parsed["ips"]),
        "domains": len(parsed["domains"]),
        "filenames": len(parsed["filenames"]),
        "invalid_lines": parsed["invalid_lines"],
        "truncated": parsed["truncated"],
    }

    sources_scanned: List[str] = []
    matches: List[Dict[str, Any]] = []
    seen_matches: Set[Tuple[str, str, str]] = set()

    def _add_match(
        *,
        ioc_value: str,
        ioc_type: str,
        source: str,
        severity: str,
        title: str,
        detail: str,
        artifact: str,
        mitre_technique: str,
    ) -> None:
        dedup_key = (ioc_value.lower(), source, artifact.lower())
        if dedup_key in seen_matches:
            return
        seen_matches.add(dedup_key)
        matches.append(
            {
                "id": "",  # assigned after sorting
                "ioc_value": ioc_value,
                "ioc_type": ioc_type,
                "source": source,
                "severity": severity,
                "title": title,
                "detail": detail,
                "artifact": artifact,
                "mitre_technique": mitre_technique,
            }
        )

    def _check_hash_fields(item: Dict[str, Any], source: str, artifact_label: str) -> None:
        for field_name in ("sha256", "sha1", "md5", "hash"):
            raw_val = item.get(field_name)
            if not isinstance(raw_val, str) or not raw_val.strip():
                continue
            hv = raw_val.strip().lower()
            hlen = len(hv)
            if hlen == 64 and hv in hash_sets["sha256"]:
                _add_match(
                    ioc_value=hv,
                    ioc_type="sha256",
                    source=source,
                    severity="critical",
                    title=f"Matched SHA-256 hash in {source}",
                    detail=f"Exact SHA-256 match ({hv[:16]}...) on {artifact_label}.",
                    artifact=artifact_label,
                    mitre_technique="T1204",
                )
            elif hlen == 40 and hv in hash_sets["sha1"]:
                _add_match(
                    ioc_value=hv,
                    ioc_type="sha1",
                    source=source,
                    severity="critical",
                    title=f"Matched SHA-1 hash in {source}",
                    detail=f"Exact SHA-1 match ({hv[:16]}...) on {artifact_label}.",
                    artifact=artifact_label,
                    mitre_technique="T1204",
                )
            elif hlen == 32 and hv in hash_sets["md5"]:
                _add_match(
                    ioc_value=hv,
                    ioc_type="md5",
                    source=source,
                    severity="critical",
                    title=f"Matched MD5 hash in {source}",
                    detail=f"Exact MD5 match ({hv[:16]}...) on {artifact_label}.",
                    artifact=artifact_label,
                    mitre_technique="T1204",
                )

    if parsed["total_iocs"] == 0:
        return {
            "timestamp": _utc_now_iso(),
            "risk_level": "clean",
            "parsed_summary": parsed_summary,
            "sources_scanned": sources_scanned,
            "summary": {
                "total_matches": 0,
                "critical_count": 0,
                "high_count": 0,
                "medium_count": 0,
                "low_count": 0,
            },
            "matches": [],
        }

    # -----------------------------------------------------------------------
    # Source 1: Optional RAM scan_context
    # -----------------------------------------------------------------------
    if isinstance(scan_context, dict):
        # 1a. Signatures
        sig_ctx = scan_context.get("signatures")
        if sig_ctx is None:
            sig_ctx = scan_context.get("signature_check")
        if isinstance(sig_ctx, (dict, list)):
            sources_scanned.append("scan_context:signatures")
            sig_items: List[Any] = []
            if isinstance(sig_ctx, list):
                sig_items = sig_ctx
            else:
                for key in ("files", "processes", "items", "results"):
                    val = sig_ctx.get(key)
                    if isinstance(val, list):
                        sig_items.extend(val)
            for item in sig_items:
                if not isinstance(item, dict):
                    continue
                path_val = str(
                    item.get("path")
                    or item.get("file_path")
                    or item.get("exe")
                    or item.get("exe_path")
                    or item.get("name")
                    or item.get("process_name")
                    or ""
                ).strip()
                artifact_label = path_val or "unknown"
                _check_hash_fields(item, "scan_context:signatures", artifact_label)
                if filename_set:
                    for fn_key in ("path", "file_path", "exe", "exe_path", "name", "process_name"):
                        base = _extract_basename_lower(str(item.get(fn_key) or ""))
                        if base and base in filename_set:
                            _add_match(
                                ioc_value=base,
                                ioc_type="filename",
                                source="scan_context:signatures",
                                severity="high",
                                title=f"Matched filename '{base}' in signature scan",
                                detail=f"Executable '{artifact_label}' matched IOC filename '{base}'.",
                                artifact=artifact_label,
                                mitre_technique="T1059",
                            )

        # 1b. Network
        net_ctx = scan_context.get("network")
        if net_ctx is None:
            net_ctx = scan_context.get("network_monitor")
        if isinstance(net_ctx, (dict, list)):
            sources_scanned.append("scan_context:network")
            net_items: List[Any] = []
            if isinstance(net_ctx, list):
                net_items = net_ctx
            else:
                for key in ("records", "connections", "live_connections", "items"):
                    val = net_ctx.get(key)
                    if isinstance(val, list):
                        net_items.extend(val)
            for item in net_items:
                if not isinstance(item, dict):
                    continue
                proc_name = str(item.get("process_name") or item.get("name") or "").strip()
                pid = item.get("pid")
                remote_ip_raw = str(item.get("remote_ip") or item.get("ip") or item.get("dst_ip") or "").strip()
                remote_port = item.get("remote_port")
                domain_raw = str(item.get("domain") or item.get("hostname") or item.get("remote_host") or "").strip()
                conn_artifact = f"{proc_name or 'PID-' + str(pid)} -> {remote_ip_raw or domain_raw}" + (
                    f":{remote_port}" if remote_port else ""
                )

                if ip_set and remote_ip_raw:
                    ip_norm = _try_parse_ip(remote_ip_raw)
                    if ip_norm and ip_norm in ip_set:
                        _add_match(
                            ioc_value=ip_norm,
                            ioc_type="ip",
                            source="scan_context:network",
                            severity="critical",
                            title=f"Matched remote IP {ip_norm} in network monitor",
                            detail=f"Connection {conn_artifact} matched IOC IP {ip_norm}.",
                            artifact=conn_artifact,
                            mitre_technique="T1071",
                        )
                if domain_set and domain_raw:
                    host = _extract_host_from_url_or_host(domain_raw)
                    matched_dom = _match_domain_exact_or_subdomain(host, domain_set)
                    if matched_dom:
                        _add_match(
                            ioc_value=matched_dom,
                            ioc_type="domain",
                            source="scan_context:network",
                            severity="high",
                            title=f"Matched domain '{matched_dom}' in network monitor",
                            detail=f"Connection {conn_artifact} ({domain_raw}) matched IOC domain '{matched_dom}'.",
                            artifact=conn_artifact,
                            mitre_technique="T1071",
                        )
                if filename_set and proc_name:
                    base = _extract_basename_lower(proc_name)
                    if base and base in filename_set:
                        _add_match(
                            ioc_value=base,
                            ioc_type="filename",
                            source="scan_context:network",
                            severity="high",
                            title=f"Matched process filename '{base}' in network monitor",
                            detail=f"Network process {conn_artifact} matched IOC filename '{base}'.",
                            artifact=conn_artifact,
                            mitre_technique="T1059",
                        )

        # 1c. Web & DNS History
        web_ctx = scan_context.get("webHistory")
        if web_ctx is None:
            web_ctx = scan_context.get("web_history") or scan_context.get("web_dns_history")
        if isinstance(web_ctx, dict):
            sources_scanned.append("scan_context:webHistory")
            dns_items: List[Any] = []
            for key in ("dns_cache", "dns_entries", "dns"):
                val = web_ctx.get(key)
                if isinstance(val, list):
                    dns_items.extend(val)
            for item in dns_items:
                if not isinstance(item, dict):
                    continue
                entry_host = str(
                    item.get("entry") or item.get("domain") or item.get("hostname") or item.get("record_name") or ""
                ).strip()
                data_val = str(item.get("data") or item.get("ip") or item.get("address") or "").strip()
                if domain_set and entry_host:
                    matched_dom = _match_domain_exact_or_subdomain(
                        _extract_host_from_url_or_host(entry_host), domain_set
                    )
                    if matched_dom:
                        _add_match(
                            ioc_value=matched_dom,
                            ioc_type="domain",
                            source="scan_context:webHistory:dns",
                            severity="high",
                            title=f"Matched domain '{matched_dom}' in DNS cache",
                            detail=f"DNS cache entry '{entry_host}' -> '{data_val}' matched IOC domain '{matched_dom}'.",
                            artifact=entry_host,
                            mitre_technique="T1071.004",
                        )
                if ip_set and data_val:
                    for tok in re.split(r"[\s,;]+", data_val):
                        ip_norm = _try_parse_ip(tok)
                        if ip_norm and ip_norm in ip_set:
                            _add_match(
                                ioc_value=ip_norm,
                                ioc_type="ip",
                                source="scan_context:webHistory:dns",
                                severity="high",
                                title=f"Matched IP {ip_norm} in DNS cache",
                                detail=f"DNS cache resolution '{entry_host}' -> '{ip_norm}' matched IOC IP.",
                                artifact=f"{entry_host} -> {ip_norm}",
                                mitre_technique="T1071.004",
                            )

            browser_items: List[Any] = []
            for key in ("browser_history", "history", "entries", "visits", "downloads"):
                val = web_ctx.get(key)
                if isinstance(val, list):
                    browser_items.extend(val)
            for item in browser_items:
                if not isinstance(item, dict):
                    continue
                url_val = str(item.get("url") or "").strip()
                dom_val = str(item.get("domain") or item.get("host") or "").strip()
                host = _extract_host_from_url_or_host(dom_val or url_val)
                artifact_label = url_val or dom_val or "browser_entry"
                if domain_set and host:
                    matched_dom = _match_domain_exact_or_subdomain(host, domain_set)
                    if matched_dom:
                        _add_match(
                            ioc_value=matched_dom,
                            ioc_type="domain",
                            source="scan_context:webHistory:browser",
                            severity="high",
                            title=f"Matched domain '{matched_dom}' in browser history",
                            detail=f"Browser history entry '{artifact_label}' matched IOC domain '{matched_dom}'.",
                            artifact=artifact_label,
                            mitre_technique="T1071.001",
                        )
                if ip_set and host:
                    ip_norm = _try_parse_ip(host)
                    if ip_norm and ip_norm in ip_set:
                        _add_match(
                            ioc_value=ip_norm,
                            ioc_type="ip",
                            source="scan_context:webHistory:browser",
                            severity="high",
                            title=f"Matched IP {ip_norm} in browser history",
                            detail=f"Browser history entry '{artifact_label}' matched IOC IP {ip_norm}.",
                            artifact=artifact_label,
                            mitre_technique="T1071.001",
                        )
                if filename_set:
                    for fn_key in ("target_path", "filename", "file_path"):
                        base = _extract_basename_lower(str(item.get(fn_key) or ""))
                        if base and base in filename_set:
                            _add_match(
                                ioc_value=base,
                                ioc_type="filename",
                                source="scan_context:webHistory:browser",
                                severity="high",
                                title=f"Matched downloaded filename '{base}' in browser history",
                                detail=f"Browser download '{item.get(fn_key)}' matched IOC filename '{base}'.",
                                artifact=str(item.get(fn_key)),
                                mitre_technique="T1204",
                            )

        # 1d. Anomalies / Persistence
        for ctx_key in ("anomalies", "persistence", "anomaly_scan"):
            anom_ctx = scan_context.get(ctx_key)
            if not isinstance(anom_ctx, (dict, list)):
                continue
            src_name = f"scan_context:{ctx_key}"
            sources_scanned.append(src_name)
            anom_items: List[Any] = []
            if isinstance(anom_ctx, list):
                anom_items = anom_ctx
            else:
                for key in ("findings", "persistence_entries", "items", "anomalies", "entries"):
                    val = anom_ctx.get(key)
                    if isinstance(val, list):
                        anom_items.extend(val)
            for item in anom_items:
                if not isinstance(item, dict):
                    continue
                artifact_label = str(
                    item.get("path")
                    or item.get("target")
                    or item.get("command")
                    or item.get("value")
                    or item.get("name")
                    or item.get("title")
                    or "persistence_item"
                ).strip()
                _check_hash_fields(item, src_name, artifact_label)
                combined_text = " ".join(
                    str(item.get(k) or "")
                    for k in ("path", "exe", "target", "command", "cmdline", "value", "detail", "evidence", "name")
                    if item.get(k)
                )
                for hit_type, hit_val in _scan_text_for_iocs(
                    combined_text,
                    ip_set=ip_set,
                    domain_set=domain_set,
                    filename_set=filename_set,
                    hash_sets=hash_sets,
                ):
                    sev = "critical" if hit_type in ("sha256", "sha1", "md5") else "high"
                    mitre = "T1204" if hit_type in ("sha256", "sha1", "md5") else "T1547"
                    _add_match(
                        ioc_value=hit_val,
                        ioc_type=hit_type,
                        source=src_name,
                        severity=sev,
                        title=f"Matched {hit_type} '{hit_val}' in {ctx_key}",
                        detail=f"Entry '{artifact_label}' matched IOC ({hit_type}: {hit_val}).",
                        artifact=artifact_label,
                        mitre_technique=mitre,
                    )

        # 1e. Process Tree
        pt_ctx = scan_context.get("processTree")
        if pt_ctx is None:
            pt_ctx = scan_context.get("process_tree")
        if isinstance(pt_ctx, (dict, list)):
            sources_scanned.append("scan_context:processTree")
            stack: List[Any] = []
            if isinstance(pt_ctx, list):
                stack.extend(pt_ctx)
            elif isinstance(pt_ctx.get("roots"), list):
                stack.extend(pt_ctx["roots"])
            visited_nodes = 0
            while stack and visited_nodes < 5000:
                node = stack.pop()
                if not isinstance(node, dict):
                    continue
                visited_nodes += 1
                children = node.get("children")
                if isinstance(children, list):
                    stack.extend(children)
                pname = str(node.get("name") or "").strip()
                pexe = str(node.get("exe") or "").strip()
                pcmd = str(node.get("cmdline") or "").strip()
                pid = node.get("pid")
                artifact_label = pexe or f"{pname} (PID {pid})"
                if filename_set:
                    for cand in (pname, pexe):
                        base = _extract_basename_lower(cand)
                        if base and base in filename_set:
                            _add_match(
                                ioc_value=base,
                                ioc_type="filename",
                                source="scan_context:processTree",
                                severity="high",
                                title=f"Matched process filename '{base}' in process tree",
                                detail=f"Process '{pname}' (PID {pid}, exe={pexe}) matched IOC filename '{base}'.",
                                artifact=artifact_label,
                                mitre_technique="T1059",
                            )
                if pcmd:
                    for hit_type, hit_val in _scan_text_for_iocs(
                        pcmd,
                        ip_set=ip_set,
                        domain_set=domain_set,
                        filename_set=filename_set,
                        hash_sets=hash_sets,
                    ):
                        _add_match(
                            ioc_value=hit_val,
                            ioc_type=hit_type,
                            source="scan_context:processTree",
                            severity="high",
                            title=f"Matched {hit_type} '{hit_val}' in process tree cmdline",
                            detail=f"Process '{pname}' (PID {pid}) cmdline matched IOC ({hit_type}: {hit_val}).",
                            artifact=artifact_label,
                            mitre_technique="T1059",
                        )

    # -----------------------------------------------------------------------
    # Source 2: Live Host Scan (RAM-only psutil + conditional read-only hash)
    # -----------------------------------------------------------------------
    if include_live:
        # 2a. Live Processes
        sources_scanned.append("live:processes")
        unique_exes: Dict[str, List[Tuple[Any, str]]] = {}  # norm_lower -> [(pid, original_exe_path)]

        try:
            proc_iter = psutil.process_iter(["pid", "name", "exe", "cmdline"])
        except Exception:
            proc_iter = iter(())

        while True:
            try:
                proc = next(proc_iter)
            except StopIteration:
                break
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                continue
            except Exception:
                break

            try:
                pinfo = _safe_extract_live_proc(proc)
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                continue
            except Exception:
                continue

            if not pinfo:
                continue

            pid = pinfo["pid"]
            pname = pinfo["name"]
            pexe = pinfo["exe"]
            pcmd = pinfo["cmdline"]
            artifact_label = pexe or f"{pname} (PID {pid})"

            if pexe:
                exe_key = pexe.lower()
                if exe_key not in unique_exes and len(unique_exes) < MAX_LIVE_HASH_FILES:
                    unique_exes[exe_key] = [(pid, pexe)]
                elif exe_key in unique_exes:
                    unique_exes[exe_key].append((pid, pexe))

            if filename_set:
                for cand in (pname, pexe):
                    base = _extract_basename_lower(cand)
                    if base and base in filename_set:
                        _add_match(
                            ioc_value=base,
                            ioc_type="filename",
                            source="live:processes",
                            severity="high",
                            title=f"Active process matched IOC filename '{base}'",
                            detail=f"Running process '{pname}' (PID {pid}, exe={pexe or 'N/A'}) matched IOC filename '{base}'.",
                            artifact=artifact_label,
                            mitre_technique="T1059",
                        )

            if pcmd:
                for hit_type, hit_val in _scan_text_for_iocs(
                    pcmd,
                    ip_set=ip_set,
                    domain_set=domain_set,
                    filename_set=filename_set,
                    hash_sets=hash_sets,
                ):
                    _add_match(
                        ioc_value=hit_val,
                        ioc_type=hit_type,
                        source="live:processes",
                        severity="high",
                        title=f"Active process cmdline matched {hit_type} '{hit_val}'",
                        detail=f"Running process '{pname}' (PID {pid}) cmdline matched IOC ({hit_type}: {hit_val}).",
                        artifact=artifact_label,
                        mitre_technique="T1059",
                    )

        # 2b. Live Executable Hash Verification (Performance Lock: ONLY when hashes non-empty)
        need_sha256 = bool(hash_sets["sha256"])
        need_sha1 = bool(hash_sets["sha1"])
        need_md5 = bool(hash_sets["md5"])
        if need_sha256 or need_sha1 or need_md5:
            sources_scanned.append("live:process_hashes")
            for entries in unique_exes.values():
                exe_path = entries[0][1]
                pids_str = ", ".join(str(e[0]) for e in entries[:5])
                digests = _hash_file_readonly(
                    exe_path,
                    need_sha256=need_sha256,
                    need_sha1=need_sha1,
                    need_md5=need_md5,
                )
                if not digests:
                    continue
                for algo, digest in digests.items():
                    if digest in hash_sets[algo]:
                        _add_match(
                            ioc_value=digest,
                            ioc_type=algo,
                            source="live:process_hashes",
                            severity="critical",
                            title=f"Active process executable matched {algo.upper()} hash",
                            detail=f"Executable '{exe_path}' (PIDs: {pids_str}) matched {algo.upper()} hash {digest}.",
                            artifact=exe_path,
                            mitre_technique="T1204",
                        )

        # 2c. Live Network Connections (ONLY when ips non-empty)
        if ip_set:
            sources_scanned.append("live:network")
            try:
                conns = psutil.net_connections(kind="inet")
            except (psutil.AccessDenied, OSError):
                conns = []
            except Exception:
                conns = []

            for conn in conns:
                try:
                    raddr = getattr(conn, "raddr", None)
                    if not raddr:
                        continue
                    remote_ip_raw = getattr(raddr, "ip", None)
                    if remote_ip_raw is None and isinstance(raddr, (tuple, list)) and len(raddr) >= 1:
                        remote_ip_raw = raddr[0]
                    remote_port = getattr(raddr, "port", None)
                    if remote_port is None and isinstance(raddr, (tuple, list)) and len(raddr) >= 2:
                        remote_port = raddr[1]
                    if not remote_ip_raw:
                        continue
                    ip_norm = _try_parse_ip(str(remote_ip_raw))
                    if ip_norm and ip_norm in ip_set:
                        pid = getattr(conn, "pid", None)
                        status = str(getattr(conn, "status", "") or "")
                        artifact_label = f"PID {pid} -> {ip_norm}" + (f":{remote_port}" if remote_port else "")
                        _add_match(
                            ioc_value=ip_norm,
                            ioc_type="ip",
                            source="live:network",
                            severity="critical",
                            title=f"Active network connection matched IOC IP {ip_norm}",
                            detail=f"Live inet connection {artifact_label} (status={status}) matched IOC IP {ip_norm}.",
                            artifact=artifact_label,
                            mitre_technique="T1071",
                        )
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    continue
                except Exception:
                    continue

    # Sort matches by severity desc, then ioc_value, and assign deterministic IDs
    matches.sort(key=lambda m: (-_SEVERITY_RANK.get(m["severity"], 0), m["ioc_value"], m["source"]))
    for idx, match in enumerate(matches, start=1):
        match["id"] = f"IOC-{idx:03d}"

    critical_count = sum(1 for m in matches if m["severity"] == "critical")
    high_count = sum(1 for m in matches if m["severity"] == "high")
    medium_count = sum(1 for m in matches if m["severity"] == "medium")
    low_count = sum(1 for m in matches if m["severity"] == "low")

    if critical_count > 0:
        risk_level = "critical"
    elif high_count > 0:
        risk_level = "high"
    elif medium_count > 0:
        risk_level = "medium"
    elif low_count > 0:
        risk_level = "low"
    else:
        risk_level = "clean"

    return {
        "timestamp": _utc_now_iso(),
        "risk_level": risk_level,
        "parsed_summary": parsed_summary,
        "sources_scanned": sources_scanned,
        "summary": {
            "total_matches": len(matches),
            "critical_count": critical_count,
            "high_count": high_count,
            "medium_count": medium_count,
            "low_count": low_count,
        },
        "matches": matches,
    }


def run_ioc_sweep(
    raw_text: str,
    format_hint: str = "auto",
    scan_context: Optional[Dict[str, Any]] = None,
    include_live: bool = True,
) -> Dict[str, Any]:
    """Run a RAM-only Custom IOC Sweep across optional scan_context and live host telemetry."""
    parsed = parse_iocs(raw_text=raw_text, format_hint=format_hint)
    return _sweep_parsed_iocs(
        parsed=parsed,
        scan_context=scan_context,
        include_live=include_live,
    )


# ---------------------------------------------------------------------------
# Phase 3C: SSRF-Protected, 20 MB Streaming, RAM-Only URL IOC Feed Fetcher
# ---------------------------------------------------------------------------


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable automatic redirects so every Location hop is re-validated against SSRF rules."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def clear_ioc_url_cache() -> None:
    """Clear the in-memory URL IOC feed cache."""
    with _URL_FEED_CACHE_LOCK:
        _URL_FEED_CACHE.clear()


def _is_forbidden_ip_address(ip_str: str) -> bool:
    """Return True if the IP is private, loopback, link-local, multicast, reserved, or unspecified."""
    cleaned = (ip_str or "").strip()
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return True

    def _is_unsafe(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return bool(
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )

    if _is_unsafe(ip_obj):
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if _is_unsafe(ip_obj.ipv4_mapped):
            return True
    return False


def _validate_url_ssrf(raw_url: str) -> str:
    """Validate URL scheme (http/https only), hostname, and all resolved IPs against SSRF."""
    url = (raw_url or "").strip()
    if not url:
        raise ValueError("URL must not be empty.")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError("URL contains invalid whitespace or control characters.")

    try:
        parsed = urlparse(url)
    except ValueError as exc:
        raise ValueError(f"Invalid URL syntax: {exc}") from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{scheme or 'none'}'. Only http and https are allowed.")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("URL must include a valid hostname.")

    # Explicitly reject localhost variants even before DNS lookup
    if host in ("localhost", "localhost.localdomain") or host.endswith(".localhost"):
        raise ValueError(f"SSRF blocked: host '{host}' resolves to a restricted local address.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL port: {exc}") from exc
    effective_port = port if port is not None else (443 if scheme == "https" else 80)

    # Check direct IP literal immediately
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        is_literal_ip = True
    except ValueError:
        is_literal_ip = False

    if is_literal_ip:
        if _is_forbidden_ip_address(host):
            raise ValueError(f"SSRF blocked: IP address '{host}' is in a restricted range.")
        return url

    # Resolve hostname and verify ALL returned IP addresses
    try:
        addr_infos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise IOCFeedFetchError(f"DNS resolution failed for '{host}': {exc}") from exc
    except OSError as exc:
        raise IOCFeedFetchError(f"Network error resolving '{host}': {exc}") from exc

    if not addr_infos:
        raise IOCFeedFetchError(f"DNS resolution returned no addresses for '{host}'.")

    resolved_ips: Set[str] = set()
    for info in addr_infos:
        sockaddr = info[4] if len(info) > 4 else None
        if not sockaddr or not sockaddr[0]:
            continue
        ip_str = str(sockaddr[0])
        resolved_ips.add(ip_str)
        if _is_forbidden_ip_address(ip_str):
            raise ValueError(
                f"SSRF blocked: host '{host}' resolved to restricted IP address '{ip_str}'."
            )

    if not resolved_ips:
        raise IOCFeedFetchError(f"DNS resolution returned no valid IP addresses for '{host}'.")

    return url


def _detect_format_from_url_and_headers(
    url: str,
    content_type: str,
    format_hint: str = "auto",
) -> str:
    """Infer IOC feed format ('json' | 'csv' | 'txt' | 'auto') from explicit hint, URL path, or Content-Type."""
    hint = (format_hint or "auto").strip().lower()
    if hint in ("json", "csv", "txt"):
        return hint

    try:
        path = (urlparse(url).path or "").strip().lower()
    except ValueError:
        path = ""

    if path.endswith(".json") or path.endswith(".stix"):
        return "json"
    if path.endswith(".csv"):
        return "csv"
    if path.endswith(".txt") or path.endswith(".ioc") or path.endswith(".list"):
        return "txt"

    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if ct in ("application/json", "text/json") or ct.endswith("+json"):
        return "json"
    if ct in ("text/csv", "application/csv"):
        return "csv"
    if ct == "text/plain":
        return "txt"

    return "auto"


def _open_url_without_auto_redirect(req: urllib.request.Request, timeout: int) -> Any:
    """Open URL with automatic redirects disabled while remaining compatible with mocked urlopen."""
    if urllib.request.urlopen is not _STDLIB_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)
    opener = urllib.request.build_opener(_NoRedirectHandler)
    return opener.open(req, timeout=timeout)


def _cache_get_url_feed(cache_key: str) -> Optional[Dict[str, Any]]:
    now = time.monotonic()
    with _URL_FEED_CACHE_LOCK:
        # Evict expired entries
        expired_keys = [
            k for k, v in _URL_FEED_CACHE.items()
            if (now - float(v.get("fetched_at", 0.0))) > IOC_URL_CACHE_TTL_SECONDS
        ]
        for k in expired_keys:
            _URL_FEED_CACHE.pop(k, None)

        entry = _URL_FEED_CACHE.get(cache_key)
        if entry is None:
            return None
        _URL_FEED_CACHE.move_to_end(cache_key)
        return dict(entry)


def _cache_put_url_feed(cache_key: str, entry: Dict[str, Any]) -> None:
    now = time.monotonic()
    stored = dict(entry)
    stored["fetched_at"] = now
    with _URL_FEED_CACHE_LOCK:
        _URL_FEED_CACHE[cache_key] = stored
        _URL_FEED_CACHE.move_to_end(cache_key)
        while len(_URL_FEED_CACHE) > IOC_URL_CACHE_MAX_ENTRIES:
            _URL_FEED_CACHE.popitem(last=False)


def fetch_ioc_feed_from_url(url: str, format_hint: str = "auto") -> Dict[str, Any]:
    """Fetch an IOC feed from an HTTP/HTTPS URL strictly into RAM with SSRF & 20 MB guards."""
    validated_url = _validate_url_ssrf(url)

    cached_entry = _cache_get_url_feed(validated_url)
    if cached_entry is not None:
        detected = _detect_format_from_url_and_headers(
            cached_entry["url"],
            cached_entry.get("content_type", ""),
            format_hint=format_hint,
        )
        return {
            "url": cached_entry["url"],
            "text": cached_entry["text"],
            "bytes_read": cached_entry["bytes_read"],
            "cached": True,
            "fetch_truncated": cached_entry["fetch_truncated"],
            "format_detected": detected,
        }

    current_url = validated_url
    redirects_followed = 0
    response = None

    while True:
        req = urllib.request.Request(
            current_url,
            headers={"User-Agent": IOC_URL_USER_AGENT},
            method="GET",
        )
        try:
            response = _open_url_without_auto_redirect(req, timeout=IOC_URL_TIMEOUT_SECONDS)
            status_code = getattr(response, "status", None)
            if status_code is None and hasattr(response, "getcode"):
                status_code = response.getcode()

            if status_code in (301, 302, 303, 307, 308):
                headers = getattr(response, "headers", None)
                location = headers.get("Location") if headers else None
                try:
                    response.close()
                except Exception:
                    pass
                response = None
                if not location:
                    raise IOCFeedFetchError(f"Redirect response ({status_code}) missing Location header.")
                if redirects_followed >= IOC_URL_MAX_REDIRECTS:
                    raise ValueError(f"Too many redirects (maximum {IOC_URL_MAX_REDIRECTS} allowed).")
                next_url = urljoin(current_url, str(location).strip())
                current_url = _validate_url_ssrf(next_url)
                redirects_followed += 1
                continue
            break

        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                location = exc.headers.get("Location") if exc.headers else None
                try:
                    exc.close()
                except Exception:
                    pass
                if not location:
                    raise IOCFeedFetchError(f"Redirect response ({exc.code}) missing Location header.") from exc
                if redirects_followed >= IOC_URL_MAX_REDIRECTS:
                    raise ValueError(f"Too many redirects (maximum {IOC_URL_MAX_REDIRECTS} allowed).") from exc
                next_url = urljoin(current_url, str(location).strip())
                current_url = _validate_url_ssrf(next_url)
                redirects_followed += 1
                continue
            try:
                exc.close()
            except Exception:
                pass
            raise IOCFeedFetchError(f"Upstream server returned HTTP {exc.code}: {exc.reason}") from exc

        except (urllib.error.URLError, socket.timeout, TimeoutError) as exc:
            reason = getattr(exc, "reason", exc)
            raise IOCFeedFetchError(f"Failed to connect to IOC feed URL: {reason}") from exc

        except OSError as exc:
            raise IOCFeedFetchError(f"Network error while fetching IOC feed URL: {exc}") from exc

    chunks: List[bytes] = []
    bytes_read = 0
    fetch_truncated = False
    content_type = ""

    try:
        headers = getattr(response, "headers", None)
        if headers is not None and hasattr(headers, "get"):
            content_type = str(headers.get("Content-Type") or "")

        while True:
            remaining = IOC_URL_MAX_BYTES - bytes_read
            if remaining <= 0:
                extra = response.read(1)
                if extra:
                    fetch_truncated = True
                break
            chunk = response.read(min(IOC_URL_CHUNK_BYTES, remaining))
            if not chunk:
                break
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8", errors="replace")
            if len(chunk) > remaining:
                chunks.append(chunk[:remaining])
                bytes_read += remaining
                fetch_truncated = True
                break
            chunks.append(chunk)
            bytes_read += len(chunk)
    except (socket.timeout, TimeoutError, urllib.error.URLError, OSError) as exc:
        raise IOCFeedFetchError(f"Error reading IOC feed stream: {exc}") from exc
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass

    raw_text = b"".join(chunks).decode("utf-8", errors="replace")
    format_detected = _detect_format_from_url_and_headers(
        current_url,
        content_type,
        format_hint=format_hint,
    )

    _cache_put_url_feed(
        validated_url,
        {
            "url": current_url,
            "text": raw_text,
            "bytes_read": bytes_read,
            "fetch_truncated": fetch_truncated,
            "content_type": content_type,
        },
    )

    return {
        "url": current_url,
        "text": raw_text,
        "bytes_read": bytes_read,
        "cached": False,
        "fetch_truncated": fetch_truncated,
        "format_detected": format_detected,
    }


def run_ioc_sweep_from_url(
    url: str,
    format_hint: str = "auto",
    scan_context: Optional[Dict[str, Any]] = None,
    include_live: bool = True,
    extra_raw_text: Optional[str] = None,
    extra_format_hint: str = "auto",
) -> Dict[str, Any]:
    """Fetch an IOC feed from a validated URL into RAM and run Custom IOC Sweep."""
    fetched = fetch_ioc_feed_from_url(url=url, format_hint=format_hint)
    parsed_url = parse_iocs(raw_text=fetched["text"], format_hint=fetched["format_detected"])

    combined_with_local = bool(isinstance(extra_raw_text, str) and extra_raw_text.strip())
    if combined_with_local:
        parsed_local = parse_iocs(raw_text=extra_raw_text or "", format_hint=extra_format_hint)
        parsed_effective = _merge_parsed_iocs(parsed_url, parsed_local)
    else:
        parsed_effective = parsed_url

    sweep_result = _sweep_parsed_iocs(
        parsed=parsed_effective,
        scan_context=scan_context,
        include_live=include_live,
    )
    sweep_result["fetch_meta"] = {
        "url": fetched["url"],
        "bytes_read": fetched["bytes_read"],
        "cached": fetched["cached"],
        "fetch_truncated": fetched["fetch_truncated"],
        "format_detected": fetched["format_detected"],
        "combined_with_local": combined_with_local,
    }
    return sweep_result
