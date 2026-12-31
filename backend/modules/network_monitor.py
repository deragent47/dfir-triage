from __future__ import annotations

import ipaddress
import json
import re
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

import psutil

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore

from backend.schemas import (
    ListeningPortRecord,
    NetworkConnectionRecord,
    NetworkMonitorResponse,
    ProxyDnsConfig,
)

EXCLUDED_IPS = {"127.0.0.1", "::1", "0.0.0.0", "::"}
POLL_INTERVAL_SECONDS = 1.0
DNS_CACHE_REFRESH_SECONDS = 30.0
SERVICE_CACHE_REFRESH_SECONDS = 10.0
PROXY_DNS_CACHE_REFRESH_SECONDS = 15.0
REVERSE_DNS_MAX_WORKERS = 4
WRAPPER_EXECUTABLES = {
    "rundll32.exe",
    "dllhost.exe",
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
}
LOLBIN_OUTBOUND_EXECUTABLES = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wscript.exe",
    "cscript.exe",
    "msiexec.exe",
    "wmic.exe",
    "curl.exe",
}
STAGING_PATH_MARKERS = ("\\temp\\", "\\tmp\\", "\\users\\public\\", "\\downloads\\")
C2_ASSOCIATED_PORTS = {4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337, 12345}
MAX_ARGS_LENGTH = 120


def evaluate_suspicious_outbound(
    is_external: bool,
    process_name: str,
    exe_path: str,
    status: str,
    remote_port: int,
) -> List[str]:
    """Evaluate deterministic DFIR heuristics for external outbound connections."""
    if not is_external:
        return []

    reasons: List[str] = []
    if (process_name or "").strip().lower() in LOLBIN_OUTBOUND_EXECUTABLES:
        reasons.append("LOLBin Outbound")

    norm_path = (exe_path or "").replace("/", "\\").lower()
    if norm_path and any(marker in norm_path for marker in STAGING_PATH_MARKERS):
        reasons.append("Staging Path Binary")

    if (status or "").strip().upper() == "SYN_SENT":
        reasons.append("Stalled SYN_SENT")

    if int(remote_port) in C2_ASSOCIATED_PORTS:
        reasons.append("C2-Associated Port")

    return reasons


def is_loopback_ip(ip_str: str) -> bool:
    """Return True if the IP is a loopback address (127.0.0.0/8, ::1, etc.)."""
    if not ip_str:
        return True
    cleaned = ip_str.strip().split("%")[0]
    if cleaned in ("127.0.0.1", "::1"):
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return addr.is_loopback
    except ValueError:
        return True


def _truncate_text(text: str, max_len: int = MAX_ARGS_LENGTH) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3].rstrip() + "..."


def is_excluded_ip(ip_str: str) -> bool:
    """Return True if the IP is empty, loopback, or unspecified."""
    if not ip_str:
        return True
    cleaned = ip_str.strip().split("%")[0]
    if cleaned in EXCLUDED_IPS:
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return addr.is_loopback or addr.is_unspecified
    except ValueError:
        return True


def is_external_ip(ip_str: str) -> bool:
    """Classify an IP address as external (public) vs private/link-local/loopback.

    Returns False for RFC1918 private networks (10.x, 172.16-31.x, 192.168.x),
    link-local (169.254.x, fe80::/10), loopback, unspecified, multicast, or
    reserved addresses. Returns True for public/external IPs.
    """
    if not ip_str:
        return False
    cleaned = ip_str.strip().split("%")[0]
    try:
        addr = ipaddress.ip_address(cleaned)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_unspecified
            or addr.is_multicast
            or addr.is_reserved
        ):
            return False
        return True
    except ValueError:
        return False


def parse_displaydns_output(output: str) -> Dict[str, str]:
    """Parse `ipconfig /displaydns` output into an IP -> domain mapping.

    Uses section headers above `----` separators so parsing works across
    localized Windows installations (English, Turkish, etc.).
    """
    mapping: Dict[str, str] = {}
    if not output:
        return mapping

    lines = output.splitlines()
    current_domain = ""

    for idx, raw_line in enumerate(lines):
        line = raw_line.strip()
        if not line:
            continue

        # Detect section divider line (e.g. "----------------------------------------")
        if len(line) >= 5 and set(line) == {"-"}:
            if idx > 0:
                candidate = lines[idx - 1].strip()
                if candidate and " " not in candidate and ":" not in candidate:
                    current_domain = candidate.rstrip(".")
            continue

        if ":" in line:
            key_part, _, val_part = line.partition(":")
            key_lower = key_part.strip().lower()
            val = val_part.strip()
            if not val:
                continue

            # Explicit English fallback for Record Name if present
            if "record name" in key_lower and " " not in val:
                current_domain = val.rstrip(".")
                continue

            # Check if the value is a valid IP address (A / AAAA record)
            if current_domain:
                ip_candidate = val.split("%")[0]
                try:
                    addr = ipaddress.ip_address(ip_candidate)
                    if not (addr.is_loopback or addr.is_unspecified):
                        mapping.setdefault(str(addr), current_domain)
                except ValueError:
                    pass

    return mapping


def _protocol_label(conn_type: int) -> str:
    if conn_type == socket.SOCK_STREAM:
        return "TCP"
    if conn_type == socket.SOCK_DGRAM:
        return "UDP"
    return "OTHER"


_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _read_proxy_settings() -> Tuple[bool, str, str]:
    """Read Windows Internet Settings proxy & PAC configuration from HKCU via winreg."""
    if winreg is None:
        return False, "", ""

    proxy_enabled = False
    proxy_server = ""
    auto_config_url = ""
    subkey = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
            try:
                val, _ = winreg.QueryValueEx(key, "ProxyEnable")
                proxy_enabled = bool(int(val))
            except (FileNotFoundError, ValueError, TypeError, OSError):
                proxy_enabled = False

            try:
                val, _ = winreg.QueryValueEx(key, "ProxyServer")
                proxy_server = str(val or "").strip()
            except (FileNotFoundError, OSError):
                proxy_server = ""

            try:
                val, _ = winreg.QueryValueEx(key, "AutoConfigURL")
                auto_config_url = str(val or "").strip()
            except (FileNotFoundError, OSError):
                auto_config_url = ""
    except (FileNotFoundError, PermissionError, OSError):
        pass

    return proxy_enabled, proxy_server, auto_config_url


def _parse_ipconfig_dns_servers(output: str) -> List[str]:
    """Parse IPv4 DNS server addresses from `ipconfig /all` output (EN/TR/localized safe)."""
    servers: List[str] = []
    if not output:
        return servers

    in_dns_block = False
    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            in_dns_block = False
            continue

        if ":" in line:
            key_part, _, val_part = line.partition(":")
            key_lower = key_part.lower()
            if "dns" in key_lower and ("server" in key_lower or "sunucu" in key_lower):
                in_dns_block = True
                for match in _IPV4_RE.findall(val_part):
                    try:
                        addr = ipaddress.IPv4Address(match)
                        if not addr.is_unspecified:
                            s = str(addr)
                            if s not in servers:
                                servers.append(s)
                    except ValueError:
                        pass
            else:
                in_dns_block = False
        elif in_dns_block:
            for match in _IPV4_RE.findall(line):
                try:
                    addr = ipaddress.IPv4Address(match)
                    if not addr.is_unspecified:
                        s = str(addr)
                        if s not in servers:
                            servers.append(s)
                except ValueError:
                    pass

    return servers


def _read_active_dns_servers() -> List[str]:
    """Read active IPv4 DNS servers via fast PowerShell with `ipconfig /all` fallback."""
    if sys.platform != "win32":
        return []

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    servers: List[str] = []

    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$ErrorActionPreference = 'SilentlyContinue'; "
        "$ips = @(Get-DnsClientServerAddress -AddressFamily IPv4 | "
        "Where-Object { $_.ServerAddresses -and $_.ServerAddresses.Count -gt 0 } | "
        "ForEach-Object { $_.ServerAddresses } | Select-Object -Unique); "
        "if ($ips.Count -eq 0) { '[]' } else { $ips | ConvertTo-Json -Compress }"
    )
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
            timeout=4.0,
            creationflags=creation_flags,
        )
        stdout = (completed.stdout or "").strip()
        if completed.returncode == 0 and stdout and stdout.lower() != "null":
            parsed = json.loads(stdout)
            raw_list = [parsed] if isinstance(parsed, str) else (parsed if isinstance(parsed, list) else [])
            for item in raw_list:
                candidate = str(item or "").strip()
                try:
                    addr = ipaddress.IPv4Address(candidate)
                    if not addr.is_unspecified and str(addr) not in servers:
                        servers.append(str(addr))
                except ValueError:
                    continue
            if servers:
                return servers
    except Exception:
        pass

    # Fallback to `ipconfig /all`
    try:
        completed = subprocess.run(
            ["ipconfig", "/all"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3.0,
            creationflags=creation_flags,
        )
        if completed.returncode == 0 and completed.stdout:
            return _parse_ipconfig_dns_servers(completed.stdout)
    except Exception:
        pass

    return servers


def collect_proxy_dns_config() -> ProxyDnsConfig:
    """Collect current Windows System Proxy, PAC URL, and active IPv4 DNS servers."""
    proxy_enabled, proxy_server, auto_config_url = _read_proxy_settings()
    dns_servers = _read_active_dns_servers()
    is_suspicious = bool(proxy_enabled or auto_config_url)
    return ProxyDnsConfig(
        proxy_enabled=proxy_enabled,
        proxy_server=proxy_server,
        auto_config_url=auto_config_url,
        dns_servers=dns_servers,
        is_suspicious=is_suspicious,
    )


# ---------------------------------------------------------------------------
# Local Network, Tunnel & Pivot Surface Audit (Read-Only, Locale-Independent)
# ---------------------------------------------------------------------------

_PORTPROXY_MODES = ("v4tov4", "v4tov6", "v6tov4", "v6tov6")

_TUNNEL_ADAPTER_RE = re.compile(
    r"(?i)(wintun|wireguard|ligolo|tailscale|zerotier|openvpn|cloudflare|\btun\d*\b|\btap\d*\b|\bwg\d*\b|tun[-_]|tap[-_]|wg[-_])"
)

_ROUTE_IPV4_LINE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(.+?)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s*$"
)

_ARP_ENTRY_RE = re.compile(
    r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s+(?P<mac>(?:[0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2})"
)

REMOTE_MGMT_PORTS: Dict[int, str] = {
    3389: "RDP",
    5985: "WinRM (HTTP)",
    5986: "WinRM (HTTPS)",
    445: "SMB",
    22: "SSH",
    5900: "VNC",
}


def _collect_portproxy_rules() -> List[Dict[str, Any]]:
    """Read hidden netsh interface portproxy rules from HKLM via winreg (T1090.001)."""
    if winreg is None:
        return []

    rules: List[Dict[str, Any]] = []
    for mode in _PORTPROXY_MODES:
        subkey = rf"SYSTEM\CurrentControlSet\Services\PortProxy\{mode}\tcp"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
                _num_subkeys, num_values, _ = winreg.QueryInfoKey(key)
                for idx in range(num_values):
                    name, val, _reg_type = winreg.EnumValue(key, idx)
                    listen_raw = str(name or "").strip()
                    connect_raw = str(val or "").strip()
                    if not listen_raw or not connect_raw:
                        continue
                    l_addr, _, l_port = listen_raw.rpartition("/")
                    c_addr, _, c_port = connect_raw.rpartition("/")
                    l_addr = l_addr.strip() or listen_raw
                    l_port = l_port.strip()
                    c_addr = c_addr.strip() or connect_raw
                    c_port = c_port.strip()
                    listen_disp = f"{l_addr}:{l_port}" if l_port else l_addr
                    connect_disp = f"{c_addr}:{c_port}" if c_port else c_addr
                    rules.append(
                        {
                            "protocol_mode": mode,
                            "listen_address": l_addr,
                            "listen_port": l_port,
                            "connect_address": c_addr,
                            "connect_port": c_port,
                            "rule": f"{listen_disp} -> {connect_disp}",
                            "severity": "High",
                            "label": "Hidden PortProxy Pivot",
                            "mitre_techniques": ["T1090.001"],
                        }
                    )
        except (FileNotFoundError, PermissionError, OSError):
            continue

    return rules


def _collect_tunnel_adapters() -> List[Dict[str, Any]]:
    """Detect active virtual VPN / tunneling adapters via psutil (T1572)."""
    try:
        if_addrs = psutil.net_if_addrs()
        if_stats = psutil.net_if_stats()
    except Exception:
        return []

    adapters: List[Dict[str, Any]] = []
    for if_name, addrs in (if_addrs or {}).items():
        match = _TUNNEL_ADAPTER_RE.search(if_name or "")
        if not match:
            continue
        stat = (if_stats or {}).get(if_name)
        is_up = bool(getattr(stat, "isup", False)) if stat is not None else False
        if not is_up:
            continue

        ipv4_list: List[str] = []
        ipv6_list: List[str] = []
        for snic in addrs or []:
            fam = getattr(snic, "family", None)
            addr_val = str(getattr(snic, "address", "") or "").split("%")[0].strip()
            if not addr_val:
                continue
            if fam == socket.AF_INET and addr_val not in ipv4_list:
                ipv4_list.append(addr_val)
            elif fam == socket.AF_INET6 and addr_val not in ipv6_list:
                ipv6_list.append(addr_val)

        adapters.append(
            {
                "name": if_name,
                "is_up": True,
                "matched_keyword": match.group(0).lower(),
                "ipv4_addresses": ipv4_list,
                "ipv6_addresses": ipv6_list,
                "severity": "Medium",
                "mitre_techniques": ["T1572"],
            }
        )

    adapters.sort(key=lambda item: item["name"].lower())
    return adapters


def _parse_route_print_ipv4(output: str, limit: int = 50) -> List[Dict[str, Any]]:
    """Locale-independent regex parser for `route print -4` active IPv4 routes."""
    if not output:
        return []

    routes: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, str, str, int]] = set()

    for raw_line in output.splitlines():
        m = _ROUTE_IPV4_LINE_RE.match(raw_line)
        if not m:
            continue
        dest_s, mask_s, gw_raw, iface_s, metric_s = (
            m.group(1),
            m.group(2),
            m.group(3).strip(),
            m.group(4),
            m.group(5),
        )
        try:
            dest_ip = ipaddress.IPv4Address(dest_s)
            ipaddress.IPv4Address(mask_s)
            ipaddress.IPv4Address(iface_s)
            metric = int(metric_s)
        except ValueError:
            continue

        # Normalize gateway: keep IPv4 as-is, normalize localized on-link string cleanly
        try:
            gw_val = str(ipaddress.IPv4Address(gw_raw))
        except ValueError:
            gw_val = "On-link"

        dedup_key = (dest_s, mask_s, gw_val, iface_s, metric)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        is_multicast = dest_ip.is_multicast or dest_s == "255.255.255.255"
        is_loopback = dest_ip.is_loopback
        routes.append(
            {
                "destination": dest_s,
                "netmask": mask_s,
                "gateway": gw_val,
                "interface": iface_s,
                "metric": metric,
                "_priority": (1 if (is_multicast or is_loopback) else 0, metric, dest_s),
            }
        )

    routes.sort(key=lambda r: r["_priority"])
    cleaned: List[Dict[str, Any]] = []
    for r in routes[: max(1, int(limit))]:
        r.pop("_priority", None)
        cleaned.append(r)
    return cleaned


def _collect_ipv4_routes(limit: int = 50) -> List[Dict[str, Any]]:
    """Collect active IPv4 routes via `route print -4` (shell=False, timeout 4s)."""
    if sys.platform != "win32":
        return []
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            ["route", "print", "-4"],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4.0,
            creationflags=creation_flags,
        )
        if proc.returncode == 0 and proc.stdout:
            return _parse_route_print_ipv4(proc.stdout, limit=limit)
    except Exception:
        pass
    return []


def _parse_arp_table(output: str) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Locale-independent regex parser for `arp -a` with duplicate-MAC MITM detection (T1557.002)."""
    if not output:
        return [], []

    neighbors: List[Dict[str, Any]] = []
    seen_pairs: Set[Tuple[str, str]] = set()
    mac_to_ips: Dict[str, List[str]] = {}

    for raw_line in output.splitlines():
        m = _ARP_ENTRY_RE.search(raw_line)
        if not m:
            continue
        ip_s = m.group("ip").strip()
        mac_norm = m.group("mac").strip().lower().replace(":", "-")

        if mac_norm in ("ff-ff-ff-ff-ff-ff", "00-00-00-00-00-00"):
            continue
        if mac_norm.startswith("01-00-5e-") or mac_norm.startswith("33-33-"):
            continue

        try:
            addr = ipaddress.IPv4Address(ip_s)
        except ValueError:
            continue

        if (
            addr.is_multicast
            or addr.is_loopback
            or addr.is_unspecified
            or ip_s == "255.255.255.255"
        ):
            continue

        pair = (ip_s, mac_norm)
        if pair in seen_pairs:
            continue
        seen_pairs.add(pair)

        mac_to_ips.setdefault(mac_norm, [])
        if ip_s not in mac_to_ips[mac_norm]:
            mac_to_ips[mac_norm].append(ip_s)

        neighbors.append(
            {
                "ip": ip_s,
                "mac": mac_norm,
                "is_duplicate_mac": False,
            }
        )

    duplicate_macs = {mac for mac, ips in mac_to_ips.items() if len(ips) >= 2}
    duplicate_alerts: List[Dict[str, Any]] = []
    for mac in sorted(duplicate_macs):
        ips_sorted = sorted(mac_to_ips[mac])
        duplicate_alerts.append(
            {
                "mac": mac,
                "ips": ips_sorted,
                "severity": "Medium",
                "reason": f"Duplicate MAC {mac} shared across {len(ips_sorted)} unicast IPv4 hosts (potential ARP spoofing / MITM)",
                "mitre_techniques": ["T1557.002"],
            }
        )

    for entry in neighbors:
        if entry["mac"] in duplicate_macs:
            entry["is_duplicate_mac"] = True

    return neighbors, duplicate_alerts


def _collect_arp_neighbors() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Collect local ARP neighbor table via `arp -a` (shell=False, timeout 4s)."""
    if sys.platform != "win32":
        return [], []
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            ["arp", "-a"],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4.0,
            creationflags=creation_flags,
        )
        if proc.returncode == 0 and proc.stdout:
            return _parse_arp_table(proc.stdout)
    except Exception:
        pass
    return [], []


def _collect_remote_management_listeners() -> List[Dict[str, Any]]:
    """Detect active LISTEN sockets on remote management ports (RDP/WinRM/SMB/SSH/VNC, T1021)."""
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return []

    listeners: List[Dict[str, Any]] = []
    seen: Set[Tuple[int, str, int]] = set()
    proc_names: Dict[int, str] = {}

    for conn in connections:
        if getattr(conn, "status", "") != psutil.CONN_LISTEN:
            continue
        laddr = getattr(conn, "laddr", None)
        if not laddr:
            continue
        port = getattr(laddr, "port", None)
        bind_ip = getattr(laddr, "ip", None)
        if port is None or bind_ip is None:
            continue
        port_int = int(port)
        if port_int not in REMOTE_MGMT_PORTS:
            continue

        cleaned_ip = str(bind_ip).strip().split("%")[0]
        pid = getattr(conn, "pid", None)
        pid_int = int(pid) if pid is not None else 0

        dedup_key = (port_int, cleaned_ip, pid_int)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        if pid_int == 0:
            proc_name = "System"
        elif pid_int in proc_names:
            proc_name = proc_names[pid_int]
        else:
            try:
                proc_name = psutil.Process(pid_int).name() or "Unknown"
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                proc_name = "Unknown"
            proc_names[pid_int] = proc_name

        if cleaned_ip in ("0.0.0.0", "::"):
            exposure = "All Interfaces"
            severity = "Medium"
        elif is_loopback_ip(cleaned_ip):
            exposure = "Localhost Only"
            severity = "Info"
        else:
            exposure = "LAN Interface"
            severity = "Medium"

        listeners.append(
            {
                "port": port_int,
                "service": REMOTE_MGMT_PORTS[port_int],
                "bind_address": cleaned_ip,
                "exposure": exposure,
                "pid": pid_int,
                "process_name": proc_name,
                "severity": severity,
                "mitre_techniques": ["T1021"],
            }
        )

    listeners.sort(key=lambda item: (item["port"], item["bind_address"]))
    return listeners


def collect_network_surface() -> Dict[str, Any]:
    """Collect local network pivot & tunnel surface indicators (read-only, locale-independent)."""
    portproxy_rules = _collect_portproxy_rules()
    tunnel_adapters = _collect_tunnel_adapters()
    routes = _collect_ipv4_routes(limit=50)
    arp_neighbors, duplicate_mac_alerts = _collect_arp_neighbors()
    remote_listeners = _collect_remote_management_listeners()

    high_risk_count = len(portproxy_rules)
    medium_risk_count = (
        len(tunnel_adapters)
        + len(duplicate_mac_alerts)
        + sum(1 for item in remote_listeners if item.get("severity") == "Medium")
    )

    return {
        "portproxy_rules": portproxy_rules,
        "tunnel_adapters": tunnel_adapters,
        "routes": routes,
        "arp_neighbors": arp_neighbors,
        "duplicate_mac_alerts": duplicate_mac_alerts,
        "remote_listeners": remote_listeners,
        "summary": {
            "portproxy_count": len(portproxy_rules),
            "tunnel_adapter_count": len(tunnel_adapters),
            "route_count": len(routes),
            "arp_neighbor_count": len(arp_neighbors),
            "duplicate_mac_count": len(duplicate_mac_alerts),
            "remote_listener_count": len(remote_listeners),
            "high_risk_count": high_risk_count,
            "medium_risk_count": medium_risk_count,
        },
    }


class NetworkMonitorService:
    """Thread-safe singleton service for lightweight background network capture."""

    _instance: Optional["NetworkMonitorService"] = None
    _instance_lock = threading.Lock()

    def __new__(cls) -> "NetworkMonitorService":
        if cls._instance is None:
            with cls._instance_lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        if getattr(self, "_initialized", False):
            return
        self._initialized = True

        self._lock = threading.Lock()
        self._active_event = threading.Event()
        self._stop_event = threading.Event()
        self._auto_stop_deadline: Optional[float] = None
        self._auto_stop_completed: bool = False

        # Key: (process_name, pid, protocol, remote_ip, remote_port)
        self._records: Dict[Tuple[str, Optional[int], str, str, int], Dict[str, Any]] = {}

        # Non-blocking DNS cache and async reverse-DNS state
        self._dns_cache: Dict[str, str] = {}
        self._pending_dns: Set[str] = set()
        self._failed_dns: Set[str] = set()
        self._last_dns_refresh: float = 0.0
        self._dns_refresh_in_progress: bool = False

        # Cached PID -> Windows service label mapping for svchost.exe resolution
        self._service_cache: Dict[int, str] = {}
        self._last_service_refresh: float = 0.0
        self._service_lock = threading.Lock()

        # Cached System Proxy / PAC & DNS configuration (refreshed at most once every 15s)
        self._proxy_dns_cache: Optional[ProxyDnsConfig] = None
        self._last_proxy_dns_refresh: float = 0.0
        self._proxy_dns_lock = threading.Lock()

        self._dns_executor = ThreadPoolExecutor(
            max_workers=REVERSE_DNS_MAX_WORKERS,
            thread_name_prefix="dfir-rdns",
        )

        self._thread = threading.Thread(
            target=self._capture_loop,
            name="dfir-netmon",
            daemon=True,
        )
        self._thread.start()

    @property
    def is_capturing(self) -> bool:
        return self._active_event.is_set()

    def _check_auto_stop_deadline(self) -> bool:
        """Auto-pause capture if a timed auto-stop deadline has been reached."""
        with self._lock:
            if self._auto_stop_deadline is not None and time.monotonic() >= self._auto_stop_deadline:
                self._active_event.clear()
                self._auto_stop_deadline = None
                self._auto_stop_completed = True
                return True
        return False

    def start(self, auto_stop_seconds: Optional[int] = None) -> NetworkMonitorResponse:
        """Activate background capture (optionally with an auto-stop timer) and trigger an async DNS cache seed."""
        with self._lock:
            self._auto_stop_completed = False
            if auto_stop_seconds is not None:
                clamped = max(10, min(600, int(auto_stop_seconds)))
                self._auto_stop_deadline = time.monotonic() + clamped
            else:
                self._auto_stop_deadline = None

        was_active = self._active_event.is_set()
        self._active_event.set()
        if not was_active:
            self._schedule_dns_cache_refresh(force=False)
            # Perform an immediate initial poll so UI gets data right away
            try:
                self.poll_once()
            except Exception:
                pass
        return self.get_snapshot()

    def start_capture(self, auto_stop_seconds: Optional[int] = None) -> NetworkMonitorResponse:
        """Start background network capture with optional auto-stop timer (10-600s)."""
        return self.start(auto_stop_seconds=auto_stop_seconds)

    def pause(self) -> NetworkMonitorResponse:
        """Pause background capture while preserving collected history."""
        self._active_event.clear()
        with self._lock:
            self._auto_stop_deadline = None
            self._auto_stop_completed = False
        return self.get_snapshot()

    def pause_capture(self) -> NetworkMonitorResponse:
        """Alias for pause()."""
        return self.pause()

    def clear_history(self) -> NetworkMonitorResponse:
        """Clear all captured connection records from memory."""
        with self._lock:
            self._records.clear()
            self._auto_stop_completed = False
        return self.get_snapshot()

    def _capture_loop(self) -> None:
        while not self._stop_event.is_set():
            # Block with zero CPU overhead while paused
            self._active_event.wait()
            if self._stop_event.is_set():
                break

            if self._check_auto_stop_deadline():
                continue

            try:
                self.poll_once()
            except Exception:
                pass

            self._schedule_dns_cache_refresh(force=False)

            if self._check_auto_stop_deadline():
                continue

            # Wait 1.0s between polls; if paused mid-wait, next iteration blocks on wait()
            time.sleep(POLL_INTERVAL_SECONDS)
            self._check_auto_stop_deadline()

    def _schedule_dns_cache_refresh(self, force: bool = False) -> None:
        now = time.time()
        with self._lock:
            if self._dns_refresh_in_progress:
                return
            if not force and (now - self._last_dns_refresh) < DNS_CACHE_REFRESH_SECONDS:
                return
            self._dns_refresh_in_progress = True

        try:
            self._dns_executor.submit(self._refresh_windows_dns_cache)
        except RuntimeError:
            with self._lock:
                self._dns_refresh_in_progress = False

    def _refresh_windows_dns_cache(self) -> None:
        try:
            if sys.platform != "win32":
                return
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.run(
                ["ipconfig", "/displaydns"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3.0,
                creationflags=creation_flags,
            )
            if proc.returncode == 0 and proc.stdout:
                parsed = parse_displaydns_output(proc.stdout)
                if parsed:
                    with self._lock:
                        self._dns_cache.update(parsed)
                        # Backfill any existing records that were missing a domain
                        for rec in self._records.values():
                            if not rec["domain"] and rec["remote_ip"] in self._dns_cache:
                                rec["domain"] = self._dns_cache[rec["remote_ip"]]
        except Exception:
            pass
        finally:
            with self._lock:
                self._last_dns_refresh = time.time()
                self._dns_refresh_in_progress = False

    def _schedule_reverse_dns(self, ip_str: str) -> None:
        with self._lock:
            if (
                ip_str in self._dns_cache
                or ip_str in self._pending_dns
                or ip_str in self._failed_dns
            ):
                return
            self._pending_dns.add(ip_str)

        self._dns_executor.submit(self._resolve_reverse_dns, ip_str)

    def _resolve_reverse_dns(self, ip_str: str) -> None:
        hostname = ""
        try:
            host, _aliases, _addrs = socket.gethostbyaddr(ip_str)
            if host and host != ip_str:
                hostname = host.rstrip(".")
        except Exception:
            hostname = ""
        finally:
            with self._lock:
                self._pending_dns.discard(ip_str)
                if hostname:
                    self._dns_cache[ip_str] = hostname
                    for rec in self._records.values():
                        if rec["remote_ip"] == ip_str and not rec["domain"]:
                            rec["domain"] = hostname
                else:
                    self._failed_dns.add(ip_str)

    def _refresh_service_cache(self, force: bool = False) -> Dict[int, str]:
        """Refresh PID -> Windows service label cache via psutil.win_service_iter()."""
        now = time.time()
        with self._service_lock:
            if not force and (now - self._last_service_refresh) < SERVICE_CACHE_REFRESH_SECONDS:
                return dict(self._service_cache)

        grouped: Dict[int, List[str]] = {}
        win_service_iter = getattr(psutil, "win_service_iter", None)
        if callable(win_service_iter):
            try:
                for svc in win_service_iter():
                    try:
                        svc_pid = svc.pid()
                        if not svc_pid or svc_pid <= 0:
                            continue
                        svc_name = (svc.name() or "").strip()
                        display_name = (svc.display_name() or "").strip()
                        if not svc_name and not display_name:
                            continue
                        if svc_name and display_name and display_name.lower() != svc_name.lower():
                            entry = f"{svc_name} ({display_name})"
                        else:
                            entry = svc_name or display_name
                        grouped.setdefault(int(svc_pid), []).append(entry)
                    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, Exception):
                        continue
            except Exception:
                pass

        new_cache: Dict[int, str] = {
            svc_pid: f"Service: {', '.join(entries)}"
            for svc_pid, entries in grouped.items()
            if entries
        }

        with self._service_lock:
            self._service_cache = new_cache
            self._last_service_refresh = time.time()
            return dict(self._service_cache)

    def _resolve_process_context(
        self,
        pid: Optional[int],
        proc_name: str,
        proc: Optional[psutil.Process],
        refreshed_this_cycle: List[bool],
    ) -> str:
        if pid is None or pid <= 0:
            return ""

        lower_name = (proc_name or "").lower()

        # 1. svchost.exe -> hosted Windows services (fallback to cmdline flags)
        if lower_name == "svchost.exe":
            service_map = self._refresh_service_cache(force=False)
            label = service_map.get(pid, "")
            if not label and not refreshed_this_cycle[0]:
                refreshed_this_cycle[0] = True
                service_map = self._refresh_service_cache(force=True)
                label = service_map.get(pid, "")
            if label:
                return label

            if proc is not None:
                try:
                    cmdline = proc.cmdline()
                    if cmdline and len(cmdline) > 1:
                        flags = _truncate_text(" ".join(cmdline[1:]))
                        if flags:
                            return flags
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    pass
            return ""

        # 2. Wrapper executables -> cmdline arguments
        if lower_name in WRAPPER_EXECUTABLES and proc is not None:
            try:
                cmdline = proc.cmdline()
                if cmdline and len(cmdline) > 1:
                    args = _truncate_text(" ".join(cmdline[1:]))
                    if args:
                        return f"Args: {args}"
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                pass

        return ""

    def _get_process_metadata(
        self,
        pid: Optional[int],
        proc_cache: Dict[int, Tuple[str, str, str]],
        refreshed_this_cycle: Optional[List[bool]] = None,
    ) -> Tuple[str, str, str]:
        if pid is None:
            return ("Unknown", "", "")
        if pid == 0:
            return ("System Idle Process", "", "")
        if pid in proc_cache:
            return proc_cache[pid]

        if refreshed_this_cycle is None:
            refreshed_this_cycle = [False]

        proc_name = "Unknown"
        exe_path = ""
        process_context = ""
        proc: Optional[psutil.Process] = None
        try:
            proc = psutil.Process(pid)
            try:
                proc_name = proc.name() or "Unknown"
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                proc_name = "Unknown"
            try:
                exe_path = proc.exe() or ""
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                exe_path = ""
            process_context = self._resolve_process_context(
                pid, proc_name, proc, refreshed_this_cycle
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            pass

        proc_cache[pid] = (proc_name, exe_path, process_context)
        return (proc_name, exe_path, process_context)

    def poll_once(self) -> None:
        """Collect one snapshot of active inet connections and merge into history."""
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            connections = []

        now_ts = time.time()
        now_str = datetime.now().strftime("%H:%M:%S")
        proc_cache: Dict[int, Tuple[str, str, str]] = {}
        refreshed_this_cycle = [False]
        ips_to_resolve: List[str] = []

        # Resolve process metadata outside self._lock to avoid blocking readers
        parsed_conns: List[Tuple[str, Optional[int], str, str, str, str, int, str]] = []
        for conn in connections:
            raddr = getattr(conn, "raddr", None)
            if not raddr:
                continue

            remote_ip = getattr(raddr, "ip", None)
            remote_port = getattr(raddr, "port", None)
            if not remote_ip or remote_port is None:
                continue

            cleaned_ip = remote_ip.strip().split("%")[0]
            if is_excluded_ip(cleaned_ip):
                continue

            pid = getattr(conn, "pid", None)
            protocol = _protocol_label(getattr(conn, "type", 0))
            status = getattr(conn, "status", "") or ""
            if status == "NONE" and protocol == "UDP":
                status = "UDP"

            process_name, exe_path, process_context = self._get_process_metadata(
                pid, proc_cache, refreshed_this_cycle
            )
            parsed_conns.append(
                (
                    process_name,
                    pid,
                    exe_path,
                    process_context,
                    protocol,
                    cleaned_ip,
                    int(remote_port),
                    status,
                )
            )

        with self._lock:
            for (
                process_name,
                pid,
                exe_path,
                process_context,
                protocol,
                cleaned_ip,
                remote_port,
                status,
            ) in parsed_conns:
                key = (process_name, pid, protocol, cleaned_ip, remote_port)
                external = is_external_ip(cleaned_ip)
                cached_domain = self._dns_cache.get(cleaned_ip, "")

                existing = self._records.get(key)
                if existing is None:
                    reasons = evaluate_suspicious_outbound(
                        is_external=external,
                        process_name=process_name,
                        exe_path=exe_path,
                        status=status,
                        remote_port=remote_port,
                    )
                    self._records[key] = {
                        "process_name": process_name,
                        "pid": pid,
                        "exe_path": exe_path,
                        "process_context": process_context,
                        "protocol": protocol,
                        "remote_ip": cleaned_ip,
                        "remote_port": remote_port,
                        "domain": cached_domain,
                        "status": status,
                        "is_external": external,
                        "is_suspicious": len(reasons) > 0,
                        "suspicious_reasons": reasons,
                        "hit_count": 1,
                        "first_seen": now_str,
                        "last_seen": now_str,
                        "_last_seen_ts": now_ts,
                    }
                else:
                    existing["hit_count"] += 1
                    existing["last_seen"] = now_str
                    existing["_last_seen_ts"] = now_ts
                    if status:
                        existing["status"] = status
                    if not existing["exe_path"] and exe_path:
                        existing["exe_path"] = exe_path
                    if not existing.get("process_context") and process_context:
                        existing["process_context"] = process_context
                    if not existing["domain"] and cached_domain:
                        existing["domain"] = cached_domain
                    reasons = evaluate_suspicious_outbound(
                        is_external=existing["is_external"],
                        process_name=existing["process_name"],
                        exe_path=existing["exe_path"],
                        status=existing["status"],
                        remote_port=existing["remote_port"],
                    )
                    existing["suspicious_reasons"] = reasons
                    existing["is_suspicious"] = len(reasons) > 0

                if external and not cached_domain:
                    ips_to_resolve.append(cleaned_ip)

        for ip_addr in set(ips_to_resolve):
            self._schedule_reverse_dns(ip_addr)

    def _collect_listening_ports(self) -> List[ListeningPortRecord]:
        """Snapshot exposed TCP LISTEN sockets (excluding 127.x / ::1 loopback)."""
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            return []

        proc_cache: Dict[int, Tuple[str, str, str]] = {}
        refreshed_this_cycle = [False]
        seen_keys: Set[Tuple[int, str, str, int]] = set()
        results: List[ListeningPortRecord] = []

        for conn in connections:
            if getattr(conn, "status", "") != psutil.CONN_LISTEN:
                continue

            laddr = getattr(conn, "laddr", None)
            if not laddr:
                continue

            bind_ip = getattr(laddr, "ip", None)
            local_port = getattr(laddr, "port", None)
            if not bind_ip or local_port is None:
                continue

            cleaned_ip = bind_ip.strip().split("%")[0]
            if is_loopback_ip(cleaned_ip):
                continue

            scope = "LAN Interface"
            if cleaned_ip in ("0.0.0.0", "::"):
                scope = "All Interfaces"
            else:
                try:
                    addr = ipaddress.ip_address(cleaned_ip)
                    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                        addr = addr.ipv4_mapped
                    if addr.is_unspecified:
                        scope = "All Interfaces"
                except ValueError:
                    pass

            pid = getattr(conn, "pid", None)
            process_name, _exe_path, process_context = self._get_process_metadata(
                pid, proc_cache, refreshed_this_cycle
            )
            pid_int = int(pid) if pid is not None else 0
            port_int = int(local_port)

            dedup_key = (pid_int, process_name, cleaned_ip, port_int)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            results.append(
                ListeningPortRecord(
                    pid=pid_int,
                    process_name=process_name,
                    process_context=process_context,
                    protocol="TCP",
                    bind_address=cleaned_ip,
                    local_port=port_int,
                    scope=scope,
                )
            )

        results.sort(key=lambda item: (item.local_port, item.process_name.lower(), item.bind_address))
        return results

    def _get_proxy_dns_config(self, force: bool = False) -> ProxyDnsConfig:
        """Return cached System Proxy / PAC & DNS config, refreshing at most every 15 seconds."""
        now = time.monotonic()
        with self._proxy_dns_lock:
            if (
                not force
                and self._proxy_dns_cache is not None
                and (now - self._last_proxy_dns_refresh) < PROXY_DNS_CACHE_REFRESH_SECONDS
            ):
                return self._proxy_dns_cache

        fresh = collect_proxy_dns_config()
        with self._proxy_dns_lock:
            self._proxy_dns_cache = fresh
            self._last_proxy_dns_refresh = time.monotonic()
            return fresh

    def get_snapshot(self) -> NetworkMonitorResponse:
        """Return current capture state, historical records, and exposed listening ports."""
        if self._active_event.is_set():
            self._check_auto_stop_deadline()

        with self._lock:
            sorted_items = sorted(
                self._records.values(),
                key=lambda item: (item["_last_seen_ts"], item["last_seen"]),
                reverse=True,
            )
            records = [
                NetworkConnectionRecord(
                    process_name=item["process_name"],
                    pid=item["pid"],
                    exe_path=item["exe_path"],
                    process_context=item.get("process_context", ""),
                    protocol=item["protocol"],
                    remote_ip=item["remote_ip"],
                    remote_port=item["remote_port"],
                    domain=item["domain"],
                    status=item["status"],
                    is_external=item["is_external"],
                    is_suspicious=bool(item.get("is_suspicious", False)),
                    suspicious_reasons=list(item.get("suspicious_reasons", [])),
                    hit_count=item["hit_count"],
                    first_seen=item["first_seen"],
                    last_seen=item["last_seen"],
                )
                for item in sorted_items
            ]
            unique_ext_ips = len({r.remote_ip for r in records if r.is_external})
            unique_procs = len({(r.process_name, r.pid) for r in records})

            if self._active_event.is_set() and self._auto_stop_deadline is not None:
                remaining_seconds: Optional[int] = max(
                    0, int(round(self._auto_stop_deadline - time.monotonic()))
                )
            else:
                remaining_seconds = None
            auto_stop_completed = self._auto_stop_completed

        listening_ports = self._collect_listening_ports()
        proxy_dns = self._get_proxy_dns_config()

        return NetworkMonitorResponse(
            is_capturing=self.is_capturing,
            total_records=len(records),
            unique_external_ips=unique_ext_ips,
            unique_processes=unique_procs,
            records=records,
            listening_ports=listening_ports,
            remaining_seconds=remaining_seconds,
            auto_stop_completed=auto_stop_completed,
            proxy_dns=proxy_dns,
        )

    def get_status(self) -> NetworkMonitorResponse:
        """Alias for get_snapshot() returning live status, history, and listening ports."""
        return self.get_snapshot()


network_monitor_service = NetworkMonitorService()
