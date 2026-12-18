"""Active network interface detection.

Detects the primary interface, its IPv4 address, netmask and default gateway
using only the standard library, so no compiled dependency (netifaces) is
required on Windows.
"""

import ipaddress
import json
import logging
import platform
import socket
import subprocess
from dataclasses import dataclass
from typing import Optional, List

logger = logging.getLogger(__name__)

FALLBACK_PREFIX_LENGTH = 24


class InterfaceError(Exception):
    """Raised when no usable network interface can be detected."""
    pass


@dataclass
class InterfaceInfo:
    """Details of a detected network interface."""
    name: str
    ip: str
    netmask: str
    gateway: Optional[str]
    subnet_cidr: str
    is_primary: bool = True

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_network(self.subnet_cidr, strict=False)


def get_local_ip(timeout: float = 2.0) -> Optional[str]:
    """Return the primary outbound IPv4 address without sending traffic.

    Uses a UDP socket connect trick: the OS routes the packet to pick the
    correct interface, but no data is ever sent on a UDP socket.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError as exc:
        logger.debug("Local IP detection failed: %s", exc)
        return None
    finally:
        sock.close()


def _powershell_json(command: str) -> Optional[list]:
    """Run a PowerShell command and parse its JSON output."""
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"{command} | ConvertTo-Json -Compress"],
            capture_output=True, text=True, timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return None
        data = json.loads(result.stdout)
        return data if isinstance(data, list) else [data]
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        logger.debug("PowerShell query failed (%s): %s", command, exc)
        return None


def _windows_netmask_and_gateway(ip: str) -> tuple[Optional[str], Optional[str]]:
    """Get netmask (as prefix length) and gateway via PowerShell on Windows."""
    entries = _powershell_json(
        "Get-NetIPAddress -AddressFamily IPv4 | "
        "Select-Object IPAddress, PrefixLength, InterfaceAlias"
    )
    netmask = None
    for entry in entries or []:
        if entry.get("IPAddress") == ip:
            netmask = str(entry.get("PrefixLength"))
            break

    routes = _powershell_json(
        "Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | "
        "Select-Object NextHop"
    )
    gateway = None
    for route in routes or []:
        next_hop = route.get("NextHop")
        if next_hop and next_hop != "0.0.0.0":
            gateway = next_hop
            break

    return netmask, gateway


def _linux_netmask_and_gateway(ip: str) -> tuple[Optional[str], Optional[str]]:
    """Get netmask and gateway on Linux via iproute2."""
    try:
        result = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"],
            capture_output=True, text=True, timeout=10,
        )
        for line in result.stdout.splitlines():
            parts = line.split()
            # Format: index iface ... inet <ip>/<prefixlen> ...
            if "inet" in parts and ip in parts:
                idx = parts.index("inet")
                if idx + 1 < len(parts):
                    return parts[idx + 1].split("/")[1], None
    except (OSError, ValueError) as exc:
        logger.debug("Linux netmask lookup failed: %s", exc)
    return None, None


def _prefix_to_netmask(prefix_length: str) -> str:
    try:
        return str(ipaddress.ip_network(f"0.0.0.0/{int(prefix_length)}").netmask)
    except (ValueError, ipaddress.AddressValueError):
        return str(ipaddress.ip_network(f"0.0.0.0/{FALLBACK_PREFIX_LENGTH}").netmask)


def detect_primary_interface() -> InterfaceInfo:
    """Detect the primary network interface with IPv4, netmask and gateway.

    Raises:
        InterfaceError: If no active interface with an IPv4 address is found.
    """
    ip = get_local_ip()
    if not ip:
        raise InterfaceError("No active network interface with IPv4 connectivity")

    system = platform.system()
    if system == "Windows":
        prefix, gateway = _windows_netmask_and_gateway(ip)
    elif system == "Linux":
        prefix, gateway = _linux_netmask_and_gateway(ip)
    else:  # macOS and others
        prefix, gateway = None, None

    if prefix is None:
        logger.info("Netmask lookup failed, assuming /%d", FALLBACK_PREFIX_LENGTH)
        prefix = str(FALLBACK_PREFIX_LENGTH)

    netmask = _prefix_to_netmask(prefix)
    subnet = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    name = f"{system}-{subnet.network_address}"

    return InterfaceInfo(
        name=name,
        ip=ip,
        netmask=netmask,
        gateway=gateway,
        subnet_cidr=str(subnet),
    )


def list_ipv4_interfaces() -> List[InterfaceInfo]:
    """List IPv4 interfaces visible to the system (best effort).

    On Windows this enumerates all configured IPv4 addresses; interfaces
    without connectivity are included but flagged as non-primary.
    """
    entries = _powershell_json(
        "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Select-Object IPAddress, PrefixLength, InterfaceAlias"
    ) if platform.system() == "Windows" else []

    primary_ip = get_local_ip()
    interfaces: List[InterfaceInfo] = []
    seen = set()
    for entry in entries or []:
        addr = entry.get("IPAddress")
        alias = entry.get("InterfaceAlias", "unknown")
        if not addr or addr.startswith("169.254") or (addr, alias) in seen:
            continue
        seen.add((addr, alias))
        try:
            prefix = int(entry.get("PrefixLength", FALLBACK_PREFIX_LENGTH))
            subnet = ipaddress.ip_network(f"{addr}/{prefix}", strict=False)
        except (ValueError, ipaddress.AddressValueError):
            continue
        interfaces.append(InterfaceInfo(
            name=alias,
            ip=addr,
            netmask=_prefix_to_netmask(str(prefix)),
            gateway=None,
            subnet_cidr=str(subnet),
            is_primary=(addr == primary_ip),
        ))
    return interfaces
