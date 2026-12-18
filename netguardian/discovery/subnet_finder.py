"""Automatic local subnet identification.

Derives the /24 or /16 subnet from an IPv4 address, determines the default
gateway, and validates the subnet against the allowed-networks policy.
Uses only the standard library — no compiled dependency required.

The subnet heuristic:
  - /24 when the 4th octet is non-zero (e.g. 192.168.1.42 → 192.168.1.0/24)
  - /16 when the 4th octet is zero  (e.g. 192.168.0.1 → 192.168.0.0/16)
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import subprocess
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)

FALLBACK_PREFIX = 24


@dataclass
class SubnetInfo:
    """Identified local subnet information."""
    ip: str
    cidr: str
    network: ipaddress.IPv4Network
    gateway: Optional[str] = None
    source: str = "heuristic"  # "heuristic", "gateway", "user", "netifaces"


def _parse_ip(ip_str: str) -> ipaddress.IPv4Address:
    """Parse and validate an IPv4 address string."""
    try:
        return ipaddress.ip_address(ip_str)
    except ValueError as exc:
        logger.error("Invalid IPv4 address %s: %s", ip_str, exc)
        raise


def _prefix_from_ip(ip_str: str) -> int:
    """Determine prefix length from an IP address heuristic.

    /24 when the 4th octet is non-zero
    /16 when the 4th octet is zero
    """
    parts = ip_str.split(".")
    if len(parts) != 4:
        return FALLBACK_PREFIX
    fourth = int(parts[3])
    return 16 if fourth == 0 else FALLBACK_PREFIX


def identify_subnet(ip: str) -> SubnetInfo:
    """Identify the local subnet from an IPv4 address.

    Uses a heuristic prefix (/24 for non-zero 4th octet, /16 otherwise)
    and resolves the default gateway on the current platform.

    Returns:
        SubnetInfo with the CIDR, network object, and optional gateway.
    """
    addr = _parse_ip(ip)
    prefix = _prefix_from_ip(ip)
    network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)

    gateway: Optional[str] = None
    system = platform_system()
    if system == "Windows":
        gateway = _windows_gateway(str(addr))
    elif system == "Linux":
        gateway = _linux_gateway(str(addr))
    # macOS and others: gateway stays None (acceptable fallback)

    return SubnetInfo(
        ip=ip,
        cidr=str(network),
        network=network,
        gateway=gateway,
        source="heuristic",
    )


def identify_subnet_from_iface(iface_name: Optional[str] = None) -> SubnetInfo:
    """Identify subnet from the system's primary interface IP.

    On Windows uses PowerShell Get-NetIPAddress; on Linux uses `ip -4 addr show`.
    Falls back to the heuristic if the interface IP cannot be determined.
    """
    ip = _get_primary_interface_ip(iface_name)
    if ip is None:
        # No interface found — use loopback as last resort
        return SubnetInfo(
            ip="127.0.0.1",
            cidr="127.0.0.1/8",
            network=ipaddress.ip_network("127.0.0.1/8", strict=False),
            gateway=None,
            source="fallback_loopback",
        )
    return identify_subnet(ip)


def _get_primary_interface_ip(iface_name: Optional[str] = None) -> Optional[str]:
    """Get the primary interface's IPv4 address.

    On Windows: PowerShell Get-NetIPAddress.
    On Linux: `ip -4 addr show` parsing.
    Falls back to the 8.8.8.8 socket trick.
    """
    try:
        import netifaces  # type: ignore[attr-defined]  # noqa: F811
        # netifaces may not be installed; guard gracefully
    except Exception:  # pragma: no cover
        pass

    # Socket trick: connect to external host, get the source IP
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except OSError:
        pass

    # Platform-specific fallback
    system = platform_system()
    if system == "Windows":
        return _windows_primary_ip()
    if system == "Linux":
        return _linux_primary_ip()
    return None


def _windows_primary_ip() -> Optional[str]:
    """Get primary IPv4 address on Windows via PowerShell."""
    try:
        result = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                "Get-NetIPAddress -AddressFamily IPv4 |
                 Where-Object {$_.IPv4DefaultGatewayAddress -ne $null} |
                 Select-Object -First 1 IPAddress"
            ],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip().splitlines()[-1].strip()
    except (OSError, ValueError) as exc:
        logger.debug("Windows primary IP lookup failed: %s", exc)
    return None


def _linux_primary_ip() -> Optional[str]:
    """Get primary IPv4 address on Linux via iproute2."""
    try:
        result = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        for line in result.stdout.splitlines():
            parts = line.split()
            # Format: idx iface inet IP/prefix ...
            if "inet" in parts:
                idx = parts.index("inet")
                if idx + 1 < len(parts):
                    addr = parts[idx + 1].split("/")[0]
                    # Skip 127.0.0.1
                    if addr != "127.0.0.1":
                        return addr
    except (OSError, ValueError) as exc:
        logger.debug("Linux primary IP lookup failed: %s", exc)
    return None


def platform_system() -> str:
    """Return the platform name in a testable form."""
    return __import__("platform").system()


def _windows_gateway(ip: str) -> Optional[str]:
    """Resolve the default gateway on Windows via PowerShell."""
    try:
        result = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                "Get-NetRoute -DestinationPrefix 0.0.0.0/0 |
                 Select-Object -First 1 NextHop"
            ],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode == 0 and result.stdout.strip():
            gateway = result.stdout.strip().splitlines()[-1].strip()
            if gateway and gateway != "0.0.0.0":
                return gateway
    except (OSError, ValueError) as exc:
        logger.debug("Windows gateway lookup failed: %s", exc)
    return None


def _linux_gateway(ip: str) -> Optional[str]:
    """Resolve the default gateway on Linux via iproute2."""
    try:
        result = subprocess.run(
            ["ip", "-4", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0 and result.stdout.strip():
            for line in result.stdout.splitlines():
                # Format: default via <gateway> dev <iface> proto ...
                if "via" in line:
                    parts = line.split()
                    via_idx = parts.index("via") + 1
                    if via_idx < len(parts):
                        gateway = parts[via_idx]
                        if gateway and gateway != "0.0.0.0":
                            return gateway
    except (OSError, ValueError) as exc:
        logger.debug("Linux gateway lookup failed: %s", exc)
    return None


def is_subnet_allowed(cidr: str, allowed: list[str] | None = None) -> bool:
    """Check whether a CIDR falls within the allowed private networks.

    Args:
        cidr: The network CIDR to check (e.g. "192.168.1.0/24").
        allowed: List of allowed CIDRs; defaults to the SecurityConfig allowed_networks.

    Returns:
        True if the subnet overlaps any allowed network, False otherwise.
    """
    if allowed is None:
        from netguardian.config import SecurityConfig
        allowed = SecurityConfig().allowed_networks  # type: ignore[attr-defined]
    try:
        target = ipaddress.ip_network(cidr, strict=False)
        for allowed_cidr in allowed:
            allowed_net = ipaddress.ip_network(allowed_cidr, strict=False)
            if target.overlaps(allowed_net):
                return True
        return False
    except ValueError:
        return False
