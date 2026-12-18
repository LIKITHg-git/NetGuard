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
import json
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


def _powershell_json(command: str) -> dict:
    """Run a PowerShell command and return parsed JSON output.

    Args:
        command: PowerShell command string to execute.

    Returns:
        Parsed dictionary from the command's JSON output.

    Raises:
        json.JSONDecodeError: If the output is not valid JSON.
    """
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if result.returncode != 0:
            logger.debug("PowerShell command failed: %s", result.stderr)
            return {}
        output = result.stdout.strip()
        if not output:
            return {}
        return json.loads(output)
    except (json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        logger.debug("PowerShell JSON parsing failed: %s", exc)
        return {}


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


def identify_subnet(ip: str, prefix: Optional[str] = None, gateway: Optional[str] = None, *, source: str = "heuristic") -> SubnetInfo:
    """Identify the local subnet from an IPv4 address.

    Attempts to determine the prefix length from actual interface data when
    ``prefix`` is not supplied; falls back to the /24/.16 heuristic when the
    interface cannot be inspected.  The *source* field records how the CIDR was
    derived so callers can distinguish verified data from estimates.

    Args:
        ip: IPv4 address string.
        prefix: Optional prefix length (e.g. ``"24"``).  When ``None`` the
            function will try to resolve it from the system's primary interface
            before falling back to the heuristic.
        gateway: Optional pre-resolved gateway IP; passed through when supplied.
        source: Initial source label (overridden if prefix comes from interface
            resolution).

    Returns:
        SubnetInfo with the CIDR, network object, and optional gateway.
    """
    addr = _parse_ip(ip)

    # Resolve prefix from interface data if not explicitly provided.
    if prefix is None:
        system = platform_system()
        resolved_prefix: Optional[str] = None
        try:
            if system == "Windows":
                # PowerShell: get the prefix for the IP's interface.
                entries = _powershell_json(
                    "Get-NetIPAddress -AddressFamily IPv4 | "
                    "Where-Object { $_.IPAddress -eq '" + ip + "' } | "
                    "Select-Object PrefixLength"
                )
                if entries:
                    for entry in entries:
                        pl = entry.get("PrefixLength")
                        if pl:
                            resolved_prefix = str(pl)
                            break
            elif system == "Linux":
                result = subprocess.run(
                    ["ip", "-4", "-o", "addr", "show"],
                    capture_output=True, text=True, timeout=10,
                )
                for line in result.stdout.splitlines():
                    parts = line.split()
                    if "inet" in parts:
                        idx = parts.index("inet")
                        if idx + 1 < len(parts):
                            addr_in_line = parts[idx + 1].split("/")[0]
                            if addr_in_line == ip:
                                prefixlen = parts[idx + 1].split("/")[1]
                                resolved_prefix = prefixlen
                                break
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            logger.debug("Interface prefix resolution failed: %s", exc)

        if resolved_prefix:
            prefix = resolved_prefix
            source = "interface"
        else:
            # Heuristic fallback: /24 for non-zero 4th octet, /16 otherwise.
            parts = ip.split(".")
            if len(parts) == 4:
                fourth = int(parts[3])
                prefix = "16" if fourth == 0 else "24"
            else:
                prefix = str(FALLBACK_PREFIX)
            source = "heuristic"

    prefix_int = int(prefix)
    network = ipaddress.ip_network(f"{ip}/{prefix_int}", strict=False)

    # Use supplied gateway or resolve platform-specifically.
    gw = gateway
    if gw is None:
        system = platform_system()
        if system == "Windows":
            gw = _windows_gateway(str(addr))
        elif system == "Linux":
            gw = _linux_gateway(str(addr))
        # macOS/other: gateway stays None (acceptable fallback)

    return SubnetInfo(
        ip=ip,
        cidr=str(network),
        network=network,
        gateway=gw,
        source=source,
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
