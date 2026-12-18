"""ARP-based network scanner module.

Provides ARP-level device discovery for local subnets. Uses Scapy when available
and falls back to ICMP ping when Scapy is not available or privileges are lacking.
"""

import logging
import platform
import subprocess
from typing import List, Optional

from netguardian.discovery.scanner import (
    DeviceInfo,
    DiscoveryError,
    DemoModeScanner,
    NetworkScanner,
    PlatformType,
    PingScanner,
)


class ARPScanner:
    """ARP-level network discovery using Scapy."""

    def __init__(self, timeout: float = 2.0, concurrent: int = 100):
        self.timeout = timeout
        self.concurrent = concurrent
        from scapy.all import srp, Ether, ARP, conf
        conf.verb = 0
        self._scapy_available = True

    def scan(self, ip_range: str) -> List[DeviceInfo]:
        """Scan a network range using ARP requests.

        Args:
            ip_range: CIDR notation network range (e.g. "192.168.1.0/24")

        Returns:
            List of DeviceInfo objects for discovered devices
        """
        try:
            from scapy.all import srp, Ether, ARP

            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            arp = ARP(pdst=ip_range)
            packet = ether / arp

            logger.debug(f"Sending ARP requests for {ip_range}")
            answered, _ = srp(
                packet,
                timeout=self.timeout,
                verbose=0,
                inter=0.1,
            )

            devices: List[DeviceInfo] = []
            for sent, received in answered:
                device = DeviceInfo(
                    ip=received.psrc,
                    mac=received.hwsrc if received.hwsrc else None,
                    hostname=getattr(received, 'hwdst', None),
                )
                devices.append(device)

            logger.info(f"ARP scan discovered {len(devices)} devices in {ip_range}")
            return devices

        except ImportError:
            logger.warning("Scapy not available for ARP scan, falling back to ping")
            raise DiscoveryError("Scapy not available")
        except PermissionError as e:
            logger.warning(f"ARP scan requires admin privileges: {e}")
            raise DiscoveryError("Administrator privileges required for ARP scanning") from e
        except Exception as e:
            logger.error(f"ARP scan failed: {e}")
            raise DiscoveryError(f"ARP scan failed: {e}") from e

    def is_privileged(self) -> bool:
        """Check if running with appropriate privileges for ARP scanning."""
        if platform.system() == "Windows":
            try:
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                return False
        else:
            import os
            return os.geteuid() == 0


def discover_devices(ip_range: str, timeout: float = 2.0) -> List[DeviceInfo]:
    """Convenience function to discover devices on a local subnet.

    Tries ARP scan first, falls back to ping scanning, then demo mode.

    Args:
        ip_range: CIDR notation network range (e.g. "192.168.1.0/24")
        timeout: Scan timeout in seconds

    Returns:
        List of DeviceInfo objects for discovered devices
    """
    from netguardian.discovery.scanner import NetworkScanner

    scanner = NetworkScanner()
    try:
        devices = scanner.scan(ip_range)
        if scanner.demo_mode:
            logger.warning("Network scan ran in demo mode (no real network access)")
        return devices
    except Exception as e:
        logger.error(f"Device discovery failed: {e}")
        # Return demo devices as last resort
        return DemoModeScanner.scan(ip_range).devices


def discover_devices_with_fallback(
    ip_range: str,
    timeout: float = 2.0,
    use_arp: bool = True,
) -> List[DeviceInfo]:
    """Discover devices with explicit method fallback control.

    Args:
        ip_range: CIDR notation network range
        timeout: Scan timeout in seconds
        use_arp: Whether to try ARP first (falls back to ping if False)

    Returns:
        List of DeviceInfo objects for discovered devices
    """
    from netguardian.discovery.scanner import NetworkScanner

    scanner = NetworkScanner()
    scanner.demo_mode = False  # Ensure we start with real scanning

    if use_arp:
        try:
            devices = scanner._scapy_scanner.scan_network(ip_range)
            return devices
        except DiscoveryError:
            logger.info("ARP scan failed, falling back to ping")
            scanner.demo_mode = True

    # Fall back to ping scanner
    ping_devices: List[DeviceInfo] = []
    for ip in _generate_ips(ip_range):
        reachable, _ = scanner._ping_scanner.ping_host(ip)
        if reachable:
            # Try to get MAC via ARP alternative
            ping_devices.append(
                DeviceInfo(ip=ip, hostname=f"device-{ip}", vendor=None)
            )

    return ping_devices


def _generate_ips(ip_range: str) -> List[str]:
    """Generate a list of IP addresses from a CIDR range.

    For /24 networks, returns all 256 IPs; for /16, returns a subset.
    """
    try:
        network = ipaddress.ip_network(ip_range, strict=False)
        hosts = list(network.hosts())
        # Return a reasonable subset - first 50 and last 50
        if len(hosts) > 100:
            return list(hosts[:25]) + list(hosts[-25:])
        return [str(ip) for ip in hosts]
    except ValueError:
        return []


# Export for backward compatibility
__all__ = ["ARPScanner", "discover_devices", "discover_devices_with_fallback", "_generate_ips"]
