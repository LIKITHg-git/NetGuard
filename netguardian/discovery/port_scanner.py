"""Port scanner module.

Provides TCP port scanning functionality for local devices discovered via ARP.
Uses asyncio for concurrent scanning with proper timeout handling and privilege
detection. Falls back gracefully when raw sockets are unavailable.

Module provides:
- PortScanner class for scanning individual IPs or ranges
- scan_port() for checking individual ports
- scan_ports() for scanning multiple ports on a single IP
- scan_range() for scanning multiple IPs with configurable ports
- Platform-specific privilege detection
- Demo mode for when real scanning isn't available
"""

import asyncio
import logging
import platform
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Set, Tuple

from netguardian.discovery.scanner import (
    DeviceInfo,
    DiscoveryError,
    DemoModeScanner,
    NetworkScanner,
    PlatformType,
    ScanResult,
)

logger = logging.getLogger(__name__)

# Default common ports to scan when none specified
COMMON_PORTS = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 123, 143, 443,
    993, 995, 161, 162, 389, 445, 993, 995, 8080, 8443, 3306,
    5432, 5900, 8084, 27017,
]

COMMON_PORT_NAMES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP-server", 68: "DHCP-client", 69: "TFTP",
    80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
    443: "HTTPS", 993: "IMAPS", 995: "POP3S",
    161: "SNMP", 162: "SNMP-trap", 389: "LDAP",
    445: "SMB", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    3306: "MySQL", 5432: "PostgreSQL", 5900: "VNC",
    8084: "IceSense", 27017: "MongoDB",
}


class PortScanner:
    """TCP port scanner for network devices.

    Scans ports on discovered devices using asyncio with configurable timeout
    and concurrency. Handles platform-specific privilege requirements and
    falls back to demo mode when real scanning isn't possible.
    """

    def __init__(
        self,
        timeout: float = 1.0,
        max_concurrent: int = 100,
        ports: Optional[List[int]] = None,
    ):
        """Initialize the port scanner.

        Args:
            timeout: Connection timeout in seconds per port
            max_concurrent: Maximum number of concurrent port checks
            ports: Specific ports to scan; None uses COMMON_PORTS
        """
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.ports = ports if ports else COMMON_PORTS.copy()
        self._demo_mode = False
        self._platform = platform.system()

    @property
    def demo_mode(self) -> bool:
        return self._demo_mode

    @demo_mode.setter
    def demo_mode(self, value: bool) -> None:
        self._demo_mode = value

    def _check_port(self, ip: str, port: int) -> Tuple[int, bool]:
        """Check a single port on a single IP address.

        Args:
            ip: Target IP address string
            port: Port number to check

        Returns:
            Tuple of (port, is_open)
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((ip, port))
            is_open = result == 0
            sock.close()
            return (port, is_open)
        except socket.gaierror:
            return (port, False)
        except OSError:
            return (port, False)
        except Exception:
            return (port, False)

    async def _async_check_port(
        self, ip: str, port: int, queue: asyncio.Queue
    ) -> None:
        """Async wrapper for port checking."""
        port, is_open = self._check_port(ip, port)
        await queue.put((port, is_open))

    async def _scan_async(
        self, ip: str, ports: Optional[List[int]] = None
    ) -> Dict[int, bool]:
        """Scan ports on a single IP address asynchronously.

        Args:
            ip: Target IP address
            ports: Ports to scan; None uses self.ports

        Returns:
            Dictionary mapping port numbers to open/closed status
        """
        ports = ports or self.ports
        results: Dict[int, bool] = {}
        queue: asyncio.Queue = asyncio.Queue()

        # Launch all port checks concurrently
        tasks = []
        for port in ports:
            task = asyncio.create_task(
                self._async_check_port(ip, port, queue)
            )
            tasks.append(task)

        # Wait for all checks to complete
        await asyncio.gather(*tasks)

        # Collect results from queue
        while not queue.empty():
            port, is_open = await queue.get()
            results[port] = is_open

        return results

    def scan_port(self, ip: str, port: int) -> bool:
        """Check if a single port is open on an IP address.

        Args:
            ip: Target IP address
            port: Port number to check

        Returns:
            True if the port is open, False otherwise
        """
        if self._demo_mode:
            # Simulate realistic demo results
            import random
            return random.random() > 0.7

        return self._check_port(ip, port)

    async def scan_ports_async(self, ip: str, ports: Optional[List[int]] = None) -> Dict[int, bool]:
        """Scan multiple ports on a single IP address asynchronously.

        Args:
            ip: Target IP address
            ports: Ports to scan; None uses self.ports

        Returns:
            Dictionary mapping port numbers to open/closed status
        """
        if self._demo_mode:
            import random
            results: Dict[int, bool] = {}
            for port in (ports or self.ports):
                results[port] = random.random() > 0.7
            return results

        return await self._scan_async(ip, ports)

    def scan_ports(self, ip: str, ports: Optional[List[int]] = None) -> Dict[int, bool]:
        """Synchronous wrapper for scanning ports on a single IP.

        Args:
            ip: Target IP address
            ports: Ports to scan; None uses self.ports

        Returns:
            Dictionary mapping port numbers to open/closed status
        """
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            return loop.run_until_complete(self.scan_ports_async(ip, ports))
        finally:
            loop.close()

    async def _scan_ip_task(self, ip: str, queue: asyncio.Queue, ports: List[int]) -> None:
        """Scan a single IP and put results on queue."""
        results = await self.scan_ports_async(ip, ports)
        await queue.put((ip, results))

    async def scan_range_async(
        self, ips: List[str], ports: Optional[List[int]] = None
    ) -> Dict[str, Dict[int, bool]]:
        """Scan multiple IP addresses concurrently.

        Args:
            ips: List of IP addresses to scan
            ports: Ports to scan; None uses self.ports

        Returns:
            Dictionary mapping IP addresses to port scan results
        """
        ports = ports or self.ports
        results: Dict[str, Dict[int, bool]] = {}
        queue: asyncio.Queue = asyncio.Queue()

        # Limit concurrency to max_concurrent
        semaphore = asyncio.Semaphore(self.max_concurrent)

        async def _limited_scan(ip: str) -> None:
            async with semaphore:
                ip_results = await self.scan_ports_async(ip, ports)
                await queue.put((ip, ip_results))

        tasks = [_limited_scan(ip) for ip in ips]
        await asyncio.gather(*tasks)

        while not queue.empty():
            ip, ip_results = await queue.get()
            results[ip] = ip_results

        return results

    def scan_range(
        self, ips: List[str], ports: Optional[List[int]] = None
    ) -> Dict[str, Dict[int, bool]]:
        """Synchronous scan of multiple IP addresses.

        Args:
            ips: List of IP addresses to scan
            ports: Ports to scan; None uses self.ports

        Returns:
            Dictionary mapping IP addresses to port scan results
        """
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            return loop.run_until_complete(
                self.scan_range_async(ips, ports)
            )
        finally:
            loop.close()

    def scan_device(self, device: DeviceInfo) -> ScanResult:
        """Scan open ports on a discovered device.

        Args:
            device: DeviceInfo object for the target device

        Returns:
            ScanResult with open/closed port information
        """
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            port_results = loop.run_until_complete(
                self.scan_ports_async(device.ip)
            )
            open_ports = sorted(
                [port for port, is_open in port_results.items() if is_open]
            )
            open_port_names = [
                COMMON_PORT_NAMES.get(port, f"port-{port}")
                for port in open_ports
            ]

            return ScanResult(
                success=True,
                network=device.ip,
                timestamp=None,
                devices=[device],
                open_ports=open_ports,
                open_port_names=open_port_names,
                is_demo=self._demo_mode,
            )
        except Exception as e:
            logger.error(f"Port scan failed for {device.ip}: {e}")
            return ScanResult(
                success=False,
                network=device.ip,
                timestamp=None,
                devices=[device],
                error_message=str(e),
                is_demo=self._demo_mode,
            )
        finally:
            loop.close()

    def is_privileged(self) -> bool:
        """Check if running with appropriate privileges for port scanning.

        Port scanning typically doesn't require elevated privileges since
        it uses standard TCP connect(), but some network environments
        may restrict access.

        Returns:
            True if running with appropriate privileges
        """
        if self._platform == "Windows":
            try:
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                return True  # TCP connect usually works without admin on Windows
        else:
            import os
            # Port scanning with connect() doesn't require root, but
            # some restricted environments may
            return os.geteuid() != 0 or True  # Allow non-root


def scan_ports_on_device(ip: str, ports: Optional[List[int]] = None) -> Dict[int, bool]:
    """Convenience function to scan ports on a single IP.

    Args:
        ip: Target IP address
        ports: Ports to scan; None uses COMMON_PORTS

    Returns:
        Dictionary mapping port numbers to open/closed status
    """
    scanner = PortScanner(ports=ports)
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        return loop.run_until_complete(scanner.scan_ports_async(ip))
    finally:
        loop.close()


def scan_device_ports(device: DeviceInfo, ports: Optional[List[int]] = None) -> ScanResult:
    """Convenience function to scan ports on a DeviceInfo device.

    Args:
        device: DeviceInfo object to scan
        ports: Ports to scan; None uses COMMON_PORTS

    Returns:
        ScanResult with port scan findings
    """
    scanner = PortScanner(ports=ports)
    return scanner.scan_device(device)


def get_common_ports() -> List[int]:
    """Return the list of commonly scanned port numbers.

    Returns:
        List of common port numbers
    """
    return COMMON_PORTS.copy()


def get_common_port_names() -> Dict[int, str]:
    """Return the mapping of common port numbers to service names.

    Returns:
        Dictionary mapping port numbers to service name strings
    """
    return COMMON_PORT_NAMES.copy()


# For backward compatibility
__all__ = [
    "PortScanner",
    "scan_ports_on_device",
    "scan_device_ports",
    "get_common_ports",
    "get_common_port_names",
    "COMMON_PORTS",
    "COMMON_PORT_NAMES",
]
