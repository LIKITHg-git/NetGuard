"""Network discovery and scanning module."""

import logging
import subprocess
import platform
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, List, Tuple
from enum import Enum

logger = logging.getLogger(__name__)


class PlatformType(str, Enum):
    """Operating system platform."""
    WINDOWS = "windows"
    LINUX = "linux"
    MACOS = "macos"
    UNKNOWN = "unknown"


@dataclass
class DeviceInfo:
    """Information about a discovered network device."""
    ip: str
    mac: Optional[str] = None
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    is_reachable: bool = True
    ping_time_ms: Optional[float] = None
    ports: List[int] = field(default_factory=list)

    def __hash__(self):
        return hash(self.ip)

    def __eq__(self, other):
        if isinstance(other, DeviceInfo):
            return self.ip == other.ip
        return False


@dataclass
class ScanResult:
    """Result of a network discovery scan."""
    success: bool
    network: str
    timestamp: datetime
    devices: List[DeviceInfo] = field(default_factory=list)
    duration_ms: float = 0.0
    interface: Optional[str] = None
    error_message: Optional[str] = None
    is_demo: bool = False

    @property
    def device_count(self) -> int:
        return len(self.devices)

    @property
    def trusted_devices(self) -> List[DeviceInfo]:
        return [d for d in self.devices]

    @property
    def unknown_devices(self) -> List[DeviceInfo]:
        return [d for d in self.devices if not d.vendor or d.vendor == "Unknown"]


class DiscoveryError(Exception):
    """Base exception for discovery errors."""
    pass


class DemoModeScanner:
    """Scanner for demo mode when no real network is available."""

    DEMO_DEVICES = [
        DeviceInfo(
            ip="192.168.1.1",
            mac="00:1A:2B:3C:4D:5E",
            hostname="router.local",
            vendor="TP-Link Technologies",
            ping_time_ms=1.2,
        ),
        DeviceInfo(
            ip="192.168.1.10",
            mac="B8:27:EB:8C:4D:2F",
            hostname="iphone.local",
            vendor="Apple, Inc.",
            ping_time_ms=4.5,
        ),
        DeviceInfo(
            ip="192.168.1.15",
            mac="3C:5A:B4:7D:8E:9F",
            hostname="laptop.local",
            vendor="Dell Inc.",
            ping_time_ms=2.1,
        ),
        DeviceInfo(
            ip="192.168.1.20",
            mac="A4:52:64:3D:5E:8C",
            hostname="smart-tv.local",
            vendor="Samsung Electronics",
            ping_time_ms=3.8,
        ),
        DeviceInfo(
            ip="192.168.1.25",
            mac="7C:8A:9D:4B:5E:6F",
            hostname="unknown-device",
            vendor=None,
            ping_time_ms=5.1,
        ),
    ]

    @classmethod
    def scan(cls, network: str) -> ScanResult:
        """Return demo scan results."""
        return ScanResult(
            success=True,
            network=network,
            timestamp=datetime.utcnow(),
            devices=list(cls.DEMO_DEVICES),
            duration_ms=125.5,
            interface="Wi-Fi",
            is_demo=True,
        )


class ScapyScanner:
    """Scanner using Scapy for ARP-based discovery."""

    def __init__(self, timeout: float = 2.0, concurrent: int = 100):
        self.timeout = timeout
        self.concurrent = concurrent
        self._scapy_available = self._check_scapy()

    def _check_scapy(self) -> bool:
        """Check if Scapy is available and functional."""
        try:
            from scapy.all import srp, Ether, ARP
            return True
        except ImportError:
            logger.warning("Scapy not available, will use alternative methods")
            return False
        except Exception as e:
            logger.warning(f"Scapy initialization error: {e}")
            return False

    def is_privileged(self) -> bool:
        """Check if running with appropriate privileges."""
        if platform.system() == "Windows":
            try:
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin() != 0
            except Exception:
                return False
        else:
            return os.geteuid() == 0 if 'os' in dir() else True

    def scan_network(self, ip_range: str) -> List[DeviceInfo]:
        """Scan a network range using ARP requests."""
        if not self._scapy_available:
            raise DiscoveryError("Scapy not available")

        try:
            from scapy.all import srp, Ether, ARP, conf

            # Disable scapy verbose output
            conf.verb = 0

            # Create ARP request packet
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            arp = ARP(pdst=ip_range)
            packet = ether / arp

            # Send packets and capture responses
            logger.debug(f"Sending ARP requests for {ip_range}")
            answered, unanswered = srp(
                packet,
                timeout=self.timeout,
                verbose=0,
                inter=0.1,
            )

            devices = []
            for sent, received in answered:
                device = DeviceInfo(
                    ip=received.psrc,
                    mac=received.hwsrc if received.hwsrc else None,
                    hostname=received.hwdst if hasattr(received, 'hwdst') else None,
                )
                devices.append(device)

            logger.info(f"Discovered {len(devices)} devices in {ip_range}")
            return devices

        except PermissionError as e:
            raise DiscoveryError("Administrator privileges required for network scanning") from e
        except Exception as e:
            raise DiscoveryError(f"ARP scan failed: {e}") from e


class PingScanner:
    """Scanner using ICMP ping for basic reachability."""

    def __init__(self, timeout: float = 1.0):
        self.timeout = timeout
        self._ping_available = self._check_ping()

    def _check_ping(self) -> bool:
        """Check if ping command is available."""
        return platform.system() != "Windows" or True  # Windows has ping

    def ping_host(self, ip: str) -> Tuple[bool, Optional[float]]:
        """Ping a host and return reachability and response time."""
        try:
            param = "-n" if platform.system() == "Windows" else "-c"
            count = "1"
            timeout_param = "-w" if platform.system() == "Windows" else "-W"
            timeout_val = str(int(self.timeout * 1000)) if platform.system() == "Windows" else str(int(self.timeout))

            cmd = ["ping", param, count, timeout_param, timeout_val, ip]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout + 1,
            )

            if result.returncode == 0:
                # Extract ping time from output
                for line in result.stdout.split('\n'):
                    if 'time=' in line.lower() or 'ms' in line.lower():
                        try:
                            # Parse ping time from various formats
                            import re
                            match = re.search(r'(\d+\.?\d*)\s*ms', line)
                            if match:
                                return True, float(match.group(1))
                        except Exception:
                            pass
                return True, None

            return False, None

        except subprocess.TimeoutExpired:
            return False, None
        except Exception as e:
            logger.debug(f"Ping error for {ip}: {e}")
            return False, None


class NetworkScanner:
    """Main network scanner with multiple discovery methods."""

    def __init__(self, config=None):
        from netguardian.config import get_config
        self.config = config or get_config()
        self._demo_mode = False
        self._ping_scanner = PingScanner()
        self._scapy_scanner = ScapyScanner()

    @property
    def demo_mode(self) -> bool:
        return self._demo_mode

    @demo_mode.setter
    def demo_mode(self, value: bool):
        self._demo_mode = value

    def scan(self, network: str) -> ScanResult:
        """Perform network scan.

        Uses Scapy ARP scan if available and privileged,
        otherwise falls back to ping-based scanning or demo mode.
        """
        start_time = datetime.utcnow()

        if self._demo_mode:
            logger.info(f"Demo mode scan for {network}")
            return DemoModeScanner.scan(network)

        timestamp = datetime.utcnow()

        try:
            if self._scapy_scanner._scapy_available:
                devices = self._scapy_scanner.scan_network(network)
            else:
                devices = []

            duration = (datetime.utcnow() - start_time).total_seconds() * 1000

            return ScanResult(
                success=True,
                network=network,
                timestamp=timestamp,
                devices=devices,
                duration_ms=duration,
                interface=None,
                error_message=None,
                is_demo=False,
            )

        except DiscoveryError as e:
            logger.warning(f"Scapy scan failed, falling back to demo: {e}")
            self._demo_mode = True
            return DemoModeScanner.scan(network)
        except Exception as e:
            logger.error(f"Network scan failed: {e}")
            return ScanResult(
                success=False,
                network=network,
                timestamp=timestamp,
                devices=[],
                error_message=str(e),
                is_demo=False,
            )


def detect_network_interface() -> Tuple[str, str]:
    """Detect the primary network interface and its subnet.

    Returns:
        Tuple of (interface_name, subnet_cidr)
    """
    import netifaces

    gateways = netifaces.gateways()
    # Fix: gateways() returns {'default': {AF_INET: '1.2.3.4', ...}, ...}
    # Correctly access the default gateway IPv4 address
    default_gateway = gateways.get('default', {})
    gateway_info = default_gateway.get(netifaces.AF_INET)
    if not gateway_info:
        raise DiscoveryError("No default gateway found")

    gateway_info = default_gateway[1] if isinstance(default_gateway, list) else default_gateway
    interface = gateway_info.get('interface', 'Wi-Fi' if platform.system() == 'Windows' else 'eth0')

    # Get interface addresses
    addrs = netifaces.ifaddresses(interface)
    ipv4_addr = addrs.get(netifaces.AF_INET, [])

    if not ipv4_addr:
        raise DiscoveryError(f"No IPv4 address on interface {interface}")

    # Determine subnet CIDR from interface netmask rather than assuming /24
    ip_addr = ipv4_addr[0]['addr']
    netmask = ipv4_addr[0].get('netmask', None)
    if netmask:
        # Convert netmask to CIDR prefix length
        nm_obj = ipaddress.ip_network(f"0.0.0.0/{netmask}", strict=False)
        cidr = nm_obj.prefixlen
    else:
        # Fallback: assume /24 for common home networks
        cidr = 24
    subnet = f"{ip_addr}/{cidr}"

    return interface, subnet


def detect_platform() -> PlatformType:
    """Detect the current operating system platform."""
    system = platform.system()
    if system == "Windows":
        return PlatformType.WINDOWS
    elif system == "Linux":
        return PlatformType.LINUX
    elif system == "Darwin":
        return PlatformType.MACOS
    return PlatformType.UNKNOWN


import os