"""Port scanner for discovering open ports on hosts."""

from typing import List, Union
from scapy.all import TCP, IP, sr


class PortScanner:
    """Scanner using TCP SYN scan to discover open ports."""

    def __init__(self, timeout: int = 1, verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose

    def scan(self, host: str, ports: Union[str, List[int]] = None) -> List[int]:
        """Scan a host for open ports using SYN scan.

        Args:
            host: Target host IP address
            ports: Port range string (e.g., '1-1000') or list of port numbers

        Returns:
            List of open ports
        """
        if ports is None:
            ports = list(range(1, 1025))  # Common ports
        elif isinstance(ports, str):
            ports = self._parse_port_range(ports)

        open_ports = []

        try:
            # Create SYN packet for each port
            for port in ports:
                if self._is_port_open(host, port):
                    open_ports.append(port)

            return open_ports

        except Exception as e:
            if self.verbose:
                print(f"Port scan error: {e}")
            return open_ports

    def _is_port_open(self, host: str, port: int) -> bool:
        """Check if a single port is open using SYN scan.

        Args:
            host: Target host
            port: Port number to check

        Returns:
            True if port appears open
        """
        # Create SYN packet
        packet = IP(dst=host) / TCP(dport=port, flags="S")

        # Send and receive response
        response, _ = sr(packet, timeout=self.timeout, verbose=self.verbose)

        # Check if we got a SYN-ACK (port open)
        for sent, received in response:
            if received and received.haslayer(TCP):
                if received[TCP].flags == "SA":  # SYN-ACK = open
                    return True

        return False

    def _parse_port_range(self, port_range: str) -> List[int]:
        """Parse port range string into list of ports.

        Args:
            port_range: String like '1-1000' or '22,80,443'

        Returns:
            List of port numbers
        """
        ports = []

        if ',' in port_range:
            # Specific ports: '22,80,443'
            for p in port_range.split(','):
                ports.append(int(p.strip()))
        else:
            # Range: '1-1000'
            start, end = port_range.split('-')
            ports = list(range(int(start), int(end) + 1))

        return ports

    def scan_common(self, host: str) -> dict:
        """Scan common ports and return service information.

        Args:
            host: Target host

        Returns:
            Dict with port numbers as keys and service names as values
        """
        common_ports = {
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            445: 'SMB',
            3306: 'MySQL',
            5432: 'PostgreSQL',
            6379: 'Redis',
            27017: 'MongoDB'
        }

        open_ports = self.scan(host, list(common_ports.keys()))

        return {port: common_ports[port] for port in open_ports if port in common_ports}