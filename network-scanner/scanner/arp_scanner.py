"""ARP-based network scanner for discovering live hosts."""

import ipaddress
from typing import List, Tuple

from scapy.all import srp, Ether, conf


class ARPScanner:
    """Scanner using ARP requests to discover live hosts."""

    def __init__(self, timeout: int = 2, verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose
        conf.verb = 1 if verbose else 0

    def scan(self, target: str) -> List[Tuple[str, str]]:
        """Scan network using ARP requests.

        Args:
            target: Target network in CIDR notation (e.g., '192.168.1.0/24')

        Returns:
            List of (IP, MAC) tuples for discovered devices
        """
        try:
            network = ipaddress.ip_network(target, strict=False)
            results = []

            # Create ARP request packet
            # Broadcast MAC address: ff:ff:ff:ff:ff:ff
            # ARP who-has requests to all hosts
            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / self._create_arp_request(network)

            # Send packets and receive responses
            answered, _ = srp(packet, timeout=self.timeout, verbose=self.verbose)

            for sent, received in answered:
                if received.haslayer('ARP'):
                    ip = received['ARP'].psrc
                    mac = received['ARP'].hwsrc
                    results.append((ip, mac))

            return results

        except Exception as e:
            if self.verbose:
                print(f"Scan error: {e}")
            return []

    def _create_arp_request(self, network: ipaddress.IPv4Network):
        """Create ARP request packet for the network."""
        from scapy.all import ARP
        # ARP op='who-has' requests IP from target
        # psrc is our IP (0.0.0.0 for discovery)
        return ARP(op=1, pdst=str(network))

    def get_router_ip(self, gateway: str = "192.168.1.1") -> Tuple[str, str]:
        """Get the gateway/router IP and MAC address.

        Args:
            gateway: Default gateway IP address

        Returns:
            Tuple of (IP, MAC) or (None, None) if not found
        """
        results = self.scan(f"{gateway}/32")
        return results[0] if results else (None, None)