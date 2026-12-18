"""MAC OUI vendor lookup.

Maps the Organizationally Unique Identifier (first 3 octets of a MAC
address) to a vendor name using a bundled curated database. Covers the
common home-network device manufacturers; unknown OUIs return None.

Uses only the standard library — no external database download required.
"""
from __future__ import annotations

import logging
import re
from typing import Optional

logger = logging.getLogger(__name__)

MAC_PATTERN = re.compile(r"^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$")

# Curated OUI database: common home-network vendors.
# Keys are uppercase, colon-separated OUI prefixes (e.g. "00:1A:2B").
OUI_DATABASE: dict[str, str] = {
    # Router / networking vendors
    "00:1A:2B": "TP-Link Technologies",
    "50:C7:BF": "TP-Link Technologies",
    "B0:4E:26": "TP-Link Technologies",
    "C0:25:E9": "TP-Link Technologies",
    "00:0C:29": "VMware, Inc.",
    "00:50:56": "VMware, Inc.",
    "00:1B:63": "Apple, Inc.",
    "AC:87:A3": "Apple, Inc.",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading Ltd",
    "E4:5F:01": "Raspberry Pi Trading Ltd",
    "00:1B:44": "SanDisk Corporation",
    "00:1D:7E": "Cisco Systems",
    "00:25:45": "Cisco Systems",
    "F8:1A:67": "ASUSTek Computer Inc.",
    "04:D4:C4": "ASUSTek Computer Inc.",
    "00:14:22": "Dell Inc.",
    "3C:5A:B4": "Dell Inc.",
    "F8:BC:12": "Dell Inc.",
    "00:21:9B": "Lenovo (Beijing) Ltd",
    "54:EE:75": "Lenovo (Beijing) Ltd",
    "3C:D9:2B": "HP Inc.",
    "F4:39:09": "HP Inc.",
    "A4:52:64": "Samsung Electronics",
    "00:16:32": "Sony Corporation",
    "00:1D:BA": "Sony Corporation",
    "00:09:B0": "Sony Corporation",
    "00:17:9A": "D-Link Corporation",
    "B8:A3:86": "D-Link Corporation",
    "00:1F:33": "Netgear",
    "A0:40:A0": "Netgear",
    "00:0B:82": "Grandstream Networks",
    "00:04:4B": "NVIDIA Corporation",
    "04:33:89": "Intel Corporate",
    "00:1B:21": "Intel Corporate",
    "3C:97:0E": "Wistron Corporation",
    "00:25:64": "ZyXEL Communications",
    "00:18:4D": "Netgear",
    "00:1E:2A": "Netgear",
    "00:1E:E5": "Netgear",
    "00:20:18": "Hewlett Packard",
    "00:23:14": "Netgear",
    "00:24:B2": "Netgear",
    "A0:63:91": "Netgear",
    "B0:B9:8A": "Netgear",
    "C4:04:15": "Netgear",
    "E0:91:F5": "Netgear",
    "20:E5:2A": "Netgear",
    "00:1E:E1": "Netgear",
    "00:18:E7": "Netgear",
    "5C:F9:38": "Netgear",
    "9C:3D:CF": "Netgear",
    "00:1A:11": "Google, Inc.",
    "F4:F5:D8": "Google, Inc.",
    "00:04:4B-2": "",  # placeholder removed below
}
OUI_DATABASE.pop("00:04:4B-2", None)


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to uppercase colon-separated form.

    Args:
        mac: MAC address in any common format (hyphens, colons, mixed case)

    Returns:
        Normalized MAC string, or the original string if not MAC-shaped.
    """
    if not mac or not MAC_PATTERN.match(mac.strip()):
        return mac or ""
    return mac.strip().replace("-", ":").upper()


def get_oui(mac: str) -> Optional[str]:
    """Extract the OUI prefix from a MAC address.

    Args:
        mac: MAC address in any common format

    Returns:
        Uppercase colon-separated OUI (e.g. "00:1A:2B"), or None.
    """
    normalized = normalize_mac(mac)
    if not normalized or ":" not in normalized:
        return None
    parts = normalized.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        return None
    return ":".join(parts[:3])


def lookup_vendor(mac: str) -> Optional[str]:
    """Look up the vendor for a MAC address.

    Args:
        mac: MAC address in any common format

    Returns:
        Vendor name, or None when the OUI is unknown or the MAC is invalid.
    """
    oui = get_oui(mac)
    if oui is None:
        return None
    return OUI_DATABASE.get(oui)


def lookup_vendor_for_devices(devices: list) -> int:
    """Populate the vendor field on DeviceInfo objects in place.

    Args:
        devices: List of DeviceInfo objects (from netguardian.discovery.scanner)

    Returns:
        Number of devices whose vendor was resolved.
    """
    resolved = 0
    for device in devices:
        if device.mac and not device.vendor:
            vendor = lookup_vendor(device.mac)
            if vendor:
                device.vendor = vendor
                resolved += 1
    return resolved


__all__ = [
    "OUI_DATABASE",
    "normalize_mac",
    "get_oui",
    "lookup_vendor",
    "lookup_vendor_for_devices",
]
