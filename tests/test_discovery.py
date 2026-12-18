"""Tests for network discovery module."""

import pytest
from netguardian.discovery.scanner import (
    DeviceInfo,
    ScanResult,
    DiscoveryError,
    DemoModeScanner,
    NetworkScanner,
    detect_platform,
)


def test_device_info_equality():
    """Test DeviceInfo equality and hashing based on IP."""
    d1 = DeviceInfo(ip="192.168.1.1", mac="00:11:22:33:44:55", hostname="router")
    d2 = DeviceInfo(ip="192.168.1.1", mac="FF:FF:FF:FF:FF:FF", hostname="other")
    d3 = DeviceInfo(ip="192.168.1.2", mac="00:11:22:33:44:55", hostname="router")

    assert d1 == d2
    assert d1 != d3
    assert len({d1, d2, d3}) == 2


def test_scan_result_properties():
    """Test ScanResult property accessors."""
    d1 = DeviceInfo(ip="192.168.1.1", vendor="TP-Link")
    d2 = DeviceInfo(ip="192.168.1.2", vendor=None)

    result = ScanResult(
        success=True,
        network="192.168.1.0/24",
        timestamp=None,
        devices=[d1, d2]
    )

    assert result.device_count == 2
    assert len(result.trusted_devices) == 2
    assert len(result.unknown_devices) == 1


def test_demo_mode_scanner():
    """Test DemoModeScanner returns valid demo devices."""
    result = DemoModeScanner.scan("192.168.1.0/24")
    assert result.success is True
    assert result.is_demo is True
    assert len(result.devices) > 0
    assert result.network == "192.168.1.0/24"


def test_network_scanner_demo_mode():
    """Test NetworkScanner with demo mode enabled."""
    scanner = NetworkScanner()
    scanner.demo_mode = True
    result = scanner.scan("192.168.1.0/24")
    assert result.success is True
    assert result.is_demo is True
    assert len(result.devices) > 0


def test_detect_platform():
    """Test platform detection returns valid PlatformType."""
    platform_type = detect_platform()
    assert platform_type is not None


def test_normalize_mac():
    """Test MAC normalization across common formats."""
    from netguardian.discovery.vendor_lookup import normalize_mac

    assert normalize_mac("00:1a:2b:3c:4d:5e") == "00:1A:2B:3C:4D:5E"
    assert normalize_mac("00-1A-2B-3C-4D-5E") == "00:1A:2B:3C:4D:5E"
    assert normalize_mac("  00:1A:2B:3C:4D:5E ") == "00:1A:2B:3C:4D:5E"
    assert normalize_mac("") == ""
    assert normalize_mac("not-a-mac") == "not-a-mac"


def test_get_oui():
    """Test OUI extraction from MAC addresses."""
    from netguardian.discovery.vendor_lookup import get_oui

    assert get_oui("00:1A:2B:3C:4D:5E") == "00:1A:2B"
    assert get_oui("00-1a-2b-3c-4d-5e") == "00:1A:2B"
    assert get_oui("invalid") is None
    assert get_oui("") is None


def test_lookup_vendor():
    """Test vendor lookup against the bundled OUI database."""
    from netguardian.discovery.vendor_lookup import lookup_vendor

    assert lookup_vendor("00:1A:2B:3C:4D:5E") == "TP-Link Technologies"
    assert lookup_vendor("b8:27:eb:11:22:33") == "Raspberry Pi Foundation"
    assert lookup_vendor("00:11:22:33:44:55") is None
    assert lookup_vendor("garbage") is None


def test_lookup_vendor_for_devices():
    """Test in-place vendor resolution for DeviceInfo lists."""
    from netguardian.discovery.vendor_lookup import lookup_vendor_for_devices

    devices = [
        DeviceInfo(ip="192.168.1.1", mac="00:1A:2B:3C:4D:5E", vendor=None),
        DeviceInfo(ip="192.168.1.2", mac="B8:27:EB:8C:4D:2F", vendor=None),
        DeviceInfo(ip="192.168.1.3", mac="00:11:22:33:44:55", vendor=None),
        DeviceInfo(ip="192.168.1.4", mac=None, vendor=None),
        DeviceInfo(ip="192.168.1.5", mac="A4:52:64:3D:5E:8C", vendor="Pre-set"),
    ]

    resolved = lookup_vendor_for_devices(devices)

    assert resolved == 2
    assert devices[0].vendor == "TP-Link Technologies"
    assert devices[1].vendor == "Raspberry Pi Foundation"
    assert devices[2].vendor is None
    assert devices[3].vendor is None
    assert devices[4].vendor == "Pre-set"
