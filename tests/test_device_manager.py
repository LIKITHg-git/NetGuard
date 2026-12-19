"""Tests for DeviceManager inventory operations."""

import os
import shutil
import tempfile
from contextlib import contextmanager
from datetime import datetime

import pytest
from sqlalchemy import inspect

from netguardian.config import AlertConfig, DatabaseConfig, LoggingConfig, NetworkConfig, SecurityConfig, Config
from netguardian.database import (
    Alert, AlertSeverity, AlertType, DatabaseManager, Device, DeviceStatus, DiscoveryRecord,
    clear_database_manager, get_db_session, get_database_manager, init_database, reset_database
)
from netguardian.inventory.device_manager import DeviceManager, _normalize_mac
from netguardian.database.models import DeviceCategory


@contextmanager
def _temp_db_context():
    """Create a temporary database path for testing with proper cleanup."""
    tmpdir = tempfile.mkdtemp()
    db_path = os.path.join(tmpdir, "test.db")
    try:
        yield db_path
    finally:
        # Clear database manager first to close any open connections
        clear_database_manager()
        if os.path.exists(tmpdir):
            shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.fixture
def temp_db():
    """Create a temporary database path for testing."""
    with _temp_db_context() as db_path:
        yield db_path


@pytest.fixture
def test_config(temp_db):
    """Create a test configuration with temporary database."""
    return Config(
        network=NetworkConfig(),
        database=DatabaseConfig(path=temp_db),
        security=SecurityConfig(),
        alerts=AlertConfig(),
        logging=LoggingConfig(),
        demo_mode=True
    )


@pytest.fixture(autouse=True)
def reset_db_manager():
    """Reset DatabaseManager singleton before and after each test for isolation."""
    clear_database_manager()
    yield
    clear_database_manager()


class TestNormalizeMac:
    """Tests for MAC address normalization."""

    def test_normalize_colon_separated(self):
        """Test normalization of colon-separated MAC."""
        result = _normalize_mac("00:1A:2B:3C:4D:5E")
        assert result == "00:1A:2B:3C:4D:5E"

    def test_normalize_lowercase(self):
        """Test normalization of lowercase MAC."""
        result = _normalize_mac("00:1a:2b:3c:4d:5e")
        assert result == "00:1A:2B:3C:4D:5E"

    def test_normalize_mixed_separators(self):
        """Test normalization with mixed separators."""
        result = _normalize_mac("00-1A-2B-3C-4D:5E")
        assert result == "00:1A:2B:3C:4D:5E"

    def test_normalize_cisco_dot(self):
        """Test normalization of Cisco dot format."""
        result = _normalize_mac("001A.2B3C.4D5E")
        assert result == "00:1A:2B:3C:4D:5E"

    def test_normalize_bare_hex(self):
        """Test normalization of bare hex."""
        result = _normalize_mac("001a2b3c4d5e")
        assert result == "00:1A:2B:3C:4D:5E"

    def test_normalize_empty(self):
        """Test that empty MAC raises ValueError."""
        with pytest.raises(ValueError):
            _normalize_mac("")

    def test_normalize_whitespace(self):
        """Test that whitespace-only MAC raises ValueError."""
        with pytest.raises(ValueError):
            _normalize_mac("   ")

    def test_normalize_invalid(self):
        """Test that invalid MAC raises ValueError."""
        with pytest.raises(ValueError):
            _normalize_mac("gg:hh:ii:jj:kk:ll")

    def test_normalize_too_short(self):
        """Test that too-short MAC raises ValueError."""
        with pytest.raises(ValueError):
            _normalize_mac("00:1A:2B:3C:4D")


class TestDeviceManager:
    """Tests for DeviceManager operations."""

    def test_add_new_device(self, test_config, temp_db):
        """Test adding a new device to the inventory."""
        init_database(test_config)
        manager = DeviceManager()

        device = manager.add_device(
            ip="192.168.1.100",
            mac="00:1A:2B:3C:4D:5E",
            hostname="my-laptop",
            vendor="Apple Inc."
        )

        assert device.ip == "192.168.1.100"
        assert device.mac == "00:1A:2B:3C:4D:5E"
        assert device.hostname == "my-laptop"
        assert device.vendor == "Apple Inc."
        assert device.is_trusted is False
        assert device.category == "unknown"
        assert device.first_seen is not None
        assert device.last_seen is not None

    def test_add_duplicate_device_updates(self, test_config, temp_db):
        """Test that rediscovering the same MAC updates the record."""
        init_database(test_config)
        manager = DeviceManager()

        # First discovery
        device1 = manager.add_device(
            ip="192.168.1.100",
            mac="00:1A:2B:3C:4D:5E",
            hostname="my-laptop",
            vendor="Apple Inc."
        )

        # Second discovery with different info
        device2 = manager.add_device(
            ip="192.168.1.101",
            mac="00:1A:2B:3C:4D:5E",
            hostname="my-laptop-updated",
            vendor="Apple Inc. updated"
        )

        # Same device record updated - re-query database for fresh state
        # device1 may have stale attributes from closed session
        fresh = manager.get_device_by_mac("00:1A:2B:3C:4D:5E")
        assert fresh is not None
        assert fresh.ip == "192.168.1.101", f"Expected 192.168.1.101 but got {fresh.ip}"
        assert fresh.hostname == "my-laptop-updated", f"Expected 'my-laptop-updated' but got {fresh.hostname}"
        assert fresh.vendor == "Apple Inc. updated"

        # first_seen should be preserved from first discovery
        assert fresh.first_seen is not None
        # last_seen should be updated to second discovery
        assert fresh.last_seen is not None

    def test_get_device_by_id(self, test_config, temp_db):
        """Test retrieving a device by ID."""
        init_database(test_config)
        manager = DeviceManager()

        device = manager.add_device(
            ip="192.168.1.200",
            mac="00:1A:2B:3C:4E:6F",
            hostname="test-pc"
        )

        retrieved = manager.get_device(device.id)
        assert retrieved is not None
        assert retrieved.ip == "192.168.1.200"
        assert retrieved.mac == "00:1A:2B:3C:4E:6F"

    def test_get_device_by_mac(self, test_config, temp_db):
        """Test retrieving a device by MAC address."""
        init_database(test_config)
        manager = DeviceManager()

        manager.add_device(
            ip="192.168.1.200",
            mac="00:1A:2B:3C:4E:6F",
            hostname="test-pc"
        )

        retrieved = manager.get_device_by_mac("00:1a:2b:3c:4e:6f")
        assert retrieved is not None
        assert retrieved.ip == "192.168.1.200"
        assert retrieved.hostname == "test-pc"

    def test_get_device_by_mac_not_found(self, test_config, temp_db):
        """Test that getting a non-existent MAC returns None."""
        init_database(test_config)
        manager = DeviceManager()

        retrieved = manager.get_device_by_mac("00:1A:2B:3C:4D:5E")
        assert retrieved is None

    def test_get_all_devices(self, test_config, temp_db):
        """Test retrieving all devices."""
        init_database(test_config)
        manager = DeviceManager()

        # Add some devices
        manager.add_device(ip="192.168.1.1", mac="00:00:00:00:00:01", hostname="device1")
        manager.add_device(ip="192.168.1.2", mac="00:00:00:00:00:02", hostname="device2")
        manager.add_device(ip="192.168.1.3", mac="00:00:00:00:00:03", hostname="device3")

        all_devices = manager.get_all_devices()
        assert len(all_devices) == 3
        # Should be ordered by last_seen descending
        assert all_devices[0].ip == "192.168.1.3"

    def test_update_device_ip(self, test_config, temp_db):
        """Test updating a device's IP address."""
        init_database(test_config)
        manager = DeviceManager()

        device = manager.add_device(
            ip="192.168.1.50",
            mac="00:1A:2B:3C:4E:70",
            hostname="router"
        )

        updated = manager.update_device(
            device_id=device.id,
            ip="192.168.1.200"
        )

        assert updated.ip == "192.168.1.200"
        # hostname should be preserved
        assert updated.hostname == "router"

    def test_update_device_preserves_hostname(self, test_config, temp_db):
        """Test that updating IP preserves existing hostname."""
        init_database(test_config)
        manager = DeviceManager()

        device = manager.add_device(
            ip="192.168.1.50",
            mac="00:1A:2B:3C:4E:71",
            hostname="my-router"
        )

        # Update only IP
        updated = manager.update_device(
            device_id=device.id,
            ip="192.168.1.100"
        )

        assert updated.ip == "192.168.1.100"
        assert updated.hostname == "my-router"
        # last_seen should be updated
        assert updated.last_seen is not None

    def test_update_device_preserves_trusted(self, test_config, temp_db):
        """Test that updating a device preserves trusted status."""
        init_database(test_config)
        manager = DeviceManager()

        device = manager.add_device(
            ip="192.168.1.50",
            mac="00:1A:2B:3C:4E:72",
            hostname="trusted-device"
        )
        # Manually set as trusted
        with get_db_session() as session:
            db_device = session.query(Device).filter_by(id=device.id).first()
            db_device.is_trusted = True
            session.commit()

        # Update should preserve trusted status
        updated = manager.update_device(
            device_id=device.id,
            ip="192.168.1.100"
        )
        assert updated.is_trusted is True

    def test_update_device_preserves_first_seen(self, test_config, temp_db):
        """Test that first_seen is preserved on update."""
        init_database(test_config)
        manager = DeviceManager()

        device = manager.add_device(
            ip="192.168.1.50",
            mac="00:1A:2B:3C:4E:73",
            hostname="device"
        )

        # Update the device
        updated = manager.update_device(
            device_id=device.id,
            ip="192.168.1.100"
        )

        # first_seen should be the same as original
        assert updated.first_seen == device.first_seen

    def test_delete_device(self, test_config, temp_db):
        """Test deleting a device."""
        init_database(test_config)
        manager = DeviceManager()

        device = manager.add_device(
            ip="192.168.1.50",
            mac="00:1A:2B:3C:4E:74",
            hostname="to-delete"
        )

        result = manager.delete_device(device.id)
        assert result is True

        # Device should no longer be retrievable
        retrieved = manager.get_device(device.id)
        assert retrieved is None

    def test_delete_device_not_found(self, test_config, temp_db):
        """Test that deleting a non-existent device raises ValueError."""
        init_database(test_config)
        manager = DeviceManager()

        with pytest.raises(ValueError, match="Device not found"):
            manager.delete_device("non-existent-id")

    def test_missing_mac_handled_safely(self, test_config, temp_db):
        """Test that missing/invalid MAC raises ValueError in add_device."""
        init_database(test_config)
        manager = DeviceManager()

        # These should raise ValueError due to invalid MAC
        with pytest.raises(ValueError):
            manager.add_device(
                ip="192.168.1.1",
                mac="",
            )
        with pytest.raises(ValueError):
            manager.add_device(
                ip="192.168.1.1",
                mac="   ",
            )
        with pytest.raises(ValueError):
            manager.add_device(
                ip="192.168.1.1",
                mac="invalid",
            )

    def test_rediscover_preserves_category(self, test_config, temp_db):
        """Test that rediscovering a device preserves its category."""
        init_database(test_config)
        manager = DeviceManager()

        device = manager.add_device(
            ip="192.168.1.50",
            mac="00:1A:2B:3C:4E:75",
            hostname="device",
            vendor="Test Vendor"
        )
        # Set category explicitly
        with get_db_session() as session:
            db_device = session.query(Device).filter_by(id=device.id).first()
            db_device.category = DeviceCategory.COMPUTER.value
            session.commit()

        # Rediscover with different IP
        rediscovered = manager.add_device(
            ip="192.168.1.200",
            mac="00:1A:2B:3C:4E:75",
            hostname="device-rediscovered"
        )

        assert rediscovered.category == DeviceCategory.COMPUTER.value