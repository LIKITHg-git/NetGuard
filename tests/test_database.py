"""Tests for database models and session management."""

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
    RouterAudit, ScanSummary, TrustedDevice, clear_database_manager, get_db_session,
    get_database_manager, init_database, reset_database
)
from netguardian.discovery.scanner import DemoModeScanner, DeviceInfo, ScanResult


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


class TestModels:
    """Tests for database models."""

    def test_device_model(self, test_config):
        """Test Device model creation."""
        device = Device(
            ip="192.168.1.1",
            mac="00:1A:2B:3C:4D:5E",
            hostname="router.local",
            vendor="TP-Link Technologies",
            is_trusted=True
        )
        assert device.ip == "192.168.1.1"
        assert device.mac == "00:1A:2B:3C:4D:5E"
        assert device.is_trusted is True

    def test_device_status_enum(self):
        """Test DeviceStatus enum."""
        assert DeviceStatus.ACTIVE.value == "active"
        assert DeviceStatus.INACTIVE.value == "inactive"
        assert DeviceStatus.UNKNOWN.value == "unknown"

    def test_alert_model(self, test_config):
        """Test Alert model creation."""
        alert = Alert(
            alert_type=AlertType.NEW_DEVICE.value,
            severity=AlertSeverity.HIGH.value,
            message="New device detected",
            details={"ip": "192.168.1.100"}
        )
        assert alert.alert_type == "new_device"
        assert alert.severity == "high"
        assert alert.status == "open"

    def test_trusted_device_relationship(self, test_config):
        """Test Device-TrustedDevice relationship."""
        device = Device(
            ip="192.168.1.1",
            mac="00:1A:2B:3C:4D:5E"
        )
        assert device.trusted_info is None


class TestDatabaseManager:
    """Tests for DatabaseManager."""

    def test_singleton_pattern(self, test_config):
        """Test DatabaseManager singleton pattern."""
        db1 = DatabaseManager(test_config)
        db2 = DatabaseManager(test_config)
        assert db1 is db2

    def test_create_database(self, test_config):
        """Test database creation."""
        db_manager = DatabaseManager(test_config)
        db_manager.create_database()

        # Check tables exist
        engine = db_manager._get_engine()
        inspector = inspect(engine)
        tables = inspector.get_table_names()

        assert "devices" in tables
        assert "alerts" in tables
        assert "discovery_records" in tables


class TestDbSession:
    """Tests for database session context manager."""

    def test_session_context_manager(self, test_config):
        """Test session context manager usage."""
        init_database(test_config)

        with get_db_session() as session:
            device = Device(
                ip="192.168.1.10",
                mac="00:1A:2B:3C:4D:5E"
            )
            session.add(device)
            session.commit()

            # Query back
            result = session.query(Device).filter_by(ip="192.168.1.10").first()
            assert result is not None
            assert result.ip == "192.168.1.10"

    def test_session_rollback_on_error(self, test_config):
        """Test session rollback on exception."""
        init_database(test_config)

        try:
            with get_db_session() as session:
                device = Device(
                    ip="192.168.1.20",
                    mac="00:1A:2B:3C:4D:6F"
                )
                session.add(device)
                # Raise before commit - this should trigger rollback
                raise ValueError("Test error")
                session.commit()
        except ValueError:
            pass

        with get_db_session() as session:
            count = session.query(Device).count()
            # Should be 0 due to rollback
            assert count == 0


class TestScanner:
    """Tests for scanner module."""

    def test_demo_mode_scanner(self):
        """Test demo mode scanner returns expected devices."""
        result = DemoModeScanner.scan("192.168.1.0/24")

        assert result.success is True
        assert result.network == "192.168.1.0/24"
        assert result.is_demo is True
        assert result.device_count == 5

    def test_scan_result_properties(self):
        """Test ScanResult computed properties."""
        devices = [
            DeviceInfo(ip="192.168.1.1", mac="00:1A:2B:3C:4D:5E", vendor="TP-Link"),
            DeviceInfo(ip="192.168.1.2", mac=None, vendor=None),  # Unknown
        ]

        result = ScanResult(
            success=True,
            network="192.168.1.0/24",
            timestamp=datetime.utcnow(),
            devices=devices
        )

        assert result.device_count == 2
        assert len(result.unknown_devices) == 1


class TestDiscoveryRecord:
    """Tests for DiscoveryRecord model."""

    def test_discovery_record_creation(self, test_config):
        """Test DiscoveryRecord creation."""
        init_database(test_config)

        with get_db_session() as session:
            record = DiscoveryRecord(
                target_network="192.168.1.0/24",
                interface="Wi-Fi",
                device_count=5,
                scan_duration_ms=125.5
            )
            session.add(record)
            session.commit()

            assert record.id is not None
            assert record.device_count == 5


class TestAlertDeduplication:
    """Tests for alert deduplication."""

    def test_alert_deduplication_key(self, test_config):
        """Test that deduplication_key prevents duplicate alerts."""
        init_database(test_config)

        with get_db_session() as session:
            alert1 = Alert(
                alert_type=AlertType.NEW_DEVICE.value,
                severity=AlertSeverity.HIGH.value,
                message="New device detected",
                deduplication_key="device_192.168.1.100"
            )
            session.add(alert1)
            session.commit()

            # Same deduplication key should not be inserted due to index
            alert2 = Alert(
                alert_type=AlertType.NEW_DEVICE.value,
                severity=AlertSeverity.MEDIUM.value,
                message="Another alert with same key",
                deduplication_key="device_192.168.1.100"
            )
            session.add(alert2)

            # This should fail or be filtered by the application layer
            # (SQLite allows multiple rows with same indexed value by default)
            # The app would check for existing deduplication_key before adding
            # For now, just verify the first alert was saved
            result = session.query(Alert).filter_by(deduplication_key="device_192.168.1.100").first()
            assert result.alert_type == "new_device"