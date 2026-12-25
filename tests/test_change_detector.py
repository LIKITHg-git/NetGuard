"""Tests for ChangeDetector restart baseline and demo-mode isolation."""

import os
import shutil
import tempfile
from contextlib import contextmanager
from datetime import datetime

import pytest

from netguardian.config import AlertConfig, DatabaseConfig, LoggingConfig, NetworkConfig, SecurityConfig, Config
from netguardian.database import (
    DatabaseManager, Device, DeviceStatus, init_database, clear_database_manager, get_db_session
)
from netguardian.monitoring.change_detector import ChangeDetector, ChangeScope


@contextmanager
def _temp_db_context():
    tmpdir = tempfile.mkdtemp()
    db_path = os.path.join(tmpdir, "test.db")
    try:
        yield db_path
    finally:
        clear_database_manager()
        if os.path.exists(tmpdir):
            shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.fixture
def temp_db():
    with _temp_db_context() as db_path:
        yield db_path


@pytest.fixture
def test_config(temp_db):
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
    clear_database_manager()
    yield
    clear_database_manager()


class TestChangeDetectorRestartBaseline:
    """Tests for ChangeDetector restart baseline initialization from DB."""

    def test_restart_baseline_initialization_no_new_device(self, test_config, temp_db):
        """Test that devices already in DB are not treated as new devices after restart."""
        init_database(test_config)

        # 1. Populate DB with an existing device (simulating prior run)
        with get_db_session() as session:
            device = Device(
                ip="192.168.1.50",
                mac="AA:BB:CC:DD:EE:FF",
                hostname="existing-device.local",
                vendor="Test Vendor",
                is_trusted=False
            )
            session.add(device)
            session.commit()

        # 2. Create a fresh ChangeDetector instance (simulating application restart)
        detector = ChangeDetector()
        detector.reset_all()

        # 3. Scan with the same device present
        current_devices = [
            Device(
                ip="192.168.1.50",
                mac="AA:BB:CC:DD:EE:FF",
                hostname="existing-device.local",
                vendor="Test Vendor",
                is_trusted=False
            )
        ]

        changes = detector.detect_changes(current_devices=current_devices)

        # 4. Since device is in DB baseline, NO new_device event should be triggered
        # (trust_changed events may still fire if is_trusted differs, but that's expected)
        new_device_events = [c for c in changes if c["event_type"] == "new_device"]
        assert len(new_device_events) == 0, (
            f"Expected 0 new_device events (device in baseline), got {new_device_events}"
        )

    def test_truly_new_device_after_restart(self, test_config, temp_db):
        """Test that devices NOT in DB are correctly detected as new after restart."""
        init_database(test_config)

        # 1. Populate DB with one device
        with get_db_session() as session:
            device1 = Device(
                ip="192.168.1.50",
                mac="AA:BB:CC:DD:EE:FF",
                hostname="device1.local",
                vendor="Test Vendor",
                is_trusted=False
            )
            session.add(device1)
            session.commit()

        detector = ChangeDetector()
        detector.reset_all()

        # 2. Scan with device1 (in DB) AND device2 (not in DB)
        current_devices = [
            Device(
                ip="192.168.1.50",
                mac="AA:BB:CC:DD:EE:FF",
                hostname="device1.local",
                vendor="Test Vendor",
                is_trusted=False
            ),
            Device(
                ip="192.168.1.51",
                mac="11:22:33:44:55:66",
                hostname="device2-new.local",
                vendor="Unknown Vendor",
                is_trusted=False
            )
        ]

        changes = detector.detect_changes(current_devices=current_devices)

        # 3. Only device2 should trigger a new_device event (not device1)
        new_device_events = [c for c in changes if c["event_type"] == "new_device"]
        assert len(new_device_events) == 1, (
            f"Expected 1 new_device event, got {len(new_device_events)}: {changes}"
        )
        assert new_device_events[0]["device"].mac == "11:22:33:44:55:66"


class TestChangeDetectorDemoModeIsolation:
    """Tests for demo-mode isolation in ChangeDetector."""

    def test_demo_mode_bypasses_change_detection(self, test_config, temp_db):
        """Test that demo mode scans do not generate change events or contaminate baseline."""
        init_database(test_config)

        detector = ChangeDetector()
        detector.reset_all()

        # 1. Run a demo scan with demo_mode=True
        demo_devices = [
            Device(ip="192.168.1.1", mac="00:1A:2B:3C:4D:5E", hostname="demo-router")
        ]

        changes = detector.detect_changes(current_devices=demo_devices, demo_mode=True)

        # Demo mode must produce 0 changes
        assert len(changes) == 0
        # Demo mode must not populate baseline
        assert len(detector.get_scope_info()) == 0

    def test_demo_mode_does_not_contaminate_real_baseline(self, test_config, temp_db):
        """Test that running a demo scan does not affect subsequent real scans."""
        init_database(test_config)

        detector = ChangeDetector()
        detector.reset_all()

        scope = ChangeScope("default")

        # 1. Run demo scan
        demo_devices = [
            Device(ip="192.168.1.1", mac="AA:BB:CC:DD:EE:FF", hostname="demo-dev")
        ]
        detector.detect_changes(current_devices=demo_devices, scope=scope, demo_mode=True)

        # 2. Run real scan with real devices
        real_devices = [
            Device(ip="192.168.1.10", mac="11:22:33:44:55:66", hostname="real-dev")
        ]
        changes = detector.detect_changes(current_devices=real_devices, scope=scope, demo_mode=False)

        # Since baseline was empty (demo didn't populate it), real-dev should be detected as new_device
        assert len(changes) == 1
        assert changes[0]["event_type"] == "new_device"
        assert changes[0]["device"].mac == "11:22:33:44:55:66"
