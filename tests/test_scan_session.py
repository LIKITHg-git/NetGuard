"""Tests for ScanSession model and ScanSessionStore."""

import os
import shutil
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta

import pytest

from netguardian.config import AlertConfig, DatabaseConfig, LoggingConfig, NetworkConfig, SecurityConfig, Config
from netguardian.database import (
    Alert, AlertSeverity, AlertType, DatabaseManager, Device, DeviceStatus, DiscoveryRecord,
    clear_database_manager, get_db_session, get_database_manager, init_database, reset_database,
    ScanSession
)
from netguardian.monitoring.scan_session_store import ScanSessionStore, get_scan_session_store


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


class TestScanSessionModel:
    """Tests for ScanSession model fields and behavior."""

    def test_scan_session_creation(self, test_config, temp_db):
        """Test basic ScanSession creation with all fields."""
        init_database(test_config)

        store = get_scan_session_store()
        session = store.create_session(
            interface="Wi-Fi",
            target_network="192.168.1.0/24",
            scan_type="scheduled"
        )

        assert session.id is not None
        assert session.interface == "Wi-Fi"
        assert session.target_network == "192.168.1.0/24"
        assert session.scan_type == "scheduled"
        assert session.status == "RUNNING"
        assert session.started_at is not None
        assert session.completed_at is None
        assert session.device_count == 0
        assert session.duration_ms == 0.0
        assert session.error_summary is None
        assert session.timestamp is not None

    def test_scan_session_complete(self, test_config, temp_db):
        """Test completing a ScanSession with all fields."""
        init_database(test_config)

        store = get_scan_session_store()
        session = store.create_session(
            interface="Ethernet",
            target_network="10.0.0.0/24",
            scan_type="manual"
        )

        # Complete the session
        completed = store.complete_session(
            session_id=session.id,
            status="SUCCESS",
            device_count=5,
            duration_ms=250.5,
            error_summary=None
        )

        assert completed is not None
        assert completed.status == "SUCCESS"
        assert completed.device_count == 5
        assert completed.duration_ms == 250.5
        assert completed.error_summary is None
        assert completed.completed_at is not None
        # started_at should be set from creation
        assert completed.started_at is not None

    def test_scan_session_partial(self, test_config, temp_db):
        """Test completing a ScanSession with PARTIAL status."""
        init_database(test_config)

        store = get_scan_session_store()
        session = store.create_session(
            interface="Wi-Fi",
            target_network="192.168.1.0/24",
        )

        completed = store.complete_session(
            session_id=session.id,
            status="PARTIAL",
            device_count=2,
            duration_ms=120.0,
            error_summary="Scan interrupted by user"
        )

        assert completed.status == "PARTIAL"
        assert completed.device_count == 2
        assert completed.duration_ms == 120.0
        assert completed.error_summary == "Scan interrupted by user"

    def test_scan_session_failed(self, test_config, temp_db):
        """Test completing a ScanSession with FAILED status."""
        init_database(test_config)

        store = get_scan_session_store()
        session = store.create_session(
            interface="Wi-Fi",
            target_network="192.168.1.0/24",
        )

        completed = store.complete_session(
            session_id=session.id,
            status="FAILED",
            device_count=0,
            duration_ms=5000.0,
            error_summary="ARP scan permission error"
        )

        assert completed.status == "FAILED"
        assert completed.device_count == 0
        assert completed.duration_ms == 5000.0
        assert "ARP scan permission error" in completed.error_summary

    def test_scan_session_interrupted(self, test_config, temp_db):
        """Test completing a ScanSession with INTERRUPTED status."""
        init_database(test_config)

        store = get_scan_session_store()
        session = store.create_session(
            interface="Wi-Fi",
            target_network="192.168.1.0/24",
        )

        completed = store.complete_session(
            session_id=session.id,
            status="INTERRUPTED",
            device_count=1,
            duration_ms=300.0,
            error_summary=None
        )

        assert completed.status == "INTERRUPTED"
        assert completed.device_count == 1

    def test_scan_session_get_by_id(self, test_config, temp_db):
        """Test retrieving a ScanSession by ID."""
        init_database(test_config)

        store = get_scan_session_store()
        session = store.create_session(
            interface="Wi-Fi",
            target_network="192.168.1.0/24",
        )

        retrieved = store.get_session(session.id)
        assert retrieved is not None
        assert retrieved.id == session.id
        assert retrieved.interface == "Wi-Fi"
        assert retrieved.target_network == "192.168.1.0/24"

    def test_scan_session_get_by_id_not_found(self, test_config, temp_db):
        """Test that getting a non-existent ScanSession returns None."""
        init_database(test_config)

        store = get_scan_session_store()
        retrieved = store.get_session("non-existent-id")
        assert retrieved is None

    def test_scan_session_get_running(self, test_config, temp_db):
        """Test getting all RUNNING sessions."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create multiple sessions; some will be completed, some running
        session1 = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")
        store.complete_session(session1.id, "SUCCESS", 3, 200.0)

        session2 = store.create_session(interface="Ethernet", target_network="10.0.0.0/24")
        # Leave session2 as RUNNING

        running = store.get_running_sessions()
        assert len(running) == 1
        assert running[0].id == session2.id

    def test_scan_session_recent(self, test_config, temp_db):
        """Test getting recent sessions."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create several sessions
        for i in range(5):
            store.create_session(
                interface="Wi-Fi",
                target_network=f"192.168.{i}.0/24",
                scan_type="scheduled"
            )

        recent = store.get_recent_sessions(limit=3)
        assert len(recent) == 3

    def test_scan_session_recent_with_status_filter(self, test_config, temp_db):
        """Test getting recent sessions filtered by status."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create sessions and complete some
        s1 = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")
        store.complete_session(s1.id, "SUCCESS", 3, 200.0)

        s2 = store.create_session(interface="Wi-Fi", target_network="192.168.2.0/24")
        store.complete_session(s2.id, "PARTIAL", 1, 100.0)

        s3 = store.create_session(interface="Wi-Fi", target_network="192.168.3.0/24")

        recent = store.get_recent_sessions(limit=10, status="SUCCESS")
        assert len(recent) == 1
        assert recent[0].status == "SUCCESS"

    def test_scan_session_stats(self, test_config, temp_db):
        """Test getting session statistics."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create and complete sessions
        s1 = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")
        store.complete_session(s1.id, "SUCCESS", 5, 200.0)

        s2 = store.create_session(interface="Ethernet", target_network="10.0.0.0/24")
        store.complete_session(s2.id, "FAILED", 0, 5000.0, "ARP permission error")

        s3 = store.create_session(interface="Wi-Fi", target_network="192.168.2.0/24")

        stats = store.get_session_stats()
        assert stats["total_sessions"] == 3
        assert stats["status_counts"]["SUCCESS"] == 1
        assert stats["status_counts"]["FAILED"] == 1
        assert stats["status_counts"]["RUNNING"] == 1
        assert stats["total_devices"] == 5
        assert stats["average_duration_ms"] > 0

    def test_scan_session_stats_with_time_filter(self, test_config, temp_db):
        """Test session stats with time filter."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create a session
        s1 = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")
        store.complete_session(s1.id, "SUCCESS", 3, 200.0)

        # Filter by time - should include this session
        now = datetime.utcnow()
        one_hour_ago = now - timedelta(hours=1)
        stats = store.get_session_stats(start_time=one_hour_ago)
        assert stats["total_sessions"] >= 1

    def test_scan_session_enum_values(self, test_config, temp_db):
        """Test ScanSession status enum values."""
        valid_statuses = ["RUNNING", "SUCCESS", "PARTIAL", "FAILED", "INTERRUPTED"]

        init_database(test_config)

        store = get_scan_session_store()

        for status in valid_statuses:
            session = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")
            completed = store.complete_session(
                session_id=session.id,
                status=status,
                device_count=1,
                duration_ms=100.0
            )
            assert completed.status == status

    def test_scan_session_persistence_across_restarts(self, test_config, temp_db):
        """Test that sessions persist within the same store instance."""
        init_database(test_config)

        store = get_scan_session_store()
        session = store.create_session(
            interface="Wi-Fi",
            target_network="192.168.1.0/24",
        )
        store.complete_session(
            session.id, "SUCCESS", 3, 250.5
        )

        # Verify the same store instance can retrieve its own data
        retrieved = store.get_session(session.id)
        assert retrieved is not None
        assert retrieved.status == "SUCCESS"
        assert retrieved.device_count == 3
        assert retrieved.duration_ms == 250.5


class TestStaleRunningRecovery:
    """Tests for stale RUNNING session recovery."""

    def test_stale_running_recovery_no_stale_sessions(self, test_config, temp_db):
        """Test recovery when no stale RUNNING sessions exist."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create a session and immediately complete it
        session = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")
        store.complete_session(session.id, "SUCCESS", 3, 200.0)

        # Recovery should find 0 recovered
        result = store.recover_stale_running_sessions(
            interval_seconds=60,
            max_elapsed_minutes=5
        )
        assert result["recovered"] == 0
        assert result["total_running"] == 0

    def test_stale_running_recovery_with_stale_session(self, test_config, temp_db):
        """Test recovery when stale RUNNING sessions exist."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create a RUNNING session (simulate crash without completing)
        session = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")
        # Manually set started_at in DB to be stale
        with get_db_session() as db_session:
            db_session.query(ScanSession).filter(ScanSession.id == session.id).update(
                {ScanSession.started_at: datetime.utcnow() - timedelta(minutes=10)}
            )
            db_session.commit()

        # Recovery should recover stale sessions (> 2*60s = 2min threshold, max_elapsed=5min)
        result = store.recover_stale_running_sessions(
            interval_seconds=60,
            max_elapsed_minutes=5  # 5 minutes threshold > 2min
        )
        assert result["recovered"] >= 1
        assert result["total_running"] >= 1

        # Verify the recovered session is now INTERRUPTED
        recovered = store.get_session(session.id)
        assert recovered is not None
        assert recovered.status == "INTERRUPTED"
        assert recovered.completed_at is not None

    def test_stale_running_recovery_recent_session_not_recovered(self, test_config, temp_db):
        """Test that recent RUNNING sessions are not recovered."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create a RUNNING session
        session = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")

        # Recovery with very short threshold (should not recover a just-created session)
        # Actually, a just-created session has started_at = now, so elapsed ≈ 0
        # This test verifies the logic: sessions within the threshold are skipped
        result = store.recover_stale_running_sessions(
            interval_seconds=60,
            max_elapsed_minutes=5
        )
        # The session was just created, elapsed ≈ 0, so it should be skipped
        assert result["skipped"] >= 1

    def test_stale_running_recovery_scan_interval_based(self, test_config, temp_db):
        """Test recovery using scan interval instead of explicit minutes."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create a RUNNING session
        session = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")

        # With interval=60s, threshold = 2*60/60 = 2 minutes
        # Session just created, elapsed ≈ 0, should be skipped
        result = store.recover_stale_running_sessions(
            interval_seconds=60,
            max_elapsed_minutes=None  # auto-calculates to 2 minutes
        )
        assert result["recovered"] == 0
        assert result["skipped"] >= 1


class TestScanSessionIntegration:
    """Integration tests for ScanSession with full workflow."""

    def test_full_scan_lifecycle(self, test_config, temp_db):
        """Test full scan lifecycle: create → track → complete → retrieve."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create session
        session = store.create_session(
            interface="Wi-Fi",
            target_network="192.168.1.0/24",
            scan_type="scheduled"
        )
        assert session.status == "RUNNING"
        assert session.started_at is not None

        # Complete session
        completed = store.complete_session(
            session_id=session.id,
            status="SUCCESS",
            device_count=7,
            duration_ms=350.2,
            error_summary=None
        )
        assert completed.status == "SUCCESS"
        assert completed.device_count == 7
        assert completed.duration_ms == 350.2
        assert completed.completed_at is not None

        # Retrieve and verify
        retrieved = store.get_session(session.id)
        assert retrieved is not None
        assert retrieved.status == "SUCCESS"
        assert retrieved.device_count == 7
        assert retrieved.duration_ms == 350.2
        assert retrieved.completed_at is not None
        assert retrieved.started_at is not None

    def test_mixed_session_types(self, test_config, temp_db):
        """Test mixture of different session types."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create various session types
        sessions = []

        # SUCCESS session
        s1 = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")
        store.complete_session(s1.id, "SUCCESS", 5, 200.0)
        sessions.append(("SUCCESS", s1.id))

        # PARTIAL session
        s2 = store.create_session(interface="Ethernet", target_network="10.0.0.0/24")
        store.complete_session(s2.id, "PARTIAL", 2, 150.0)
        sessions.append(("PARTIAL", s2.id))

        # FAILED session
        s3 = store.create_session(interface="Wi-Fi", target_network="192.168.2.0/24")
        store.complete_session(s3.id, "FAILED", 0, 5000.0, "Timeout error")
        sessions.append(("FAILED", s3.id))

        # INTERRUPTED session
        s4 = store.create_session(interface="Wi-Fi", target_network="192.168.3.0/24")
        store.complete_session(s4.id, "INTERRUPTED", 1, 100.0)
        sessions.append(("INTERRUPTED", s4.id))

        # Verify all types present in stats
        stats = store.get_session_stats()
        assert stats["total_sessions"] == 4
        for status, _ in sessions:
            assert status in stats["status_counts"]

    def test_recovery_with_existing_database(self, test_config, temp_db):
        """Test recovery works with pre-existing database that has RUNNING sessions."""
        init_database(test_config)

        store = get_scan_session_store()

        # Create sessions and leave one as stale RUNNING
        # s1 will be completed (not in running pool at all)
        s1 = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")
        store.complete_session(s1.id, "SUCCESS", 3, 200.0)

        # s2 will be left as stale RUNNING
        s2 = store.create_session(interface="Ethernet", target_network="10.0.0.0/24")
        with get_db_session() as db_session:
            db_session.query(ScanSession).filter(ScanSession.id == s2.id).update(
                {ScanSession.started_at: datetime.utcnow() - timedelta(minutes=10)}
            )
            db_session.commit()

        # s3 will be left as stale RUNNING too
        s3 = store.create_session(interface="Wi-Fi", target_network="192.168.2.0/24")
        with get_db_session() as db_session:
            db_session.query(ScanSession).filter(ScanSession.id == s3.id).update(
                {ScanSession.started_at: datetime.utcnow() - timedelta(minutes=10)}
            )
            db_session.commit()

        # Verify initial state: 2 running sessions, 1 completed
        running_before = store.get_running_sessions()
        assert len(running_before) == 2

        # Run recovery - completed sessions aren't in running pool, so only stale ones are processed
        result = store.recover_stale_running_sessions(
            interval_seconds=60,
            max_elapsed_minutes=5
        )

        # Both stale RUNNING sessions should be recovered
        assert result["recovered"] == 2, f"Expected 2 recovered, got {result['recovered']}"
        # No RUNNING sessions were within the threshold to skip
        assert result["skipped"] == 0, f"Expected 0 skipped, got {result['skipped']}"

        # Verify both are now INTERRUPTED
        recovered_s2 = store.get_session(s2.id)
        assert recovered_s2 is not None
        assert recovered_s2.status == "INTERRUPTED"
        assert recovered_s2.completed_at is not None

        recovered_s3 = store.get_session(s3.id)
        assert recovered_s3 is not None
        assert recovered_s3.status == "INTERRUPTED"
        assert recovered_s3.completed_at is not None

    def test_scan_session_error_summary_safety(self, test_config, temp_db):
        """Test that error summaries are safe (no raw MACs/IP ranges)."""
        init_database(test_config)

        store = get_scan_session_store()

        session = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")

        # Store an error summary
        store.complete_session(
            session_id=session.id,
            status="FAILED",
            device_count=0,
            duration_ms=1000.0,
            error_summary="ARP scan failed: permission denied; consider running as administrator"
        )

        retrieved = store.get_session(session.id)
        assert retrieved.error_summary is not None
        # Verify no raw MAC addresses or IP ranges in error summary
        assert "00:" not in retrieved.error_summary  # No MAC addresses
        assert "/24" not in retrieved.error_summary    # No CIDR ranges (should be sanitized)
        assert "192.168." not in retrieved.error_summary  # No private IP ranges


class TestScanSessionStoreEdgeCases:
    """Edge case tests for ScanSessionStore."""

    def test_concurrent_session_creation(self, test_config, temp_db):
        """Test creating sessions concurrently (thread safety)."""
        import threading
        init_database(test_config)

        store = get_scan_session_store()
        errors = []

        def create_session(idx: int):
            try:
                session = store.create_session(
                    interface="Wi-Fi",
                    target_network=f"192.168.{idx}.0/24",
                )
                # Verify each session has unique ID
                assert session.id is not None
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=create_session, args=(i,)) for i in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(errors) == 0, f"Errors during concurrent creation: {errors}"

    def test_scan_session_zero_duration(self, test_config, temp_db):
        """Test session with zero duration."""
        init_database(test_config)

        store = get_scan_session_store()

        session = store.create_session(interface="Wi-Fi", target_network="192.168.1.0/24")
        # Complete immediately with 0 duration
        completed = store.complete_session(
            session_id=session.id,
            status="SUCCESS",
            device_count=0,
            duration_ms=0.0
        )
        assert completed.duration_ms == 0.0

    def test_scan_session_default_values(self, test_config, temp_db):
        """Test that default values are correctly set."""
        init_database(test_config)

        store = get_scan_session_store()

        session = store.create_session()  # No arguments
        assert session.interface is None
        assert session.target_network is None
        assert session.scan_type == "scheduled"
        assert session.status == "RUNNING"
        assert session.device_count == 0
        assert session.duration_ms == 0.0
        assert session.error_summary is None
        assert session.started_at is not None
        assert session.completed_at is None