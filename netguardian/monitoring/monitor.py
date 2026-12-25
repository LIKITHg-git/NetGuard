"""MonitoringService for NetGuardian.

Provides thread-safe network monitoring operations including scan scheduling,
session management, and change detection. Database access is handled through
the DatabaseManager singleton. All operations use proper transaction handling
and follow existing patterns in the codebase.

Monitoring is independent of Streamlit UI code. Uses thread-safe patterns
with locks for concurrent access. Ensures graceful shutdown and bounded
resource consumption.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta
from typing import Optional, Dict, List, Any, Tuple

from netguardian.config import get_config
from netguardian.database import get_database_manager, init_database, get_db_session
from netguardian.database.models import Device, DeviceCategory, DiscoveryEvent, ScanSession
from netguardian.monitoring.scan_session_store import (
    get_scan_session_store,
    ScanSessionStore,
)
from netguardian.monitoring.change_detector import ChangeDetector
from netguardian.discovery import NetworkScanner, DeviceInfo

logger = logging.getLogger(__name__)


class MonitoringService:
    """Service for monitoring network devices and scan sessions.

    Provides thread-safe operations for:
    - Scan session lifecycle management
    - Change detection across scan cycles
    - Device state tracking
    - Graceful shutdown support

    Database access is out of Streamlit UI code. All methods use proper
    transaction handling and rollback on error.
    """

    def __init__(self, scan_interval_seconds: int = 60) -> None:
        """Initialize the MonitoringService.

        Args:
            scan_interval_seconds: Seconds between scan cycles (default 60s).
        """
        self._scan_interval = scan_interval_seconds
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._change_detector = ChangeDetector()
        self._scanner = NetworkScanner()
        self._monitor_thread: Optional[threading.Thread] = None
        self._is_running = False

    def start(self) -> None:
        """Start the monitoring loop in a background thread.

        Creates a daemon thread that runs the monitoring cycle at the
        configured interval. Can be safely called multiple times; subsequent
        calls restart the monitoring loop.
        """
        with self._lock:
            if self._is_running:
                logger.warning("MonitoringService already running; restarting.")
                self.stop()

            self._stop_event.clear()
            self._monitor_thread = threading.Thread(
                target=self._monitor_loop,
                daemon=True,
                name="NetGuardian-Monitor",
            )
            self._monitor_thread.start()
            self._is_running = True
            logger.info(
                f"MonitoringService started with {self._scan_interval}s interval"
            )

    def stop(self) -> None:
        """Stop the monitoring loop gracefully.

        Sets the stop event and waits for the monitoring thread to finish.
        Does not block if no thread is running.
        """
        with self._lock:
            self._stop_event.set()

        if self._monitor_thread and self._monitor_thread.is_alive():
            self._monitor_thread.join(timeout=self._scan_interval + 5)
            logger.info("MonitoringService stop thread joined.")

        self._is_running = False
        logger.info("MonitoringService stopped.")

    def _monitor_loop(self) -> None:
        """Main monitoring loop executed in a background thread.

        Runs continuously while not stopped, performing a scan cycle on each
        iteration. Catches and logs exceptions to prevent thread death.
        """
        logger.debug("Monitoring loop started.")
        while not self._stop_event.is_set():
            try:
                self._cycle()
            except Exception as e:
                logger.exception(f"Error in monitoring cycle: {e}")

            # Wait for next cycle or stop
            self._stop_event.wait(timeout=self._scan_interval)

        logger.debug("Monitoring loop exited.")

    def _cycle(self) -> None:
        """Execute one monitoring cycle.

        1. Perform network scan if configured
        2. Run change detection against current device state
        3. Recover any stale RUNNING ScanSessions
        4. Persist change events to database
        """
        config = get_config()
        target = config.network.target_network
        demo_mode = config.demo_mode

        current_devices = None

        # Perform scan if target network is configured
        if target:
            logger.debug(f"Performing monitoring scan for network: {target} (demo={demo_mode})")
            self._scanner.demo_mode = demo_mode
            scan_result = self._scanner.scan(target)

            if scan_result.success:
                current_devices = []
                for info in scan_result.devices:
                    # Convert DeviceInfo to minimal Device object for change detection
                    current_devices.append(Device(
                        ip=info.ip,
                        mac=info.mac,
                        hostname=info.hostname,
                        vendor=info.vendor
                    ))
            else:
                logger.warning(f"Monitoring scan failed: {scan_result.error_message}")

        # Run change detection
        changes = self._change_detector.detect_changes(
            current_devices=current_devices,
            demo_mode=demo_mode
        )

        if changes:
            logger.debug(f"Detected {len(changes)} device changes in this cycle")

            # Persist change events
            with get_db_session() as db_session:
                for change in changes:
                    event = DiscoveryEvent(
                        event_type=change["event_type"],
                        timestamp=datetime.utcnow(),
                        old_ip=change.get("old_ip"),
                        new_ip=change.get("new_ip"),
                        source="change_detector",
                    )
                    db_session.add(event)
                db_session.commit()
                logger.info(
                    f"Persisted {len(changes)} DiscoveryEvent records"
                )

        # Recover stale RUNNING sessions
        store = get_scan_session_store()
        result = store.recover_stale_running_sessions(
            interval_seconds=self._scan_interval
        )
        if result["recovered"] > 0:
            logger.warning(
                f"Recovered {result['recovered']} stale RUNNING sessions"
            )

    def get_running_sessions(self) -> List[ScanSession]:
        """Get all RUNNING ScanSessions.

        Returns:
            List of ScanSession objects with status == "RUNNING".
        """
        store = get_scan_session_store()
        return store.get_running_sessions()

    def get_recent_sessions(
        self,
        limit: int = 50,
        status: Optional[str] = None,
    ) -> List[ScanSession]:
        """Get recent ScanSession records.

        Args:
            limit: Maximum number of records to return.
            status: Optional filter by status.

        Returns:
            List of ScanSession objects, ordered by timestamp descending.
        """
        store = get_scan_session_store()
        return store.get_recent_sessions(limit=limit, status=status)

    def get_session_stats(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Get scan session statistics.

        Args:
            start_time: Optional start time filter.
            end_time: Optional end time filter.

        Returns:
            Dict with status counts, device counts, etc.
        """
        store = get_scan_session_store()
        return store.get_session_stats(start_time=start_time, end_time=end_time)

    def get_active_scans_since(self, since: datetime) -> List[Tuple[ScanSession, int]]:
        """Get sessions active since a given timestamp with device counts.

        Args:
            since: Only include sessions whose started_at >= this time.

        Returns:
            List of (ScanSession, device_count) tuples.
        """
        store = get_scan_session_store()
        return store.get_active_scans_since(since=since)

    def force_recovery(self) -> Dict[str, Any]:
        """Force recovery of stale RUNNING sessions immediately.

        Useful for manual recovery after unexpected crashes.

        Returns:
            Dict with recovery counts: {"recovered": int, "skipped": int, "total_running": int}
        """
        store = get_scan_session_store()
        return store.recover_stale_running_sessions(interval_seconds=self._scan_interval)

    def __enter__(self) -> "MonitoringService":
        """Enter context manager mode.

        Starts the monitoring loop. Use with ``with`` statement for
        automatic cleanup on exit.
        """
        self.start()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        """Exit context manager mode.

        Stops the monitoring loop gracefully.
        """
        self.stop()


# Global instance access
_monitoring_service: Optional[MonitoringService] = None
_monitoring_service_lock = threading.Lock()


def get_monitoring_service() -> MonitoringService:
    """Get the global MonitoringService instance.

    Returns:
        The MonitoringService singleton.
    """
    global _monitoring_service
    with _monitoring_service_lock:
        if _monitoring_service is None:
            _monitoring_service = MonitoringService()
        return _monitoring_service


def reset_monitoring_service() -> None:
    """Reset the global MonitoringService instance.

    Useful for testing or reinitialization after config changes.
    """
    global _monitoring_service
    with _monitoring_service_lock:
        if _monitoring_service is not None:
            _monitoring_service.stop()
        _monitoring_service = None
