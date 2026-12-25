"""ScanSession persistence and recovery store.

Responsible for ScanSession database operations and stale RUNNING session
recovery after application restart. Follows existing SQLAlchemy and
DatabaseManager patterns. Database access out of Streamlit UI code. Uses
type hints and docstrings.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Optional, Dict, List, Tuple, Any

from netguardian.database import get_database_manager, init_database, get_db_session
from netguardian.database.models import Base, ScanSession, DeviceCategory, DiscoveryEvent
from netguardian.database.session import clear_database_manager

logger = logging.getLogger(__name__)


class ScanSessionStore:
    """Persistent store for ScanSession records.

    Provides create, read, update, and recovery operations for scan sessions.
    Supports reconstruction of disappearance state after application restarts.
    """

    _instance: Optional["ScanSessionStore"] = None
    _lock = __import__("threading").Lock()

    def __new__(cls) -> "ScanSessionStore":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        if self._initialized:
            return
        self._initialized = True

    @classmethod
    def initialize(cls) -> "ScanSessionStore":
        """Initialize the ScanSessionStore, ensuring database schema is current."""
        from netguardian.database import get_database_manager
        db_manager = get_database_manager()
        db_manager.create_database()
        # Ensure ScanSession table exists; create_all is idempotent for new columns
        from netguardian.database.models import Base
        engine = db_manager._get_engine()
        Base.metadata.create_all(bind=engine)
        logger.info("ScanSessionStore initialized; ScanSession table ensured.")
        return cls()

    def create_session(
        self,
        interface: Optional[str] = None,
        target_network: Optional[str] = None,
        scan_type: str = "scheduled",
    ) -> ScanSession:
        """Create a new ScanSession and persist it.

        Args:
            interface: Network interface used for the scan.
            target_network: CIDR target network (e.g. "192.168.1.0/24").
            scan_type: Type of scan (e.g. "scheduled", "manual", "fallback").

        Returns:
            The newly created ScanSession object.
        """
        session = ScanSession(
            interface=interface,
            target_network=target_network,
            scan_type=scan_type,
            started_at=datetime.utcnow(),
            status="RUNNING",
        )
        with get_db_session() as db_session:
            db_session.add(session)
            db_session.commit()
            db_session.refresh(session)
        logger.info(f"Created ScanSession {session.id}: status={session.status}")
        return session

    def complete_session(
        self,
        session_id: str,
        status: str,
        device_count: int = 0,
        duration_ms: float = 0.0,
        error_summary: Optional[str] = None,
    ) -> Optional[ScanSession]:
        """Mark a scan session as completed.

        Updates started_at if not set, sets completed_at, status, and related fields.

        Args:
            session_id: The ScanSession UUID string primary key.
            status: Final status ("SUCCESS", "PARTIAL", "FAILED", "INTERRUPTED").
            device_count: Number of devices discovered.
            duration_ms: Scan duration in milliseconds.
            error_summary: Safe summary string; no raw MACs/IP ranges.

        Returns:
            The updated ScanSession, or None if not found.
        """
        with get_db_session() as db_session:
            db_session.query(ScanSession).filter(ScanSession.id == session_id).update(
                {
                    ScanSession.completed_at: datetime.utcnow(),
                    ScanSession.status: status,
                    ScanSession.device_count: device_count,
                    ScanSession.duration_ms: duration_ms,
                    ScanSession.error_summary: error_summary,
                },
                synchronize_session=False,
            )
            db_session.commit()

        result = db_session.query(ScanSession).filter(ScanSession.id == session_id).first()
        logger.info(
            f"Completed ScanSession {session_id}: status={status}, "
            f"devices={device_count}, duration={duration_ms}ms"
        )
        return result

    def get_session(self, session_id: str) -> Optional[ScanSession]:
        """Retrieve a ScanSession by its primary key ID.

        Args:
            session_id: The ScanSession UUID string primary key.

        Returns:
            The ScanSession if found, None otherwise.
        """
        with get_db_session() as db_session:
            return db_session.query(ScanSession).filter(ScanSession.id == session_id).first()

    def get_running_sessions(self) -> List[ScanSession]:
        """Retrieve all sessions with status == "RUNNING".

        Used for stale session recovery after application restart.

        Returns:
            List of RUNNING ScanSession objects.
        """
        with get_db_session() as db_session:
            return (
                db_session.query(ScanSession)
                .filter(ScanSession.status == "RUNNING")
                .all()
            )

    def get_recent_sessions(
        self,
        limit: int = 50,
        status: Optional[str] = None,
        interface: Optional[str] = None,
    ) -> List[ScanSession]:
        """Retrieve recent ScanSession records.

        Args:
            limit: Maximum number of records to return.
            status: Optional filter by status.
            interface: Optional filter by interface.

        Returns:
            List of ScanSession objects, ordered by timestamp descending.
        """
        with get_db_session() as db_session:
            query = db_session.query(ScanSession).order_by(ScanSession.timestamp.desc())
            if status is not None:
                query = query.filter(ScanSession.status == status)
            if interface is not None:
                query = query.filter(ScanSession.interface == interface)
            return query.limit(limit).all()

    def recover_stale_running_sessions(
        self,
        interval_seconds: int = 60,
        max_elapsed_minutes: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Recover stale RUNNING sessions from unexpected process termination.

        After a process crash, some ScanSession records may remain with
        status == "RUNNING" indefinitely. This method detects those and
        recovers them as INTERRUPTED, computing appropriate durations.

        Recovery rule: If a RUNNING session started more than
        `2 * interval_seconds` seconds ago, it is recovered as INTERRUPTED.

        Args:
            interval_seconds: The configured scan interval (default 60s).
            max_elapsed_minutes: Maximum elapsed time in minutes to consider
                for recovery. If None, uses 2 * interval_seconds / 60.

        Returns:
            Dict with counts: {"recovered": int, "skipped": int, "total_running": int}
        """
        if max_elapsed_minutes is None:
            max_elapsed_minutes = (2 * interval_seconds) // 60  # ceiling-ish

        # Fetch all RUNNING sessions
        running_sessions = self.get_running_sessions()
        now = datetime.utcnow()
        recovered = 0
        skipped = 0

        for session in running_sessions:
            elapsed = (now - session.started_at).total_seconds() / 60.0  # minutes
            if elapsed > max_elapsed_minutes:
                # Recover as INTERRUPTED
                session.status = "INTERRUPTED"
                session.completed_at = now
                session.duration_ms = int(elapsed * 1000.0)
                with get_db_session() as db_session:
                    db_session.merge(session)
                    db_session.commit()
                recovered += 1
                logger.warning(
                    f"Recovered stale RUNNING session {session.id}: "
                    f"elapsed={elapsed:.1f}min > {max_elapsed_minutes}min → INTERRUPTED"
                )
            else:
                skipped += 1

        logger.info(
            f"Stale session recovery complete: {recovered} recovered, "
            f"{skipped} skipped, {len(running_sessions)} total RUNNING"
        )
        return {
            "recovered": recovered,
            "skipped": skipped,
            "total_running": len(running_sessions),
        }

    def get_active_scans_since(
        self, since: datetime
    ) -> List[Tuple[ScanSession, int]]:
        """Get sessions active since a given timestamp with device counts.

        Args:
            since: Only include sessions whose started_at >= this time.

        Returns:
            List of (ScanSession, device_count) tuples.
        """
        with get_db_session() as db_session:
            return (
                db_session.query(ScanSession)
                .filter(ScanSession.started_at >= since)
                .order_by(ScanSession.started_at.desc())
                .all()
            )

    def get_session_stats(
        self, start_time: Optional[datetime] = None, end_time: Optional[datetime] = None
    ) -> Dict[str, Any]:
        """Get scan session statistics.

        Args:
            start_time: Optional start time filter.
            end_time: Optional end time filter.

        Returns:
            Dict with status counts, device counts, etc.
        """
        with get_db_session() as db_session:
            query = db_session.query(ScanSession)

            if start_time is not None:
                query = query.filter(ScanSession.started_at >= start_time)
            if end_time is not None:
                query = query.filter(ScanSession.started_at <= end_time)

            sessions = query.all()

            status_counts: Dict[str, int] = {}
            total_devices = 0
            for s in sessions:
                status_counts[s.status] = status_counts.get(s.status, 0) + 1
                total_devices += s.device_count

            avg_duration = (
                sum(s.duration_ms for s in sessions) / len(sessions)
                if sessions else 0.0
            )

            return {
                "total_sessions": len(sessions),
                "status_counts": status_counts,
                "total_devices": total_devices,
                "average_duration_ms": round(avg_duration, 2),
            }

    def close(self) -> None:
        """No-op for compatibility; store is stateless beyond DB sessions."""
        pass


# Global store instance
_scan_session_store: Optional[ScanSessionStore] = None
_scan_session_store_lock = __import__("threading").Lock()


def get_scan_session_store() -> ScanSessionStore:
    """Get the global ScanSessionStore instance.

    Returns:
        The ScanSessionStore singleton.
    """
    global _scan_session_store
    with _scan_session_store_lock:
        if _scan_session_store is None:
            _scan_session_store = ScanSessionStore.initialize()
        return _scan_session_store