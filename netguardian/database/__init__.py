"""Database package for NetGuardian."""

from netguardian.database.models import (
    Base,
    Device,
    DeviceStatus,
    TrustedDevice,
    DiscoveryRecord,
    Alert,
    AlertType,
    AlertSeverity,
    ScanSummary,
    RouterAudit,
    ScanSession,
)
from netguardian.database.session import (
    DatabaseManager,
    get_database_manager,
    init_database,
    get_db_session,
    reset_database,
    clear_database_manager,
)

__all__ = [
    # Models
    "Base",
    "Device",
    "DeviceStatus",
    "TrustedDevice",
    "DiscoveryRecord",
    "Alert",
    "AlertType",
    "AlertSeverity",
    "ScanSummary",
    "RouterAudit",
    # Session management
    "DatabaseManager",
    "get_database_manager",
    "init_database",
    "get_db_session",
    "reset_database",
    "clear_database_manager",
]