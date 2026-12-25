"""SQLAlchemy database models for NetGuardian."""

import uuid
from datetime import datetime
from typing import Optional, List, Any, Dict
from enum import Enum

from sqlalchemy import (
    Column, String, Integer, Boolean, DateTime, ForeignKey,
    Float, Text, JSON, UniqueConstraint, Index
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class DeviceCategory(str, Enum):
    """Device category enumeration."""
    COMPUTER = "computer"
    PHONE = "phone"
    IoT = "iot"
    PRINTER = "printer"
    UNKNOWN = "unknown"


class DeviceStatus(str, Enum):
    """Device status enumeration."""
    ACTIVE = "active"
    INACTIVE = "inactive"
    UNKNOWN = "unknown"


class Device(Base):
    """Network device model."""
    __allow_unmapped__ = True

    __tablename__ = "devices"
    __table_args__ = (
        UniqueConstraint("mac", name="uq_device_mac"),
        Index("idx_devices_mac", "mac"),
        Index("idx_devices_last_seen", "last_seen"),
        Index("idx_devices_is_trusted", "is_trusted"),
    )

    id = Column(String(36), primary_key=True)
    ip = Column(String(45), nullable=False)
    mac = Column(String(17), nullable=True)
    hostname = Column(String(255), nullable=True)
    vendor = Column(String(100), nullable=True)
    category = Column(String(20), nullable=True, default=DeviceCategory.UNKNOWN.value)
    is_trusted = Column(Boolean, default=False)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    status = Column(String(20), default=DeviceStatus.ACTIVE.value)

    # Relationships
    alerts: List["Alert"] = relationship("Alert", back_populates="device", cascade="all, delete-orphan")
    trusted_info: Optional["TrustedDevice"] = relationship("TrustedDevice", back_populates="device", uselist=False)
    discovery_events: List["DiscoveryEvent"] = relationship("DiscoveryEvent", back_populates="device", cascade="all, delete-orphan")

    def __init__(self, **kwargs: Any):
        if 'id' not in kwargs:
            kwargs['id'] = str(uuid.uuid4())
        if 'first_seen' not in kwargs:
            kwargs['first_seen'] = datetime.utcnow()
        if 'last_seen' not in kwargs:
            kwargs['last_seen'] = datetime.utcnow()
        if 'status' not in kwargs:
            kwargs['status'] = DeviceStatus.ACTIVE.value
        if 'category' not in kwargs:
            kwargs['category'] = DeviceCategory.UNKNOWN.value
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        return f"Device(ip={self.ip}, mac={self.mac}, category={self.category}, trusted={self.is_trusted})"


class TrustedDevice(Base):
    """Trusted device registration."""
    __allow_unmapped__ = True

    __tablename__ = "trusted_devices"
    __table_args__ = (
        UniqueConstraint("device_id", name="uq_trusted_device_id"),
    )

    device_id = Column(String(36), ForeignKey("devices.id"), primary_key=True)
    alias = Column(String(100), nullable=True)
    notes = Column(Text, nullable=True)
    added_at = Column(DateTime, default=datetime.utcnow)

    device: Device = relationship("Device", back_populates="trusted_info")


class DiscoveryRecord(Base):
    """Record of a single network discovery scan."""
    __allow_unmapped__ = True

    __tablename__ = "discovery_records"
    __table_args__ = (
        Index("idx_discovery_timestamp", "timestamp"),
        Index("idx_discovery_network", "target_network"),
    )

    id = Column(String(36), primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    target_network = Column(String(45), nullable=False)
    interface = Column(String(50), nullable=True)
    device_count = Column(Integer, default=0)
    scan_duration_ms = Column(Float, default=0.0)
    error = Column(Text, nullable=True)

    # Store discovered devices as JSON snapshot
    discovered_devices = Column(JSON, default=list)

    def __init__(self, **kwargs: Any):
        if 'id' not in kwargs:
            kwargs['id'] = str(uuid.uuid4())
        if 'timestamp' not in kwargs:
            kwargs['timestamp'] = datetime.utcnow()
        if 'device_count' not in kwargs:
            kwargs['device_count'] = 0
        if 'scan_duration_ms' not in kwargs:
            kwargs['scan_duration_ms'] = 0.0
        if 'discovered_devices' not in kwargs:
            kwargs['discovered_devices'] = []
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        return f"DiscoveryRecord({self.target_network} at {self.timestamp})"


class DiscoveryEvent(Base):
    """Event logged during network discovery."""
    __allow_unmapped__ = True

    __tablename__ = "discovery_events"
    __table_args__ = (
        Index("idx_discovery_event_timestamp", "timestamp"),
        Index("idx_discovery_event_device_id", "device_id"),
    )

    id = Column(String(36), primary_key=True)
    device_id = Column(String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=True)
    event_type = Column(String(30), nullable=False)  # discovered, disappeared, ip_changed
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    old_ip = Column(String(45), nullable=True)
    new_ip = Column(String(45), nullable=True)
    source = Column(String(50), nullable=True)  # scanner, detector, interface, heuristic

    device: Optional[Device] = relationship("Device", back_populates="discovery_events")

    def __init__(self, **kwargs: Any):
        if 'id' not in kwargs:
            kwargs['id'] = str(uuid.uuid4())
        if 'timestamp' not in kwargs:
            kwargs['timestamp'] = datetime.utcnow()
        if 'event_type' not in kwargs:
            kwargs['event_type'] = "discovered"
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        return f"DiscoveryEvent({self.event_type}, {self.timestamp})"


class AlertType(str, Enum):
    """Alert type enumeration."""
    NEW_DEVICE = "new_device"
    DEVICE_DISAPPEARED = "device_disappeared"
    UNKNOWN_DEVICE = "unknown_device"
    TRUSTED_DEVICE_COMPROMISED = "trusted_device_compromised"


class AlertSeverity(str, Enum):
    """Alert severity enumeration."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Alert(Base):
    """Security alert model."""
    __allow_unmapped__ = True

    __tablename__ = "alerts"
    __table_args__ = (
        Index("idx_alerts_created_at", "created_at"),
        Index("idx_alerts_device_id", "device_id"),
        Index("idx_alerts_status", "status"),
    )

    id = Column(String(36), primary_key=True)
    device_id = Column(String(36), ForeignKey("devices.id"), nullable=True)
    alert_type = Column(String(50), nullable=False)
    severity = Column(String(20), default=AlertSeverity.MEDIUM.value)
    message = Column(Text, nullable=False)
    details = Column(JSON, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow)
    acknowledged_at = Column(DateTime, nullable=True)
    status = Column(String(20), default="open")  # open, acknowledged, resolved
    deduplication_key = Column(String(100), index=True, nullable=True)

    device: Device = relationship("Device", back_populates="alerts")

    def __init__(self, **kwargs: Any):
        if 'id' not in kwargs:
            kwargs['id'] = str(uuid.uuid4())
        if 'created_at' not in kwargs:
            kwargs['created_at'] = datetime.utcnow()
        if 'status' not in kwargs:
            kwargs['status'] = "open"
        if 'severity' not in kwargs:
            kwargs['severity'] = AlertSeverity.MEDIUM.value
        if 'details' not in kwargs:
            kwargs['details'] = {}
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        return f"Alert({self.alert_type}, {self.severity}, {self.status})"


class ScanSummary(Base):
    """Summary of device counts over time for dashboards."""
    __allow_unmapped__ = True

    __tablename__ = "scan_summaries"
    __table_args__ = (
        Index("idx_scan_summary_time", "scan_time"),
        UniqueConstraint("scan_time", name="uq_scan_summary_time"),
    )

    id = Column(String(36), primary_key=True)
    scan_time = Column(DateTime, default=datetime.utcnow, unique=True)
    total_devices = Column(Integer, default=0)
    trusted_devices = Column(Integer, default=0)
    unknown_devices = Column(Integer, default=0)
    new_devices = Column(Integer, default=0)
    disappeared_devices = Column(Integer, default=0)


class RouterAudit(Base):
    """Router security audit results."""
    __allow_unmapped__ = True

    __tablename__ = "router_audits"
    __table_args__ = (
        Index("idx_router_audit_check", "check_name"),
        Index("idx_router_audit_created", "created_at"),
        UniqueConstraint("check_name", "created_at", name="uq_router_check_time"),
    )

    id = Column(String(36), primary_key=True)
    check_name = Column(String(100), nullable=False)
    status = Column(String(20), default="unknown")  # pass, fail, unknown
    recommendation = Column(Text, nullable=True)
    details = Column(JSON, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_checked = Column(DateTime, default=datetime.utcnow)

    def __init__(self, **kwargs: Any):
        if 'id' not in kwargs:
            kwargs['id'] = str(uuid.uuid4())
        if 'created_at' not in kwargs:
            kwargs['created_at'] = datetime.utcnow()
        if 'last_checked' not in kwargs:
            kwargs['last_checked'] = datetime.utcnow()
        if 'status' not in kwargs:
            kwargs['status'] = "unknown"
        if 'details' not in kwargs:
            kwargs['details'] = {}
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        return f"RouterAudit({self.check_name}: {self.status})"


class ScanSession(Base):
    """Persistent record of a scheduled network scan.

    Tracks scan lifecycle from start to completion, including status,
    duration, and associated discovery events.
    """
    __allow_unmapped__ = True

    __tablename__ = "scan_sessions"
    __table_args__ = (
        Index("idx_scan_session_timestamp", "timestamp"),
        Index("idx_scan_session_interface", "interface"),
        Index("idx_scan_session_status", "status"),
    )

    id = Column(String(36), primary_key=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    target_network = Column(String(45), nullable=True)
    interface = Column(String(50), nullable=True)
    scan_type = Column(String(20), default="scheduled")
    status = Column(String(20), default="RUNNING")  # RUNNING, SUCCESS, PARTIAL, FAILED, INTERRUPTED
    device_count = Column(Integer, default=0)
    duration_ms = Column(Float, default=0.0)
    error_summary = Column(Text, nullable=True)

    def __init__(self, **kwargs: Any):
        if 'id' not in kwargs:
            kwargs['id'] = str(uuid.uuid4())
        if 'timestamp' not in kwargs:
            kwargs['timestamp'] = datetime.utcnow()
        if 'status' not in kwargs:
            kwargs['status'] = "RUNNING"
        if 'device_count' not in kwargs:
            kwargs['device_count'] = 0
        if 'duration_ms' not in kwargs:
            kwargs['duration_ms'] = 0.0
        super().__init__(**kwargs)

    def __repr__(self) -> str:
        return f"ScanSession(status={self.status}, interface={self.interface}, net={self.target_network})"