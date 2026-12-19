"""Device inventory manager for NetGuardian.

Responsible for device inventory operations including adding, retrieving,
updating, and deleting devices from the network device database.

Follows existing SQLAlchemy and DatabaseManager patterns. Keeps database
access out of Streamlit UI code. Uses type hints and docstrings.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Optional, List

from netguardian.database.models import Device, DeviceCategory, DiscoveryEvent
from netguardian.database.session import get_db_session


def _normalize_mac(mac: str) -> str:
    """Normalize a MAC address to uppercase with colon separators.

    Handles various MAC format inputs:
    - 00:1A:2B:3C:4D:5E (colon-separated)
    - 00-1A-2B-3C-4D:5E (mixed separators)
    - 001A.2B3C.4D5E (Cisco dot format)
    - 001a2b3c4d5e (bare hex)

    Returns the normalized form or raises ValueError if the MAC is invalid.
    """
    if not mac or not mac.strip():
        raise ValueError("MAC address is empty or whitespace")

    # Remove all separators
    cleaned = re.sub(r'[\s:\-\.]', '', mac.strip()).upper()

    # Must be 12 hex characters after removing separators
    if len(cleaned) != 12:
        raise ValueError(f"Invalid MAC address format: {mac}")

    # Validate hex
    try:
        int(cleaned, 16)
    except ValueError:
        raise ValueError(f"Invalid MAC address format: {mac}")

    # Reformat as XX:XX:XX:XX:XX:XX
    return ":".join([cleaned[i:i+2] for i in range(0, 12, 2)])


class DeviceManager:
    """Manages network device inventory operations.

    Provides add, get, update, and delete operations for network devices,
    using MAC address as the primary identity for discovered devices.

    Database access is handled through the DatabaseManager singleton.
    All operations use proper transaction handling and rollback.
    """

    def add_device(
        self,
        ip: str,
        mac: str,
        hostname: Optional[str] = None,
        vendor: Optional[str] = None,
    ) -> Device:
        """Add a new device or update an existing one by MAC address.

        If a device with the given MAC already exists, its record is updated
        with the new information. Existing useful values are preserved.

        Args:
            ip: IP address of the device.
            mac: MAC address of the device (any format).
            hostname: Optional hostname of the device.
            vendor: Optional manufacturer/vendor name.

        Returns:
            The Device object (new or updated).

        Raises:
            ValueError: If the MAC address is invalid or empty.
        """
        normalized_mac = _normalize_mac(mac)

        with get_db_session() as session:
            session.expire_on_commit = False
            # Try to find existing device by MAC in the database
            device = session.query(Device).filter(Device.mac == normalized_mac).first()

            if device is not None:
                # Update existing device in database
                device.ip = ip
                if hostname is not None and hostname.strip():
                    device.hostname = hostname
                if vendor is not None and vendor.strip():
                    device.vendor = vendor
                # Preserve first_seen - do not overwrite
                # Update last_seen on rediscovery
                device.last_seen = datetime.utcnow()
                # Preserve category - do not overwrite
                session.commit()
                # Refresh to get latest state
                session.refresh(device)
                return device
            else:
                # Create new device
                device = Device(
                    ip=ip,
                    mac=normalized_mac,
                    hostname=hostname,
                    vendor=vendor,
                    first_seen=datetime.utcnow(),
                    last_seen=datetime.utcnow(),
                )
                session.add(device)
                session.commit()
                session.refresh(device)
                return device

    def get_device(self, device_id: str) -> Optional[Device]:
        """Retrieve a device by its primary key ID.

        Args:
            device_id: The UUID string primary key of the device.

        Returns:
            The Device object if found, None otherwise.
        """
        with get_db_session() as session:
            return session.query(Device).filter(Device.id == device_id).first()

    def get_device_by_mac(self, mac: str) -> Optional[Device]:
        """Retrieve a device by its MAC address.

        Args:
            mac: MAC address of the device (any format).

        Returns:
            The Device object if found, None otherwise.

        Raises:
            ValueError: If the MAC address is invalid or empty.
        """
        normalized_mac = _normalize_mac(mac)
        with get_db_session() as session:
            return session.query(Device).filter(Device.mac == normalized_mac).first()

    def get_all_devices(self) -> List[Device]:
        """Retrieve all devices from the database.

        Returns:
            List of Device objects, ordered by last_seen descending.
        """
        with get_db_session() as session:
            return (
                session.query(Device)
                .order_by(Device.last_seen.desc())
                .all()
            )

    def update_device(
        self,
        device_id: str,
        ip: Optional[str] = None,
        hostname: Optional[str] = None,
        vendor: Optional[str] = None,
    ) -> Optional[Device]:
        """Update an existing device by ID.

        Only provided fields are updated. None values are ignored, so
        existing values are preserved when not supplied.

        Args:
            device_id: The UUID string primary key of the device.
            ip: Optional new IP address.
            hostname: Optional new hostname.
            vendor: Optional new vendor/manufacturer name.

        Returns:
            The updated Device object if found, None otherwise.

        Raises:
            ValueError: If the device is not found.
        """
        with get_db_session() as session:
            session.expire_on_commit = False
            device = session.query(Device).filter(Device.id == device_id).first()

            if device is None:
                return None

            if ip is not None:
                device.ip = ip
            if hostname is not None and hostname.strip():
                device.hostname = hostname
            if vendor is not None and vendor.strip():
                device.vendor = vendor

            # last_seen is automatically updated by the Column's onupdate
            # but we explicitly set it for clarity
            device.last_seen = datetime.utcnow()

            session.commit()

            # Refresh to ensure attributes are current
            session.refresh(device)

            return device

    def delete_device(self, device_id: str) -> bool:
        """Delete a device from the database.

        Args:
            device_id: The UUID string primary key of the device.

        Returns:
            True if the device was found and deleted, False otherwise.

        Raises:
            ValueError: If the device is not found.
        """
        with get_db_session() as session:
            session.expire_on_commit = False
            device = session.query(Device).filter(Device.id == device_id).first()

            if device is None:
                raise ValueError(f"Device not found with id: {device_id}")

            session.delete(device)
            session.commit()

            return True