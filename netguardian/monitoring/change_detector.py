"""ChangeDetector for NetGuardian.

Detects changes in network device state across scan cycles, including:
- New devices discovered
- Devices that disappeared
- IP address changes
- Trust status changes

Follows existing SQLAlchemy and DatabaseManager patterns. Database access
is out of Streamlit UI code. Uses thread-safe patterns with locks for
concurrent access. Provides scope isolation to prevent cross-scan contamination.

Change detection is based on comparing the device list from one scan cycle
against the previous cycle. A "scope" parameter can be used to isolate
change detection to specific network segments or interfaces.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from typing import Optional, Dict, List, Any, Set, Tuple

from netguardian.database import get_database_manager, get_db_session
from netguardian.database.models import Device, DiscoveryEvent

logger = logging.getLogger(__name__)


class ChangeScope:
    """Scope isolation for change detection.

    ChangeScope instances can be used to isolate change detection to
    specific network segments or interfaces. Two ChangeScope objects
    are considered the same scope if they have the same identifier.

    Attributes:
        identifier: A string identifier for this scope (e.g. interface name,
            CIDR network, or custom tag). None means "global scope" (all
            interfaces/networks).
    """

    def __init__(self, identifier: Optional[str] = None) -> None:
        """Initialize a ChangeScope.

        Args:
            identifier: Optional string identifier. None means global scope.
        """
        self.identifier = identifier

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ChangeScope):
            return NotImplemented
        return self.identifier == other.identifier

    def __hash__(self) -> int:
        return hash(("ChangeScope", self.identifier))

    def __repr__(self) -> str:
        return f"ChangeScope({self.identifier!r})"


class ChangeDetector:
    """Detects changes in network device state across scan cycles.

    Compares the current device list against the previously recorded state
    to identify:
    - New devices (seen for the first time)
    - Disappeared devices (previously seen, now missing)
    - IP address changes (same MAC, different IP)
    - Trust status changes

    Uses a thread-safe singleton pattern for storing previous state.
    Scope isolation prevents cross-scan contamination between different
    network segments or interfaces.

    Database access is out of Streamlit UI code. All operations use proper
    transaction handling and rollback on error.
    """

    _instance: Optional["ChangeDetector"] = None
    _lock = threading.Lock()
    _scope_locks: Dict[str, threading.Lock] = {}

    def __new__(cls) -> "ChangeDetector":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._previous_devices: Dict[
                        str, Dict[str, Device]
                    ] = {}  # scope_id -> mac -> device
                    cls._instance._scope_locks = {}
        return cls._instance

    def __init__(self) -> None:
        if getattr(self, "_initialized", False):
            return
        self._initialized = True

    @classmethod
    def _get_scope_lock(cls, scope: ChangeScope) -> threading.Lock:
        """Get or create a thread lock for the given scope."""
        identifier = scope.identifier
        if identifier not in cls._scope_locks:
            with cls._lock:
                # Double-check after acquiring class lock
                if identifier not in cls._scope_locks:
                    cls._scope_locks[identifier] = threading.Lock()
        return cls._scope_locks[identifier]

    def detect_changes(
        self,
        current_devices: Optional[List[Device]] = None,
        scope: Optional[ChangeScope] = None,
        demo_mode: bool = False,
    ) -> List[Dict[str, Any]]:
        """Detect changes between current device list and previous state.

        Compares the current device list against the previously recorded state
        to identify new devices, disappeared devices, IP changes, and trust
        status changes.

        Args:
            current_devices: List of Device objects from the current scan cycle.
                If None, no change detection is performed (useful for baseline
                initialization only).
            scope: Optional ChangeScope for isolating change detection to a
                specific network segment or interface. None means global scope.
            demo_mode: If True, bypasses change detection and state updates
                to ensure demo scans do not contaminate monitoring state or
                generate real events.

        Returns:
            List of change dicts, each with keys:
            - "event_type": "new_device", "device_disappeared", "ip_changed",
              "trust_changed"
            - "device": The Device object involved
            - "old_ip": Previous IP address (for ip_changed events)
            - "new_ip": New IP address (for ip_changed events)
            - "old_trusted": Previous trust status (for trust_changed events)
            - "new_trusted": New trust status (for trust_changed events)
        """
        scope = scope or ChangeScope(None)
        scope_id = scope.identifier

        if demo_mode:
            logger.debug(f"Bypassing change detection for demo scan in scope '{scope_id}'")
            return []

        # Get or create lock for this scope
        lock = self._get_scope_lock(scope)

        with lock:
            # Seed baseline from database on first run after restart
            if scope_id not in self._previous_devices:
                try:
                    with get_db_session() as session:
                        db_devices = session.query(Device).all()
                        self._previous_devices[scope_id] = {
                            d.mac.upper(): d for d in db_devices if d.mac
                        }
                        logger.info(
                            f"Seeded baseline for scope '{scope_id}' with "
                            f"{len(self._previous_devices[scope_id])} devices from database"
                        )
                except Exception as e:
                    logger.error(f"Failed to seed baseline from database: {e}")
                    self._previous_devices[scope_id] = {}

            if current_devices is None:
                return []

            # Normalize current devices by MAC
            current_by_mac: Dict[str, Device] = {}
            for device in current_devices:
                if device.mac:
                    normalized = device.mac.upper()
                    # Keep the most recently seen device if duplicates
                    if normalized not in current_by_mac:
                        current_by_mac[normalized] = device

            changes: List[Dict[str, Any]] = []

            # Get previous devices for this scope
            previous_by_mac = self._previous_devices.get(scope_id, {})

            # Track which previous devices are still seen
            seen_previous_ids: Set[str] = set()

            # --- New devices and IP changes ---
            for mac, device in current_by_mac.items():
                if mac not in previous_by_mac:
                    # Completely new device
                    changes.append({
                        "event_type": "new_device",
                        "device": device,
                        "old_ip": None,
                        "new_ip": device.ip,
                        "old_trusted": None,
                        "new_trusted": device.is_trusted,
                    })
                else:
                    # Existing device - check for IP change
                    prev_device = previous_by_mac[mac]
                    if device.ip != prev_device.ip:
                        changes.append({
                            "event_type": "ip_changed",
                            "device": device,
                            "old_ip": prev_device.ip,
                            "new_ip": device.ip,
                            "old_trusted": prev_device.is_trusted,
                            "new_trusted": device.is_trusted,
                        })
                    # Check for trust status change
                    if device.is_trusted != prev_device.is_trusted:
                        changes.append({
                            "event_type": "trust_changed",
                            "device": device,
                            "old_ip": prev_device.ip,
                            "new_ip": device.ip,
                            "old_trusted": prev_device.is_trusted,
                            "new_trusted": device.is_trusted,
                        })

                # Mark this previous device as seen
                seen_previous_ids.add(mac)

            # --- Disappeared devices ---
            for mac, prev_device in previous_by_mac.items():
                if mac not in seen_previous_ids:
                    # Device was seen before but is now missing
                    changes.append({
                        "event_type": "device_disappeared",
                        "device": prev_device,
                        "old_ip": prev_device.ip,
                        "new_ip": None,
                        "old_trusted": prev_device.is_trusted,
                        "new_trusted": prev_device.is_trusted,
                    })

            # Update previous state for this scope
            self._previous_devices[scope_id] = current_by_mac

            logger.debug(
                f"Change detection for scope '{scope_id}': "
                f"{len(changes)} changes detected, "
                f"{len(current_by_mac)} current devices, "
                f"{len(previous_by_mac)} previous devices"
            )

            return changes

    def reset_scope(self, scope: ChangeScope) -> None:
        """Reset the previous state for a given scope.

        Useful when a network segment is expected to change significantly
        (e.g., after a planned maintenance window).

        Args:
            scope: The ChangeScope whose previous state should be reset.
        """
        scope_id = scope.identifier
        with self._lock:
            if scope_id in self._previous_devices:
                del self._previous_devices[scope_id]
                logger.info(f"Reset change detection scope: {scope_id}")

    def reset_all(self) -> None:
        """Reset all previous state.

        Clear all stored previous device states. Use with caution.
        """
        with self._lock:
            self._previous_devices.clear()
            logger.info("Reset all change detection scopes")

    def get_scope_info(self) -> Dict[str, int]:
        """Get information about current scopes and device counts.

        Returns:
            Dict mapping scope identifiers to number of previous devices
            stored for that scope.
        """
        with self._lock:
            return {
                scope_id: len(devices)
                for scope_id, devices in self._previous_devices.items()
            }
