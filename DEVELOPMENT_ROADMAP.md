# NetGuardian - Development Roadmap

## Phase 1: Planning (completed)

**Completed Tasks:**
- ✅Inspect development environment
- ✅Assess Python 3.11.9 availability
- ✅Install dependencies (scapy, streamlit, pandas, plotly, sqlalchemy, pytest)
- ✅Design architecture and folder structure
- ✅Create PROJECT_PLAN.md, ARCHITECTURE.md
- ✅Identify permissions requirements

**Environment Notes:**
- Python 3.11.9 available
- Already installed: scapy, click
- Installed during this session: streamlit, pandas, plotly, sqlalchemy, pytest, pytest-mock
- Network: 192.168.0.0/24 (Wi-Fi), 192.168.56.0/24 (Ethernet - disconnected)
- WARNING: libpcap warning in scapy (works with numpy backend on Windows)

## Phase 2: Foundation (completed)

### Completed Tasks
1. ✅ Create project folder structure
2. ✅ Set up virtual environment
3. ✅ Create requirements.txt
4. ✅ Implement database layer with SQLAlchemy
5. ✅ Create basic Streamlit dashboard skeleton
6. ✅ Add logging infrastructure
7. ✅ Implement demo mode

### Phase 2.1: Database Stabilization (completed)

**Completed Tasks:**
- ✅ Thread-safe scoped_session pattern with double-checked locking singleton
- ✅ SQLite file locking behavior verified (works on Windows without delays)
- ✅ Connection cleanup via `Engine.dispose()`
- ✅ Context manager pattern with rollback on exception
- ✅ Database directory creation edge case fixed (handles empty `os.path.dirname()`)
- ✅ Python path handling for cross-platform compatibility
- ✅ Comprehensive test suite (12 database tests) - all passing

**Key Implementation Details:**
- `DatabaseManager` singleton with thread-safe initialization
- `get_db_session()` context manager for automatic cleanup
- `clear_database_manager()` for test isolation
- Windows socket timeout handling for Scapy compatibility

### Learning Points
- SQLAlchemy ORM basics
- SQLite database setup
- Streamlit app structure
- Python logging best practices
- Thread-safe singleton pattern
- Context manager resource management

### Windows Considerations
- Run Streamlit from Administrator command prompt
- Database path: use `pathlib` for cross-platform compatibility

## Phase 3: Network Discovery ✅

**Status:** Completed. All network discovery modules implemented and verified with test suite.

### Completed Tasks
1. ✅ Implement network interface detection
2. ✅ Identify local subnet automatically
3. ✅ Build ARP scanner module
4. ✅ Add MAC vendor lookup (OUI database)
5. ✅ Write network discovery tests

### Concepts to Learn
- ARP protocol (Address Resolution Protocol)
- Subnet notation (CIDR)
- MAC address structure (OUI - Organizationally Unique Identifier)

## Phase 4: Device Management ✅

**Status:** Completed. DeviceManager CRUD operations implemented and verified with test suite.

### Completed Tasks
1. ✅ Create netguardian/inventory/device_manager.py with DeviceManager class
2. ✅ Implement _normalize_mac() for various MAC format handling
3. ✅ Add add_device() — new device or update by MAC, preserve first_seen, update last_seen
4. ✅ Add get_device() — retrieve by primary key ID
5. ✅ Add get_device_by_mac() — retrieve by normalized MAC address
6. ✅ Add get_all_devices() — all devices ordered by last_seen descending
7. ✅ Add update_device() — update specific fields, None values ignored
8. ✅ Add delete_device() — delete by ID with ValueError on not found
9. ✅ Create tests/test_device_manager.py with 23 tests
10. ✅ All 58 tests passing across test suite

### Phase 4.2 Specific
- DeviceManager class with 6 CRUD operations
- MAC normalization handling colon-separated, lowercase, mixed separators,
  Cisco dot format, bare hex, with proper validation
- MAC as primary identity — rediscovery updates existing record, no duplicates
- expire_on_commit=False at session level to prevent detached instance errors
- Preserves first_seen, category, is_trusted on updates; updates last_seen on rediscovery
- Comprehensive test coverage: MAC normalization (9 tests) and DeviceManager operations (14 tests)

### Concepts
- Relational database modeling with SQLAlchemy ORM
- Device fingerprinting via MAC address
- Inventory tracking with first_seen/last_seen timestamps

## Phase 5: Monitoring and Alerts ✅ (Partial - 5.1 Complete)

**Status:** 5.1 ScanSession/Persistence complete; 5.2 MonitoringService & ChangeDetector implemented

### Completed Tasks (5.1 & 5.2)
1. ✅ ScanSession model with all fields (started_at, completed_at, status, interface, target_network, scan_type, device_count, duration_ms, error_summary)
2. ✅ ScanSessionStore persistence and stale session recovery
3. ✅ MonitoringService with thread-safe background monitoring loop
4. ✅ ChangeDetector with new/device_disappeared/ip_changed/trust_changed detection
5. ✅ Scope isolation for change detection across network segments
6. ✅ Global instance accessors (get_monitoring_service, reset_monitoring_service)
7. ✅ All 91 tests passing (Phase 4 existing + Phase 5.1 + 5.2 new)

### Phase 5.1: ScanSession and Persistence/Recovery ✅
- ScanSession model with lifecycle tracking
- ScanSessionStore with create/complete/recovery operations
- Stale RUNNING session recovery (INTERRUPTED after 2*interval threshold)
- Session stats and retrieval APIs

### Phase 5.2: MonitoringService and ChangeDetector ✅
- MonitoringService with daemon thread, stop event, context manager
- ChangeDetector with scope isolation (ChangeScope)
- New device detection, disappearance, IP changes, trust status changes
- Thread-safe previous state storage per scope
- Integration with ScanSessionStore for event persistence

### Remaining Phase 5 Tasks (Pending)
1. ⚠️ Implement AlertEngine (5.4) — rule-based alert generation
2. ⚠️ Implement NotificationService (5.5) — in-app persistent notifications
3. ⚠️ Integrate MonitoringService with ScanScheduler (5.3)
4. ⚠️ Write alert and notification tests

### Concepts
- Time-based triggers and scheduled scanning
- Event-driven architecture with DiscoveryEvent model
- Notification systems (in-app, no Streamlit dependency)
- Scope isolation for multi-segment monitoring

## Phase 6: Security Audit (Not Started)

**Status:** Planning phase
1. Build Wi-Fi encryption checker
2. Create router security checklist
3. Add firmware status evaluation
4. Generate recommendations
5. Write audit tests

### Concepts
- Home network security best practices
- Checklist-based assessment
- Recommendation engines

## Phase 7: Dashboard (Not Started)

**Status:** Planning phase

### Tasks
1. ⚠️ Complete all 6 dashboard sections
2. ⚠️ Add Plotly visualizations
3. ⚠️ Implement CSV export
4. ⚠️ Implement PDF export
5. ⚠️ Polish UI/UX

### Dashboard Sections
1. **Overview**: Device count, scan status, last scan time
2. **Connected Devices**: Table with search/filter
3. **Network Monitoring**: Line charts for device count over time
4. **Security Alerts**: Alert list with filters
5. **Security Audit**: Checklist with status indicators
6. **Reports**: Export options

## Phase 8: Final Testing (Not Started)

**Status:** Pending completion of all previous phases

### Tasks
1. Run all automated tests
2. Fix failing tests
3. Verify Windows compatibility
4. Security review (permissions, data handling)
5. Complete documentation
6. Add screenshots to README

### Acceptance Criteria
- [ ] All tests pass
- [ ] Dashboard runs without errors
- [ ] Network discovery works on valid network
- [ ] Database persists correctly
- [ ] No security vulnerabilities
- [ ] Documentation complete

## Weekly Schedule (Educational)

| Week | Focus | Goals |
|------|-------|-------|
| Week 1 | Phase 1-2 | Environment, project setup, database ✅ |
| Week 2 | Phase 3 | Network discovery, ARP scanner ⏳ |
| Week 3 | Phase 4 | Device inventory, trusted devices ✅ |
| Week 4 | Phase 5 | Monitoring, alerts ❌ |
| Week 5 | Phase 6 | Security audit feature ❌ |
| Week 6 | Phase 7 | Dashboard completion ❌ |
| Week 7 | Phase 8 | Testing, documentation, fixes ❌ |

## Current Development Status

- ✅ Phase 1 (Planning): **Completed**
- ✅ Phase 2 (Foundation): **Completed**
- ✅ Phase 2.1 (Database Stabilization): **Completed & Published**
- ✅ Phase 3 (Network Discovery): **Completed**
- ✅ Phase 4 (Device Management): **Completed**
- ❌ Phase 5 (Monitoring & Alerts): **Not Started**
- ❌ Phase 6 (Security Audit): **Not Started**
- ❌ Phase 7 (Dashboard): **Not Started**
- ❌ Phase 8 (Final Testing): **Not Started**

## Key Learning Resources

### Networking
- ARP Protocol: How devices find each other on LAN
- TCP/IP Basics: Port scanning concepts
- MAC Addresses: Vendor identification

### Security
- Home network attack vectors
- Device fingerprinting
- Anomaly detection

### Python
- SQLAlchemy ORM patterns
- Streamlit advanced features
- Async vs sync scanning

## Next Step

**Start Phase 2: Foundation**
1. Create project folder: `mkdir -p netguardian/{discovery,database,inventory,monitoring,security,alerts,reports}`
2. Set up database models
3. Build minimal Streamlit dashboard with "NetGuardian" header
