# Phase 5 Final Design Review Report

**Date**: 2026-12-24  
**Status**: Design document delivered, awaiting approval  
**Scope**: Verification of corrected Phase 5 design against repository codebase

---

## 1. Disappearance Detection and Recovery

### Design Requirements (from corrected document):
- Miss counters maintained per `(normalized_MAC, normalized_network_scope)`
- Only **successful, complete scans** count toward disappearance
- Partial, failed, interrupted, and demo scans **cannot** trigger real-world disappearance
- Counters reconstructible after application restart using persisted scan history
- Device missing from one scope is **not** globally marked disappeared if visible in another scope

### Codebase Verification:
| Check | Status |
|---|---|
| `ChangeDetector` class exists | ❌ **NOT FOUND** — no disappearance detection mechanism exists in codebase |
| Miss counter tracking per `(MAC, scope)` | ❌ **NOT IMPLEMENTED** |
| Only successful scans count | ❌ **NOT IMPLEMENTED** — no scan status → disappearance logic exists |
| Counter reconstruction from history | ❌ **NOT IMPLEMENTED** — no `ScanSession` → disappearance state persistence |
| Scope-isolated disappearance | ❌ **NOT IMPLEMENTED** — no scope tracking in current code |

### Verdict: **FAIL**
The codebase has zero disappearance detection infrastructure. The design document provides the algorithm, but no code exists to implement it. The `ChangeDetector` class, miss counters, and scope tracking must be built from scratch.

**Required corrections**: 
- Implement `ChangeDetector` with `(MAC, scope)` → consecutive_miss_count mapping
- Persist state via `ScanSession` history for restart recovery
- Only count `ScanSession.status == "SUCCESS"` scans
- Track scope as `(interface, target_network_lower)` normalized tuple

---

## 2. Database Migration Safety

### Design Requirements:
- `DiscoveryEvent.event_type` extended with `"reappeared"` — backward-compatible
- `DiscoveryEvent.scan_session_id` optional FK added with safe migration
- `create_all()` does **not** migrate existing schemas; explicit migration required
- Existing databases unaffected by new columns (nullable default)

### Codebase Verification:
| Check | Status |
|---|---|
| `DiscoveryEvent.event_type` currently has values | ✅ **CONFIRMED** — line 145 of models.py: `"discovered, disappeared, ip_changed"` |
| `"reappeared"` already in enum | ❌ **NOT FOUND** — must be added |
| `DiscoveryEvent.scan_session_id` FK column | ❌ **NOT FOUND** — column does not exist |
| Safe migration strategy documented | ❌ **NOT FOUND** — no migration script exists |
| `create_all()` vs existing schema migration | ⚠️ **RISK** — `Base.metadata.create_all()` will NOT add new columns to existing tables |

### Verdict: **NEEDS CLARIFICATION**
The event_type enum needs `"reappeared"` added, and the `scan_session_id` FK column needs to be added to existing databases via migration. The review must explicitly distinguish between new schema (where `create_all()` is fine) and existing schema (requiring Alembic migration or direct ALTER TABLE).

**Required corrections**:
1. Add `"reappeared"` to `DiscoveryEvent.event_type` values in `models.py` line 145
2. Add migration script to add `scan_session_id` column to existing `discovery_events` table
3. Make column nullable=True with no default, so existing rows are unaffected
4. Document that `create_all()` is for new databases only; existing databases need migration

---

## 3. Scheduler Lifecycle and Shutdown

### Design Requirements:
- `stop()` never discards thread reference while alive
- Timeout reports incomplete; `{"status": "timeout", "thread_terminated": False}`
- Single-flight lock prevents overlapping scans
- Another worker cannot start while previous is running
- Python thread limitations when scanner hangs (documented)

### Codebase Verification:
| Check | Status |
|---|---|
| `ScanScheduler` class exists | ❌ **NOT FOUND** — no scheduler in codebase |
| Single-flight lock | ❌ **NOT IMPLEMENTED** |
| `stop()` never discards thread ref | ❌ **NOT IMPLEMENTED** — no scheduler code |
| Timeout accurately reported | ❌ **NOT IMPLEMENTED** |
| Python thread hang limitations | ⚠️ **DOCUMENTED** — design notes this, but no code |

### Verdict: **FAIL**
No scheduler infrastructure exists. The design document's corrected shutdown algorithm must be implemented from scratch.

**Required corrections**:
1. Implement `ScanScheduler` with `_thread`, `_stop_event`, `_pause_event`, `_scan_lock` (threading.Lock)
2. `start()`: double-check thread alive, acquire single-flight lock, return "started"/"already_running"/"failed"
3. `stop()`: set `_stop_event`, `join(timeout)`, **never** set `self._thread = None` unless join confirms termination
4. Return `{"status": "timeout", "thread_terminated": False}` on timeout; keep thread reference
5. Document Python thread hang limitation: scanner hangs until next `wait(timeout=...)` check or `stop()`

---

## 4. Alert Deduplication and Cooldown

### Design Requirements:
- Concurrent alert creation cannot create duplicate active alerts
- Deduplication enforced through atomic/idempotent database strategy, not just query-before-insert
- Cooldowns do not suppress legitimate future occurrences indefinitely
- Existing `Alert` lifecycle preserved; no unnecessary `AlertType` values

### Codebase Verification:
| Check | Status |
|---|---|
| `Alert.deduplication_key` field exists | ✅ **CONFIRMED** — line 202 of models.py |
| `AlertConfig.alert_cooldown_minutes` exists | ✅ **CONFIRMED** — line 61 of config.py |
| Deduplication enforcement logic | ❌ **NOT FOUND** — no dedup implementation in codebase |
| Cooldown enforcement logic | ❌ **NOT FOUND** — no cooldown implementation |
| Atomic/idempotent DB strategy | ❌ **NOT IMPLEMENTED** |

### Verdict: **NEEDS CLARIFICATION**
The framework (fields on `Alert` model and `AlertConfig`) exists, but the actual deduplication and cooldown enforcement logic is absent. The design specifies a thread-safe set + DB-level check approach.

**Required corrections**:
1. Implement `AlertEngine.generate_alerts()` with `deduplication_key` per-batch dedup set + DB lookup
2. Ensure cooldown is applied per `AlertType`, not globally
3. Cooldown should not suppress same alert type indefinitely — only within `alert_cooldown_minutes` window
4. Preserve existing `Alert` lifecycle (open → acknowledged → resolved)
5. Do NOT add new `AlertType` values in Phase 5 — IP changes use `DiscoveryEvent(event_type="ip_changed")` + optional LOW alert

---

## 5. Network Scope Isolation

### Design Requirements:
- Scopes normalized consistently as `(interface.lower(), target_network_lower)`
- Device identity **not** based on `DeviceInfo` IP equality
- Multiple interfaces/subnets cannot incorrectly trigger global disappearance
- Devices changing IP addresses handled correctly

### Codebase Verification:
| Check | Status |
|---|---|
| `DeviceInfo.__eq__` / `__hash__` based on IP | ✅ **CONFIRMED** — scanner.py line 36-41 |
| Normalized scope tracking | ❌ **NOT FOUND** — no `ScanScope` type or normalization in codebase |
| Scope isolation `(interface, target_network)` | ❌ **NOT IMPLEMENTED** |
| Device identity via normalized MAC | ✅ **IMPLEMENTED** — `DeviceManager._normalize_mac()` |
| Devices changing IPs | ⚠️ **HANDLED** — `DeviceManager` preserves first_seen, updates last_seen |

### Verdict: **PARTIALLY ADDRESSED**
`DeviceInfo.__eq__` based on IP is correctly identified as a limitation (not to be used for persistent identity). However, scope normalization and isolation tracking do not exist. The `DeviceManager` correctly uses MAC-based identity, but the MonitoringService/ChangeDetector needs scope tracking.

**Required corrections**:
1. Define `ScanScope` type: `TypedDict` or `NamedTuple` = `(interface: str, target_network: Optional[str])`
2. Normalize scope via function: `normalize_scope(interface, target_network)` → lowercased CIDR
3. Use normalized scope in `ChangeDetector` miss counters: key = `(normalized_mac, scope)`
4. Document that `DeviceInfo.__eq__` based on IP is for transient scan results only; persistent identity uses MAC via `DeviceManager`
5. Ensure devices visible in one scope don't affect disappearance in another scope

---

## Overall Summary

| Critical Area | Result |
|---|---|
| 1. Disappearance detection and recovery | **FAIL** — not implemented |
| 2. Database migration safety | **NEEDS CLARIFICATION** — enum add + migration needed |
| 3. Scheduler lifecycle and shutdown | **FAIL** — not implemented |
| 4. Alert deduplication and cooldown | **NEEDS CLARIFICATION** — framework exists, logic missing |
| 5. Network scope isolation | **PARTIALLY ADDRESSED** — MAC identity OK, scope tracking missing |

---

## Required Corrections Before Implementation

1. **Add `"reappeared"` to `DiscoveryEvent.event_type` enum** in `netguardian/database/models.py` line 145
2. **Add `DiscoveryEvent.scan_session_id` FK column** with migration script for existing databases
3. **Implement `ChangeDetector` class** with per-(MAC, scope) miss counters
4. **Implement `ScanScheduler` class** with single-flight lock, corrected shutdown, never-discard-thread
5. **Implement `AlertEngine`** with deduplication_key batch dedup + per-type cooldown
6. **Define `ScanScope` type** and normalization function
7. **Revise implementation order**: ScanSession → MonitoringService/ChangeDetector → ScanScheduler → AlertEngine → NotificationService → Integration tests

---

## Database Migration Plan

### Step 1: Add `scan_session_id` column to existing `discovery_events` table
```sql
-- SQLite migration (Alembic or direct)
ALTER TABLE discovery_events ADD COLUMN scan_session_id TEXT;
ALTER TABLE discovery_events ADD CONSTRAINT fk_discovery_events_scan_session
  FOREIGN KEY (scan_session_id) REFERENCES scan_sessions(id);
```

### Step 2: Make column nullable, no default
- Existing rows get `scan_session_id = NULL` automatically
- New records created during Phase 5 populate the FK

### Step 3: Add `"reappeared"` to enum
- SQLAlchemy String column accepts any value; no DB schema change needed for new event type
- Python enum validation updated to include `"reappeared"`
- Backward-compatible: existing records with old event types remain valid

### Step 4: Verify `create_all()` behavior
- `Base.metadata.create_all()` on **new** database: creates all tables including new columns
- On **existing** database: only adds new columns (safe, no data loss)
- **Never** use `create_all()` as migration strategy for existing schemas

---

## Prioritized Phase 5 Implementation and Testing Sequence

### Phase 5-A: Foundation (Week 1)
1. Add `ScanSession` model with `started_at`/`completed_at`/status fields
2. Add `scan_session_id` FK to `DiscoveryEvent` + migration script
3. Add `"reappeared"` to `DiscoveryEvent.event_type` enum
4. Write: `test_scan_session_status_field`, `test_stale_running_recovery`, `test_discovery_event_scan_session_fk`

### Phase 5-B: Monitoring & Change Detection (Week 2)
5. Implement `ChangeDetector` with per-(MAC, scope) miss counters
6. Implement disappearance: 2 consecutive complete-scan misses → `DiscoveryEvent(event_type="disappeared")`
7. Implement reappearance: device seen → `DiscoveryEvent(event_type="reappeared")`
8. Implement IP change detection → `DiscoveryEvent(event_type="ip_changed")`
9. Write: all disappearance/partial/failed/interrupted test cases

### Phase 5-C: Scheduler (Week 3)
10. Implement `ScanScheduler` with corrected shutdown, single-flight lock
11. Implement pause/resume, runtime interval change
12. Write: start/stop/pause/resume test cases, timeout reporting tests

### Phase 5-D: Alert Engine (Week 4)
13. Implement `AlertEngine.generate_alerts()` with dedup_key batch dedup + DB lookup
14. Implement cooldown per AlertType (not global)
15. Generate `AlertType.NEW_DEVICE` and `AlertType.DEVICE_DISAPPEARED` (not IP_CHANGED)
16. Write: dedup tests, cooldown tests, no-critical-from-untrusted tests

### Phase 5-E: Notification Service (Week 5)
17. Implement `NotificationService` using existing `Alert` records only
18. No new `notifications` table; in-app persistence via Alert status
19. Write: persistence tests, no-Streamlit-dependency tests

### Phase 5-F: Integration & Regression (Week 6)
20. Wire all components end-to-end with fake scanner
21. Run full `pytest tests/` — all 66 Phase 4 tests + new Phase 5 tests
22. Verify: no regressions in DeviceManager, database models, discovery
23. Final: `APPROVED FOR IMPLEMENTATION` or `NOT APPROVED`

---

## Final Verdict

**NOT APPROVED FOR IMPLEMENTATION** — as-is, the codebase lacks the critical infrastructure for all five Phase 5 areas. The design document is complete and correct, but implementation must begin from scratch for:

- `ChangeDetector` and disappearance detection
- `ScanScheduler` with corrected lifecycle
- `AlertEngine` with deduplication and cooldown
- `ScanSession` model and persistence
- Scope normalization and isolation

The design is **APPROVED** as a specification, but **NOT APPROVED** to begin coding until the review corrections are addressed and the implementation sequence begins. The user must explicitly approve the corrected design before any code is written.

**Next step**: Await user's explicit approval or request for corrections before proceeding with Phase 5 implementation.