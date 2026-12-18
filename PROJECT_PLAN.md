# NetGuardian - Project Plan

## Project Overview

**NetGuardian** is a Python-based home network security monitoring application that helps users discover devices, maintain a trusted inventory, detect unknown devices, and provide security insights for their home networks.

## Problem Statement

Home network owners lack visibility into which devices are connected to their networks. Unknown or compromised devices can go unnoticed, creating security risks. Users need a simple, accessible tool to monitor their networks and receive alerts about potential security issues.

## Phases

### Phase 1: Planning (Current)
- Environment inspection
- Architecture design
- Technical approach definition

### Phase 2: Foundation
- Project setup with Streamlit dashboard
- Database layer (SQLite + SQLAlchemy)
- Logging infrastructure
- Demo mode with simulated devices

### Phase 3: Network Discovery
- Network interface detection
- Local subnet identification
- ARP-based device discovery
- MAC vendor identification (OUI lookup)

### Phase 4: Device Management
- Device inventory with SQLAlchemy ORM
- Trusted device registration system
- Unknown device detection logic
- Discovery history tracking

### Phase 5: Monitoring and Alerts
- Scheduled scan functionality
- Device appearance/disappearance tracking
- Alert generation with severity levels
- Alert acknowledgment system

### Phase 6: Security Audit
- Wi-Fi encryption check (user input)
- Router security checklist
- Firmware update status
- Guest network evaluation
- Security recommendations

### Phase 7: Dashboard
- Streamlit dashboard with 6 sections:
  1. Overview
  2. Connected Devices
  3. Network Monitoring
  4. Security Alerts
  5. Security Audit
  6. Reports
- Plotly visualizations
- CSV/PDF export

### Phase 8: Final Testing
- Automated unit tests (pytest)
- Windows compatibility verification
- Security review
- Documentation finalization

## Success Criteria

- [ ] Functional dashboard on Windows
- [ ] Network discovery works on valid local networks
- [ ] Device inventory persists between sessions
- [ ] Unknown device detection works
- [ ] Security audit checklist complete
- [ ] Tests pass (≥80% coverage)
- [ ] Documentation complete

## Milestones

| Milestone | Description | Target |
|-----------|-------------|--------|
| M1 | Project setup, dashboard skeleton | End of Phase 2 |
| M2 | Network discovery working | End of Phase 3 |
| M3 | Device management complete | End of Phase 4 |
| M4 | Monitoring + alerts functional | End of Phase 5 |
| M5 | Security audit feature complete | End of Phase 6 |
| M6 | Full dashboard with visualizations | End of Phase 7 |
| M7 | Final testing and docs | End of Phase 8 |

## Risk Mitigation

- **Windows permissions**: Require Administrator for network scans
- **libpcap on Windows**: Scapy works but may need WinPcap/Npcap
- **Network availability**: Demo mode for testing without active network
- **Database size**: SQLite handles small networks well