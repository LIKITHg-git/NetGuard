# NetGuardian - Architecture

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Streamlit Dashboard                      │
├─────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────┐ │
│  │   Overview  │  │ Devices     │  │ Monitoring  │  │ Alerts  │ │
│  │             │  │ Inventory   │  │             │  │         │ │
│  └─────────────┘  └─────────────┘  └─────────────┘  └─────────┘ │
│                                                                   │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐                │
│  │ Security    │  │ Reports     │  │ Settings    │                │
│  │ Audit       │  │ Export      │  │             │                │
│  └─────────────┘  └─────────────┘  └─────────────┘                │
└───────────────────────────────┬───────────────────────────────────┘
                                │
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼
┌───────────────┐      ┌───────────────┐      ┌───────────────┐
│   Discovery   │      │   Database    │      │   Security    │
│   Manager     │      │   Layer       │      │   Analyzer    │
│               │      │               │      │               │
│  - Network    │      │  - SQLAlchemy │      │  - Rules      │
│    Detection  │      │  - SQLite     │      │  - Checklist  │
│  - ARP Scan   │      │  - Models     │      │  - Analysis   │
│  - Port Scan  │      │  - History    │      │               │
└───────┬───────┘      └───────┬───────┘      └───────┬───────┘
        │                      │                      │
        │                      │                      │
        └──────────────────────┼──────────────────────┘
                               │
                    ┌────────────┴────────────┐
                    │                       │
            ┌───────▼───────────┐   ┌────────▼────────┐
            │   Scapy Layer     │   │   Models Layer  │
            │                   │   │                 │
            │ Raw network I/O   │   │ Data structures │
            │ Packet crafting   │   │ Device, Scan,   │
            │ Packet parsing    │   │ Alert, Audit    │
            └───────────────────┘   └─────────────────┘
```

## Folder Structure

```
netguardian/
├── netguardian/
│   ├── __init__.py
│   ├── main.py              # Streamlit entry point
│   ├── config.py            # Configuration constants
│   │
│   ├── discovery/
│   │   ├── __init__.py
│   │   ├── network_detector.py  # Active interface detection
│   │   ├── subnet_finder.py     # Local subnet identification
│   │   ├── arp_scanner.py       # ARP-based device discovery
│   │   └── port_scanner.py      # TCP port scanning
│   │
│   ├── database/
│   │   ├── __init__.py
│   │   ├── models.py            # SQLAlchemy models
│   │   └── session.py           # Database session
│   │
│   ├── inventory/
│   │   ├── __init__.py
│   │   ├── device_manager.py    # Device CRUD operations
│   │   └── vendor_lookup.py     # MAC OUI vendor database
│   │
│   ├── monitoring/
│   │   ├── __init__.py
│   │   ├── scan_scheduler.py    # Scheduled scan management
│   │   └── history_tracker.py   # Network change tracking
│   │
│   ├── security/
│   │   ├── __init__.py
│   │   ├── audit.py             # Security checklist
│   │   └── rules.py             # Detection rules
│   │
│   ├── alerts/
│   │   ├── __init__.py
│   │   ├── alert_manager.py     # Alert generation
│   │   └── notifications.py     # User notifications
│   │
│   └── reports/
│       ├── __init__.py
│       ├── csv_export.py        # CSV report generation
│       └── pdf_export.py        # PDF report generation
│
├── tests/
│   ├── __init__.py
│   ├── conftest.py            # pytest fixtures
│   ├── test_models.py         # Model tests
│   ├── test_devices.py        # Device management tests
│   ├── test_discovery.py      # Discovery tests (mocked)
│   ├── test_alerts.py         # Alert tests
│   └── test_reports.py        # Report tests
│
├── assets/
│   ├── netguardian_icon.png
│   └── screenshots/
│
├── requirements.txt
├── pyproject.toml
├── .gitignore
├── LICENSE
└── README.md
```

## Data Models (SQLAlchemy)

### Device
```python
id: int (PK)
mac_address: str (unique)
ip_address: str
manufacturer: str
device_name: str
category: str (enum: Computer, Phone, IoT, Printer, Unknown)
is_trusted: bool
last_seen: datetime
first_seen: datetime
```

### NetworkScan
```python
id: int (PK)
timestamp: datetime
network: str (CIDR)
devices_found: int
duration_seconds: float
```

### DiscoveryEvent
```python
id: int (PK)
device_id: int (FK)
event_type: str (enum: discovered, disappeared, ip_changed)
timestamp: datetime
```

### Alert
```python
id: int (PK)
device_id: int (FK, nullable)
event_type: str (enum: unknown_device, device_disappeared)
severity: str (enum: low, medium, high)
message: str
acknowledged: bool
created_at: datetime
```

### SecurityAudit
```python
id: int (PK)
scan_timestamp: datetime
wifi_encrypted: bool
router_password_changed: bool
remote_admin_enabled: bool
firmware_updated: bool
guest_network_enabled: bool
recommendations: list
```

## Technology Choices

| Component | Choice | Rationale |
|-----------|--------|-----------|
| Web Framework | Streamlit | Fast dashboard development, native Plotly support |
| Database | SQLite + SQLAlchemy | Lightweight, file-based, supports ORM |
| Network Scanning | Scapy | Powerful low-level packet manipulation |
| Data Analysis | Pandas | Excellent for time series and device history |
| Visualizations | Plotly | Interactive charts for network history |
| Testing | pytest | Industry standard Python testing |
| Task Scheduling | APScheduler | Built-in Streamlit-compatible scheduler |

## Windows-Specific Considerations

### Network Scanning Permissions
- **Must run as Administrator** to send raw ARP packets
- Scapy on Windows uses `numpy` as backend (not libpcap)
- WinPcap/Npcap may need to be installed for advanced features

### Network Interface
- Windows uses different interface naming than Linux
- May need `netsh` commands for interface detection
- IPv6 support varies by Windows version

### File Paths
- Use `pathlib` for cross-platform path handling
- SQLite database stored in user's AppData folder on Windows

## Security Boundaries

### Allowed Operations
- Scan local subnet (authorizing network owner)
- Store device info locally only
- Generate reports locally

### Prohibited Operations
- Scan external networks
- Exploit vulnerabilities
- Access passwords or private data
- Send crafted packets to non-local targets