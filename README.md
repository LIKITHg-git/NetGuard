> **⚠️ Under Development** - This project is actively being built.
# NetGuardian - Home Network Security Monitor

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Streamlit](https://badgen.net/badge/streamlit/1.30+-blue)](https://streamlit.io/)
[![Status: Under Development](https://img.shields.io/badge/status-under%20development-orange)](https://github.com/LIKITHg-git/NetGuard)

> A Python-based home network security monitoring application that discovers devices, maintains a trusted inventory, detects unknown devices, and provides security insights.

> **⚠️ Under Development** - This project is actively being built. Features marked as complete require additional testing. See the [Development Roadmap](DEVELOPMENT_ROADMAP.md) for current status.

## Problem Statement

Home network owners lack visibility into which devices are connected to their networks. Unknown or compromised devices can go unnoticed, creating security risks. NetGuardian provides a simple, accessible tool to monitor home networks and alert users about potential security issues.

## Features

### Network Discovery
- ✅ Automatic network interface detection
- ✅ Local subnet identification
- ✅ ARP-based device discovery
- ✅ MAC vendor identification

### Device Management
- ✅ Device inventory with persistent storage
- ✅ Trusted device registration
- ✅ Unknown device detection
- ✅ Discovery history tracking

### Monitoring & Alerts
- ✅ Scheduled network scans
- ✅ Device appearance/disappearance tracking
- ✅ Alert generation with severity levels
- ✅ Alert acknowledgment system

### Security Audit
- ✅ Wi-Fi encryption verification
- ✅ Router security checklist
- ✅ Firmware update status
- ✅ Security recommendations

### Dashboard
- ✅ Modern Streamlit interface
- ✅ Interactive Plotly visualizations
- ✅ CSV and PDF report exports

## Screenshots

*Add screenshots here after Phase 7 completion*

## Technologies

| Component | Technology |
|-----------|------------|
| Framework | Streamlit |
| Database | SQLite + SQLAlchemy |
| Network Scanning | Scapy |
| Data Analysis | Pandas |
| Visualization | Plotly |
| Testing | pytest |

## Installation

### Prerequisites
- Windows 10/11 or Linux/macOS
- Python 3.11 or higher
- **Administrator rights** (Windows) or sudo access

### Steps

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd netguardian
   ```

2. **Create virtual environment**
   ```bash
   python -m venv venv
   source venv/bin/activate  # Linux/macOS
   # or
   .\venv\Scripts\activate  # Windows
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **(Windows only) Install WinPcap/Npcap**
   - Download from https://npcap.com/
   - Install with default settings

## Usage

### Running the Dashboard

**Windows (as Administrator):**
1. Right-click Command Prompt → "Run as Administrator"
2. Navigate to project folder
3. Run:
   ```bash
   streamlit run netguardian/main.py
   ```

**Linux/macOS:**
```bash
sudo streamlit run netguardian/main.py
```

The application will open in your default browser (usually at http://localhost:8501).

### Demo Mode

Without an active network connection, use demo mode for testing:
```bash
streamlit run netguardian/main.py --demonstrate
```

## Architecture

See [ARCHITECTURE.md](ARCHITECTURE.md) for detailed architecture diagrams and design decisions.

## Development Roadmap

See [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md) for the complete development plan.

## Security Considerations

⚠️ **Important**: This tool is designed for authorized use only:

- Only scan networks you own or have explicit permission to assess
- Requires Administrator rights for network operations
- All data is stored locally - no external transmission
- Never enters credentials or private communications
- Demo mode available for testing without network access

## Testing

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=netguardian --cov-report=html
```

## Project Structure

```
netguardian/
├── netguardian/          # Main source code
│   ├── discovery/        # Network discovery modules
│   ├── database/         # SQLAlchemy models
│   ├── inventory/        # Device management
│   ├── monitoring/       # Scan scheduling
│   ├── security/         # Security audit
│   ├── alerts/           # Alert management
│   └── reports/          # Export functionality
├── tests/                # Automated tests
├── assets/               # Images, icons
├── requirements.txt
├── LICENSE
└── README.md
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- Built with [Scapy](https://scapy.net/) for network discovery
- Dashboard built with [Streamlit](https://streamlit.io/)
- Inspired by open-source network monitoring tools

## Roadmap

See [PROJECT_PLAN.md](PROJECT_PLAN.md) for the complete roadmap with milestones and deliverables.
