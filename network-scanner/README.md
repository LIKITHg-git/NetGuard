# Home Network Scanner

A Python-based network scanner for discovering devices and open ports on your home network.

## Requirements

- Python 3.8+
- Scapy (network packet manipulation)
- Click (CLI framework)

## Installation

```bash
cd network-scanner
pip install -r requirements.txt
```

## Two Modes of Operation

### 1. Interactive Mode (Recommended for Beginners)

This is the easiest way to use the scanner - just run it and follow the menu:

```bash
python main.py interactive
```

You'll see a friendly menu:
```
========================================================================
     HOME NETWORK SCANNER
========================================================================

Main Menu:
----------------------------------------
1) Scan network for devices
2) Scan ports on a specific host
3) Quick scan (most common options)
4) Exit
----------------------------------------

Select option (1-4):
```

### 2. Command-Line Mode (Advanced)

```bash
python main.py discover                 # Scan default network
python main.py discover -t 192.168.1.0/24  # Scan specific network
python main.py scan -h 192.168.1.5        # Scan ports on host
```

## Getting Started

### Quick Start (Interactive Mode)

1. **Run as Administrator** (Windows) or with sudo (Linux/macOS):
   ```bash
   # Windows: Open CMD as Administrator, then run:
   python main.py interactive
   
   # Linux/macOS:
   sudo python main.py interactive
   ```

2. **Choose Option 1** to discover devices:
   - Enter your network when prompted (default: 192.168.1.0/24)
   - Wait a few seconds for results

3. **Choose Option 2** to scan ports:
   - Enter the IP of any device you want to scan
   - Select common ports or specify your own range

### What You'll See

**Device Discovery Results:**
```
✓ Found 5 active device(s):

IP Address         MAC Address          Vendor
------------------------------------------------------------
192.168.1.1        a8:2c:54:12:34:56    Cisco
192.168.1.10       10:fe:ed:aa:bb:cc    Huawei
192.168.1.15       18:fe:ed:88:99:00    Samsung
```

**Port Scan Results:**
```
✓ Found 3 open port(s)

Port       Status          Service
----------------------------------------
22         OPEN            SSH
80         OPEN            HTTP
443        OPEN            HTTPS
```

## How It Works

1. **ARP Scanner**: Sends ARP requests to all IPs in the target subnet and collects MAC addresses of responsive devices
2. **Port Scanner**: Uses TCP SYN scan to identify open ports on specific hosts

## Features

- Easy menu-driven interface (no typing needed!)
- Device discovery via ARP scanning
- Port scanning with SYN technique
- Configurable timeout settings
- Support for CIDR notation networks
- Service name detection for common ports
- Vendor identification by MAC address

## Important Notes

⚠️ **You must run this as Administrator** (Windows) or with `sudo` (Linux/macOS) because:
- Raw network packets require elevated privileges
- Network scanning needs to access network interfaces directly

## Project Structure

```
network-scanner/
├── main.py              # Main entry point with interactive menu
├── requirements.txt     # Python dependencies
├── README.md           # This file
└── scanner/
    ├── __init__.py
    ├── network_scanner.py  # Base class
    ├── arp_scanner.py      # Device discovery
    └── port_scanner.py     # Port scanning
```

## Quick Reference

| Command | Description |
|---------|-------------|
| `python main.py interactive` | Easy menu-driven interface |
| `python main.py discover -t 192.168.1.0/24` | Discover devices |
| `python main.py scan -h 192.168.1.1` | Scan ports |
| `python main.py --version` | Check version |

## Troubleshooting

**No devices found?**
- Make sure you're running as Administrator
- Check your network cable/WiFi connection
- Try a different network range (e.g., 192.168.0.0/24)

**Permission denied?**
- On Windows: Run Command Prompt as Administrator
- On Linux/macOS: Use `sudo python main.py interactive`