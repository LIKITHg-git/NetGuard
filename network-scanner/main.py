#!/usr/bin/env python3
"""Home Network Scanner - A CLI tool for discovering devices on your network."""

import os
import sys
import click
from scanner.arp_scanner import ARPScanner
from scanner.port_scanner import PortScanner


def clear_screen():
    """Clear the terminal screen."""
    os.system('cls' if os.name == 'nt' else 'clear')


def print_header():
    """Print the application header."""
    print("=" * 60)
    print("     HOME NETWORK SCANNER")
    print("=" * 60)
    print()


def input_prompt(prompt_text, default_val=None):
    """Get user input with optional default."""
    if default_val:
        response = input(f"{prompt_text} [{default_val}]: ").strip()
        return response if response else default_val
    return input(f"{prompt_text}: ").strip()


def run_interactive_mode():
    """Run the interactive scanner interface."""
    clear_screen()
    print_header()

    while True:
        print("Main Menu:")
        print("-" * 40)
        print("1) Scan network for devices")
        print("2) Scan ports on a specific host")
        print("3) Quick scan (most common options)")
        print("4) Exit")
        print("-" * 40)

        choice = input("\nSelect option (1-4): ").strip()

        if choice == '1':
            network_discovery()
        elif choice == '2':
            port_scan_interactive()
        elif choice == '3':
            quick_scan()
        elif choice == '4':
            print("\nThanks for using Network Scanner! Goodbye!")
            break
        else:
            print("\nInvalid option. Please try again.")

        if choice != '4':
            input("\nPress Enter to continue...")


def network_discovery():
    """Interactive network discovery."""
    clear_screen()
    print_header()
    print("NETWORK DEVICE DISCOVERY")
    print("-" * 40)

    target = input_prompt("Enter target network (e.g., 192.168.1.0/24)", "192.168.1.0/24")

    try:
        print(f"\nScanning {target}...")
        print("This may take a few seconds...\n")

        scanner = ARPScanner(timeout=2)
        devices = scanner.scan(target)

        if devices:
            print(f"\n✓ Found {len(devices)} active device(s):\n")
            print(f"{'IP Address':<20} {'MAC Address':<20} {'Vendor'}")
            print("-" * 60)
            for ip, mac in devices:
                vendor = get_vendor_name(mac)
                print(f"{ip:<20} {mac:<20} {vendor}")
        else:
            print("\n✗ No devices found.")

    except Exception as e:
        print(f"\n✗ Error during scan: {e}")


def port_scan_interactive():
    """Interactive port scan."""
    clear_screen()
    print_header()
    print("PORT SCANNER")
    print("-" * 40)

    host = input_prompt("Enter host IP address", "192.168.1.1")
    print("\nPort options:")
    print("1) Common ports (22, 80, 443, 3306, 5432)")
    print("2) Ports 1-1000")
    print("3) Ports 1-65535 (full range)")
    print("4) Enter custom port range")

    port_choice = input("\nSelect option (1-4): ").strip()

    if port_choice == '1':
        ports = "22,80,443,3306,5432"
        port_desc = "Common ports"
    elif port_choice == '2':
        ports = "1-1000"
        port_desc = "1-1000"
    elif port_choice == '3':
        ports = "1-65535"
        port_desc = "Full range (slow)"
    elif port_choice == '4':
        ports = input_prompt("Enter port range (e.g., 80-443 or 22,80,443)", "1-1000")
        port_desc = ports
    else:
        print("\nUsing default: ports 1-1000")
        ports = "1-1000"
        port_desc = "1-1000"

    try:
        print(f"\nScanning {host} on ports: {port_desc}")
        print("This may take a while...\n")

        scanner = PortScanner(timeout=1)
        open_ports = scanner.scan(host, ports)

        if open_ports:
            print(f"\n✓ Found {len(open_ports)} open port(s)\n")

            # Get service names for common ports
            common_scan = scanner.scan_common(host)

            print(f"{'Port':<10} {'Status':<15} {'Service'}")
            print("-" * 40)
            for port in sorted(open_ports):
                status = "OPEN"
                service = common_scan.get(port, "Unknown")
                print(f"{port:<10} {status:<15} {service}")
        else:
            print("\n✗ No open ports found.")

    except Exception as e:
        print(f"\n✗ Error during port scan: {e}")


def quick_scan():
    """Run a quick default scan."""
    clear_screen()
    print_header()
    print("QUICK SCAN")
    print("Scanning network and common ports...\n")

    try:
        # First discover devices
        print("Step 1: Discovering devices...")
        arp_scanner = ARPScanner(timeout=2)
        devices = arp_scanner.scan("192.168.1.0/24")

        if devices:
            print(f"✓ Found {len(devices)} device(s)\n")

            # Show top 3 devices with port scan
            print("Step 2: Scanning common ports on first device...\n")

            if len(devices) > 0:
                target_host = devices[0][0]
                print(f"Scanning {target_host}...\n")

                port_scanner = PortScanner(timeout=1)
                common_ports = port_scanner.scan_common(target_host)

                print("Open ports with service names:")
                print(f"{'Port':<10} {'Service'}")
                print("-" * 25)
                for port, service in common_ports.items():
                    print(f"{port:<10} {service}")

                print(f"\n✓ Quick scan complete!")
        else:
            print("✗ No devices found. Check your network connection.")

    except Exception as e:
        print(f"\n✗ Error during quick scan: {e}")


def get_vendor_name(mac_address):
    """Get a simple vendor name based on MAC prefix."""
    # Simplified vendor lookup - just use first 3 octets
    try:
        parts = mac_address.split(':')
        prefix = parts[0].upper()
        vendors = {
            'B8': 'Huawei',
            '00': 'Cisco',
            '84': 'Samsung',
            'A4': 'Apple',
            'F4': 'Samsung',
            '50': 'Samsung',
            'C8': 'Xiaomi',
            'E8': 'Huawei',
            'DC': 'Xiaomi',
            '18': 'Samsung',
            '94': 'Xiaomi',
        }
        return vendors.get(prefix[:2].capitalize(), 'Unknown')
    except:
        return 'Unknown'


@click.group()
@click.version_option()
def cli():
    """Home Network Scanner - Discover devices on your network."""
    pass


@cli.command()
@click.option('--target', '-t', default='192.168.1.0/24',
              help='Target network (CIDR notation)')
@click.option('--timeout', default=2, help='Timeout in seconds')
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
def discover(target, timeout, verbose):
    """Discover active devices on the network using ARP scan."""
    click.echo(f"Scanning network: {target}")
    scanner = ARPScanner(timeout=timeout, verbose=verbose)
    devices = scanner.scan(target)

    if devices:
        click.echo(f"\nFound {len(devices)} active device(s):")
        for ip, mac in devices:
            click.echo(f"  {ip}  {mac}")
    else:
        click.echo("No devices found.")


@cli.command()
@click.option('--host', '-h', required=True, help='Host IP to scan ports on')
@click.option('--ports', '-p', default='1-1000', help='Port range (e.g., 1-1000 or 22,80,443)')
@click.option('--timeout', default=1, help='Timeout in seconds')
def scan(host, ports, timeout):
    """Scan for open ports on a specific host."""
    click.echo(f"Scanning {host} for ports: {ports}")
    scanner = PortScanner(timeout=timeout)
    open_ports = scanner.scan(host, ports)

    if open_ports:
        click.echo(f"\nOpen ports: {open_ports}")
    else:
        click.echo("No open ports found.")


@cli.command()
def interactive():
    """Run interactive menu-driven scanner."""
    run_interactive_mode()


if __name__ == '__main__':
    cli()