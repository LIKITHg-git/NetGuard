#!/usr/bin/env python3
"""NetGuardian main Streamlit dashboard application."""

import streamlit as st
from datetime import datetime
from netguardian.config import get_config, set_config, Config
from netguardian.database import get_database_manager, init_database
from netguardian.discovery import NetworkScanner, ScanResult, DeviceInfo
from netguardian.discovery.scanner import DemoModeScanner

st.set_page_config(
    page_title="NetGuardian - Home Network Security Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def get_scanner(config: Config = None) -> NetworkScanner:
    """Get or create a cached network scanner instance."""
    return NetworkScanner(config)


def init_app():
    """Initialize application state."""
    if "initialized" not in st.session_state:
        config = get_config()
        if config.demo_mode:
            st.session_state.scanner = get_scanner(config)
        init_database(config)
        st.session_state.initialized = True
        st.session_state.config = config


def render_header():
    """Render the application header."""
    st.title("🛡️ NetGuardian")
    st.markdown("**Home Network Security Monitor**")
    st.markdown("---")


def render_sidebar():
    """Render the sidebar navigation."""
    st.sidebar.header("Navigation")
    return st.sidebar.radio(
        "Sections",
        ["Dashboard", "Devices", "Alerts", "Reports", "Settings"],
    )


def render_dashboard(config: Config, scanner: NetworkScanner):
    """Render the main dashboard view."""
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Network Mode", "Demo" if scanner.demo_mode else "Live")

    with col2:
        st.metric("Configured Network", config.network.target_network or "Auto-detect")

    with col3:
        st.metric("Database Path", config.database.path)

    with col4:
        st.metric(
            "Last Updated",
            datetime.now().strftime("%H:%M:%S"),
        )

    st.markdown("---")
    st.subheader("Network Discovery")

    col1, col2 = st.columns([3, 1])
    with col1:
        network = st.text_input(
            "Network Range",
            value=config.network.target_network or "192.168.1.0/24",
            help="Enter the network range to scan (CIDR notation)",
        )

    with col2:
        scan_button = st.button("🔄 Scan Network", type="primary")

    if scan_button and network:
        with st.spinner("Scanning network..."):
            result = scanner.scan(network)

            if result.success:
                st.success(f"Scan complete! Found {result.device_count} devices in {result.duration_ms:.1f}ms")

                if result.devices:
                    device_data = []
                    for device in result.devices:
                        device_data.append({
                            "IP": device.ip,
                            "MAC": device.mac or "N/A",
                            "Hostname": device.hostname or "Unknown",
                            "Vendor": device.vendor or "Unknown",
                            "Ping Time": f"{device.ping_time_ms:.1f}ms" if device.ping_time_ms else "N/A",
                        })

                    st.dataframe(device_data, use_container_width=True)
            else:
                st.error(f"Scan failed: {result.error_message}")


def render_devices():
    """Render the devices view."""
    st.subheader("Device Inventory")
    st.info("Device inventory view - implement device listing with filtering and search")


def render_alerts():
    """Render the alerts view."""
    st.subheader("Security Alerts")
    st.info("Alerts view - implement alert listing with filtering and acknowledgment")


def render_reports():
    """Render the reports view."""
    st.subheader("Reports")
    st.info("Reports view - implement report generation and export")


def render_settings():
    """Render the settings view."""
    st.subheader("Application Settings")
    st.info("Settings view - implement configuration panel")


def main():
    """Main application entry point."""
    st.sidebar.image(
        "https://upload.wikimedia.org/wikipedia/commons/thumb/2/2f/Solid_shield_icon.svg/120px-Solid_shield_icon.svg.png",
        width=100,
    )

    st.sidebar.markdown(
        """
        ## Network Monitor
        ### Version 0.1.0
        """
    )

    section = render_sidebar()

    st.sidebar.markdown("---")
    if st.sidebar.button("About", help="Show about information"):
        st.sidebar.info("NetGuardian - Open source home network security monitor")

    if "config" not in st.session_state:
        init_app()

    render_header()

    if section == "Dashboard":
        render_dashboard(st.session_state.config, st.session_state.scanner)
    elif section == "Devices":
        render_devices()
    elif section == "Alerts":
        render_alerts()
    elif section == "Reports":
        render_reports()
    elif section == "Settings":
        render_settings()


if __name__ == "__main__":
    main()