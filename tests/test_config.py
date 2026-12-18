"""Tests for configuration module."""

import pytest
from netguardian.config import (
    Config, NetworkConfig, DatabaseConfig, SecurityConfig,
    AlertConfig, LoggingConfig, get_config, set_config
)


class TestNetworkConfig:
    """Tests for NetworkConfig."""

    def test_default_values(self):
        """Test default network configuration values."""
        config = NetworkConfig()
        assert config.scan_timeout == 2
        assert config.max_concurrent_scans == 100
        assert config.target_network is None
        assert config.interface is None

    def test_custom_values(self):
        """Test custom network configuration."""
        config = NetworkConfig(
            target_network="192.168.1.0/24",
            scan_timeout=5,
        )
        assert config.target_network == "192.168.1.0/24"
        assert config.scan_timeout == 5


class TestDatabaseConfig:
    """Tests for DatabaseConfig."""

    def test_default_path(self):
        """Test default database path."""
        config = DatabaseConfig()
        assert ".netguardian" in config.path
        assert config.path.endswith("network.db")


class TestSecurityConfig:
    """Tests for SecurityConfig."""

    def test_default_allowed_networks(self):
        """Test default allowed networks."""
        config = SecurityConfig()
        assert "192.168.0.0/16" in config.allowed_networks
        assert "10.0.0.0/8" in config.allowed_networks
        assert "172.16.0.0/12" in config.allowed_networks

    def test_validate_invalid_network(self):
        """Test validation of invalid network CIDR."""
        with pytest.raises(ValueError):
            SecurityConfig(allowed_networks=["invalid-network"])

    def test_is_network_allowed(self):
        """Test network allowance check."""
        config = SecurityConfig()
        assert config.is_network_allowed("192.168.1.0/24") is True
        assert config.is_network_allowed("10.0.0.0/8") is True
        assert config.is_network_allowed("8.8.8.0/24") is False


class TestAlertConfig:
    """Tests for AlertConfig."""

    def test_default_values(self):
        """Test default alert configuration."""
        config = AlertConfig()
        assert config.enable_auto_alerts is True
        assert config.alert_cooldown_minutes == 60


class TestLoggingConfig:
    """Tests for LoggingConfig."""

    def test_valid_levels(self):
        """Test valid log levels."""
        for level in ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]:
            config = LoggingConfig(level=level)
            assert config.level == level

    def test_invalid_level(self):
        """Test invalid log level raises error."""
        with pytest.raises(Exception):
            LoggingConfig(level="INVALID")


class TestConfig:
    """Tests for main Config class."""

    def test_default_config(self):
        """Test default configuration creation."""
        config = Config()
        assert config.network is not None
        assert config.database is not None
        assert config.security is not None
        assert config.alerts is not None
        assert config.logging is not None
        assert config.demo_mode is False

    def test_from_flags_demo_mode(self):
        """Test config creation with demo mode flag."""
        config = Config.from_flags(demo_mode=True)
        assert config.demo_mode is True

    def test_is_network_allowed(self):
        """Test network validation."""
        config = Config()
        assert config.is_network_allowed("192.168.1.0/24") is True
        assert config.is_network_allowed("172.16.0.0/12") is True


class TestConfigSingleton:
    """Tests for configuration singleton."""

    def test_get_config_returns_singleton(self):
        """Test that get_config returns same instance."""
        config1 = get_config()
        config2 = get_config()
        assert config1 is config2

    def test_set_config(self):
        """Test setting custom configuration."""
        custom_config = Config.from_flags(demo_mode=True)
        set_config(custom_config)
        assert get_config().demo_mode is True

        # Reset to default
        set_config(None)