"""Configuration management for NetGuardian."""

import os
import sys
import logging
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional, List
import ipaddress

from pydantic import BaseModel, Field, field_validator


class NetworkConfig(BaseModel):
    """Network configuration settings."""
    target_network: Optional[str] = Field(default=None, description="Target subnet (CIDR)")
    interface: Optional[str] = Field(default=None, description="Network interface to use")
    scan_timeout: int = Field(default=2, description="ARP scan timeout in seconds")
    max_concurrent_scans: int = Field(default=100, description="Max concurrent ARP requests")


class DatabaseConfig(BaseModel):
    """Database configuration settings."""
    path: str = Field(default_factory=lambda: str(Path.home() / ".netguardian" / "network.db"))
    echo_sql: bool = Field(default=False, description="Echo SQL statements for debugging")


class SecurityConfig(BaseModel):
    """Security configuration settings."""
    allowed_networks: List[str] = Field(
        default_factory=lambda: ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"],
        description="Authorized private networks for scanning"
    )
    max_device_age_days: int = Field(default=30, description="Max days before device considered stale")

    @field_validator('allowed_networks')
    @classmethod
    def validate_networks(cls, v):
        for network in v:
            try:
                ipaddress.ip_network(network, strict=False)
            except ValueError:
                raise ValueError(f"Invalid network CIDR: {network}")
        return v

    def is_network_allowed(self, network: str) -> bool:
        """Check if a network is within allowed private networks."""
        try:
            target = ipaddress.ip_network(network, strict=False)
            for allowed in self.allowed_networks:
                if target.overlaps(ipaddress.ip_network(allowed, strict=False)):
                    return True
            return False
        except ValueError:
            return False


class AlertConfig(BaseModel):
    """Alert configuration settings."""
    enable_auto_alerts: bool = Field(default=True)
    alert_cooldown_minutes: int = Field(default=60, description="Minutes between duplicate alerts")


class LoggingConfig(BaseModel):
    """Logging configuration settings."""
    level: str = Field(default="INFO", pattern="^(DEBUG|INFO|WARNING|ERROR|CRITICAL)$")
    log_file: Optional[str] = None
    max_bytes: int = Field(default=10 * 1024 * 1024, description="Max log file size")
    backup_count: int = Field(default=5, description="Number of backup log files")


@dataclass
class Config:
    """Main configuration class."""
    network: NetworkConfig = field(default_factory=NetworkConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    alerts: AlertConfig = field(default_factory=AlertConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    demo_mode: bool = False

    @classmethod
    def load(cls, demo_mode: bool = False) -> "Config":
        """Load configuration from environment variables."""
        env = os.environ

        return cls(
            demo_mode=demo_mode,
            network=NetworkConfig(
                target_network=env.get("NG_TARGET_NETWORK"),
                interface=env.get("NG_INTERFACE"),
                scan_timeout=int(env.get("NG_SCAN_TIMEOUT", "2")),
                max_concurrent_scans=int(env.get("NG_MAX_CONCURRENT", "100")),
            ),
            database=DatabaseConfig(
                path=env.get("NG_DATABASE_PATH", str(Path.home() / ".netguardian" / "network.db")),
                echo_sql=env.get("NG_ECHO_SQL", "false").lower() == "true",
            ),
            security=SecurityConfig(
                max_device_age_days=int(env.get("NG_MAX_DEVICE_AGE_DAYS", "30")),
            ),
            alerts=AlertConfig(
                enable_auto_alerts=env.get("NG_AUTO_ALERTS", "true").lower() == "true",
                alert_cooldown_minutes=int(env.get("NG_ALERT_COOLDOWN", "60")),
            ),
            logging=LoggingConfig(
                level=env.get("NG_LOG_LEVEL", "INFO"),
                log_file=env.get("NG_LOG_FILE"),
            ),
        )

    @classmethod
    def from_flags(cls, demo_mode: bool = False) -> "Config":
        """Create config with optional demo mode."""
        return cls.load(demo_mode=demo_mode)

    def is_network_allowed(self, network: str) -> bool:
        """Check if a network is within allowed private networks."""
        try:
            target = ipaddress.ip_network(network, strict=False)
            for allowed in self.security.allowed_networks:
                if target.overlaps(ipaddress.ip_network(allowed, strict=False)):
                    return True
            return False
        except ValueError:
            return False


# Singleton instance
_config: Optional[Config] = None


def get_config() -> Config:
    """Get the global configuration instance."""
    global _config
    if _config is None:
        _config = Config.from_flags(demo_mode=False)
    return _config


def set_config(config: Config) -> None:
    """Set the global configuration instance."""
    global _config
    _config = config


def initialize_logging(config: Optional[Config] = None) -> None:
    """Initialize logging based on configuration."""
    if config is None:
        config = get_config()

    log_config = config.logging

    handlers = [logging.StreamHandler()]

    if log_config.log_file:
        file_handler = logging.FileHandler(log_config.log_file)
        file_handler.setFormatter(logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        ))
        handlers.append(file_handler)

    logging.basicConfig(
        level=getattr(logging, log_config.level),
        handlers=handlers,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

    logging.getLogger("netguardian").setLevel(getattr(logging, log_config.level))


# Initialize logging on module import
initialize_logging()