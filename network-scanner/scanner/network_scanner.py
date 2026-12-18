"""Base network scanner functionality."""

from abc import ABC, abstractmethod
from typing import List, Tuple


class BaseScanner(ABC):
    """Abstract base class for network scanners."""

    def __init__(self, timeout: int = 2, verbose: bool = False):
        self.timeout = timeout
        self.verbose = verbose

    @abstractmethod
    def scan(self, target: str) -> List[Tuple[str, str]]:
        """Scan the target and return results.

        Args:
            target: Target to scan (IP, CIDR, etc.)

        Returns:
            List of (IP, MAC) tuples for discovered devices
        """
        pass