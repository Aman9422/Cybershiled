"""Bastion — unified cybersecurity operations platform.

Merges CyberShield (identity & web security) and NexGuard (network defence &
threat intelligence) into a single professional security platform.
"""

__title__ = "Bastion"
__version__ = "3.0.0"
__description__ = "Unified security operations platform"
__all__ = ["__title__", "__version__", "__description__", "create_app"]

from .app_factory import create_app
