"""Environment-based configuration for Bastion v3.0.0."""

import os
from typing import Optional


def _env(key: str, default: str) -> str:
    return os.environ.get(key, default)


def _env_int(key: str, default: int) -> int:
    try:
        return int(os.environ.get(key, str(default)))
    except (TypeError, ValueError):
        return default


def _env_bool(key: str, default: bool) -> bool:
    return os.environ.get(key, str(default)).lower() in ("1", "true", "yes", "on")


class Config:
    """Base configuration."""

    # Application
    SECRET_KEY = _env("SECRET_KEY", "dev-secret-change-in-production")
    VERSION = "3.0.0"
    TITLE = "Bastion"
    ENV = _env("FLASK_ENV", "development")
    DEBUG = _env_bool("FLASK_DEBUG", False)

    # Server
    HOST = _env("HOST", "0.0.0.0")
    PORT = _env_int("PORT", 5000)

    # Security / SSRF guards
    BLOCK_PRIVATE_IPS = _env_bool("BLOCK_PRIVATE_IPS", True)
    BLOCK_LOOPBACK = _env_bool("BLOCK_LOOPBACK", True)

    # Rate limits (requests per minute)
    PORT_SCAN_RPM = _env_int("PORT_SCAN_RPM", 10)
    HEADERS_RPM = _env_int("HEADERS_RPM", 20)
    RECON_RPM = _env_int("RECON_RPM", 15)
    AUDIT_RPM = _env_int("AUDIT_RPM", 5)
    GENERAL_RPM = _env_int("GENERAL_RPM", 60)

    # Timeouts (seconds)
    REQUEST_TIMEOUT = _env_int("REQUEST_TIMEOUT", 15)
    SSL_CONNECT_TIMEOUT = _env_int("SSL_CONNECT_TIMEOUT", 10)
    DNS_TIMEOUT = _env_int("DNS_TIMEOUT", 10)
    # Backward-compatible aliases used by existing services
    NETWORK_TIMEOUT_SECONDS = REQUEST_TIMEOUT
    PORT_SCAN_TIMEOUT_SECONDS = REQUEST_TIMEOUT

    # External sources
    HIBP_RANGE_API = "https://api.pwnedpasswords.com/range/"
    CLOUDFLARE_DOH = "https://cloudflare-dns.com/dns-query"
    IP_API_BASE = "http://ip-api.com/json/"
    CRTSH_BASE = "https://crt.sh/?q={}&output=json"
    RDAP_BASE = "https://rdap.org/"

    # Database
    DATABASE_URL = _env("DATABASE_URL", "sqlite:///bastion.db")

    # Audit ring buffer size
    AUDIT_BUFFER_SIZE = _env_int("AUDIT_BUFFER_SIZE", 20)

    # Security headers
    CSP_POLICY = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self';"
    )

    @classmethod
    def as_dict(cls) -> dict:
        return {
            k: v for k, v in vars(cls).items()
            if not k.startswith("_") and not callable(v)
        }


class DevelopmentConfig(Config):
    DEBUG = True


class ProductionConfig(Config):
    DEBUG = False


class TestingConfig(Config):
    TESTING = True
    DEBUG = True


config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}


def get_config(env: Optional[str] = None) -> type[Config]:
    env = env or Config.ENV
    return config_by_name.get(env, DevelopmentConfig)


# Module-level aliases for backward compatibility with existing service imports
NETWORK_TIMEOUT_SECONDS = Config.REQUEST_TIMEOUT
PORT_SCAN_TIMEOUT_SECONDS = Config.REQUEST_TIMEOUT
REQUEST_TIMEOUT_SECONDS = Config.REQUEST_TIMEOUT
SSL_CONNECT_TIMEOUT_SECONDS = Config.SSL_CONNECT_TIMEOUT
DNS_TIMEOUT_SECONDS = Config.DNS_TIMEOUT
PORT_SCAN_RPM_SECONDS = Config.PORT_SCAN_RPM
HEADERS_RPM_SECONDS = Config.HEADERS_RPM
RECON_RPM_SECONDS = Config.RECON_RPM
AUDIT_RPM_SECONDS = Config.AUDIT_RPM
