"""Application configuration."""

import os

NETWORK_TIMEOUT_SECONDS = 10
PORT_SCAN_TIMEOUT_SECONDS = 0.8
MAX_PORT_SCAN_REQUESTS_PER_MINUTE = int(os.environ.get("PORT_SCAN_RPM", "10"))
MAX_HEADERS_REQUESTS_PER_MINUTE = int(os.environ.get("HEADERS_RPM", "20"))
MAX_AUDIT_REQUESTS_PER_MINUTE = int(os.environ.get("AUDIT_RPM", "5"))
MAX_RECON_REQUESTS_PER_MINUTE = int(os.environ.get("RECON_RPM", "15"))
