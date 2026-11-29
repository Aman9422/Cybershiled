"""Shared utilities: rate limiting, SSRF guards, request validation.

Extracted from the original CyberShield monolith so every blueprint
shares exactly the same safety behaviour.
"""

import ipaddress
import socket
import threading
import time
import urllib.parse

from flask import jsonify, request


# ──────────────────────────────────────────────
# Request helpers
# ──────────────────────────────────────────────
def parse_json_payload():
    payload = request.get_json(silent=True)
    if payload is None:
        return None, jsonify({"error": "Request body must be valid JSON"}), 400
    if not isinstance(payload, dict):
        return None, jsonify({"error": "JSON payload must be an object"}), 400
    return payload, None, None


# ──────────────────────────────────────────────
# Rate limiting (in-memory, per client IP, sliding 60s window)
# ──────────────────────────────────────────────
_rate_limit_lock = threading.Lock()
_rate_limit_store = {}


def rate_limit_or_response(bucket_key, limit_per_minute):
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
    if "," in client_ip:
        client_ip = client_ip.split(",", 1)[0].strip()

    now = time.time()
    window = 60
    key = f"{bucket_key}:{client_ip}"

    with _rate_limit_lock:
        timestamps = [ts for ts in _rate_limit_store.get(key, []) if now - ts < window]
        if len(timestamps) >= limit_per_minute:
            return (
                jsonify({"error": "Rate limit exceeded. Please retry in a minute."}),
                429,
            )
        timestamps.append(now)
        _rate_limit_store[key] = timestamps

    return None


# ──────────────────────────────────────────────
# SSRF guards — never scan/resolve private or internal targets
# ──────────────────────────────────────────────
def is_blocked_ip(ip_text):
    ip_obj = ipaddress.ip_address(ip_text)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def resolve_public_ipv4(hostname):
    if not hostname:
        raise ValueError("Target host is required")

    if hostname.lower() == "localhost":
        raise ValueError("Localhost targets are not allowed")

    try:
        ip_obj = ipaddress.ip_address(hostname)
        if ip_obj.version != 4:
            raise ValueError("Only IPv4 targets are supported")
        if is_blocked_ip(hostname):
            raise ValueError("Private/internal targets are not allowed")
        return hostname
    except ValueError:
        pass

    try:
        target_ip = socket.gethostbyname(hostname)
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve hostname: {hostname}") from exc

    if is_blocked_ip(target_ip):
        raise ValueError("Private/internal targets are not allowed")

    return target_ip


def normalize_url(raw_url):
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise ValueError("URL is required")

    if not cleaned.startswith(("http://", "https://")):
        cleaned = "https://" + cleaned

    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http and https URLs are allowed")
    if not parsed.netloc:
        raise ValueError("URL must include a valid host")

    return cleaned, parsed
