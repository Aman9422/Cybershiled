"""Shared utilities: JSON parsing, rate limiting, SSRF guards, URL normalization."""

import ipaddress
import json
import logging
import socket
import time
from collections import OrderedDict
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

import requests

from .config import Config
from .database import db

logger = logging.getLogger("bastion")


class SlidingWindowRateLimiter:
    """In-memory sliding window rate limiter keyed by identifier."""

    def __init__(self):
        self._windows: Dict[str, OrderedDict] = {}

    def check(self, key: str, limit: int, window_seconds: int = 60) -> Tuple[bool, Optional[Dict[str, Any]]]:
        now = time.time()
        window = self._windows.setdefault(key, OrderedDict())

        # Evict old entries
        cutoff = now - window_seconds
        while window and next(iter(window)) < cutoff:
            window.popitem(last=False)

        if len(window) >= limit:
            retry_after = int(window[next(iter(window))] + window_seconds - now) + 1
            return True, {
                "error": "Rate limit exceeded",
                "retry_after_seconds": max(retry_after, 1),
            }

        window[now] = now
        return False, None


_rate_limiters: Dict[str, SlidingWindowRateLimiter] = {}


def _limiter(name: str) -> SlidingWindowRateLimiter:
    return _rate_limiters.setdefault(name, SlidingWindowRateLimiter())


def rate_limit_or_response(limit_name: str, rpm: int) -> Optional[Tuple[Any, int]]:
    """Return a Flask response tuple if rate limited, else None."""
    # Use remote IP as key (simple, no auth layer yet)
    from flask import request
    key = f"{limit_name}:{request.remote_addr}"
    limited, payload = _limiter(limit_name).check(key, rpm)
    if limited:
        from flask import jsonify
        resp = jsonify(payload)
        resp.status_code = 429
        resp.headers["Retry-After"] = str(payload.get("retry_after_seconds", 60))
        return resp, 429
    return None


def parse_json_payload() -> Tuple[Optional[Dict[str, Any]], Optional[Any], int]:
    """Parse JSON request body. Returns (data, error_response, status)."""
    from flask import request, jsonify
    if not request.is_json:
        return None, jsonify({"error": "Content-Type must be application/json"}), 415
    try:
        data = request.get_json(force=True, silent=True)
    except Exception:
        return None, jsonify({"error": "Invalid JSON body"}), 400
    if data is None:
        return None, jsonify({"error": "Empty or invalid JSON body"}), 400
    if not isinstance(data, dict):
        return None, jsonify({"error": "JSON body must be an object"}), 400
    return data, None, 200


def resolve_public_ipv4(host: str) -> Tuple[Optional[str], Optional[str]]:
    """Resolve a hostname to IPv4, rejecting private/loopback/reserved addresses."""
    try:
        infos = socket.getaddrinfo(host, None, family=socket.AF_INET)
    except socket.gaierror as exc:
        return None, f"Could not resolve host '{host}': {exc}"
    for _, _, _, _, sockaddr in infos:
        ip = sockaddr[0]
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if Config.BLOCK_LOOPBACK and addr.is_loopback:
            continue
        if Config.BLOCK_PRIVATE_IPS and (addr.is_private or addr.is_reserved or addr.is_link_local or addr.is_multicast):
            continue
        return ip, None
    return None, f"Host '{host}' resolved to a blocked/private address"


def normalize_url(raw: str) -> Tuple[Optional[str], Optional[str]]:
    """Normalize and validate a URL. Returns (url, error)."""
    if not raw or not isinstance(raw, str):
        return None, "URL is required"
    url = raw.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    try:
        parsed = urlparse(url)
    except ValueError as exc:
        return None, f"Invalid URL: {exc}"
    if not parsed.hostname:
        return None, "URL must include a hostname"
    return url, None


def extract_host(url: str) -> Optional[str]:
    try:
        return urlparse(url).hostname
    except Exception:
        return None


def safe_request(method: str, url: str, **kwargs) -> requests.Response:
    """Perform an HTTP request with sane defaults and timeouts."""
    kwargs.setdefault("timeout", (Config.SSL_CONNECT_TIMEOUT, Config.REQUEST_TIMEOUT))
    kwargs.setdefault("headers", {})
    kwargs["headers"].setdefault("User-Agent", f"Bastion/{Config.VERSION}")
    return requests.request(method, url, **kwargs)
