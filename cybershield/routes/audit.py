"""Command Centre — unified audit, health, tool registry."""

import time

from flask import Blueprint, jsonify

from .. import __version__
from ..config import MAX_AUDIT_REQUESTS_PER_MINUTE
from ..services import audit
from ..utils import parse_json_payload, rate_limit_or_response

bp = Blueprint("audit", __name__)

_STARTED_AT = time.time()

TOOL_REGISTRY = [
    {"id": "password-analyzer", "name": "Password Analyzer", "suite": "Identity & Cryptography", "endpoint": "/api/password-analyze", "origin": "CyberShield"},
    {"id": "password-generator", "name": "Password Generator", "suite": "Identity & Cryptography", "endpoint": "/api/password-generate", "origin": "CyberShield"},
    {"id": "hash-generator", "name": "Hash Generator", "suite": "Identity & Cryptography", "endpoint": "/api/hash-generate", "origin": "CyberShield"},
    {"id": "encoder-decoder", "name": "Encoder / Decoder", "suite": "Identity & Cryptography", "endpoint": "/api/encode-decode", "origin": "CyberShield"},
    {"id": "port-scanner", "name": "Port Scanner", "suite": "Network Defence", "endpoint": "/api/port-scan", "origin": "CyberShield"},
    {"id": "dns-lookup", "name": "DNS Lookup", "suite": "Network Defence", "endpoint": "/api/dns-lookup", "origin": "NexGuard"},
    {"id": "ssl-analyzer", "name": "SSL/TLS Analyzer", "suite": "Network Defence", "endpoint": "/api/ssl-analyze", "origin": "NexGuard"},
    {"id": "subdomain-enum", "name": "Subdomain Enumeration", "suite": "Network Defence", "endpoint": "/api/subdomain-enum", "origin": "NexGuard"},
    {"id": "ip-lookup", "name": "IP Lookup", "suite": "Network Defence", "endpoint": "/api/ip-lookup", "origin": "CyberShield"},
    {"id": "security-headers", "name": "Security Headers", "suite": "Web & Threat Intel", "endpoint": "/api/security-headers", "origin": "CyberShield"},
    {"id": "phishing-detector", "name": "Phishing Detector", "suite": "Web & Threat Intel", "endpoint": "/api/phishing-check", "origin": "CyberShield"},
    {"id": "vuln-scanner", "name": "Vulnerability Scanner", "suite": "Web & Threat Intel", "endpoint": "/api/vuln-scan", "origin": "NexGuard"},
    {"id": "domain-intel", "name": "Domain Intelligence", "suite": "Web & Threat Intel", "endpoint": "/api/domain-intel", "origin": "NexGuard"},
    {"id": "ioc-analyzer", "name": "IOC Analyzer", "suite": "Web & Threat Intel", "endpoint": "/api/ioc-analyzer", "origin": "NexGuard"},
    {"id": "security-audit", "name": "Unified Security Audit", "suite": "Command Centre", "endpoint": "/api/security-audit", "origin": "NexGuard"},
]


@bp.route("/api/security-audit", methods=["POST"])
def security_audit():
    limited = rate_limit_or_response("security_audit", MAX_AUDIT_REQUESTS_PER_MINUTE)
    if limited:
        return limited

    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    raw_url = data.get("url", "")
    if not isinstance(raw_url, str):
        return jsonify({"error": "url must be a string"}), 400

    try:
        return jsonify(audit.run_audit(raw_url))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/api/recent-audits", methods=["GET"])
def recent_audits():
    return jsonify({"audits": audit.recent_audits()})


@bp.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "version": __version__,
        "tools": len(TOOL_REGISTRY),
        "uptime_seconds": round(time.time() - _STARTED_AT),
    })


@bp.route("/api/tools", methods=["GET"])
def tools():
    return jsonify({"tools": TOOL_REGISTRY})
