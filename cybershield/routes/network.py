"""Network Defence suite (NexGuard + CyberShield port scanner)."""

from flask import Blueprint, jsonify

from ..config import (
    MAX_HEADERS_REQUESTS_PER_MINUTE,
    MAX_PORT_SCAN_REQUESTS_PER_MINUTE,
    MAX_RECON_REQUESTS_PER_MINUTE,
)
from ..services import network
from ..utils import parse_json_payload, rate_limit_or_response

bp = Blueprint("network", __name__)


@bp.route("/api/port-scan", methods=["POST"])
def port_scan():
    limited = rate_limit_or_response("port_scan", MAX_PORT_SCAN_REQUESTS_PER_MINUTE)
    if limited:
        return limited

    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    target = data.get("target", "")
    if not isinstance(target, str):
        return jsonify({"error": "target must be a string"}), 400
    target = target.strip()
    if not target:
        return jsonify({"error": "Target is required"}), 400

    try:
        return jsonify(network.scan_ports(target))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/api/dns-lookup", methods=["POST"])
def dns_lookup():
    limited = rate_limit_or_response("dns_lookup", MAX_RECON_REQUESTS_PER_MINUTE)
    if limited:
        return limited

    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    domain = data.get("domain", "")
    if not isinstance(domain, str):
        return jsonify({"error": "domain must be a string"}), 400

    try:
        return jsonify(network.dns_lookup(domain))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/api/ssl-analyze", methods=["POST"])
def ssl_analyze():
    limited = rate_limit_or_response("ssl_analyze", MAX_RECON_REQUESTS_PER_MINUTE)
    if limited:
        return limited

    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    host = data.get("host", "")
    if not isinstance(host, str):
        return jsonify({"error": "host must be a string"}), 400

    try:
        port = int(data.get("port", 443))
    except (TypeError, ValueError):
        return jsonify({"error": "port must be a number"}), 400
    if not 1 <= port <= 65535:
        return jsonify({"error": "port must be between 1 and 65535"}), 400

    try:
        return jsonify(network.analyze_ssl(host, port))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/api/subdomain-enum", methods=["POST"])
def subdomain_enum():
    limited = rate_limit_or_response("subdomain_enum", MAX_RECON_REQUESTS_PER_MINUTE)
    if limited:
        return limited

    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    domain = data.get("domain", "")
    if not isinstance(domain, str):
        return jsonify({"error": "domain must be a string"}), 400

    try:
        return jsonify(network.enumerate_subdomains(domain))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/api/ip-lookup", methods=["POST"])
def ip_lookup():
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    ip = data.get("ip", "")
    if not isinstance(ip, str):
        return jsonify({"error": "ip must be a string"}), 400
    ip = ip.strip()
    if not ip:
        return jsonify({"error": "IP address is required"}), 400

    try:
        return jsonify(network.ip_lookup(ip))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
