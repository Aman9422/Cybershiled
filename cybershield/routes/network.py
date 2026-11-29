"""Network Defence blueprint (CyberShield + NexGuard)."""

from flask import Blueprint, jsonify

from ..config import Config
from ..services import network as network_service
from ..utils import parse_json_payload, rate_limit_or_response

bp = Blueprint("network", __name__)


@bp.route("/port-scan", methods=["POST"])
def port_scan():
    limited = rate_limit_or_response("port_scan", Config.PORT_SCAN_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    target = data.get("target", "")
    if not isinstance(target, str):
        return jsonify({"error": "target must be a string"}), 400
    try:
        return jsonify(network_service.scan_ports(target))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/dns-lookup", methods=["POST"])
def dns_lookup():
    limited = rate_limit_or_response("dns_lookup", Config.RECON_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    domain = data.get("domain", "")
    if not isinstance(domain, str):
        return jsonify({"error": "domain must be a string"}), 400
    try:
        return jsonify(network_service.dns_lookup(domain))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/ssl-analyze", methods=["POST"])
def ssl_analyze():
    limited = rate_limit_or_response("ssl_analyze", Config.RECON_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    host = data.get("host", "")
    port = int(data.get("port", 443))
    if not isinstance(host, str):
        return jsonify({"error": "host must be a string"}), 400
    try:
        return jsonify(network_service.analyze_ssl(host, port))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/subdomain-enum", methods=["POST"])
def subdomain_enum():
    limited = rate_limit_or_response("subdomain_enum", Config.RECON_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    domain = data.get("domain", "")
    if not isinstance(domain, str):
        return jsonify({"error": "domain must be a string"}), 400
    try:
        return jsonify(network_service.enumerate_subdomains(domain))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/ip-lookup", methods=["POST"])
def ip_lookup():
    limited = rate_limit_or_response("ip_lookup", Config.RECON_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    ip = data.get("ip", "")
    if not isinstance(ip, str):
        return jsonify({"error": "ip must be a string"}), 400
    try:
        return jsonify(network_service.ip_lookup(ip))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
