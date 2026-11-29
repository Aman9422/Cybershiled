"""Web Security & Threat Intel blueprint (CyberShield + NexGuard)."""

from flask import Blueprint, jsonify

from ..config import Config
from ..services import websec as websec_service
from ..utils import parse_json_payload, rate_limit_or_response

bp = Blueprint("websec", __name__)


@bp.route("/security-headers", methods=["POST"])
def security_headers():
    limited = rate_limit_or_response("security_headers", Config.HEADERS_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    url = data.get("url", "")
    if not isinstance(url, str):
        return jsonify({"error": "url must be a string"}), 400
    try:
        return jsonify(websec_service.check_security_headers(url))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/phishing-check", methods=["POST"])
def phishing_check():
    limited = rate_limit_or_response("phishing_check", Config.GENERAL_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    url = data.get("url", "")
    if not isinstance(url, str):
        return jsonify({"error": "url must be a string"}), 400
    try:
        return jsonify(websec_service.check_phishing(url))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/vuln-scan", methods=["POST"])
def vuln_scan():
    limited = rate_limit_or_response("vuln_scan", Config.HEADERS_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    url = data.get("url", "")
    if not isinstance(url, str):
        return jsonify({"error": "url must be a string"}), 400
    try:
        return jsonify(websec_service.scan_vulnerabilities(url))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/domain-intel", methods=["POST"])
def domain_intel():
    limited = rate_limit_or_response("domain_intel", Config.RECON_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    domain = data.get("domain", "")
    if not isinstance(domain, str):
        return jsonify({"error": "domain must be a string"}), 400
    try:
        return jsonify(websec_service.domain_intel(domain))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/ioc-analyzer", methods=["POST"])
def ioc_analyzer():
    limited = rate_limit_or_response("ioc_analyzer", Config.GENERAL_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    text = data.get("text", "")
    if not isinstance(text, str):
        return jsonify({"error": "text must be a string"}), 400
    return jsonify(websec_service.analyze_iocs(text))
