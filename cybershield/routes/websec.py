"""Web Security & Threat Intelligence suite (NexGuard)."""

from flask import Blueprint, jsonify

from ..config import MAX_HEADERS_REQUESTS_PER_MINUTE, MAX_RECON_REQUESTS_PER_MINUTE
from ..services import websec
from ..utils import parse_json_payload, rate_limit_or_response

bp = Blueprint("websec", __name__)


@bp.route("/api/security-headers", methods=["POST"])
def security_headers():
    limited = rate_limit_or_response("security_headers", MAX_HEADERS_REQUESTS_PER_MINUTE)
    if limited:
        return limited

    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    raw_url = data.get("url", "")
    if not isinstance(raw_url, str):
        return jsonify({"error": "url must be a string"}), 400

    try:
        return jsonify(websec.check_security_headers(raw_url))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/api/phishing-check", methods=["POST"])
def phishing_check():
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    url = data.get("url", "")
    if not isinstance(url, str):
        return jsonify({"error": "url must be a string"}), 400

    try:
        return jsonify(websec.check_phishing(url))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/api/vuln-scan", methods=["POST"])
def vuln_scan():
    limited = rate_limit_or_response("vuln_scan", MAX_RECON_REQUESTS_PER_MINUTE)
    if limited:
        return limited

    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    raw_url = data.get("url", "")
    if not isinstance(raw_url, str):
        return jsonify({"error": "url must be a string"}), 400

    try:
        return jsonify(websec.scan_vulnerabilities(raw_url))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/api/domain-intel", methods=["POST"])
def domain_intel():
    limited = rate_limit_or_response("domain_intel", MAX_RECON_REQUESTS_PER_MINUTE)
    if limited:
        return limited

    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    domain = data.get("domain", "")
    if not isinstance(domain, str):
        return jsonify({"error": "domain must be a string"}), 400

    try:
        return jsonify(websec.domain_intel(domain))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.route("/api/ioc-analyzer", methods=["POST"])
def ioc_analyzer():
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    text = data.get("text", "")
    if not isinstance(text, str):
        return jsonify({"error": "text must be a string"}), 400

    try:
        return jsonify(websec.analyze_iocs(text))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
