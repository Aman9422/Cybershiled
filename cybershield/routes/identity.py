"""Identity & Cryptography blueprint (CyberShield legacy)."""

from flask import Blueprint, jsonify

from ..config import Config
from ..services import password as password_service
from ..services import crypto as crypto_service
from ..utils import parse_json_payload, rate_limit_or_response

bp = Blueprint("identity", __name__)


@bp.route("/password-analyze", methods=["POST"])
def password_analyze():
    limited = rate_limit_or_response("password_analyze", Config.GENERAL_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    pwd = data.get("password", "")
    if not isinstance(pwd, str):
        return jsonify({"error": "password must be a string"}), 400
    return jsonify(password_service.analyze_password(pwd))


@bp.route("/password-generate", methods=["POST"])
def password_generate():
    limited = rate_limit_or_response("password_generate", Config.GENERAL_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    try:
        result = password_service.generate_password(
            length=int(data.get("length", 20)),
            use_upper=bool(data.get("uppercase", True)),
            use_lower=bool(data.get("lowercase", True)),
            use_digits=bool(data.get("digits", True)),
            use_special=bool(data.get("special", True)),
            exclude_ambiguous=bool(data.get("exclude_ambiguous", False)),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result)


@bp.route("/hash-generate", methods=["POST"])
def hash_generate():
    limited = rate_limit_or_response("hash_generate", Config.GENERAL_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    text = data.get("text", "")
    if not isinstance(text, str):
        return jsonify({"error": "text must be a string"}), 400
    return jsonify(crypto_service.generate_hashes(text))


@bp.route("/encode-decode", methods=["POST"])
def encode_decode():
    limited = rate_limit_or_response("encode_decode", Config.GENERAL_RPM)
    if limited:
        return limited
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status
    text = data.get("text", "")
    method = data.get("method", "base64")
    operation = data.get("operation", "encode")
    key = data.get("key", "")
    if not isinstance(text, str):
        return jsonify({"error": "text must be a string"}), 400
    try:
        result = crypto_service.encode_decode(text, operation, method, key)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result)
