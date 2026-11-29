"""Identity & Cryptography suite (CyberShield legacy tools)."""

from flask import Blueprint, jsonify

from ..services import crypto, password
from ..utils import parse_json_payload

bp = Blueprint("identity", __name__)


@bp.route("/api/password-analyze", methods=["POST"])
def password_analyze():
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    pw = data.get("password", "")
    if not isinstance(pw, str):
        return jsonify({"error": "Password must be a string"}), 400
    if not pw:
        return jsonify({"error": "Password is required"}), 400

    return jsonify(password.analyze_password(pw))


@bp.route("/api/password-generate", methods=["POST"])
def password_generate():
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    try:
        length = int(data.get("length", 16))
    except (TypeError, ValueError):
        return jsonify({"error": "length must be a number"}), 400
    length = min(max(length, 4), 128)

    return jsonify(password.generate_password(
        length=length,
        use_upper=bool(data.get("uppercase", True)),
        use_lower=bool(data.get("lowercase", True)),
        use_digits=bool(data.get("digits", True)),
        use_special=bool(data.get("special", True)),
        exclude_ambiguous=bool(data.get("exclude_ambiguous", False)),
    ))


@bp.route("/api/hash-generate", methods=["POST"])
def hash_generate():
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    text = data.get("text", "")
    if not isinstance(text, str):
        return jsonify({"error": "text must be a string"}), 400

    return jsonify(crypto.generate_hashes(text))


@bp.route("/api/encode-decode", methods=["POST"])
def encode_decode():
    data, error_response, status = parse_json_payload()
    if error_response:
        return error_response, status

    text = data.get("text", "")
    if not isinstance(text, str):
        return jsonify({"error": "text must be a string"}), 400

    try:
        return jsonify(crypto.encode_decode(
            text,
            data.get("operation", "encode"),
            data.get("method", "base64"),
            data.get("key", "3"),
        ))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
