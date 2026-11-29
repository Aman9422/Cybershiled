"""Request/response middleware: security headers, request ID, logging, error handling."""

import time
import uuid
import logging
from typing import Callable
from flask import Flask, Request, Response, jsonify, request, g

logger = logging.getLogger("bastion")


def init_middleware(app: Flask) -> None:
    """Attach middleware to the Flask app."""

    @app.before_request
    def before_request() -> None:
        g.start_time = time.time()
        g.request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request_id = g.request_id
        logger.info(
            "req_start method=%s path=%s ip=%s request_id=%s",
            request.method,
            request.path,
            request.remote_addr,
            request_id,
        )

    @app.after_request
    def after_request(response: Response) -> Response:
        # Request ID header for tracing
        response.headers.setdefault("X-Request-ID", getattr(g, "request_id", ""))

        # Duration
        if hasattr(g, "start_time"):
            duration_ms = int((time.time() - g.start_time) * 1000)
            response.headers.setdefault("X-Response-Time", f"{duration_ms}ms")
            logger.info(
                "req_complete method=%s path=%s status=%s duration_ms=%s request_id=%s",
                request.method,
                request.path,
                response.status_code,
                duration_ms,
                g.request_id,
            )

        # Security headers (dogfooding)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    @app.errorhandler(400)
    def handle_400(exc):
        return jsonify({
            "error": "Bad request",
            "message": str(exc.description) if hasattr(exc, "description") else "Invalid request",
            "request_id": getattr(g, "request_id", ""),
        }), 400

    @app.errorhandler(404)
    def handle_404(exc):
        return jsonify({
            "error": "Not found",
            "message": "The requested resource does not exist",
            "request_id": getattr(g, "request_id", ""),
        }), 404

    @app.errorhandler(405)
    def handle_405(exc):
        return jsonify({
            "error": "Method not allowed",
            "request_id": getattr(g, "request_id", ""),
        }), 405

    @app.errorhandler(429)
    def handle_429(exc):
        return jsonify({
            "error": "Too many requests",
            "message": "Rate limit exceeded. Try again later.",
            "request_id": getattr(g, "request_id", ""),
        }), 429

    @app.errorhandler(500)
    def handle_500(exc):
        logger.exception("unhandled_error request_id=%s", getattr(g, "request_id", ""))
        return jsonify({
            "error": "Internal server error",
            "message": "An unexpected error occurred",
            "request_id": getattr(g, "request_id", ""),
        }), 500
