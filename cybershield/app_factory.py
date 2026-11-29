"""Flask application factory — wires blueprints, middleware, database, config."""

import logging
import os
from flask import Flask, jsonify, render_template, request

from .config import get_config
from .database import db
from .middleware import init_middleware


def create_app(env: str | None = None) -> Flask:
    """Create and configure the Flask application."""
    config = get_config(env)

    app = Flask(
        __name__,
        static_folder=os.path.join(os.path.dirname(__file__), "..", "static"),
        template_folder=os.path.join(os.path.dirname(__file__), "..", "templates"),
    )
    app.config.from_object(config)

    # Logging
    logging.basicConfig(
        level=logging.INFO if not config.DEBUG else logging.DEBUG,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    # Initialize database
    db.database_url = config.DATABASE_URL
    db.init()

    # Middleware
    init_middleware(app)

    # Blueprints (imported here to avoid circular imports)
    from .routes import audit, identity, network, websec
    app.register_blueprint(identity.bp, url_prefix="/api")
    app.register_blueprint(network.bp, url_prefix="/api")
    app.register_blueprint(websec.bp, url_prefix="/api")
    app.register_blueprint(audit.bp, url_prefix="/api")

    @app.route("/")
    def index():
        return render_template("index.html", title=config.TITLE, version=config.VERSION)

    @app.route("/api/health")
    def health():
        return jsonify({
            "status": "ok",
            "version": config.VERSION,
            "title": config.TITLE,
            "env": config.ENV,
        })

    @app.teardown_appcontext
    def shutdown_session(exception=None):
        pass

    return app
