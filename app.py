"""
app.py - Flask Entry Point for the Honeypot

Creates the Flask application, wires configuration, database initialization,
and route registration together. This is the file you run to start the honeypot.

Security design notes:
- Binds strictly to 127.0.0.1 (localhost) so the honeypot is NOT exposed to
  external networks — suitable for a controlled university lab demo.
- All attacker-submitted data is stored parameterized and escaped when rendered.
- Never grants access; every login attempt is logged and rejected identically.
"""

import os

from flask import Flask, jsonify, request

from config import DB_PATH, DEBUG, HOST, PORT, MAX_CONTENT_LENGTH
import db
from honeypot.routes import honeypot_bp
from dashboard.api import api_bp
from dashboard.routes import dashboard_bp
from utils import is_localhost


def create_app() -> Flask:
    """
    Application factory: builds and configures the Flask app.

    Steps:
    1. Create Flask instance with template/static folders.
    2. Apply configuration from config.py (DB path, host, port, debug).
    3. Initialize the SQLite database schema (creates 'attempts' table).
    4. Register the honeypot blueprint (routes /, /login).
    5. Register the temporary debug JSON endpoint for Phase 1 verification.
    6. Return the configured app.
    """
    app = Flask(__name__, template_folder="templates", static_folder="static")

    # Apply configuration values
    app.config["DB_PATH"] = DB_PATH
    app.config["DEBUG"] = DEBUG
    app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

    # Initialize database schema on startup
    db.init_db(app.config["DB_PATH"])

    # Register honeypot routes (/, /login) under the 'honeypot' blueprint
    app.register_blueprint(honeypot_bp)

    # Register the dashboard API blueprint (Phase 3)
    app.register_blueprint(api_bp)

    # Register the dashboard page blueprint (Phase 4)
    app.register_blueprint(dashboard_bp)

    # ---------------------------------------------------------------------
    # TEMPORARY DEBUG ENDPOINT (Phase 1 only)
    # GET /_debug/attempts — returns last 50 attempts as JSON.
    # Restricted to localhost (127.0.0.1) so it cannot be reached remotely.
    # ---------------------------------------------------------------------
    @app.get("/_debug/attempts")
    def debug_attempts():
        if not DEBUG:
            return jsonify({"error": "not found"}), 404
        if not is_localhost(request.remote_addr):
            return jsonify({"error": "forbidden"}), 403

        attempts = db.get_recent_attempts(limit=50, db_path=app.config["DB_PATH"])
        return jsonify({"count": len(attempts), "attempts": attempts}), 200

    # ---------------------------------------------------------------------
    # TEMPORARY DEBUG ENDPOINT (Phase 2)
    # GET /_debug/stats — returns attack type counts as JSON.
    # Restricted to localhost (127.0.0.1) so it cannot be reached remotely.
    # ---------------------------------------------------------------------
    @app.get("/_debug/stats")
    def debug_stats():
        if not DEBUG:
            return jsonify({"error": "not found"}), 404
        if not is_localhost(request.remote_addr):
            return jsonify({"error": "forbidden"}), 403

        stats = db.get_attack_counts(db_path=app.config["DB_PATH"])
        return jsonify(stats), 200

    # ---------------------------------------------------------------------
    # Security headers on every response
    # ---------------------------------------------------------------------
    @app.after_request
    def _add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    return app


# Allow running this file directly: `python app.py`
if __name__ == "__main__":
    app = create_app()
    app.run(host=HOST, port=PORT, debug=DEBUG)
