"""
dashboard/routes.py - Dashboard page blueprint (Phase 4).

Serves:
    GET /dashboard          - the live analysis dashboard page
    GET /dashboard/static/<file> - dashboard CSS and JS assets

All /dashboard/* requests are restricted to localhost (127.0.0.1). From any
other address, the same plain 404 as an unknown URL is returned, so the
existence of the dashboard is not revealed to remote clients.

Security headers on the dashboard page:
    - Content-Security-Policy: restrict scripts/styles/images/connections
    - X-Content-Type-Options: nosniff
    - Cache-Control: no-store
"""

from flask import Blueprint, make_response, render_template, request

from utils import is_localhost

# Create the dashboard blueprint with its own template/static folders.
# Static files are served at /dashboard/static/<filename>.
dashboard_bp = Blueprint(
    "dashboard",
    __name__,
    template_folder="templates",
    static_folder="static",
    static_url_path="/dashboard/static",
)


# ---------------------------------------------------------------------------
# Localhost-only restriction for all /dashboard routes
# ---------------------------------------------------------------------------

@dashboard_bp.before_request
def _require_localhost():
    """Return a plain 404 for any non-localhost request to /dashboard/*."""
    if not is_localhost(request.remote_addr):
        # Return a generic 404 (not 403) so we don't reveal the dashboard exists.
        return ("Not Found", 404)


# ---------------------------------------------------------------------------
# Dashboard page
# ---------------------------------------------------------------------------

@dashboard_bp.get("/dashboard")
def dashboard():
    """
    GET /dashboard

    Returns the live analysis dashboard HTML page. The page fetches data from
    the /api endpoints via JavaScript.

    Security headers:
        - Content-Security-Policy: allow scripts from 'self' and Chart.js CDN,
          styles from 'self', images from 'self' and data:,
          connections to 'self' only, no frame-ancestors.
        - X-Content-Type-Options: nosniff
        - Cache-Control: no-store
    """
    response = make_response(render_template("dashboard.html"))
    # Apply security headers
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response
