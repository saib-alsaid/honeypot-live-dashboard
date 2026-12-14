"""
tests/test_dashboard.py - Tests for the live dashboard (Phase 4)

Verifies:
- GET /dashboard returns 200 with CSP header from localhost
- GET /dashboard returns 404 from non-localhost (page and static assets)
- Fake login pages (/ and /login) still work
- dashboard.js contains no dangerous DOM methods (innerHTML, outerHTML,
  insertAdjacentHTML, document.write, eval())

Run with:
    .venv/Scripts/pytest tests/test_dashboard.py -v
"""

import os
import re
import tempfile
from pathlib import Path

import pytest

import config
from app import create_app
import db


@pytest.fixture
def client():
    """
    Pytest fixture providing a Flask test client backed by a temporary
    SQLite database file so tests never touch the real honeypot.db.
    The dashboard blueprint is registered via create_app().
    """
    # Create a temporary database file for this test run
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(db_fd)

    # Point the config module at the temporary database BEFORE creating the app.
    original_db_path = config.DB_PATH
    config.DB_PATH = db_path

    app = create_app()
    app.config["DB_PATH"] = db_path
    app.config["TESTING"] = True

    # Create the 'attempts' table inside the temporary database
    db.init_db(db_path)

    with app.test_client() as client:
        yield client

    # Restore config and clean up the temporary database file
    config.DB_PATH = original_db_path
    try:
        os.unlink(db_path)
    except PermissionError:
        pass


# ---------------------------------------------------------------------------
# Dashboard page - localhost access
# ---------------------------------------------------------------------------

def test_dashboard_page_localhost_200(client):
    """GET /dashboard from 127.0.0.1 returns 200 with CSP header."""
    with client.application.test_request_context(
        "/dashboard", environ_base={"REMOTE_ADDR": "127.0.0.1"}
    ):
        response = client.application.full_dispatch_request()
        assert response.status_code == 200
        csp = response.headers.get("Content-Security-Policy", "")
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "https://cdn.jsdelivr.net" not in csp
        assert "frame-ancestors 'none'" in csp
        assert response.headers.get("X-Content-Type-Options") == "nosniff"
        assert response.headers.get("Cache-Control") == "no-store"


# ---------------------------------------------------------------------------
# Dashboard page - non-localhost rejected with 404
# ---------------------------------------------------------------------------

def test_dashboard_page_non_localhost_404(client):
    """GET /dashboard from a non-local address returns 404."""
    with client.application.test_request_context(
        "/dashboard", environ_base={"REMOTE_ADDR": "10.0.0.99"}
    ):
        response = client.application.full_dispatch_request()
        assert response.status_code == 404


def test_dashboard_static_non_localhost_404(client):
    """GET /dashboard/static/dashboard.js from non-local returns 404."""
    with client.application.test_request_context(
        "/dashboard/static/dashboard.js", environ_base={"REMOTE_ADDR": "10.0.0.99"}
    ):
        response = client.application.full_dispatch_request()
        assert response.status_code == 404


# ---------------------------------------------------------------------------
# Fake login pages still work
# ---------------------------------------------------------------------------

def test_fake_login_pages_still_work(client):
    """GET / and /login still return 200 (Phase 1 behavior unchanged)."""
    response = client.get("/")
    assert response.status_code == 200
    html = response.data.decode("utf-8")
    assert "Admin Control Panel" in html

    response = client.get("/login")
    assert response.status_code == 200
    html = response.data.decode("utf-8")
    assert "Admin Control Panel" in html


# ---------------------------------------------------------------------------
# dashboard.js security scan (all dashboard JS, excluding vendor)
# ---------------------------------------------------------------------------

def test_dashboard_js_no_dangerous_dom_methods():
    """
    All .js files in dashboard/static/ (excluding vendor/) must NOT contain
    innerHTML, outerHTML, insertAdjacentHTML, document.write, or eval( —
    these are XSS risks when rendering attacker-controlled data.
    """
    js_dir = Path(__file__).resolve().parent.parent / "dashboard" / "static"
    forbidden = [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
    ]
    for js_path in sorted(js_dir.rglob("*.js")):
        # Skip vendored libraries.
        if "vendor" in js_path.parts:
            continue
        content = js_path.read_text(encoding="utf-8")
        for pattern in forbidden:
            assert pattern not in content, (
                f"{js_path.relative_to(js_dir)} contains forbidden pattern: {pattern}"
            )


# ---------------------------------------------------------------------------
# Map.js pane / interactivity assertions
# ---------------------------------------------------------------------------

def test_map_js_uses_panes_and_non_interactive_geojson():
    """
    map.js must create explicit panes, use an "attackers" pane for markers,
    and declare the GeoJSON layer as interactive: false so country polygons
    never swallow hover/click events from attacker markers.
    """
    js_path = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "map.js"
    content = js_path.read_text(encoding="utf-8")

    assert "createPane" in content, "map.js must call map.createPane"
    assert '"attackers"' in content, "map.js must use an attackers pane"

    # The GeoJSON layer must be non-interactive.
    # Look for pane: "countries" together with interactive: false nearby.
    countries_section = content[content.find('pane: "countries"'):]
    countries_section = countries_section[:200]
    assert "interactive: false" in countries_section, (
        "GeoJSON layer (pane: countries) must have interactive: false"
    )


# ---------------------------------------------------------------------------
# Dashboard asset URLs return 200
# ---------------------------------------------------------------------------

def test_dashboard_asset_urls_return_200(client):
    """Every <script src> and <link href> in /dashboard returns 200 (local assets only)."""
    with client.application.test_request_context(
        "/dashboard", environ_base={"REMOTE_ADDR": "127.0.0.1"}
    ):
        response = client.application.full_dispatch_request()
        assert response.status_code == 200
        html = response.get_data(as_text=True)

    # Extract script src and link href URLs
    import re
    urls = []
    for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html):
        urls.append(m.group(1))
    for m in re.finditer(r'<link[^>]+href=["\']([^"\']+)["\']', html):
        urls.append(m.group(1))

    # Fetch each local URL and assert 200
    for url in urls:
        if url.startswith("http"):
            # External CDN assets are not tested here (may not be reachable)
            continue
        asset_response = client.get(url)
        assert asset_response.status_code == 200, (
            f"Asset {url} returned {asset_response.status_code}, expected 200"
        )


# ---------------------------------------------------------------------------
# dashboard.js getElementById IDs exist in dashboard.html
# ---------------------------------------------------------------------------

def test_dashboard_js_ids_exist_in_html():
    """Every ID passed to getElementById in dashboard JS files exists in dashboard.html."""
    import re
    js_dir = Path(__file__).resolve().parent.parent / "dashboard" / "static"
    html_path = Path(__file__).resolve().parent.parent / "dashboard" / "templates" / "dashboard.html"

    html_content = html_path.read_text(encoding="utf-8")
    html_ids = set(re.findall(r'id=["\']([^"\']+)["\']', html_content))
    for js_path in sorted(js_dir.rglob("*.js")):
        if "vendor" in js_path.parts:
            continue
        js_content = js_path.read_text(encoding="utf-8")
        js_ids = re.findall(r'getElementById\(["\']([^"\']+)["\']\)', js_content)
        for js_id in js_ids:
            assert js_id in html_ids, (
                f"{js_path.relative_to(js_dir)} uses getElementById('{js_id}') "
                f"but no element with id='{js_id}' exists in dashboard.html"
            )
