"""
tests/test_app.py - Phase 1 Unit Tests for the Honeypot

Verifies:
1. The fake login page loads (HTTP 200, contains expected title).
2. A POST /login attempt is recorded in the SQLite database.
3. The response never indicates success (always "Invalid username or password", HTTP 200).

Run these tests with:
    .venv/Scripts/pytest tests/
"""

import os
import tempfile

import pytest

# Import configuration and application factory
import config
from app import create_app
import db


@pytest.fixture
def client():
    """
    Pytest fixture providing a Flask test client backed by a temporary
    SQLite database file so tests never touch the real honeypot.db.
    """
    # Create a temporary database file for this test run
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(db_fd)

    # Remember the original config value and point both the config module and
    # the Flask app config at the temporary database. We must set
    # app.config["DB_PATH"] *and* call db.init_db(db_path) explicitly, because
    # app.py imports DB_PATH by value at module load time, so create_app()
    # would otherwise initialise the real honeypot.db instead of the temp file.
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
        # On Windows the SQLite file may remain briefly locked after teardown;
        # it is a temp file, so it is safe to leave it behind.
        pass


def test_login_page_loads(client):
    """
    Test 1: GET /login returns HTTP 200 and displays the Admin Control Panel login page.
    """
    response = client.get("/login")

    assert response.status_code == 200
    html = response.data.decode("utf-8")
    assert "Admin Control Panel" in html
    assert 'name="username"' in html
    assert 'name="password"' in html


def test_post_login_is_logged(client):
    """
    Test 2: POST /login with arbitrary credentials writes a row to the attempts table
    and returns HTTP 200 with a rejection message.
    """
    response = client.post(
        "/login",
        data={"username": "admin", "password": "password123"},
    )

    # Always HTTP 200 — honeypot never reveals success/failure timing differences
    assert response.status_code == 200

    html = response.data.decode("utf-8")
    assert "Invalid username or password" in html

    # Verify the attempt was persisted to SQLite
    attempts = db.get_recent_attempts(limit=10, db_path=config.DB_PATH)
    assert len(attempts) == 1
    record = attempts[0]
    assert record["username"] == "admin"
    assert record["password"] == "password123"
    assert record["path"] == "/login"
    assert record["method"] == "POST"
    # attack_type is now classified by Phase 2 detector (no longer always "unknown")
    assert record["attack_type"] in (
        "sql_injection",
        "xss",
        "scanner_tool",
        "brute_force",
        "credential_stuffing",
        "suspicious_login",
    )


def test_response_never_indicates_success(client):
    """
    Test 3: No matter what credentials are supplied, the response never grants
    access or shows a success/dashboard message. It always reports invalid credentials.
    """
    payloads = [
        {"username": "admin", "password": "admin"},
        {"username": "root", "password": "toor"},
        {"username": "' OR 1=1 --", "password": "anything"},
        {"username": "", "password": ""},
    ]

    for payload in payloads:
        response = client.post("/login", data=payload)
        html = response.data.decode("utf-8")

        # HTTP 200 every time
        assert response.status_code == 200, f"Unexpected status for {payload}"

        # Rejection message present
        assert "Invalid username or password" in html, f"Missing rejection for {payload}"

        # Success indicators must NOT appear
        forbidden_phrases = [
            "Welcome",
            "Dashboard",
            "Successfully",
            "Logged in",
            "Admin Console",
            "Access granted",
        ]
        for phrase in forbidden_phrases:
            assert phrase.lower() not in html.lower(), (
                f"Success phrase '{phrase}' found for {payload}"
            )


def test_brute_force_integration(client):
    """
    Integration test: sending 6 POST /login attempts from the same test client
    (same IP) results in at least one row stored with attack_type == 'brute_force'.

    BRUTE_FORCE_THRESHOLD is 5, so the 5th and 6th attempts should be classified
    as brute_force (recent_attempts_from_ip >= 5).
    """
    for i in range(6):
        client.post(
            "/login",
            data={"username": f"user{i}", "password": "wrongpass"},
        )

    attempts = db.get_recent_attempts(limit=10, db_path=config.DB_PATH)
    brute_force_rows = [
        row for row in attempts if row["attack_type"] == "brute_force"
    ]
    assert len(brute_force_rows) >= 1, (
        f"Expected at least one brute_force row, got {len(brute_force_rows)}"
    )
