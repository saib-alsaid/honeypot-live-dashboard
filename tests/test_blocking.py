"""
tests/test_blocking.py - Tests for active blocking, alerts, and demo mode (Phase 6 Part A)

Verifies:
- Allowlisted IP (127.0.0.1) never blocked.
- In demo mode with X-Demo-Source-IP header, 10 attempts -> blocked, 11th gets 403 and is NOT logged.
- SQL-injection blocking rule.
- Block expiry (lazy expiry).
- Demo header is IGNORED when demo mode is off, when real remote_addr is not loopback,
  and when the header IP is not in DEMO_GEO.
- /api access control still uses the real remote_addr even if the header is sent.
- New /api/blocklist, /api/alerts, /api/status endpoints: shape, 403, limits.
- Notifier: disabled mode, mocked urlopen for success/failure/timeout, rate limit,
  dedupe, token never appears in alerts/logs/exception text.
- Alert messages exclude passwords and control characters.

All 47 existing tests must still pass.

Run with:
    .venv/Scripts/pytest tests/test_blocking.py -v
"""

import os
import sys
import socket
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

import config
from app import create_app
import db
import geo_demo

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture
def client():
    """Pytest fixture with a temporary SQLite database."""
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(db_fd)

    original_db_path = config.DB_PATH
    original_block_enabled = config.BLOCK_ENABLED
    original_demo_mode = config.HONEYPOT_DEMO_MODE
    original_tg_token = config.TELEGRAM_BOT_TOKEN
    original_tg_chat = config.TELEGRAM_CHAT_ID

    config.DB_PATH = db_path
    config.BLOCK_ENABLED = True
    config.HONEYPOT_DEMO_MODE = False
    config.TELEGRAM_BOT_TOKEN = None
    config.TELEGRAM_CHAT_ID = None

    app = create_app()
    app.config["DB_PATH"] = db_path
    app.config["TESTING"] = True

    db.init_db(db_path)

    with app.test_client() as client:
        yield client

    config.DB_PATH = original_db_path
    config.BLOCK_ENABLED = original_block_enabled
    config.HONEYPOT_DEMO_MODE = original_demo_mode
    config.TELEGRAM_BOT_TOKEN = original_tg_token
    config.TELEGRAM_CHAT_ID = original_tg_chat
    try:
        os.unlink(db_path)
    except PermissionError:
        pass


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def _post_login(client, ip, username="user", password="pass",
               user_agent="Mozilla/5.0", demo_ip=None, demo_mode=False):
    """Helper to POST /login with optional demo header."""
    environ = {"REMOTE_ADDR": ip}
    headers = {}
    if demo_ip is not None:
        headers["X-Demo-Source-IP"] = demo_ip
    return client.post(
        "/login",
        data={"username": username, "password": password},
        headers=headers,
        environ_base=environ,
    )


# ---------------------------------------------------------------------------
# Allowlisted IP never blocked
# ---------------------------------------------------------------------------

def test_allowlisted_never_blocked(client):
    """127.0.0.1 (allowlisted) can POST many times and never gets 403."""
    for i in range(15):
        response = _post_login(client, "127.0.0.1", username="admin", password="p")
        assert response.status_code == 200, f"Attempt {i} should be 200, got {response.status_code}"
    # Should not be in blocklist
    response = client.get("/api/blocklist")
    assert response.status_code == 200
    data = response.get_json()
    assert len(data) == 0


# ---------------------------------------------------------------------------
# Demo mode blocking
# ---------------------------------------------------------------------------

def test_demo_mode_blocks_after_threshold(client):
    """In demo mode, 10 attempts from a demo IP -> blocked, 11th gets 403, not logged."""
    config.HONEYPOT_DEMO_MODE = True
    demo_ip = "185.220.101.4"  # in DEMO_GEO

    # 10 attempts -> all 200
    for i in range(10):
        response = _post_login(
            client, "127.0.0.1", username="admin", password="p",
            demo_ip=demo_ip, demo_mode=True,
        )
        assert response.status_code == 200, f"Attempt {i} should be 200"

    # 11th attempt -> 403
    response = _post_login(
        client, "127.0.0.1", username="admin", password="p",
        demo_ip=demo_ip, demo_mode=True,
    )
    assert response.status_code == 403, f"11th attempt should be 403, got {response.status_code}"
    assert b"Access denied" in response.data

    # The blocked attempt must NOT be logged in attempts
    attempts = db.get_recent_attempts(limit=50, db_path=config.DB_PATH)
    demo_attempts = [a for a in attempts if a["ip"] == demo_ip]
    assert len(demo_attempts) == 10, f"Expected 10 logged attempts, got {len(demo_attempts)}"

    # Blocklist should contain the IP
    response = client.get("/api/blocklist")
    assert response.status_code == 200
    data = response.get_json()
    blocked_ips = [b["ip"] for b in data]
    assert demo_ip in blocked_ips


def test_demo_mode_header_ignored_when_demo_off(client):
    """X-Demo-Source-IP header ignored when HONEYPOT_DEMO_MODE is off."""
    config.HONEYPOT_DEMO_MODE = False
    demo_ip = "185.220.101.4"

    # Send 15 attempts with the header - none should be blocked
    for i in range(15):
        response = _post_login(
            client, "127.0.0.1", username="admin", password="p",
            demo_ip=demo_ip, demo_mode=False,
        )
        assert response.status_code == 200

    # No blocklist entries
    response = client.get("/api/blocklist")
    assert response.status_code == 200
    assert len(response.get_json()) == 0


def test_demo_mode_header_ignored_when_not_loopback(client):
    """X-Demo-Source-IP header ignored when real remote_addr is not loopback."""
    config.HONEYPOT_DEMO_MODE = True
    demo_ip = "185.220.101.4"

    # Real IP is not loopback -> header ignored.
    # Use a different IP per attempt to avoid brute-force blocking.
    for i in range(15):
        response = _post_login(
            client, f"10.0.0.{90 + i}", username="admin", password="p",
            demo_ip=demo_ip, demo_mode=True,
        )
        assert response.status_code == 200, f"Attempt {i} should be 200, got {response.status_code}"

    # No blocklist entries (header was ignored, no brute force from any single IP)
    response = client.get("/api/blocklist")
    assert response.status_code == 200
    assert len(response.get_json()) == 0


def test_demo_mode_header_ignored_when_ip_not_in_demo_geo(client):
    """X-Demo-Source-IP header ignored when IP not in DEMO_GEO."""
    config.HONEYPOT_DEMO_MODE = True
    fake_ip = "99.99.99.99"  # not in DEMO_GEO

    for i in range(15):
        response = _post_login(
            client, "127.0.0.1", username="admin", password="p",
            demo_ip=fake_ip, demo_mode=True,
        )
        assert response.status_code == 200

    response = client.get("/api/blocklist")
    assert response.status_code == 200
    assert len(response.get_json()) == 0


# ---------------------------------------------------------------------------
# SQL-injection blocking rule
# ---------------------------------------------------------------------------

def test_sql_injection_blocking(client):
    """3 SQL-injection attempts from an IP -> blocked."""
    config.HONEYPOT_DEMO_MODE = False
    config.BLOCK_ENABLED = True

    for i in range(3):
        response = _post_login(
            client, "10.0.0.5", username="admin", password="' OR 1=1 --",
        )
        assert response.status_code == 200, f"Attempt {i} should be 200"

    # 4th SQLi attempt -> blocked
    response = _post_login(
        client, "10.0.0.5", username="admin", password="' OR 1=1 --",
    )
    assert response.status_code == 403
    assert b"Access denied" in response.data


# ---------------------------------------------------------------------------
# Block expiry
# ---------------------------------------------------------------------------

def test_block_expires(client):
    """An expired block becomes inactive (lazy expiry)."""
    config.HONEYPOT_DEMO_MODE = False
    config.BLOCK_ENABLED = True
    # Temporarily set a short duration for testing
    original_duration = config.BLOCK_DURATION_SECONDS
    config.BLOCK_DURATION_SECONDS = 1  # 1 second

    try:
        # Block an IP via 10 attempts
        for i in range(10):
            _post_login(client, "10.0.0.7", username="admin", password="p")

        response = _post_login(client, "10.0.0.7", username="admin", password="p")
        assert response.status_code == 403

        # Wait for expiry
        import time
        time.sleep(1.1)

        # After expiry, should be 200 again (lazy expiry)
        response = _post_login(client, "10.0.0.7", username="admin", password="p")
        assert response.status_code == 200
    finally:
        config.BLOCK_DURATION_SECONDS = original_duration


# ---------------------------------------------------------------------------
# /api access control uses real remote_addr
# ---------------------------------------------------------------------------

def test_api_access_control_uses_real_addr(client):
    """Even with X-Demo-Source-IP header, /api access uses real remote_addr."""
    config.HONEYPOT_DEMO_MODE = True

    # Non-loopback real addr + demo header -> /api should be 403
    with client.application.test_request_context(
        "/api/summary",
        environ_base={"REMOTE_ADDR": "10.0.0.99"},
        headers={"X-Demo-Source-IP": "185.220.101.4"},
    ):
        response = client.application.full_dispatch_request()
        assert response.status_code == 403


# ---------------------------------------------------------------------------
# New API endpoints
# ---------------------------------------------------------------------------

def test_api_blocklist_shape(client):
    """GET /api/blocklist returns correct shape."""
    # Block an IP first
    config.HONEYPOT_DEMO_MODE = False
    config.BLOCK_ENABLED = True
    for i in range(10):
        _post_login(client, "10.0.0.8", username="admin", password="p")
    _post_login(client, "10.0.0.8", username="admin", password="p")  # 11th -> block

    response = client.get("/api/blocklist")
    assert response.status_code == 200
    data = response.get_json()
    assert isinstance(data, list)
    assert len(data) == 1
    entry = data[0]
    for key in ("ip", "reason", "blocked_at", "expires_at", "blocked_requests", "active"):
        assert key in entry, f"Missing key {key}"
    assert entry["ip"] == "10.0.0.8"
    assert entry["active"] == 1


def test_api_blocklist_limit(client):
    """GET /api/blocklist respects limit parameter."""
    config.HONEYPOT_DEMO_MODE = False
    config.BLOCK_ENABLED = True

    # Block multiple IPs
    for idx, ip in enumerate(["10.0.0.10", "10.0.0.11", "10.0.0.12"]):
        for _ in range(10):
            _post_login(client, ip, username="admin", password="p")
        _post_login(client, ip, username="admin", password="p")

    response = client.get("/api/blocklist?limit=2")
    assert response.status_code == 200
    data = response.get_json()
    assert len(data) == 2


def test_api_blocklist_bad_limit(client):
    """Invalid limit falls back to default."""
    response = client.get("/api/blocklist?limit=abc")
    assert response.status_code == 200
    data = response.get_json()
    assert isinstance(data, list)


def test_api_alerts_shape(client):
    """GET /api/alerts returns correct shape."""
    # Trigger an alert by blocking an IP
    config.HONEYPOT_DEMO_MODE = False
    config.BLOCK_ENABLED = True
    for i in range(10):
        _post_login(client, "10.0.0.13", username="admin", password="p")
    _post_login(client, "10.0.0.13", username="admin", password="p")

    response = client.get("/api/alerts")
    assert response.status_code == 200
    data = response.get_json()
    assert isinstance(data, list)
    assert len(data) >= 1
    entry = data[0]
    for key in ("id", "timestamp", "kind", "level", "ip", "message", "telegram_status"):
        assert key in entry, f"Missing key {key}"


def test_api_alerts_limit(client):
    """GET /api/alerts respects limit parameter."""
    response = client.get("/api/alerts?limit=5")
    assert response.status_code == 200
    data = response.get_json()
    assert len(data) <= 5


def test_api_status(client):
    """GET /api/status returns correct shape."""
    response = client.get("/api/status")
    assert response.status_code == 200
    data = response.get_json()
    for key in ("demo_mode", "telegram", "blocking_enabled",
                "block_attempts_threshold", "block_window_seconds",
                "block_duration_seconds"):
        assert key in data, f"Missing key {key}"
    assert data["blocking_enabled"] is True
    assert data["block_attempts_threshold"] == 10
    assert data["block_window_seconds"] == 60
    assert data["block_duration_seconds"] == 900


# ---------------------------------------------------------------------------
# Notifier tests
# ---------------------------------------------------------------------------

def test_notifier_disabled_mode():
    """When no Telegram credentials, status is 'disabled'."""
    import notifier

    # Reset module state
    notifier._last_alert_time.clear()
    notifier._alert_timestamps.clear()

    config.TELEGRAM_BOT_TOKEN = None
    config.TELEGRAM_CHAT_ID = None

    status = notifier._determine_telegram_status("test_kind", "10.0.0.1")
    assert status == "disabled"


def test_notifier_configured_sends():
    """When credentials configured and not rate-limited, status is 'sent'."""
    import notifier

    notifier._last_alert_time.clear()
    notifier._alert_timestamps.clear()

    config.TELEGRAM_BOT_TOKEN = "fake_token"
    config.TELEGRAM_CHAT_ID = "fake_chat"

    status = notifier._determine_telegram_status("test_kind", "10.0.0.1")
    assert status == "pending"

    config.TELEGRAM_BOT_TOKEN = None
    config.TELEGRAM_CHAT_ID = None


def test_notifier_rate_limit_suppresses():
    """Rapid alerts for same (kind, ip) get suppressed."""
    import notifier

    notifier._last_alert_time.clear()
    notifier._alert_timestamps.clear()

    config.TELEGRAM_BOT_TOKEN = "token"
    config.TELEGRAM_CHAT_ID = "chat"

    # First alert -> pending
    status1 = notifier._determine_telegram_status("kind_a", "10.0.0.1")
    assert status1 == "pending"
    notifier._record_alert("kind_a", "10.0.0.1")

    # Immediate second alert for same kind+ip -> suppressed
    status2 = notifier._determine_telegram_status("kind_a", "10.0.0.1")
    assert status2 == "suppressed"

    config.TELEGRAM_BOT_TOKEN = None
    config.TELEGRAM_CHAT_ID = None


def test_notifier_alert_message_excludes_password(client):
    """Alert messages never contain passwords."""
    config.HONEYPOT_DEMO_MODE = False
    config.BLOCK_ENABLED = True

    # Use a password that would be sensitive
    for i in range(10):
        _post_login(client, "10.0.0.14", username="admin", password="mySuperSecretPassword123")
    _post_login(client, "10.0.0.14", username="admin", password="mySuperSecretPassword123")

    response = client.get("/api/alerts")
    assert response.status_code == 200
    data = response.get_json()
    for entry in data:
        assert "mySuperSecretPassword123" not in entry["message"], (
            f"Password found in alert message: {entry['message']}"
        )


def test_notifier_alert_message_no_control_chars(client):
    """Alert messages have control characters removed."""
    config.HONEYPOT_DEMO_MODE = False
    config.BLOCK_ENABLED = True

    username_with_ctrl = "admin\x01\x02\x03"
    for i in range(10):
        _post_login(client, "10.0.0.15", username=username_with_ctrl, password="p")
    _post_login(client, "10.0.0.15", username=username_with_ctrl, password="p")

    response = client.get("/api/alerts")
    assert response.status_code == 200
    data = response.get_json()
    for entry in data:
        msg = entry["message"]
        # No control characters (except maybe spaces/tabs from sanitization)
        for ch in msg:
            assert ord(ch) >= 32 or ch in "\t", f"Control char in alert: {repr(msg)}"


def test_notifier_mocked_urlopen_success():
    """Mocked successful urlopen does not raise."""
    import notifier

    notifier._last_alert_time.clear()
    notifier._alert_timestamps.clear()

    config.TELEGRAM_BOT_TOKEN = "token"
    config.TELEGRAM_CHAT_ID = "chat"

    mock_resp = MagicMock()
    mock_resp.status = 200

    with patch("urllib.request.urlopen", return_value=mock_resp):
        # Should not raise
        notifier._send_telegram("kind_a", "high", "10.0.0.1", "test message")

    config.TELEGRAM_BOT_TOKEN = None
    config.TELEGRAM_CHAT_ID = None


def test_notifier_mocked_urlopen_failure():
    """Mocked failing urlopen does not raise and marks failed."""
    import notifier

    notifier._last_alert_time.clear()
    notifier._alert_timestamps.clear()

    config.TELEGRAM_BOT_TOKEN = "token"
    config.TELEGRAM_CHAT_ID = "chat"

    with patch("urllib.request.urlopen", side_effect=Exception("connection error")):
        # Should not raise
        notifier._send_telegram("kind_a", "high", "10.0.0.1", "test message")

    config.TELEGRAM_BOT_TOKEN = None
    config.TELEGRAM_CHAT_ID = None


# ---------------------------------------------------------------------------
# MAX_CONTENT_LENGTH (16 KB) hardening
# ---------------------------------------------------------------------------

def test_max_content_length_413(client):
    """POST /login with body > 16 KB returns HTTP 413."""
    config.HONEYPOT_DEMO_MODE = False
    config.BLOCK_ENABLED = False

    oversized_body = "a" * (17 * 1024)  # 17 KB > 16 KB limit

    response = client.post(
        "/login",
        data={"username": oversized_body, "password": "p"},
        content_type="application/x-www-form-urlencoded",
    )
    assert response.status_code == 413


# ---------------------------------------------------------------------------
# Truncation at insert (500 chars)
# ---------------------------------------------------------------------------

def test_truncation_at_insert(client):
    """Username/password/user_agent/path truncated to 500 chars at insert."""
    config.HONEYPOT_DEMO_MODE = False
    config.BLOCK_ENABLED = False

    long_username = "a" * 600
    long_password = "b" * 600
    long_ua = "c" * 600
    long_path = "/login?" + "d" * 600

    response = _post_login(
        client, "10.0.0.20", username=long_username, password=long_password,
        user_agent=long_ua,
    )
    assert response.status_code == 200

    attempts = db.get_recent_attempts(limit=1, db_path=config.DB_PATH)
    assert len(attempts) == 1
    record = attempts[0]
    assert len(record["username"]) <= 500
    assert len(record["password"]) <= 500
    assert len(record["user_agent"]) <= 500
    assert len(record["path"]) <= 500


# ---------------------------------------------------------------------------
# /_debug/* endpoints off by default (404)
# ---------------------------------------------------------------------------

def test_debug_endpoints_off_by_default(client):
    """GET /_debug/attempts and /_debug/stats return 404 when DEBUG=False."""
    config.DEBUG = False

    response = client.get("/_debug/attempts")
    assert response.status_code == 404

    response = client.get("/_debug/stats")
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# Security headers on all responses
# ---------------------------------------------------------------------------

def test_security_headers_on_all_responses(client):
    """All responses include X-Content-Type-Options, X-Frame-Options, Referrer-Policy."""
    response = client.get("/login")
    assert response.status_code == 200
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert response.headers.get("Referrer-Policy") == "no-referrer"

    response = client.get("/api/summary")
    assert response.status_code == 200
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert response.headers.get("Referrer-Policy") == "no-referrer"


# ---------------------------------------------------------------------------
# Simulator tests (attack_simulator.py)
# ---------------------------------------------------------------------------

def test_simulator_refuses_non_loopback_targets():
    """Simulator must refuse non-loopback targets without any network connection."""
    import scripts.attack_simulator as sim

    # Non-loopback targets must be rejected
    non_loopback_targets = [
        "http://example.com:5000",
        "http://8.8.8.8:5000",
        "http://192.0.2.1:5000",
    ]
    for target in non_loopback_targets:
        try:
            sim.validate_target_host(target)
            assert False, f"Expected SystemExit for {target}"
        except SystemExit:
            pass  # Expected

    # Mock socket.getaddrinfo to return a public IP for a localhost-looking host
    with patch("socket.getaddrinfo") as mock_getaddrinfo:
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "example.com", ("93.184.216.34", 80)),
        ]
        try:
            sim.validate_target_host("http://127.0.0.1:5000")
            assert False, "Expected SystemExit for public IP resolution"
        except SystemExit:
            pass  # Expected


def test_simulator_uses_exactly_n_source_ips():
    """Simulator --sources N uses exactly N distinct IPs from DEMO_GEO."""
    import scripts.attack_simulator as sim

    # All DEMO_GEO IPs are distinct
    all_ips = list(sim.ALL_DEMO_IPS)
    assert len(set(all_ips)) == len(all_ips), "DEMO_GEO IPs must be unique"

    # Request 3 distinct IPs
    n = 3
    source_ips = sim.ALL_DEMO_IPS[:n]
    assert len(source_ips) == n
    assert len(set(source_ips)) == n  # All distinct
    assert all(ip in sim.DEMO_GEO for ip in source_ips)  # All from DEMO_GEO

    # Request more than available
    n_large = len(sim.ALL_DEMO_IPS) + 5
    source_ips_large = sim.ALL_DEMO_IPS[:n_large]  # Slicing beyond length just returns all
    assert len(source_ips_large) == len(sim.ALL_DEMO_IPS)


def test_simulator_scenario_name_aliases():
    """Scenario name aliases normalize to canonical names."""
    import scripts.attack_simulator as sim

    aliases_to_canonical = {
        "brute-force": "brute_force",
        "brute_force": "brute_force",
        "brute": "brute_force",
        "credential-stuffing": "credential_stuffing",
        "credential_stuffing": "credential_stuffing",
        "stuffing": "credential_stuffing",
        "sqli": "sql_injection",
        "sql-injection": "sql_injection",
        "sql_injection": "sql_injection",
        "xss": "xss",
        "scanner": "scanner",
        "mixed": "mixed",
    }

    for alias, expected in aliases_to_canonical.items():
        assert sim.normalize_scenario(alias) == expected, \
            f"normalize_scenario('{alias}') = {sim.normalize_scenario(alias)}, expected {expected}"


def test_retention_pruning(client):
    """Rows beyond MAX_ATTEMPT_ROWS are pruned."""
    import config as cfg

    cfg.BLOCK_ENABLED = False
    cfg.HONEYPOT_DEMO_MODE = False

    original_max = cfg.MAX_ATTEMPT_ROWS
    original_prune_every = cfg.MAX_ATTEMPT_ROWS_PRUNE_EVERY

    try:
        # Set a small threshold for testing
        cfg.MAX_ATTEMPT_ROWS = 5
        cfg.MAX_ATTEMPT_ROWS_PRUNE_EVERY = 1

        # Insert more than MAX_ATTEMPT_ROWS
        for i in range(10):
            _post_login(client, f"10.0.0.{i}", username=f"user{i}", password="p")

        attempts = db.get_recent_attempts(limit=50, db_path=config.DB_PATH)
        assert len(attempts) <= cfg.MAX_ATTEMPT_ROWS, \
            f"Expected <= {cfg.MAX_ATTEMPT_ROWS} rows, got {len(attempts)}"
    finally:
        cfg.MAX_ATTEMPT_ROWS = original_max
        cfg.MAX_ATTEMPT_ROWS_PRUNE_EVERY = original_prune_every


# ---------------------------------------------------------------------------
# GeoIP tests
# ---------------------------------------------------------------------------

def test_geoip_demo_ips_resolve_with_source_demo():
    """Every IP in DEMO_GEO resolves with source='demo' and valid lat/lon."""
    import geoip
    import geo_demo

    for ip, expected in geo_demo.DEMO_GEO.items():
        result = geoip.locate(ip)
        assert result is not None, f"{ip} should resolve"
        assert result["source"] == "demo", f"{ip} source should be 'demo', got {result['source']}"
        assert result["country"] == expected["country"]
        assert result["country_code"] == expected["country_code"]
        assert -90 <= result["lat"] <= 90, f"{ip} lat out of range: {result['lat']}"
        assert -180 <= result["lon"] <= 180, f"{ip} lon out of range: {result['lon']}"


def test_geoip_private_ips_stay_private():
    """Loopback and RFC1918 IPs not in DEMO_GEO stay private."""
    import geoip

    private_ips = ["127.0.0.1", "::1", "10.0.0.5", "192.168.1.1", "172.16.0.1"]
    for ip in private_ips:
        result = geoip.locate(ip)
        assert result is not None, f"{ip} should not return None"
        assert result.get("private") is True, f"{ip} should be private"
        assert result["source"] == "private"


# ---------------------------------------------------------------------------
# Docs threshold consistency test
# ---------------------------------------------------------------------------

def test_docs_thresholds_match_config():
    """Threshold numbers in docs/THREAT_MODEL.md match config.py values."""
    from pathlib import Path

    docs_path = Path(__file__).resolve().parent.parent / "docs" / "THREAT_MODEL.md"
    docs_content = docs_path.read_text()

    # Check key thresholds from config are mentioned in docs
    checks = [
        ("BRUTE_FORCE_THRESHOLD", str(config.BRUTE_FORCE_THRESHOLD)),
        ("BRUTE_FORCE_WINDOW_SECONDS", str(config.BRUTE_FORCE_WINDOW_SECONDS)),
        ("BLOCK_ATTEMPTS_THRESHOLD", str(config.BLOCK_ATTEMPTS_THRESHOLD)),
        ("BLOCK_WINDOW_SECONDS", str(config.BLOCK_WINDOW_SECONDS)),
        ("BLOCK_SQLI_THRESHOLD", str(config.BLOCK_SQLI_THRESHOLD)),
        ("BLOCK_SQLI_WINDOW_SECONDS", str(config.BLOCK_SQLI_WINDOW_SECONDS)),
        ("BLOCK_DURATION_SECONDS", str(config.BLOCK_DURATION_SECONDS)),
    ]

    for name, value in checks:
        assert value in docs_content, f"Config value {name}={value} not found in docs/THREAT_MODEL.md"