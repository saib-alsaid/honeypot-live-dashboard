"""
tests/test_api.py - Tests for the dashboard JSON API (Phase 3)

Verifies all /api endpoints return correct JSON, enforce localhost-only
access, validate parameters safely, and never crash on bad input.

Run with:
    .venv/Scripts/pytest tests/test_api.py -v
"""

import os
import tempfile
from datetime import datetime, timedelta, timezone

import pytest

import config
from app import create_app
import db


@pytest.fixture
def client():
    """
    Pytest fixture providing a Flask test client backed by a temporary
    SQLite database file so tests never touch the real honeypot.db.
    The API blueprint is registered via create_app().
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


def _insert_attempt(
    db_path,
    ip,
    username,
    password,
    user_agent,
    attack_type,
    timestamp=None,
):
    """Helper to insert a single attempt directly into the test database."""
    from datetime import datetime, timezone

    if timestamp is None:
        timestamp = datetime.now(timezone.utc).isoformat()
    db.log_attempt(
        ip=ip,
        username=username,
        password=password,
        user_agent=user_agent,
        path="/login",
        method="POST",
        attack_type=attack_type,
        db_path=db_path,
    )


# ---------------------------------------------------------------------------
# /api/summary
# ---------------------------------------------------------------------------

def test_api_summary_returns_counts(client):
    """GET /api/summary returns correct aggregate counts."""
    # Insert known rows
    for i in range(3):
        _insert_attempt(
            db_path=config.DB_PATH,
            ip=f"10.0.0.{i}",
            username=f"user{i}",
            password=f"pass{i}",
            user_agent="Mozilla/5.0",
            attack_type="suspicious_login",
        )

    response = client.get("/api/summary")

    assert response.status_code == 200
    data = response.get_json()
    assert data["total_attempts"] == 3
    assert data["unique_ips"] == 3
    assert data["unique_usernames"] == 3
    assert data["attacks_last_hour"] == 3
    assert data["last_attempt_time"] is not None


# ---------------------------------------------------------------------------
# /api/attack-types
# ---------------------------------------------------------------------------

def test_api_attack_types_includes_all_labels(client):
    """GET /api/attack-types always includes all six labels (zeros included)."""
    # Insert one row of each type
    labels = [
        "sql_injection", "xss", "scanner_tool", "brute_force",
        "credential_stuffing", "suspicious_login",
    ]
    for i, label in enumerate(labels):
        _insert_attempt(
            db_path=config.DB_PATH,
            ip="10.0.0.1",
            username=f"user{i}",
            password=f"pass{i}",
            user_agent="Mozilla/5.0",
            attack_type=label,
        )

    response = client.get("/api/attack-types")
    assert response.status_code == 200
    data = response.get_json()

    # All six labels must be present
    for label in labels:
        assert label in data, f"Missing label: {label}"
        assert data[label] == 1, f"Expected 1 for {label}, got {data[label]}"


def test_api_attack_types_zeros_for_missing(client):
    """GET /api/attack-types returns 0 for labels with no records."""
    response = client.get("/api/attack-types")
    assert response.status_code == 200
    data = response.get_json()

    for label in [
        "sql_injection", "xss", "scanner_tool", "brute_force",
        "credential_stuffing", "suspicious_login",
    ]:
        assert data.get(label, -1) == 0, f"Expected 0 for {label}"


# ---------------------------------------------------------------------------
# /api/timeline
# ---------------------------------------------------------------------------

def test_api_timeline_returns_buckets_in_order(client):
    """GET /api/timeline returns buckets in chronological order."""
    # Insert attempts spread over time
    base = datetime.now(timezone.utc)
    for i in range(5):
        ts = (base - timedelta(minutes=i)).isoformat()
        # Use direct SQL to set a custom timestamp
        with db.get_connection(config.DB_PATH) as conn:
            conn.execute(
                "INSERT INTO attempts (timestamp, ip, username, password, user_agent, path, method, attack_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                (ts, "10.0.0.1", "user", "pass", "Mozilla/5.0", "/login", "POST", "suspicious_login"),
            )
        conn.commit()

    response = client.get("/api/timeline?minutes=60&bucket=5")
    assert response.status_code == 200
    data = response.get_json()

    assert data["minutes"] == 60
    assert data["bucket_minutes"] == 5
    assert "buckets" in data
    assert len(data["buckets"]) > 0

    # Buckets should be in chronological order (time ascending)
    times = [b["time"] for b in data["buckets"]]
    assert times == sorted(times), "Buckets are not in chronological order"

    # Each bucket should have all six labels
    for bucket in data["buckets"]:
        assert "total" in bucket
        assert "by_type" in bucket
        for label in [
            "sql_injection", "xss", "scanner_tool", "brute_force",
            "credential_stuffing", "suspicious_login",
        ]:
            assert label in bucket["by_type"]


def test_api_timeline_includes_empty_buckets(client):
    """GET /api/timeline includes empty buckets with zero counts."""
    response = client.get("/api/timeline?minutes=60&bucket=60")
    assert response.status_code == 200
    data = response.get_json()

    # With no data, all buckets should have total=0
    for bucket in data["buckets"]:
        assert bucket["total"] == 0
        for label, count in bucket["by_type"].items():
            assert count == 0


def test_api_timeline_bad_params_graceful(client):
    """GET /api/timeline rejects bad params gracefully (no 500 error)."""
    # Bad minutes value
    response = client.get("/api/timeline?minutes=abc")
    assert response.status_code == 200  # falls back to default, no error

    # Bad bucket value (not 1, 5, 15, or 60)
    response = client.get("/api/timeline?bucket=7")
    assert response.status_code == 200  # falls back to default

    # Out of range minutes
    response = client.get("/api/timeline?minutes=99999")
    assert response.status_code == 200


# ---------------------------------------------------------------------------
# Limit validation
# ---------------------------------------------------------------------------

def test_api_limit_validation_never_errors(client):
    """Invalid limit values (0, 9999, abc) never return an error."""
    endpoints = [
        "/api/top-usernames",
        "/api/top-passwords",
        "/api/top-ips",
        "/api/recent",
    ]

    for endpoint in endpoints:
        for bad_limit in ["0", "9999", "abc", "-5"]:
            response = client.get(f"{endpoint}?limit={bad_limit}")
            assert response.status_code == 200, (
                f"Endpoint {endpoint} with limit={bad_limit} "
                f"returned {response.status_code}"
            )


# ---------------------------------------------------------------------------
# Localhost restriction
# ---------------------------------------------------------------------------

def test_api_rejects_non_localhost(client):
    """GET /api/* requests from non-localhost IPs are rejected (403)."""
    # Use Flask's test_request_context to simulate a non-localhost remote_addr,
    # then run the full request dispatch so before_request handlers execute.
    with client.application.test_request_context(
        "/api/summary", environ_base={"REMOTE_ADDR": "10.0.0.99"}
    ):
        response = client.application.full_dispatch_request()
        assert response.status_code == 403

    with client.application.test_request_context(
        "/api/attack-types", environ_base={"REMOTE_ADDR": "10.0.0.99"}
    ):
        response = client.application.full_dispatch_request()
        assert response.status_code == 403

    with client.application.test_request_context(
        "/api/recent", environ_base={"REMOTE_ADDR": "10.0.0.99"}
    ):
        response = client.application.full_dispatch_request()
        assert response.status_code == 403


# ---------------------------------------------------------------------------
# XSS username returned as plain JSON string
# ---------------------------------------------------------------------------

def test_api_recent_returns_xss_username_unchanged(client):
    """An attempt with username '<script>alert(1)</script>' is returned as plain JSON string."""
    _insert_attempt(
        db_path=config.DB_PATH,
        ip="10.0.0.1",
        username="<script>alert(1)</script>",
        password="pass",
        user_agent="Mozilla/5.0",
        attack_type="xss",
    )

    response = client.get("/api/recent?limit=5")
    assert response.status_code == 200
    data = response.get_json()

    assert len(data) == 1
    assert data[0]["username"] == "<script>alert(1)</script>"
    assert data[0]["attack_type"] == "xss"


# ---------------------------------------------------------------------------
# Cache-Control header
# ---------------------------------------------------------------------------

def test_api_responses_have_no_store_header(client):
    """All /api responses include Cache-Control: no-store."""
    response = client.get("/api/summary")
    assert response.status_code == 200
    assert response.headers.get("Cache-Control") == "no-store"


# ---------------------------------------------------------------------------
# Timeline bucket alignment
# ---------------------------------------------------------------------------

def test_api_timeline_bucket_times_aligned(client):
    """Every bucket time ends with Z, seconds==00, minute divisible by bucket size."""
    response = client.get("/api/timeline?minutes=60&bucket=5")
    assert response.status_code == 200
    data = response.get_json()

    bucket_size = data["bucket_minutes"]
    for bucket in data["buckets"]:
        time_str = bucket["time"]
        # Must end with Z
        assert time_str.endswith("Z"), (
            f"Bucket time {time_str} does not end with Z"
        )
        # Must be parseable as YYYY-MM-DDTHH:MM:SSZ
        dt = datetime.strptime(time_str, "%Y-%m-%dT%H:%M:%SZ")
        # Seconds must be 00
        assert dt.second == 0, (
            f"Bucket time {time_str} has non-zero seconds: {dt.second}"
        )
        # Minute must be divisible by bucket size
        assert dt.minute % bucket_size == 0, (
            f"Minute {dt.minute} not divisible by bucket size {bucket_size}"
        )


def test_api_timeline_bucket_times_aligned_15(client):
    """Bucket alignment works for bucket=15 (minutes divisible by 15)."""
    response = client.get("/api/timeline?minutes=60&bucket=15")
    assert response.status_code == 200
    data = response.get_json()

    for bucket in data["buckets"]:
        time_str = bucket["time"]
        assert time_str.endswith("Z")
        dt = datetime.strptime(time_str, "%Y-%m-%dT%H:%M:%SZ")
        assert dt.second == 0
        assert dt.minute % 15 == 0, (
            f"Minute {dt.minute} not divisible by 15"
        )


# ---------------------------------------------------------------------------
# Timeline coverage: at least `minutes` minutes back
# ---------------------------------------------------------------------------

def test_api_timeline_covers_at_least_minutes(client):
    """
    When now is not on a bucket boundary, an extra leading bucket ensures
    coverage of at least `minutes` minutes.

    E.g. minutes=120, bucket=15: num_buckets = ceil(120/15) + 1 = 9 buckets,
    covering 9 * 15 = 135 minutes >= 120.
    """
    response = client.get("/api/timeline?minutes=120&bucket=15")
    assert response.status_code == 200
    data = response.get_json()

    num_buckets = len(data["buckets"])
    total_covered = num_buckets * data["bucket_minutes"]
    assert total_covered >= data["minutes"], (
        f"{num_buckets} buckets of {data['bucket_minutes']} min = "
        f"{total_covered} min, less than requested {data['minutes']} min"
    )


# ---------------------------------------------------------------------------
# Summary last_attempt_time is MAX(timestamp)
# ---------------------------------------------------------------------------

def test_api_summary_last_attempt_time_is_max(client):
    """last_attempt_time must be MAX(timestamp) even with out-of-order insertion."""
    base = datetime.now(timezone.utc)
    timestamps = [
        (base - timedelta(minutes=10)).isoformat(),
        (base - timedelta(minutes=5)).isoformat(),
        (base - timedelta(minutes=20)).isoformat(),   # earliest
        (base - timedelta(minutes=1)).isoformat(),    # latest
    ]
    # Insert rows with out-of-order timestamps using direct SQL
    for i, ts in enumerate(timestamps):
        with db.get_connection(config.DB_PATH) as conn:
            conn.execute(
                "INSERT INTO attempts (timestamp, ip, username, password, user_agent, path, method, attack_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                (ts, "10.0.0.1", f"user{i}", "pass", "Mozilla/5.0", "/login", "POST", "suspicious_login"),
            )
            conn.commit()

    expected_max = max(timestamps)

    response = client.get("/api/summary")
    assert response.status_code == 200
    data = response.get_json()
    assert data["last_attempt_time"] == expected_max


# ---------------------------------------------------------------------------
# Recent ordering: timestamp DESC, id DESC
# ---------------------------------------------------------------------------

def test_api_recent_ordered_by_timestamp_desc_id_desc(client):
    """Recent attempts must be ordered by timestamp DESC, id DESC, not just id DESC."""
    base = datetime.now(timezone.utc)

    # Insert a row with a LATER timestamp first (gets lower id),
    # then a row with an EARLIER timestamp (gets higher id).
    # With ORDER BY id DESC alone, the earlier-timestamp row would come first.
    # With ORDER BY timestamp DESC, id DESC, the later-timestamp row comes first.
    with db.get_connection(config.DB_PATH) as conn:
        conn.execute(
            "INSERT INTO attempts (timestamp, ip, username, password, user_agent, path, method, attack_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
            ((base - timedelta(minutes=1)).isoformat(), "10.0.0.1", "user_later_ts", "pass", "Mozilla/5.0", "/login", "POST", "suspicious_login"),
        )
        conn.execute(
            "INSERT INTO attempts (timestamp, ip, username, password, user_agent, path, method, attack_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
            ((base - timedelta(minutes=5)).isoformat(), "10.0.0.1", "user_earlier_ts", "pass", "Mozilla/5.0", "/login", "POST", "suspicious_login"),
        )
        conn.commit()

    response = client.get("/api/recent?limit=10")
    assert response.status_code == 200
    data = response.get_json()
    assert len(data) == 2

    # First row: later timestamp (lower id) must come first
    assert data[0]["username"] == "user_later_ts"
    # Second row: earlier timestamp (higher id) must come second
    assert data[1]["username"] == "user_earlier_ts"
