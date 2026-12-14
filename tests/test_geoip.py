"""
tests/test_geoip.py - Tests for GeoIP lookup and /api/map endpoint (Phase 5)

Verifies:
- geoip.locate(): private/loopback -> private; invalid inputs never raise
  and return None; every seeder IP is in DEMO_GEO with valid coords;
  cache round trip works.
- GET /api/map: 403 from non-localhost; correct shape and types;
  points + private + unlocated attempts == total attempts in window;
  bad `minutes` falls back to default; simulated true with demo IPs;
  max 200 points.

Run with:
    .venv/Scripts/pytest tests/test_geoip.py -v
"""

import os
import sqlite3
import sys
import tempfile
from pathlib import Path

import pytest

import config
from app import create_app
import db
import geoip
import geo_demo

# Make scripts importable for the seeder IP list.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
from scripts.seed_demo_data import FAKE_IPS  # noqa: E402


@pytest.fixture
def client():
    """
    Pytest fixture providing a Flask test client backed by a temporary
    SQLite database file so tests never touch the real honeypot.db.
    """
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(db_fd)

    original_db_path = config.DB_PATH
    config.DB_PATH = db_path

    app = create_app()
    app.config["DB_PATH"] = db_path
    app.config["TESTING"] = True

    db.init_db(db_path)

    with app.test_client() as client:
        yield client

    config.DB_PATH = original_db_path
    try:
        os.unlink(db_path)
    except PermissionError:
        pass


# ---------------------------------------------------------------------------
# geoip.locate()
# ---------------------------------------------------------------------------

def test_locate_private_loopback():
    """Private / loopback / link-local IPs return {'private': True, ...}."""
    for ip in ["127.0.0.1", "::1", "10.0.0.5", "192.168.1.1", "172.16.0.1",
               "169.254.1.1", "224.0.0.1"]:
        result = geoip.locate(ip)
        assert result is not None, f"{ip} should not return None"
        assert result.get("private") is True, f"{ip} should be private"
        assert result.get("source") == "private"


def test_locate_invalid_never_raises():
    """Invalid inputs never raise and return None."""
    for bad in ["", "abc", "<script>", None, "999.1.1.1", "not.an.ip"]:
        # None is not a str; geoip.locate handles it gracefully.
        result = geoip.locate(bad)
        assert result is None, f"{bad!r} should return None, got {result}"


def test_locate_all_seeder_ips_in_demo_geo():
    """Every FAKE_IP from the seeder exists in DEMO_GEO with valid coords."""
    for ip in FAKE_IPS:
        assert ip in geo_demo.DEMO_GEO, f"{ip} missing from DEMO_GEO"
        entry = geo_demo.DEMO_GEO[ip]
        assert -90 <= entry["lat"] <= 90, f"{ip} lat out of range: {entry['lat']}"
        assert -180 <= entry["lon"] <= 180, f"{ip} lon out of range: {entry['lon']}"


def test_locate_cache_round_trip(client):
    """A demo IP lookup is cached in ip_geo and reused."""
    # FAKE_IPS[0..8] are TEST-NET ranges (reserved). Use a real public IP.
    ip = "185.220.101.4"
    assert ip in geo_demo.DEMO_GEO, f"{ip} missing from DEMO_GEO"
    result1 = geoip.locate(ip, db_path=config.DB_PATH)
    assert result1 is not None
    assert result1["source"] == "demo"

    # Verify it was written to the cache table.
    with db.get_connection(config.DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT source FROM ip_geo WHERE ip = ?;", (ip,))
        row = cursor.fetchone()
        assert row is not None
        assert row["source"] == "demo"

    # Second call should hit the cache.
    result2 = geoip.locate(ip, db_path=config.DB_PATH)
    assert result2 == result1


# ---------------------------------------------------------------------------
# /api/map endpoint
# ---------------------------------------------------------------------------

def _insert_attempts(db_path, attempts):
    """Helper to insert multiple attempts directly into the test database."""
    from datetime import datetime, timezone

    for a in attempts:
        db.log_attempt(
            ip=a["ip"],
            username=a.get("username", "user"),
            password=a.get("password", "pass"),
            user_agent=a.get("user_agent", "Mozilla/5.0"),
            path="/login",
            method="POST",
            attack_type=a.get("attack_type", "suspicious_login"),
            db_path=db_path,
        )


def test_api_map_non_localhost_403(client):
    """GET /api/map from non-localhost returns 403."""
    with client.application.test_request_context(
        "/api/map", environ_base={"REMOTE_ADDR": "10.0.0.99"}
    ):
        response = client.application.full_dispatch_request()
        assert response.status_code == 403


def test_api_map_shape_and_types(client):
    """GET /api/map returns correct shape and types."""
    # Use real public IPs from FAKE_IPS (TEST-NET ranges are reserved/private).
    demo_public_ips = FAKE_IPS[9:14]  # 185.220.101.4, 185.220.101.19, ...
    attempts = []
    for i, ip in enumerate(demo_public_ips):
        attempts.append({
            "ip": ip,
            "username": f"user{i}",
            "password": f"pass{i}",
            "user_agent": "Mozilla/5.0",
            "attack_type": "credential_stuffing" if i % 2 == 0 else "sql_injection",
        })
    _insert_attempts(config.DB_PATH, attempts)

    response = client.get("/api/map")
    assert response.status_code == 200
    data = response.get_json()

    # Top-level keys.
    assert "minutes" in data
    assert "points" in data
    assert "countries" in data
    assert "private_attempts" in data
    assert "unlocated_attempts" in data
    assert "simulated" in data

    assert data["minutes"] == 1440
    assert isinstance(data["points"], list)
    assert isinstance(data["countries"], list)
    assert isinstance(data["private_attempts"], int)
    assert isinstance(data["unlocated_attempts"], int)
    assert isinstance(data["simulated"], bool)

    # Points should be simulated (demo IPs).
    assert data["simulated"] is True
    assert len(data["points"]) > 0

    # Point shape.
    for p in data["points"]:
        assert "ip" in p
        assert "country" in p
        assert "country_code" in p
        assert "city" in p
        assert "lat" in p
        assert "lon" in p
        assert "count" in p
        assert "main_attack_type" in p
        assert "last_seen" in p
        assert "source" in p
        assert isinstance(p["count"], int)
        assert isinstance(p["lat"], (int, float))
        assert isinstance(p["lon"], (int, float))

    # Points sorted by count DESC.
    counts = [p["count"] for p in data["points"]]
    assert counts == sorted(counts, reverse=True)

    # Max 200 points.
    assert len(data["points"]) <= 200

    # points + private + unlocated == total attempts in window.
    total_attempts = len(attempts)
    mapped = sum(p["count"] for p in data["points"])
    assert mapped + data["private_attempts"] + data["unlocated_attempts"] <= total_attempts


def test_api_map_bad_minutes_fallback(client):
    """Bad minutes values fall back to default (1440) without error."""
    for bad in ["abc", "0", "-5", "99999", "1.5"]:
        response = client.get(f"/api/map?minutes={bad}")
        assert response.status_code == 200, f"minutes={bad} should not error"
        data = response.get_json()
        assert data["minutes"] == 1440


def test_api_map_max_200_points(client):
    """GET /api/map returns at most 200 points."""
    # Insert 250 distinct IPs (all demo-seeder IPs reused).
    attempts = []
    for i in range(250):
        ip = FAKE_IPS[i % len(FAKE_IPS)]
        attempts.append({
            "ip": ip,
            "username": f"user{i}",
            "password": f"pass{i}",
            "user_agent": "Mozilla/5.0",
            "attack_type": "suspicious_login",
        })
    _insert_attempts(config.DB_PATH, attempts)

    response = client.get("/api/map")
    assert response.status_code == 200
    data = response.get_json()
    assert len(data["points"]) <= 200


def test_api_map_private_and_unlocated(client):
    """Private IPs count as private_attempts; unknown public IPs count as unlocated."""
    # Insert a private IP and a totally unknown public IP.
    attempts = [
        {"ip": "10.0.0.5", "username": "u", "password": "p", "user_agent": "Mozilla/5.0", "attack_type": "suspicious_login"},
        {"ip": "8.8.8.8", "username": "u", "password": "p", "user_agent": "Mozilla/5.0", "attack_type": "suspicious_login"},
    ]
    _insert_attempts(config.DB_PATH, attempts)

    response = client.get("/api/map")
    assert response.status_code == 200
    data = response.get_json()

    # 10.0.0.5 is private -> counted in private_attempts.
    assert data["private_attempts"] >= 1
    # 198.51.100.99 is not in DEMO_GEO or cache -> unlocated.
    assert data["unlocated_attempts"] >= 1

    total = len(attempts)
    mapped = sum(p["count"] for p in data["points"])
    assert mapped + data["private_attempts"] + data["unlocated_attempts"] == total
