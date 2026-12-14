"""
dashboard/api.py - JSON API Blueprint for the live analysis dashboard (Phase 3).

All endpoints are read-only and return JSON. Every endpoint is restricted to
localhost (127.0.0.1) so the dashboard API cannot be reached remotely.
All responses include Cache-Control: no-store so the dashboard always shows
fresh data.

Endpoints:
    GET /api/summary
    GET /api/attack-types
    GET /api/timeline?minutes=60&bucket=5
    GET /api/top-usernames?limit=10
    GET /api/top-passwords?limit=10
    GET /api/top-ips?limit=10
    GET /api/recent?limit=20
    GET /api/map?minutes=1440
"""

from datetime import datetime, timedelta, timezone
from flask import Blueprint, jsonify, request

import config
import db
import geoip
from utils import is_localhost

# Create the API blueprint with url_prefix "/api"
api_bp = Blueprint("api", __name__, url_prefix="/api")

# All six attack labels, in priority order. Used to ensure /api/attack-types
# and /api/timeline always include every label (with 0 when missing).
ATTACK_LABELS = [
    "sql_injection",
    "xss",
    "scanner_tool",
    "brute_force",
    "credential_stuffing",
    "suspicious_login",
]

# Valid bucket sizes (in minutes) for /api/timeline.
VALID_BUCKETS = (1, 5, 15, 60)


# ---------------------------------------------------------------------------
# Response helper
# ---------------------------------------------------------------------------

def _no_store(response):
    """Add Cache-Control: no-store header so the dashboard never caches stale data."""
    response.headers["Cache-Control"] = "no-store"
    return response


def _json_response(data, status=200):
    """Return a JSON response with Cache-Control: no-store."""
    return _no_store(jsonify(data)), status


def _error_response(message, status=400):
    """Return a JSON error response with Cache-Control: no-store."""
    return _no_store(jsonify({"error": message})), status


# ---------------------------------------------------------------------------
# Parameter validation helpers
# ---------------------------------------------------------------------------

def _parse_limit(default=20):
    """
    Parse and validate the 'limit' query parameter.

    Rules:
      - Must be an integer between 1 and 100 (inclusive).
      - Invalid or out-of-range values fall back to the default (never crash).

    Returns:
        An integer limit value.
    """
    try:
        value = int(request.args.get("limit", default))
    except (TypeError, ValueError):
        return default
    if value < 1 or value > 100:
        return default
    return value


def _parse_timeline_params():
    """
    Parse and validate 'minutes' and 'bucket' query parameters for /api/timeline.

    Rules:
      - minutes: integer 1-1440, default 60. Invalid -> default.
      - bucket: one of (1, 5, 15, 60), default 5. Invalid -> default.

    Returns:
        (minutes, bucket_minutes) as integers.
    """
    try:
        minutes = int(request.args.get("minutes", 60))
    except (TypeError, ValueError):
        minutes = 60
    if minutes < 1 or minutes > 1440:
        minutes = 60

    try:
        bucket = int(request.args.get("bucket", 5))
    except (TypeError, ValueError):
        bucket = 5
    if bucket not in VALID_BUCKETS:
        bucket = 5

    return minutes, bucket


def _truncate(value, max_len=200):
    """
    Truncate a string to max_len characters for safe API output.

    Attacker-controlled strings (username, password, user_agent) are only ever
    returned as JSON values. Truncation prevents excessively large responses.
    """
    if value is None:
        return None
    value = str(value)
    if len(value) > max_len:
        return value[:max_len]
    return value


# ---------------------------------------------------------------------------
# API endpoints
# ---------------------------------------------------------------------------

@api_bp.get("/summary")
def summary():
    """
    GET /api/summary

    Returns high-level statistics about all recorded attempts.

    Response:
        {
            "total_attempts": int,
            "unique_ips": int,
            "unique_usernames": int,
            "last_attempt_time": str | null,
            "attacks_last_hour": int
        }
    """
    db_path = None  # use default from config
    data = db.get_summary(db_path=db_path)
    return _json_response(data)


@api_bp.get("/attack-types")
def attack_types():
    """
    GET /api/attack-types

    Returns the count of attempts per attack type. Always includes all six
    labels, with 0 for labels that have no records.

    Response:
        {
            "sql_injection": n,
            "xss": n,
            "scanner_tool": n,
            "brute_force": n,
            "credential_stuffing": n,
            "suspicious_login": n
        }
    """
    db_path = None
    data = db.get_attack_type_counts_all_labels(db_path=db_path)
    return _json_response(data)


@api_bp.get("/timeline")
def timeline():
    """
    GET /api/timeline?minutes=60&bucket=5

    Returns attempts per time bucket, grouped by attack type, for the last N
    minutes. Empty buckets are included as zero so the chart has no gaps.

    Query parameters:
        minutes: 1-1440 (default 60) - lookback window in minutes
        bucket: 1, 5, 15, or 60 (default 5) - bucket size in minutes

    Response:
        {
            "minutes": 60,
            "bucket_minutes": 5,
            "buckets": [
                {
                    "time": "2026-11-07T14:05:00",
                    "total": 4,
                    "by_type": {
                        "sql_injection": 1,
                        "xss": 0,
                        "scanner_tool": 0,
                        "brute_force": 2,
                        "credential_stuffing": 0,
                        "suspicious_login": 1
                    }
                },
                ...
            ]
        }
    """
    minutes, bucket_minutes = _parse_timeline_params()
    db_path = None

    # Fetch attempts in the lookback window using parameterized SQL.
    data = db.get_timeline(
        minutes=minutes,
        bucket_minutes=bucket_minutes,
        db_path=db_path,
    )
    return _json_response(data)


@api_bp.get("/top-usernames")
def top_usernames():
    """
    GET /api/top-usernames?limit=10

    Returns the most frequently attempted usernames.

    Query parameters:
        limit: 1-100 (default 10)

    Response:
        [{"value": "admin", "count": 12}, ...]
    """
    limit = _parse_limit(default=10)
    db_path = None
    data = db.get_top_usernames(limit=limit, db_path=db_path)
    return _json_response(data)


@api_bp.get("/top-passwords")
def top_passwords():
    """
    GET /api/top-passwords?limit=10

    Returns the most frequently attempted passwords.

    Query parameters:
        limit: 1-100 (default 10)

    Response:
        [{"value": "123456", "count": 12}, ...]
    """
    limit = _parse_limit(default=10)
    db_path = None
    data = db.get_top_passwords(limit=limit, db_path=db_path)
    return _json_response(data)


@api_bp.get("/top-ips")
def top_ips():
    """
    GET /api/top-ips?limit=10

    Returns the IPs with the most attempts, plus each IP's main attack type.

    Query parameters:
        limit: 1-100 (default 10)

    Response:
        [{"ip": "127.0.0.1", "count": 42, "main_attack_type": "brute_force"}, ...]
    """
    limit = _parse_limit(default=10)
    db_path = None
    data = db.get_top_ips(limit=limit, db_path=db_path)
    return _json_response(data)


@api_bp.get("/recent")
def recent():
    """
    GET /api/recent?limit=20

    Returns the latest attempts, newest first.

    Query parameters:
        limit: 1-100 (default 20)

    Response:
        [
            {
                "id": 1,
                "timestamp": "2026-11-07T14:05:00+00:00",
                "ip": "127.0.0.1",
                "username": "admin",
                "password": "123456",
                "user_agent": "Mozilla/5.0",
                "attack_type": "credential_stuffing"
            },
            ...
        ]
    """
    limit = _parse_limit(default=20)
    db_path = None
    data = db.get_recent_for_api(limit=limit, db_path=db_path)
    return _json_response(data)


@api_bp.get("/map")
def map_endpoint():
    """
    GET /api/map?minutes=1440

    Returns geolocated attack points for the dashboard map.

    Query parameters:
        minutes: 1-1440 (default 1440). Invalid -> default.

    Response:
        {
            "minutes": int,
            "points": [
                {"ip", "country", "country_code", "city", "lat", "lon",
                 "count", "main_attack_type", "last_seen", "source"}
            ],   # max 200, highest count first, located public IPs only
            "countries": [{"country_code", "country", "count"}],  # top 10 by attempts
            "private_attempts": int,
            "unlocated_attempts": int,
            "simulated": bool   # true if any point has source "demo"
        }
    """
    try:
        minutes = int(request.args.get("minutes", 1440))
    except (TypeError, ValueError):
        minutes = 1440
    if minutes < 1 or minutes > 1440:
        minutes = 1440

    db_path = None

    # Per-IP aggregation for the window.
    agg = db.get_ip_aggregation(minutes=minutes, db_path=db_path)
    points_raw = agg["points"]
    private_attempts = agg["private_attempts"]

    # Resolve each IP to a location.
    points = []
    simulated = False
    unlocated_attempts = 0
    country_counts: Dict[str, int] = {}
    country_names: Dict[str, str] = {}

    for p in points_raw:
        ip = p["ip"]
        location = geoip.locate(ip, db_path=db_path)

        if location is None:
            # Could not locate at all.
            unlocated_attempts += p["count"]
            continue

        if location.get("private"):
            # Handled as private_attempts in get_ip_aggregation.
            continue

        lat = location.get("lat")
        lon = location.get("lon")
        if lat is None or lon is None:
            unlocated_attempts += p["count"]
            continue

        source = location.get("source", "unknown")
        if source == "demo":
            simulated = True

        cc = location.get("country_code", "")
        country_counts[cc] = country_counts.get(cc, 0) + p["count"]
        if cc and cc not in country_names:
            country_names[cc] = location.get("country", "")

        points.append(
            {
                "ip": ip,
                "country": location.get("country", ""),
                "country_code": cc,
                "city": location.get("city", ""),
                "lat": lat,
                "lon": lon,
                "count": p["count"],
                "main_attack_type": p["main_attack_type"],
                "last_seen": p["last_seen"],
                "source": source,
            }
        )

    # Sort by count DESC, limit to 200.
    points.sort(key=lambda p: p["count"], reverse=True)
    points = points[:200]

    # Top 10 countries by attempts.
    countries = [
        {"country_code": cc, "country": country_names.get(cc, ""), "count": cnt}
        for cc, cnt in sorted(
            country_counts.items(), key=lambda x: x[1], reverse=True
        )[:10]
    ]

    data = {
        "minutes": minutes,
        "points": points,
        "countries": countries,
        "private_attempts": private_attempts,
        "unlocated_attempts": unlocated_attempts,
        "simulated": simulated,
    }
    return _json_response(data)


@api_bp.get("/blocklist")
def blocklist():
    """
    GET /api/blocklist?limit=20

    Returns active blocked IPs.

    Query parameters:
        limit: 1-100 (default 20)

    Response:
        [
            {"ip", "reason", "blocked_at", "expires_at",
             "blocked_requests", "active"}
        ]
    """
    limit = _parse_limit(default=20)
    db_path = None
    data = db.get_active_blocklist(limit=limit, db_path=db_path)
    return _json_response(data)


@api_bp.get("/alerts")
def alerts():
    """
    GET /api/alerts?limit=20

    Returns the most recent alerts, newest first.

    Query parameters:
        limit: 1-100 (default 20)

    Response:
        [
            {"id", "timestamp", "kind", "level", "ip",
             "message", "telegram_status"}
        ]
    """
    limit = _parse_limit(default=20)
    db_path = None
    data = db.get_recent_alerts(limit=limit, db_path=db_path)
    return _json_response(data)


@api_bp.get("/status")
def status():
    """
    GET /api/status

    Returns runtime status information.

    Response:
        {
            "demo_mode": bool,
            "telegram": "configured"|"not configured",
            "blocking_enabled": bool,
            "block_attempts_threshold": int,
            "block_window_seconds": int,
            "block_duration_seconds": int
        }
    """
    telegram = (
        "configured"
        if (config.TELEGRAM_BOT_TOKEN and config.TELEGRAM_CHAT_ID)
        else "not configured"
    )
    data = {
        "demo_mode": config.HONEYPOT_DEMO_MODE,
        "telegram": telegram,
        "blocking_enabled": config.BLOCK_ENABLED,
        "block_attempts_threshold": config.BLOCK_ATTEMPTS_THRESHOLD,
        "block_window_seconds": config.BLOCK_WINDOW_SECONDS,
        "block_duration_seconds": config.BLOCK_DURATION_SECONDS,
    }
    return _json_response(data)


# Apply Cache-Control: no-store to every response from this blueprint.
@api_bp.after_request
def _add_no_store(response):
    return _no_store(response)


# Restrict all /api endpoints to localhost only.
@api_bp.before_request
def _require_localhost():
    if not is_localhost(request.remote_addr):
        return _error_response("forbidden", 403)
