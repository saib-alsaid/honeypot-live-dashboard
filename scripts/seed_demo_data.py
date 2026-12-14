"""
scripts/seed_demo_data.py - Standalone demo data seeder (Phase 3)

Inserts about 300 FAKE sample attempts into the honeypot database, spread over
the last 2 hours, with ~15 different fake IPs and mixed attack types. This gives
the dashboard data to show during development.

Usage:
    python scripts/seed_demo_data.py        # insert demo data
    python scripts/seed_demo_data.py --clear # delete only the demo rows

Security notes:
    - This script must NEVER be imported by the Flask app (it is standalone).
    - Demo rows are marked with a "[DEMO]" prefix in the user_agent field so
      they can be identified and removed later with --clear.
    - Uses parameterized SQL only; attacker-style strings are treated as data.
"""

import argparse
import os
import random
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Allow running this script directly from the project root.
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Respect the same database path override used by the Flask application.
_db_env = os.environ.get("HONEYPOT_DB_PATH")
DB_PATH = Path(_db_env).resolve() if _db_env else PROJECT_ROOT / "honeypot.db"

# Marker used to identify demo rows (stored as a prefix in user_agent).
DEMO_MARKER = "[DEMO]"

# Fake data pools for generating realistic-looking demo attempts.
FAKE_IPS = [
    "203.0.113.5", "203.0.113.12", "203.0.113.47",
    "198.51.100.8", "198.51.100.23", "198.51.100.91",
    "192.0.2.11", "192.0.2.33", "192.0.2.67",
    "185.220.101.4", "185.220.101.19",
    "45.142.120.3", "45.142.120.17",
    "91.219.84.9", "91.219.84.22",
]

# Import DEMO_GEO for IP validation (after FAKE_IPS is defined).
sys.path.insert(0, str(PROJECT_ROOT))
from geo_demo import DEMO_GEO  # noqa: E402

# Verify all FAKE_IPS have a simulated GeoIP location.
_MISSING_IPS = [ip for ip in FAKE_IPS if ip not in DEMO_GEO]
if _MISSING_IPS:
    print(f"ERROR: The following FAKE_IPS are missing from DEMO_GEO: {_MISSING_IPS}")
    sys.exit(1)

SQLI_USERNAMES = [
    "admin'--", "' OR 1=1 --", "admin'; DROP TABLE users; --",
    "' UNION SELECT * FROM users --", "admin' OR '1'='1",
]

XSS_USERNAMES = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
]

SCANNER_UAS = [
    "sqlmap/1.7 (http://sqlmap.org)",
    "nikto/2.1.6",
    "hydra/9.1",
    "Mozilla/5.0 (compatible; nmap/7.9)",
    "gobuster/3.1.0",
]

COMMON_USERNAMES = [
    "admin", "root", "administrator", "test", "user",
    "guest", "info", "adm", "mysql", "postgres",
]

COMMON_PASSWORDS = [
    "123456", "password", "admin123", "qwerty", "12345678",
    "letmein", "welcome", "monkey", "1234567890", "abc123",
]

NORMAL_USERNAMES = [
    "jsmith", "mdoe", "sconner", "ajohnson", "rwilson",
    "dlee", "kmartinez", "pthompson", "wharris", "rcampbell",
]

NORMAL_PASSWORDS = [
    "Summer2024!", "P@ssw0rd", "Company123", "Secure#1",
    "Welcome2025", "Admin!@#", "TestPass1", "DemoUser99",
]

NORMAL_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/122.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X)",
]

# How many demo rows to insert.
TOTAL_DEMO_ROWS = 300

# How many hours back to spread the demo data.
DEMO_HOURS_BACK = 2


def _random_timestamp(hours_back: int) -> str:
    """Generate a random ISO 8601 UTC timestamp within the last N hours."""
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=hours_back)
    random_seconds = random.randint(0, int((now - start).total_seconds()))
    return (start + timedelta(seconds=random_seconds)).isoformat()


def _classify_demo(
    username: str,
    password: str,
    user_agent: str,
    recent_from_ip: int,
) -> str:
    """
    Classify a demo attempt, reusing detector.classify_attempt where possible.

    Falls back to a sensible default if the detector is unavailable.
    """
    try:
        from detector import classify_attempt
        return classify_attempt(
            username=username,
            password=password,
            user_agent=user_agent,
            recent_attempts_from_ip=recent_from_ip,
        )
    except Exception:
        return "suspicious_login"


def _insert_row(
    conn: sqlite3.Connection,
    ip: str,
    username: str,
    password: str,
    user_agent: str,
    attack_type: str,
    timestamp: str,
) -> None:
    """Insert a single attempt row using parameterized SQL."""
    conn.execute(
        """
        INSERT INTO attempts (
            timestamp, ip, username, password, user_agent, path, method, attack_type
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            timestamp,
            ip,
            username,
            password,
            user_agent,
            "/login",
            "POST",
            attack_type,
        ),
    )


def seed(demo_rows: int = TOTAL_DEMO_ROWS, hours_back: int = DEMO_HOURS_BACK) -> int:
    """
    Insert demo data into the database.

    Returns the number of rows inserted.
    """
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row

    # Ensure the table exists.
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            ip TEXT NOT NULL,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            user_agent TEXT,
            path TEXT NOT NULL,
            method TEXT NOT NULL,
            attack_type TEXT DEFAULT 'unknown'
        );
        """
    )
    conn.commit()

    # Track attempts per IP for brute-force simulation.
    # We group demo inserts into bursts so some IPs cross the brute-force
    # threshold (5+ attempts in a short window).
    ip_attempt_count = {ip: 0 for ip in FAKE_IPS}

    inserted = 0
    for i in range(demo_rows):
        ip = random.choice(FAKE_IPS)
        ip_attempt_count[ip] += 1
        recent_from_ip = ip_attempt_count[ip]

        # Rotate through attack types so all six labels appear in the demo data.
        attack_index = i % 6

        if attack_index == 0:
            # sql_injection
            username = random.choice(SQLI_USERNAMES)
            password = random.choice(NORMAL_PASSWORDS)
            user_agent = random.choice(NORMAL_UAS)
            attack_type = "sql_injection"
        elif attack_index == 1:
            # xss
            username = random.choice(XSS_USERNAMES)
            password = random.choice(NORMAL_PASSWORDS)
            user_agent = random.choice(NORMAL_UAS)
            attack_type = "xss"
        elif attack_index == 2:
            # scanner_tool
            username = random.choice(NORMAL_USERNAMES)
            password = random.choice(COMMON_PASSWORDS)
            user_agent = random.choice(SCANNER_UAS)
            attack_type = "scanner_tool"
        elif attack_index == 3:
            # brute_force (simulate by having many attempts from one IP)
            username = random.choice(NORMAL_USERNAMES)
            password = random.choice(COMMON_PASSWORDS)
            user_agent = random.choice(NORMAL_UAS)
            if recent_from_ip >= 5:
                attack_type = "brute_force"
            else:
                attack_type = _classify_demo(
                    username, password, user_agent, recent_from_ip
                )
        elif attack_index == 4:
            # credential_stuffing
            username = random.choice(COMMON_USERNAMES)
            password = random.choice(COMMON_PASSWORDS)
            user_agent = random.choice(NORMAL_UAS)
            attack_type = "credential_stuffing"
        else:
            # suspicious_login
            username = random.choice(NORMAL_USERNAMES)
            password = random.choice(NORMAL_PASSWORDS)
            user_agent = random.choice(NORMAL_UAS)
            attack_type = "suspicious_login"

        # Mark the user_agent so demo rows are identifiable.
        marked_user_agent = f"{DEMO_MARKER} {user_agent}"
        timestamp = _random_timestamp(hours_back)

        _insert_row(
            conn=conn,
            ip=ip,
            username=username,
            password=password,
            user_agent=marked_user_agent,
            attack_type=attack_type,
            timestamp=timestamp,
        )
        inserted += 1

    conn.commit()
    conn.close()
    return inserted


def clear_demo() -> int:
    """
    Delete only the demo rows (those marked with [DEMO] in user_agent).

    Returns the number of rows deleted.
    """
    conn = sqlite3.connect(str(DB_PATH))
    cursor = conn.cursor()
    cursor.execute(
        "DELETE FROM attempts WHERE user_agent LIKE ?;",
        (f"{DEMO_MARKER}%",),
    )
    deleted = cursor.rowcount
    conn.commit()
    conn.close()
    return deleted


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Seed or clear demo data in the honeypot database."
    )
    parser.add_argument(
        "--clear",
        action="store_true",
        help="Delete only the demo rows previously inserted by this script.",
    )
    args = parser.parse_args()

    print(f"Using database: {DB_PATH}")
    print("WARNING: This script inserts fake demo data into honeypot.db.")
    print("         It is for development only and must never be imported by the app.")
    print()

    # Ensure the parent directory exists for the selected database path.
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    if args.clear:
        deleted = clear_demo()
        print(f"Cleared {deleted} demo row(s) from the database.")
    else:
        inserted = seed()
        print(f"Inserted {inserted} fake demo attempt(s) into the database.")
        print(f"Demo rows are marked with '{DEMO_MARKER}' in user_agent.")
        print("Run with --clear to remove them.")


if __name__ == "__main__":
    main()
