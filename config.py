"""
config.py - Application Configuration Settings

Contains configuration parameters for the Honeypot application:
- Network binding: Host and Port
- Database path for storing captured attack attempts
- Application debug flag
- Attack detection thresholds and lists (Phase 2)
- GeoIP / GeoLite2 settings (Phase 5)
"""

from pathlib import Path

import os

# Base directory of the project (absolute path to current directory)
BASE_DIR = Path(__file__).resolve().parent

# SQLite database file path
DB_PATH = str(BASE_DIR / "honeypot.db")

# Allow override via environment variable (used by smoke tests)
_env_db_path = os.environ.get("HONEYPOT_DB_PATH")
if _env_db_path:
    DB_PATH = _env_db_path

# Network settings: strictly bound to localhost for safe university lab testing
HOST = "127.0.0.1"

# Port: read from HONEYPOT_PORT env var, default 5000
_env_port = os.environ.get("HONEYPOT_PORT")
PORT = int(_env_port) if _env_port else 5000

# Enable debug mode for development and testing.
# Only enable via HONEYPOT_DEBUG=1 environment variable.
DEBUG = os.environ.get("HONEYPOT_DEBUG", "0") == "1"

# Maximum request body size (16 KB) to prevent excessively large submissions.
MAX_CONTENT_LENGTH = 16 * 1024

# Maximum number of attempt rows to retain. Prunes oldest rows every
# MAX_ATTEMPT_ROWS_PRUNE_EVERY inserts.
MAX_ATTEMPT_ROWS = 50000
MAX_ATTEMPT_ROWS_PRUNE_EVERY = 200

# ---------------------------------------------------------------------------
# Attack detection settings (Phase 2)
# ---------------------------------------------------------------------------

# Brute force: if an IP makes this many attempts within the time window,
# the attempt is classified as "brute_force".
BRUTE_FORCE_THRESHOLD = 5

# Time window (in seconds) for brute force counting.
BRUTE_FORCE_WINDOW_SECONDS = 60

# Common usernames used in credential stuffing attacks.
# All lowercase for case-insensitive comparison.
COMMON_USERNAMES = [
    "admin", "root", "administrator", "test", "user",
    "guest", "info", "adm", "mysql", "oracle",
    "postgres", "ubuntu", "centos", "ansible", "ec2-user",
    "support", "demo", "operator", "manager", "service",
]

# Common passwords used in credential stuffing attacks.
# All lowercase for case-insensitive comparison.
COMMON_PASSWORDS = [
    "123456", "password", "admin123", "qwerty", "12345678",
    "letmein", "welcome", "monkey", "1234567890", "abc123",
    "password1", "dragon", "master", "qwerty123", "login",
    "admin", "root", "toor", "test123", "pass",
]

# User-Agent substrings that indicate automated scanner tools.
# Checked case-insensitively.
SCANNER_USER_AGENTS = [
    "sqlmap", "nikto", "hydra", "nmap", "curl",
    "python-requests", "gobuster", "dirbuster", "wfuzz", "burp",
]

# ---------------------------------------------------------------------------
# GeoIP / GeoLite2 settings (Phase 5)
# ---------------------------------------------------------------------------

# Optional path to a MaxMind GeoLite2 City .mmdb database.
# If set and the file exists and `geoip2` is importable, it will be used
# for IP geolocation.  Default: None (disabled, demo data used instead).
GEOLITE2_DB_PATH = None

# ---------------------------------------------------------------------------
# Active response / blocking settings (Phase 6 Part A)
# ---------------------------------------------------------------------------

# Enable active blocking of suspicious IPs.
BLOCK_ENABLED = True

# Brute-force blocking: if an IP makes this many attempts within the window,
# it is blocked.
BLOCK_ATTEMPTS_THRESHOLD = 10

# Time window (in seconds) for brute-force blocking counting.
BLOCK_WINDOW_SECONDS = 60

# SQL-injection blocking: if an IP makes this many sql_injection attempts
# within the SQLi window, it is blocked.
BLOCK_SQLI_THRESHOLD = 3

# Time window (in seconds) for SQL-injection blocking counting.
BLOCK_SQLI_WINDOW_SECONDS = 300

# How long an IP stays blocked (seconds).
BLOCK_DURATION_SECONDS = 900

# IPs that are never blocked (always allowed).
ALLOWLIST_IPS = ("127.0.0.1", "::1")

# Alert rate limiting.
# Minimum seconds between alert notifications.
ALERT_MIN_INTERVAL_SECONDS = 10
# Maximum alerts per hour.
ALERT_MAX_PER_HOUR = 20
# Dedupe window (seconds) for the same (kind, ip) alert.
ALERT_DEDUPE_SECONDS = 300

# Telegram optional integration.
TELEGRAM_TIMEOUT_SECONDS = 5
TELEGRAM_BOT_TOKEN = None
TELEGRAM_CHAT_ID = None

# Read Telegram credentials from environment (never hard-coded).

_TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
_TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID")

if _TELEGRAM_BOT_TOKEN:
    TELEGRAM_BOT_TOKEN = _TELEGRAM_BOT_TOKEN
if _TELEGRAM_CHAT_ID:
    TELEGRAM_CHAT_ID = _TELEGRAM_CHAT_ID

# Demo mode: when set to "1", honors X-Demo-Source-IP header on localhost
# so students can simulate attacks from different source IPs.
HONEYPOT_DEMO_MODE = os.environ.get("HONEYPOT_DEMO_MODE", "0") == "1"
