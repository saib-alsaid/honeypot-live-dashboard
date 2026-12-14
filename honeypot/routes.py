"""
honeypot/routes.py - Fake Admin Portal Routes

Implements the deceptive admin login interface:
- GET / and GET /login: Presents a convincing Admin Control Panel login page.
- POST /login: Captures credentials and connection metadata, writes them to
  the database using db.log_attempt(), introduces a realistic authentication
  timing delay (0.5 - 1.5s), and always responds with HTTP 200 and an
  "Invalid username or password" message.

Active response (Phase 6 Part A):
- IPs can be blocked for brute-force or SQL-injection patterns. Blocked IPs
  receive HTTP 403 immediately with no delay and nothing logged in attempts.

Security notes:
- The honeypot NEVER grants access under any circumstance.
- The honeypot NEVER indicates that it is a honeypot to the client.
- Attacker input is never executed or reflected directly in responses.
"""

import random
import time
from typing import Optional
from flask import Blueprint, current_app, render_template, request
from db import (
    log_attempt,
    count_recent_attempts_by_ip,
    count_recent_attempts_by_ip_and_type,
    block_ip,
    is_blocked,
    increment_blocked_requests,
)
from detector import classify_attempt
from notifier import send_alert
from utils import get_client_ip
import config

# Create a Flask Blueprint for honeypot routes
honeypot_bp = Blueprint("honeypot", __name__)


def _sanitize_username_for_alert(username: str) -> str:
    """Truncate username to 40 chars and remove control characters."""
    if not username:
        return ""
    # Remove control characters (except common whitespace).
    cleaned = "".join(ch for ch in username if ch.isprintable() or ch in " \t")
    return cleaned[:40]


def _is_first_attack_type_from_ip(
    ip: str,
    attack_type: str,
    db_path: Optional[str] = None,
    exclude_current: bool = True,
) -> bool:
    """
    Return True if this is the first attempt of `attack_type` from `ip`.

    Counts prior attempts of the given attack type from this IP. If
    exclude_current is True, the current row (just inserted) is not counted
    by checking count == 1.
    """
    prior = count_recent_attempts_by_ip_and_type(
        ip,
        seconds=999999,  # effectively all time
        attack_type=attack_type,
        db_path=db_path,
    )
    return prior <= 1


@honeypot_bp.route("/", methods=["GET", "POST"])
@honeypot_bp.route("/login", methods=["GET", "POST"])
def login():
    """
    Handles both GET display and POST authentication attempts for the fake admin portal.
    """
    # Compute the effective client IP (demo-mode header aware).
    client_ip = get_client_ip(request)
    db_path = current_app.config.get("DB_PATH")

    # Blocking check: if this IP is blocked and not allowlisted, return 403
    # immediately with no delay and nothing logged.
    if client_ip not in config.ALLOWLIST_IPS and is_blocked(
        client_ip, db_path=db_path
    ):
        increment_blocked_requests(client_ip, db_path=db_path)
        return "Access denied", 403

    if request.method == "POST":
        # Extract credentials submitted by the user/attacker
        # Using .get() ensures missing fields do not trigger 400 errors
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # Collect request metadata for security analysis
        user_agent = request.headers.get("User-Agent", "Unknown")
        request_path = request.path
        request_method = request.method

        # Count previous attempts from this IP within the brute-force time window.
        # Add 1 to include the current attempt itself.
        recent_count = count_recent_attempts_by_ip(
            client_ip,
            config.BRUTE_FORCE_WINDOW_SECONDS,
            db_path=db_path,
        )
        recent_attempts_from_ip = recent_count + 1

        # Classify the attack using the detector rules.
        attack_type = classify_attempt(
            username=username,
            password=password,
            user_agent=user_agent,
            recent_attempts_from_ip=recent_attempts_from_ip,
        )

        # Persist the attempt safely using parameterized SQL, with its classification.
        log_attempt(
            ip=client_ip,
            username=username,
            password=password,
            user_agent=user_agent,
            path=request_path,
            method=request_method,
            attack_type=attack_type,
            db_path=db_path,
        )

        # --- Active response: evaluate blocking rules (after logging) ---
        if config.BLOCK_ENABLED and client_ip not in config.ALLOWLIST_IPS:
            already_blocked = is_blocked(client_ip, db_path=db_path)
            if not already_blocked:
                # Rule 1: brute force by attempt count.
                attempts_in_window = count_recent_attempts_by_ip(
                    client_ip,
                    config.BLOCK_WINDOW_SECONDS,
                    db_path=db_path,
                )
                # Rule 2: SQL injection count.
                sqli_in_window = count_recent_attempts_by_ip_and_type(
                    client_ip,
                    config.BLOCK_SQLI_WINDOW_SECONDS,
                    "sql_injection",
                    db_path=db_path,
                )

                should_block = False
                block_reason = ""
                if attempts_in_window >= config.BLOCK_ATTEMPTS_THRESHOLD:
                    should_block = True
                    block_reason = "brute_force"
                elif sqli_in_window >= config.BLOCK_SQLI_THRESHOLD:
                    should_block = True
                    block_reason = "sql_injection"

                if should_block:
                    block_ip(
                        client_ip,
                        block_reason,
                        attempts_in_window,
                        db_path=db_path,
                    )
                    send_alert(
                        kind="ip_blocked",
                        level="high",
                        ip=client_ip,
                        message=(
                            f"IP {client_ip} blocked for {block_reason} "
                            f"({attempts_in_window} attempts)."
                        ),
                    )

                # First-time alerts (level medium).
                if attack_type == "sql_injection" and _is_first_attack_type_from_ip(
                    client_ip, "sql_injection", db_path=db_path
                ):
                    safe_user = _sanitize_username_for_alert(username)
                    send_alert(
                        kind="first_sql_injection",
                        level="medium",
                        ip=client_ip,
                        message=(
                            f"First SQL injection from {client_ip} "
                            f"(username: {safe_user})."
                        ),
                    )

                if attack_type == "scanner_tool" and _is_first_attack_type_from_ip(
                    client_ip, "scanner_tool", db_path=db_path
                ):
                    safe_user = _sanitize_username_for_alert(username)
                    send_alert(
                        kind="scanner_detected",
                        level="medium",
                        ip=client_ip,
                        message=(
                            f"First scanner tool from {client_ip} "
                            f"(username: {safe_user})."
                        ),
                    )

        # Realistic authentication delay (0.5 to 1.5 seconds)
        # Prevents rapid brute-force timing cues and mimics real backend password hashing (e.g. bcrypt/Argon2).
        # Skipped during automated pytest runs to ensure fast test execution.
        if not current_app.config.get("TESTING", False):
            delay = random.uniform(0.5, 1.5)
            time.sleep(delay)

        # Deception response:
        # ALWAYS return 200 OK with "Invalid username or password."
        # Never return 401, never reveal user existence, and never show honeypot hints.
        return render_template(
            "login.html",
            error="Invalid username or password."
        ), 200

    # GET request: render the pristine login page
    return render_template("login.html"), 200
