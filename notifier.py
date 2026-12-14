"""
notifier.py - Alert delivery for the Honeypot (Phase 6 Part A)

Provides send_alert(kind, level, ip, message) which:
- Never raises and never slows the login response.
- DB insert is synchronous.
- Telegram delivery runs in a daemon thread using urllib.request to
  https://api.telegram.org/bot<TOKEN>/sendMessage with chat_id and text,
  plain text only (NO parse_mode), message truncated to 500 chars,
  timeout from config.
- Missing token/chat id -> telegram_status "disabled" (one startup print).
- Rate limiting by ALERT_MIN_INTERVAL_SECONDS, ALERT_MAX_PER_HOUR and
  dedupe of the same (kind, ip) within ALERT_DEDUPE_SECONDS ->
  "suppressed" (still stored in the alerts table).
- Any exception text has the token redacted before being stored or printed.
"""

import os
import re
import truststore
truststore.inject_into_ssl()
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Optional

import config
import db

# ---------------------------------------------------------------------------
# Module-level alert state (rate limiting / dedupe)
# ---------------------------------------------------------------------------

# Last alert timestamp per (kind, ip) for dedupe.
_last_alert_time: dict = {}
# Alert timestamps in the last hour for max-per-hour limiting.
_alert_timestamps: list = []
# Lock to protect the in-memory rate-limit state.
_alert_lock = threading.Lock()

# One-time startup print for disabled Telegram.
_telegram_startup_printed = False
_telegram_startup_lock = threading.Lock()


def _redact_token(text: str) -> str:
    """Redact the Telegram bot token from any text."""
    if not config.TELEGRAM_BOT_TOKEN:
        return text
    return text.replace(config.TELEGRAM_BOT_TOKEN, "[REDACTED]")


def _should_suppress(kind: str, ip: str) -> bool:
    """
    Return True if the alert should be suppressed due to rate limiting
    or dedupe.  Caller must hold _alert_lock.
    """
    now = datetime.now(timezone.utc)

    # Dedupe: same (kind, ip) within ALERT_DEDUPE_SECONDS.
    key = (kind, ip)
    last = _last_alert_time.get(key)
    if last is not None:
        elapsed = (now - last).total_seconds()
        if elapsed < config.ALERT_DEDUPE_SECONDS:
            return True

    # Max per hour: prune timestamps older than 1 hour.
    hour_ago = now - timedelta(hours=1)
    while _alert_timestamps and _alert_timestamps[0] < hour_ago:
        _alert_timestamps.pop(0)
    if len(_alert_timestamps) >= config.ALERT_MAX_PER_HOUR:
        return True

    # Minimum interval between any two alerts.
    if _alert_timestamps:
        elapsed = (now - _alert_timestamps[-1]).total_seconds()
        if elapsed < config.ALERT_MIN_INTERVAL_SECONDS:
            return True

    return False


def _record_alert(kind: str, ip: str) -> None:
    """Record that an alert was sent (update dedupe and rate-limit state)."""
    now = datetime.now(timezone.utc)
    _last_alert_time[(kind, ip)] = now
    _alert_timestamps.append(now)


def send_alert(
    kind: str,
    level: str,
    ip: str,
    message: str,
) -> None:
    """
    Send an alert.  Never raises and never slows the caller.

    The DB insert is synchronous; Telegram delivery is fire-and-forget in a
    daemon thread.

    Args:
        kind: Alert category (e.g. "ip_blocked", "first_sql_injection",
              "scanner_detected").
        level: Severity level (e.g. "high", "medium").
        ip: The IP address associated with the alert.
        message: Human-readable alert message (no passwords, no control chars).
    """
    # Determine telegram_status before any DB write.
    telegram_status = _determine_telegram_status(kind, ip)

    # Record alert state for rate limiting / dedupe when not suppressed.
    if telegram_status != "suppressed":
        with _alert_lock:
            _record_alert(kind, ip)

    # Synchronous DB insert.
    try:
        db.add_alert(kind, level, ip, message, telegram_status)
    except Exception:
        # DB failure must not propagate to the login response.
        pass

    # Fire Telegram in a daemon thread.
    if telegram_status != "suppressed":
        thread = threading.Thread(
            target=_send_telegram,
            args=(kind, level, ip, message),
            daemon=True,
        )
        thread.start()


def _determine_telegram_status(kind: str, ip: str) -> str:
    """
    Decide the telegram_status for an alert without sending anything.

    Returns one of: "sent", "disabled", "suppressed".
    """
    if not config.TELEGRAM_BOT_TOKEN or not config.TELEGRAM_CHAT_ID:
        return "disabled"

    with _alert_lock:
        if _should_suppress(kind, ip):
            return "suppressed"
    return "pending"


def _send_telegram(kind: str, level: str, ip: str, message: str) -> None:
    """
    Send the alert to Telegram in a daemon thread.  Never raises.
    """
    global _telegram_startup_printed

    token = config.TELEGRAM_BOT_TOKEN
    chat_id = config.TELEGRAM_CHAT_ID
    if not token or not chat_id:
        return

    # Truncate message to 500 chars.
    text = message[:500]
    payload = {
        "chat_id": chat_id,
        "text": text,
    }

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = urllib.parse.urlencode(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(
            req, timeout=config.TELEGRAM_TIMEOUT_SECONDS
        ) as resp:
            # 2xx = success; anything else is treated as failed.
            if resp.status >= 300:
                _mark_failed(kind, ip, f"HTTP {resp.status}")
            else:
                _mark_sent(kind, ip, f"HTTP {resp.status}")
    except Exception as exc:
        # Redact token from any exception text.
        msg = _redact_token(str(exc))
        _mark_failed(kind, ip, msg)


def _mark_sent(kind: str, ip: str, detail: str = None) -> None:
    """
    Update the most recent matching alert's telegram_status to "sent".
    """
    try:
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                UPDATE alerts
                SET telegram_status = 'sent'
                WHERE id = (SELECT MAX(id) FROM alerts WHERE kind = ? AND ip = ?)
                """,
                (kind, ip),
            )
            conn.commit()
    except Exception:
        pass


def _mark_failed(kind: str, ip: str, detail: str) -> None:
    """
    Update the most recent matching alert's telegram_status to "failed"
    and print a redacted error line every time.
    """
    try:
        # Mark the most recent alert of this kind/ip as failed.
        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                UPDATE alerts
                SET telegram_status = 'failed'
                WHERE id = (SELECT MAX(id) FROM alerts WHERE kind = ? AND ip = ?)
                """,
                (kind, ip),
            )
            conn.commit()
    except Exception:
        pass

    # Print redacted error every time.
    print(f"Telegram alert error: {_redact_token(detail)}")


# ---------------------------------------------------------------------------
# Startup notification
# ---------------------------------------------------------------------------

def maybe_print_telegram_status() -> None:
    """
    Print one line at startup if Telegram alerts are disabled.
    Call this from app startup.
    """
    global _telegram_startup_printed
    if not config.TELEGRAM_BOT_TOKEN or not config.TELEGRAM_CHAT_ID:
        with _telegram_startup_lock:
            if not _telegram_startup_printed:
                print("Telegram alerts disabled (no TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID set).")
                _telegram_startup_printed = True
