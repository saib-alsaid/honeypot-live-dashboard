"""
utils.py - Shared helper functions for the Honeypot

Contains small utilities used by multiple modules (app.py, dashboard/api.py)
to keep the code DRY and avoid duplicated logic.
"""

import ipaddress
import re

import config
import geo_demo

# IP addresses that are considered localhost (safe for debug/admin endpoints).
LOCALHOST_IPS = {"127.0.0.1", "::1", "localhost"}


def is_localhost(client_ip: str) -> bool:
    """
    Return True if the given IP address is a localhost address.

    Used to restrict debug and API endpoints so they can only be reached
    from the same machine running the honeypot.
    """
    return (client_ip or "") in LOCALHOST_IPS


def get_client_ip(request) -> str:
    """
    Return the effective client IP for logging/classification/blocking.

    Normally returns request.remote_addr. In demo mode (HONEYPOT_DEMO_MODE=1)
    and only when the real remote_addr is loopback, honors the
    X-Demo-Source-IP header if it is a valid IP that exists in geo_demo.DEMO_GEO.
    This lets students simulate attacks from different source IPs on localhost.

    IMPORTANT: dashboard/API access control (is_localhost) must keep using the
    REAL remote_addr and must never look at this header.
    """
    real_ip = request.remote_addr or "127.0.0.1"

    # Only apply demo-mode source-IP override when running on localhost.
    if (
        config.HONEYPOT_DEMO_MODE
        and ipaddress.ip_address(real_ip).is_loopback
    ):
        header_val = request.headers.get("X-Demo-Source-IP", "").strip()
        if header_val:
            try:
                ipaddress.ip_address(header_val)
            except ValueError:
                pass  # invalid header value -> fall through to real_ip
            else:
                if header_val in geo_demo.DEMO_GEO:
                    return header_val

    return real_ip


def sanitize_for_log(value: str) -> str:
    """
    Strip control characters and newlines from a string before writing to
    console or log files, preventing log injection attacks.

    Args:
        value: The string to sanitize.

    Returns:
        The sanitized string with control characters removed.
    """
    if not value:
        return value
    # Remove control characters except tab and newline
    cleaned = "".join(
        ch for ch in value if ch.isprintable() or ch in "\t\n"
    )
    # Replace newlines with spaces to prevent log injection via line breaks
    cleaned = cleaned.replace("\n", " ").replace("\r", " ")
    return cleaned
