"""
detector.py - Attack Classification Rules (Phase 2)

Implements a pure, easily testable function that classifies each honeypot
login attempt into one of six attack labels. The rules are checked in
strict priority order, and the first match wins.

All detection is passive: we only inspect data the attacker already sent
(username, password, User-Agent). Nothing is executed, evaluated, or reflected.
"""

import re
from typing import List

import config


# ---------------------------------------------------------------------------
# Compiled regular expressions for SQL injection patterns.
# Checked against username + password combined, case-insensitively.
# ---------------------------------------------------------------------------
SQLI_PATTERNS: List[re.Pattern] = [
    re.compile(r"'?\s*OR\s+['\"]?1['\"]?\s*=\s*['\"]?1", re.IGNORECASE),   # ' OR 1=1
    re.compile(r"UNION\s+SELECT", re.IGNORECASE),                           # UNION SELECT
    re.compile(r"--\s*$", re.IGNORECASE),                                   # SQL comment --
    re.compile(r";\s*--", re.IGNORECASE),                                   # ;-- comment
    re.compile(r"/\*.*\*/", re.IGNORECASE),                                 # /* ... */ comment
    re.compile(r"xp_cmdshell", re.IGNORECASE),                              # SQL Server command exec
    re.compile(r"DROP\s+TABLE", re.IGNORECASE),                             # DROP TABLE
    re.compile(r"SLEEP\s*\(", re.IGNORECASE),                               # SLEEP( time-based blind
    re.compile(r"'\s*OR", re.IGNORECASE),                                   # ' OR ...
    re.compile(r'"\s*OR', re.IGNORECASE),                                    # " OR ...
]


# ---------------------------------------------------------------------------
# Compiled regular expressions for XSS patterns.
# Checked against username + password combined, case-insensitively.
# ---------------------------------------------------------------------------
XSS_PATTERNS: List[re.Pattern] = [
    re.compile(r"<script", re.IGNORECASE),            # <script tag
    re.compile(r"javascript:", re.IGNORECASE),        # javascript: URI
    re.compile(r"onerror\s*=", re.IGNORECASE),        # onerror= event
    re.compile(r"onload\s*=", re.IGNORECASE),         # onload= event
    re.compile(r"<img", re.IGNORECASE),               # <img tag
    re.compile(r"<svg", re.IGNORECASE),               # <svg tag
]


def classify_attempt(
    username: str,
    password: str,
    user_agent: str,
    recent_attempts_from_ip: int,
) -> str:
    """
    Classify a single honeypot login attempt.

    Rules are checked in priority order; the first matching rule returns.

    Priority order:
      1. sql_injection     -> username or password matches SQLi patterns
      2. xss               -> username or password matches XSS patterns
      3. scanner_tool      -> User-Agent matches a known scanner tool
      4. brute_force       -> too many attempts from same IP in time window
      5. credential_stuffing -> common username paired with common password
      6. suspicious_login  -> anything else (a normal failed login)

    Args:
        username: The attempted username (untrusted input, never executed).
        password: The attempted password (untrusted input, never executed).
        user_agent: The HTTP User-Agent header (untrusted input).
        recent_attempts_from_ip: Number of attempts from the same IP address
            within BRUTE_FORCE_WINDOW_SECONDS, including the current one.

    Returns:
        One of: "sql_injection", "xss", "scanner_tool", "brute_force",
        "credential_stuffing", "suspicious_login".

    Real-world justification for each rule:
      - sql_injection: Attackers probe login fields for SQL injection to
        bypass authentication or extract database contents.
      - xss: Reflected/stored XSS payloads may be injected into fields that
        are later rendered by administrators reviewing logs.
      - scanner_tool: Automated tools (sqlmap, nikto, hydra, etc.) reveal
        themselves through their User-Agent strings.
      - brute_force: Repeated login attempts from one IP in a short time
        indicate a password-guessing attack.
      - credential_stuffing: Using widely-known username/password pairs
        suggests automated credential stuffing from breach lists.
      - suspicious_login: Default label for a failed login that matches no
        specific attack pattern.
    """
    # Normalise inputs for comparison (do not modify the originals).
    combined = f"{username or ''} {password or ''}"
    ua_lower = (user_agent or "").lower()
    username_lower = (username or "").lower()
    password_lower = (password or "").lower()

    # ------------------------------------------------------------------
    # Rule 1: SQL Injection (highest priority)
    # ------------------------------------------------------------------
    for pattern in SQLI_PATTERNS:
        if pattern.search(combined):
            return "sql_injection"

    # ------------------------------------------------------------------
    # Rule 2: XSS
    # ------------------------------------------------------------------
    for pattern in XSS_PATTERNS:
        if pattern.search(combined):
            return "xss"

    # ------------------------------------------------------------------
    # Rule 3: Scanner tool (User-Agent based)
    # ------------------------------------------------------------------
    for agent in config.SCANNER_USER_AGENTS:
        if agent.lower() in ua_lower:
            return "scanner_tool"

    # ------------------------------------------------------------------
    # Rule 4: Brute force (volume from one IP)
    # ------------------------------------------------------------------
    if recent_attempts_from_ip >= config.BRUTE_FORCE_THRESHOLD:
        return "brute_force"

    # ------------------------------------------------------------------
    # Rule 5: Credential stuffing (common username + common password)
    # ------------------------------------------------------------------
    if (
        username_lower in config.COMMON_USERNAMES
        and password_lower in config.COMMON_PASSWORDS
    ):
        return "credential_stuffing"

    # ------------------------------------------------------------------
    # Rule 6: Suspicious login (default catch-all)
    # ------------------------------------------------------------------
    return "suspicious_login"
