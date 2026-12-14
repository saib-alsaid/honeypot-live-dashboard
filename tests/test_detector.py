"""
tests/test_detector.py - Unit tests for the attack detector (Phase 2)

Verifies classify_attempt() returns the correct label for each attack type,
and that rules are checked in the correct priority order.

Run with:
    .venv/Scripts/pytest tests/test_detector.py -v
"""

from detector import classify_attempt


# -----------------------------------------------------------------------
# Rule 1: SQL injection (highest priority)
# -----------------------------------------------------------------------

def test_sql_injection_password():
    """A classic ' OR 1=1 -- password payload is classified as sql_injection."""
    assert (
        classify_attempt(
            username="admin",
            password="' OR 1=1 --",
            user_agent="Mozilla/5.0",
            recent_attempts_from_ip=1,
        )
        == "sql_injection"
    )


def test_sql_injection_username():
    """A UNION SELECT payload in the username is classified as sql_injection."""
    assert (
        classify_attempt(
            username="admin' UNION SELECT id,password FROM users --",
            password="anything",
            user_agent="Mozilla/5.0",
            recent_attempts_from_ip=1,
        )
        == "sql_injection"
    )


# -----------------------------------------------------------------------
# Rule 2: XSS
# -----------------------------------------------------------------------

def test_xss():
    """A <script> payload is classified as xss."""
    assert (
        classify_attempt(
            username="user",
            password="<script>alert(1)</script>",
            user_agent="Mozilla/5.0",
            recent_attempts_from_ip=1,
        )
        == "xss"
    )


# -----------------------------------------------------------------------
# Rule 3: Scanner tool
# -----------------------------------------------------------------------

def test_scanner_tool():
    """A request from sqlmap user agent is classified as scanner_tool."""
    assert (
        classify_attempt(
            username="user",
            password="pass",
            user_agent="sqlmap/1.7",
            recent_attempts_from_ip=1,
        )
        == "scanner_tool"
    )


# -----------------------------------------------------------------------
# Rule 4: Brute force
# -----------------------------------------------------------------------

def test_brute_force():
    """Five attempts from the same IP (threshold) is classified as brute_force."""
    assert (
        classify_attempt(
            username="user",
            password="pass",
            user_agent="Mozilla/5.0",
            recent_attempts_from_ip=5,
        )
        == "brute_force"
    )


def test_brute_force_below_threshold():
    """Four attempts from the same IP is NOT brute_force."""
    result = classify_attempt(
        username="user",
        password="pass",
        user_agent="Mozilla/5.0",
        recent_attempts_from_ip=4,
    )
    assert result != "brute_force"


# -----------------------------------------------------------------------
# Rule 5: Credential stuffing
# -----------------------------------------------------------------------

def test_credential_stuffing():
    """A common username paired with a common password is credential_stuffing."""
    assert (
        classify_attempt(
            username="admin",
            password="123456",
            user_agent="Mozilla/5.0",
            recent_attempts_from_ip=1,
        )
        == "credential_stuffing"
    )


def test_credential_stuffing_case_insensitive():
    """Credential stuffing check is case-insensitive."""
    assert (
        classify_attempt(
            username="ADMIN",
            password="123456",
            user_agent="Mozilla/5.0",
            recent_attempts_from_ip=1,
        )
        == "credential_stuffing"
    )


# -----------------------------------------------------------------------
# Rule 6: Suspicious login (default)
# -----------------------------------------------------------------------

def test_suspicious_login():
    """An unknown user with an uncommon password is suspicious_login."""
    assert (
        classify_attempt(
            username="randomuser99",
            password="xYz7!kP2",
            user_agent="Mozilla/5.0",
            recent_attempts_from_ip=1,
        )
        == "suspicious_login"
    )


# -----------------------------------------------------------------------
# Priority checks
# -----------------------------------------------------------------------

def test_priority_sql_injection_over_scanner():
    """A SQLi payload with a scanner user agent still yields sql_injection."""
    assert (
        classify_attempt(
            username="admin",
            password="' OR 1=1 --",
            user_agent="sqlmap/1.7",
            recent_attempts_from_ip=10,
        )
        == "sql_injection"
    )


def test_priority_scanner_over_brute_force():
    """A scanner user agent with many attempts yields scanner_tool (not brute_force)."""
    assert (
        classify_attempt(
            username="user",
            password="pass",
            user_agent="nikto",
            recent_attempts_from_ip=100,
        )
        == "scanner_tool"
    )


def test_priority_brute_force_over_credential_stuffing():
    """A common credential pair with many attempts yields brute_force."""
    assert (
        classify_attempt(
            username="admin",
            password="123456",
            user_agent="Mozilla/5.0",
            recent_attempts_from_ip=5,
        )
        == "brute_force"
    )
