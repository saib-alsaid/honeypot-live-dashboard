"""
db.py - SQLite Database Management for Honeypot

Provides all database operations:
- Table initialization (`init_db`)
- Logging incoming authentication attempts (`log_attempt`)
- Fetching recent attempts for analysis/debug (`get_recent_attempts`)

Security rule: All SQL queries use parameterized queries (? placeholders)
to completely prevent SQL injection vulnerabilities in our own database.
"""

from datetime import datetime, timedelta, timezone
import sqlite3
from typing import Any, Dict, List, Optional
import config

# Demo IP data — checked before private/reserved filtering so TEST-NET
# demo addresses resolve on the map even though ipaddress flags them.
from geo_demo import DEMO_GEO

# All six attack labels, used by API aggregation queries.
ATTACK_LABELS = [
    "sql_injection",
    "xss",
    "scanner_tool",
    "brute_force",
    "credential_stuffing",
    "suspicious_login",
]


def get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """
    Creates and returns a connection to the SQLite database.
    Configures row_factory so rows can be accessed as dict-like objects.
    """
    path = db_path if db_path is not None else config.DB_PATH
    conn = sqlite3.connect(path)
    # Allows accessing columns by name: row['username']
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Optional[str] = None) -> None:
    """
    Initializes the database schema.
    Creates the 'attempts' table if it does not already exist.

    Schema:
    - id: Unique primary key
    - timestamp: ISO 8601 formatted UTC timestamp
    - ip: Client IP address
    - username: Captured username attempted by attacker
    - password: Captured password attempted by attacker
    - user_agent: Attacker's HTTP User-Agent header
    - path: Request URI (e.g. /login)
    - method: HTTP method (e.g. POST)
    - attack_type: Classification label (default: 'unknown', classified in Phase 2)
    """
    create_table_sql = """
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
    with get_connection(db_path) as conn:
        conn.execute(create_table_sql)
        # Phase 5: IP geolocation cache table.
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ip_geo (
                ip TEXT PRIMARY KEY,
                country TEXT,
                country_code TEXT,
                city TEXT,
                lat REAL,
                lon REAL,
                source TEXT,
                resolved_at TEXT
            );
            """
        )
        # Phase 6 Part A: blocklist table.
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS blocklist (
                ip TEXT PRIMARY KEY,
                reason TEXT,
                blocked_at TEXT,
                expires_at TEXT,
                attempts_at_block INTEGER,
                blocked_requests INTEGER DEFAULT 0,
                active INTEGER DEFAULT 1
            );
            """
        )
        # Phase 6 Part A: alerts table.
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                kind TEXT NOT NULL,
                level TEXT NOT NULL,
                ip TEXT NOT NULL,
                message TEXT NOT NULL,
                telegram_status TEXT NOT NULL
            );
            """
        )
        conn.commit()


def log_attempt(
    ip: str,
    username: str,
    password: str,
    user_agent: str,
    path: str,
    method: str = "POST",
    attack_type: str = "unknown",
    db_path: Optional[str] = None,
) -> int:
    """
    Logs an authentication attempt into the 'attempts' table.

    Uses parameterized SQL to guarantee that malicious strings in
    attacker-supplied fields (username, password, user_agent, etc.)
    cannot execute as SQL statements.

    Returns:
        The integer primary key (id) of the inserted record.
    """
    # Current time in UTC formatted as ISO 8601 string
    current_timestamp = datetime.now(timezone.utc).isoformat()

    # Truncate attacker-controlled strings to 500 chars at insert time
    # to prevent unbounded growth and log injection.
    username = _truncate(username, 500)
    password = _truncate(password, 500)
    user_agent = _truncate(user_agent, 500)
    path = _truncate(path, 500)

    insert_sql = """
    INSERT INTO attempts (
        timestamp, ip, username, password, user_agent, path, method, attack_type
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
    """

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            insert_sql,
            (
                current_timestamp,
                ip,
                username,
                password,
                user_agent,
                path,
                method,
                attack_type,
            ),
        )
        conn.commit()

        # Retention pruning: if row count exceeds MAX_ATTEMPT_ROWS, delete
        # the oldest rows. Runs every MAX_ATTEMPT_ROWS_PRUNE_EVERY inserts
        # to avoid overhead on every call.
        cursor.execute("SELECT COUNT(*) AS cnt FROM attempts;")
        total_rows = cursor.fetchone()["cnt"]
        if total_rows > config.MAX_ATTEMPT_ROWS:
            excess = total_rows - config.MAX_ATTEMPT_ROWS
            cursor.execute(
                """
                DELETE FROM attempts
                WHERE id IN (
                    SELECT id FROM attempts
                    ORDER BY id ASC
                    LIMIT ?
                );
                """,
                (excess,),
            )
            conn.commit()

        return cursor.lastrowid


def get_recent_attempts(
    limit: int = 50,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Retrieves the most recent attempts from the database.

    Args:
        limit: Maximum number of records to retrieve (default: 50).
        db_path: Optional custom path to SQLite database.

    Returns:
        A list of dictionaries representing attempt records, newest first.
    """
    select_sql = """
    SELECT
        id,
        timestamp,
        ip,
        username,
        password,
        user_agent,
        path,
        method,
        attack_type
    FROM attempts
    ORDER BY id DESC
    LIMIT ?;
    """

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(select_sql, (limit,))
        rows = cursor.fetchall()
        # Convert sqlite3.Row objects to standard Python dicts for JSON serialization
        return [dict(row) for row in rows]


def count_recent_attempts_by_ip(
    ip: str,
    seconds: int,
    db_path: Optional[str] = None,
) -> int:
    """
    Count the number of attempts from a given IP address within the last N seconds.

    Uses the ISO 8601 timestamp column. ISO 8601 strings sort lexicographically
    in the same order as chronological time, so a text comparison (timestamp >= ?)
    correctly identifies recent rows.

    Args:
        ip: The IP address to count attempts for.
        seconds: The lookback window in seconds.
        db_path: Optional custom path to the SQLite database.

    Returns:
        The integer count of matching rows.
    """
    cutoff = (
        datetime.now(timezone.utc) - timedelta(seconds=seconds)
    ).isoformat()

    select_sql = """
    SELECT COUNT(*) AS cnt
    FROM attempts
    WHERE ip = ? AND timestamp >= ?;
    """

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(select_sql, (ip, cutoff))
        row = cursor.fetchone()
        return row["cnt"] if row else 0


def get_attack_counts(
    db_path: Optional[str] = None,
) -> Dict[str, int]:
    """
    Return the number of attempts grouped by attack_type.

    Uses GROUP BY to aggregate counts per classification label.

    Args:
        db_path: Optional custom path to the SQLite database.

    Returns:
        A dictionary mapping attack_type labels to their counts,
        e.g. {"sql_injection": 3, "brute_force": 7, ...}.
    """
    select_sql = """
    SELECT attack_type, COUNT(*) AS cnt
    FROM attempts
    GROUP BY attack_type;
    """

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(select_sql)
        rows = cursor.fetchall()
        return {row["attack_type"]: row["cnt"] for row in rows}


def get_attack_type_counts_all_labels(
    db_path: Optional[str] = None,
) -> Dict[str, int]:
    """
    Return counts for all six attack labels, always including every label
    (with 0 for labels that have no records).

    Uses GROUP BY for aggregation, then fills in missing labels with 0.
    """
    counts = get_attack_counts(db_path=db_path)
    # Ensure all six labels are present, defaulting to 0.
    return {label: counts.get(label, 0) for label in ATTACK_LABELS}


def get_summary(
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Return high-level summary statistics about all recorded attempts.

    Returns:
        {
            "total_attempts": int,
            "unique_ips": int,
            "unique_usernames": int,
            "last_attempt_time": str | None,
            "attacks_last_hour": int
        }
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()

        # Total number of attempts
        cursor.execute("SELECT COUNT(*) AS cnt FROM attempts;")
        total_attempts = cursor.fetchone()["cnt"]

        # Unique IP addresses
        cursor.execute("SELECT COUNT(DISTINCT ip) AS cnt FROM attempts;")
        unique_ips = cursor.fetchone()["cnt"]

        # Unique usernames
        cursor.execute("SELECT COUNT(DISTINCT username) AS cnt FROM attempts;")
        unique_usernames = cursor.fetchone()["cnt"]

        # Most recent attempt timestamp: use MAX(timestamp) so it reflects
        # the actual latest time, not the highest id (ids can be out of order
        # if rows are inserted with custom timestamps).
        cursor.execute("SELECT MAX(timestamp) AS max_ts FROM attempts;")
        row = cursor.fetchone()
        last_attempt_time = row["max_ts"] if row else None

        # Attempts in the last hour
        cutoff = (
            datetime.now(timezone.utc) - timedelta(hours=1)
        ).isoformat()
        cursor.execute(
            "SELECT COUNT(*) AS cnt FROM attempts WHERE timestamp >= ?;",
            (cutoff,),
        )
        attacks_last_hour = cursor.fetchone()["cnt"]

    return {
        "total_attempts": total_attempts,
        "unique_ips": unique_ips,
        "unique_usernames": unique_usernames,
        "last_attempt_time": last_attempt_time,
        "attacks_last_hour": attacks_last_hour,
    }


def get_timeline(
    minutes: int,
    bucket_minutes: int,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Return attempts per time bucket, grouped by attack type, for the last N
    minutes. Empty buckets are included as zero.

    Bucket starts are aligned to clean UTC boundaries (floor to a multiple of
    bucket_minutes). The last bucket is the one containing the current time;
    buckets go back from it to cover at least the requested minutes.

    Args:
        minutes: Lookback window in minutes (1-1440).
        bucket_minutes: Bucket size in minutes (1, 5, 15, or 60).
        db_path: Optional custom path to the SQLite database.

    Returns:
        {
            "minutes": int,
            "bucket_minutes": int,
            "buckets": [
                {
                    "time": "YYYY-MM-DDTHH:MM:SSZ",  # UTC, no microseconds, Z suffix
                    "total": int,
                    "by_type": {label: count, ...}
                },
                ...
            ]
        }
    """
    now = datetime.now(timezone.utc)

    # Floor the current time to a clean bucket boundary.
    # Example: bucket=5, now=14:07:33 -> floor to 14:05:00.
    total_minutes = now.hour * 60 + now.minute
    floored_total = (total_minutes // bucket_minutes) * bucket_minutes
    current_bucket_start = now.replace(
        hour=floored_total // 60,
        minute=floored_total % 60,
        second=0,
        microsecond=0,
    )

    # Number of buckets needed to cover at least `minutes` minutes
    # (ceiling division without importing math).
    # Add one extra leading bucket so that when "now" is not on a bucket
    # boundary, coverage still extends at least `minutes` minutes back.
    num_buckets = -(-minutes // bucket_minutes) + 1

    # Generate bucket start times going back from the current bucket.
    bucket_duration = timedelta(minutes=bucket_minutes)
    bucket_starts: List[datetime] = []
    for i in range(num_buckets):
        start = current_bucket_start - (i * bucket_duration)
        bucket_starts.append(start)

    # Reverse so buckets are in chronological order (oldest first).
    bucket_starts.reverse()

    # The earliest bucket start is our cutoff for the SQL query.
    cutoff = bucket_starts[0]

    # Fetch all attempts from the cutoff onwards using parameterized SQL.
    # ISO 8601 strings sort chronologically, so text comparison works.
    select_sql = """
    SELECT timestamp, attack_type
    FROM attempts
    WHERE timestamp >= ?
    ORDER BY timestamp ASC;
    """

    # Initialize bucket data structures with Z-formatted time strings.
    buckets: Dict[int, Dict[str, Any]] = {}
    for i, start in enumerate(bucket_starts):
        buckets[i] = {
            "time": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "total": 0,
            "by_type": {label: 0 for label in ATTACK_LABELS},
        }

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(select_sql, (cutoff.isoformat(),))
        rows = cursor.fetchall()

    for row in rows:
        attempt_time = datetime.fromisoformat(row["timestamp"])
        # Assign the attempt to its bucket.
        for i, start in enumerate(bucket_starts):
            bucket_end = start + bucket_duration
            if start <= attempt_time < bucket_end:
                buckets[i]["total"] += 1
                attack_type = row["attack_type"]
                if attack_type in buckets[i]["by_type"]:
                    buckets[i]["by_type"][attack_type] += 1
                break

    # Convert to a list in chronological order.
    bucket_list = [buckets[i] for i in sorted(buckets.keys())]

    return {
        "minutes": minutes,
        "bucket_minutes": bucket_minutes,
        "buckets": bucket_list,
    }


def _top_grouped(
    group_column: str,
    limit: int,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Internal helper: return the top N values for a grouped column.

    Args:
        group_column: The column to group by ('username' or 'password').
        limit: Maximum number of rows to return.
        db_path: Optional custom path to the SQLite database.

    Returns:
        List of {"value": ..., "count": ...} dicts, ordered by count DESC.
    """
    select_sql = f"""
    SELECT {group_column} AS value, COUNT(*) AS cnt
    FROM attempts
    GROUP BY {group_column}
    ORDER BY cnt DESC
    LIMIT ?;
    """

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(select_sql, (limit,))
        rows = cursor.fetchall()
        return [{"value": row["value"], "count": row["cnt"]} for row in rows]


def get_top_usernames(
    limit: int,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Return the top N most frequently attempted usernames.

    Args:
        limit: Maximum number of usernames to return.
        db_path: Optional custom path to the SQLite database.

    Returns:
        List of {"value": username, "count": int}, ordered by count DESC.
    """
    return _top_grouped("username", limit, db_path=db_path)


def get_top_passwords(
    limit: int,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Return the top N most frequently attempted passwords.

    Args:
        limit: Maximum number of passwords to return.
        db_path: Optional custom path to the SQLite database.

    Returns:
        List of {"value": password, "count": int}, ordered by count DESC.
    """
    return _top_grouped("password", limit, db_path=db_path)


def get_top_ips(
    limit: int,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Return the top N IPs with the most attempts, plus each IP's main attack type.

    Args:
        limit: Maximum number of IPs to return.
        db_path: Optional custom path to the SQLite database.

    Returns:
        List of {"ip": ..., "count": int, "main_attack_type": ...},
        ordered by count DESC.
    """
    # First, get the top IPs by attempt count.
    select_ips_sql = """
    SELECT ip, COUNT(*) AS cnt
    FROM attempts
    GROUP BY ip
    ORDER BY cnt DESC
    LIMIT ?;
    """

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(select_ips_sql, (limit,))
        ip_rows = cursor.fetchall()

    result = []
    for row in ip_rows:
        ip = row["ip"]
        # Find the most common attack type for this IP.
        select_type_sql = """
        SELECT attack_type, COUNT(*) AS cnt
        FROM attempts
        WHERE ip = ?
        GROUP BY attack_type
        ORDER BY cnt DESC
        LIMIT 1;
        """
        cursor.execute(select_type_sql, (ip,))
        type_row = cursor.fetchone()
        main_attack_type = type_row["attack_type"] if type_row else "unknown"

        result.append(
            {
                "ip": ip,
                "count": row["cnt"],
                "main_attack_type": main_attack_type,
            }
        )

    return result


def get_recent_for_api(
    limit: int,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Return the latest attempts, newest first, with strings truncated to 200
    characters for safe API output.

    Ordered by timestamp DESC, id DESC (not just id DESC) so that rows
    inserted with out-of-order timestamps still appear in the correct
    chronological sequence.

    Args:
        limit: Maximum number of attempts to return.
        db_path: Optional custom path to the SQLite database.

    Returns:
        List of attempt dicts with keys: id, timestamp, ip, username,
        password, user_agent, attack_type.
    """
    select_sql = """
    SELECT
        id,
        timestamp,
        ip,
        username,
        password,
        user_agent,
        path,
        method,
        attack_type
    FROM attempts
    ORDER BY timestamp DESC, id DESC
    LIMIT ?;
    """

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(select_sql, (limit,))
        rows = cursor.fetchall()

    result = []
    for row in rows:
        result.append(
            {
                "id": row["id"],
                "timestamp": row["timestamp"],
                "ip": row["ip"],
                "username": _truncate(row["username"]),
                "password": _truncate(row["password"]),
                "user_agent": _truncate(row["user_agent"]),
                "attack_type": row["attack_type"],
            }
        )
    return result


def _truncate(value: Optional[str], max_len: int = 200) -> Optional[str]:
    """
    Truncate a string to max_len characters for safe API output.

    Attacker-controlled strings (username, password, user_agent) are only ever
    returned as JSON values, never rendered as HTML. Truncation prevents
    excessively large responses.
    """
    if value is None:
        return None
    value = str(value)
    if len(value) > max_len:
        return value[:max_len]
    return value


def get_ip_aggregation(
    minutes: int,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Return per-IP aggregation for the last N minutes, plus summary counters.

    For each distinct IP: count of attempts, main attack type, last seen time.
    Also returns counts of private/reserved attempts and unlocated attempts.

    Args:
        minutes: Lookback window in minutes (1-1440).
        db_path: Optional custom path to the SQLite database.

    Returns:
        {
            "points": [
                {"ip", "count", "main_attack_type", "last_seen"},
                ...  # ordered by count DESC
            ],
            "private_attempts": int,
            "unlocated_attempts": int,
        }
    """
    cutoff = (
        datetime.now(timezone.utc) - timedelta(minutes=minutes)
    ).isoformat()

    with get_connection(db_path) as conn:
        cursor = conn.cursor()

        # Per-IP aggregation within the window.
        select_sql = """
        SELECT
            ip,
            COUNT(*) AS cnt,
            MAX(timestamp) AS last_seen
        FROM attempts
        WHERE timestamp >= ?
        GROUP BY ip
        ORDER BY cnt DESC;
        """
        cursor.execute(select_sql, (cutoff,))
        ip_rows = cursor.fetchall()

        points = []
        private_attempts = 0
        unlocated_attempts = 0

        for row in ip_rows:
            ip = row["ip"]

            # Demo IPs (including TEST-NET ranges flagged as reserved by
            # ipaddress) always resolve on the map; never treat them as
            # private/reserved.
            if ip in DEMO_GEO:
                pass  # fall through to attack-type lookup below
            else:
                # Determine if this IP is private/reserved.
                try:
                    import ipaddress

                    ip_obj = ipaddress.ip_address(ip)
                    is_private = (
                        ip_obj.is_loopback
                        or ip_obj.is_private
                        or ip_obj.is_link_local
                        or ip_obj.is_reserved
                        or ip_obj.is_multicast
                    )
                except ValueError:
                    is_private = False

                if is_private:
                    private_attempts += row["cnt"]
                    continue

            # Main attack type for this IP within the window.
            type_sql = """
            SELECT attack_type, COUNT(*) AS cnt
            FROM attempts
            WHERE ip = ? AND timestamp >= ?
            GROUP BY attack_type
            ORDER BY cnt DESC
            LIMIT 1;
            """
            cursor.execute(type_sql, (ip, cutoff))
            type_row = cursor.fetchone()
            main_attack_type = type_row["attack_type"] if type_row else "unknown"

            points.append(
                {
                    "ip": ip,
                    "count": row["cnt"],
                    "main_attack_type": main_attack_type,
                    "last_seen": row["last_seen"],
                }
            )

    return {
        "points": points,
        "private_attempts": private_attempts,
    }


# ---------------------------------------------------------------------------
# Blocklist functions (Phase 6 Part A)
# ---------------------------------------------------------------------------

def block_ip(
    ip: str,
    reason: str,
    attempts_at_block: int,
    db_path: Optional[str] = None,
) -> None:
    """
    Insert or update a blocklist entry for an IP address.

    Uses INSERT OR REPLACE so a re-block extends the expiry and updates the
    reason/counter.  The block is active for BLOCK_DURATION_SECONDS.

    Args:
        ip: The IP address to block.
        reason: Human-readable reason for the block.
        attempts_at_block: Number of attempts from this IP at block time.
        db_path: Optional custom path to the SQLite database.
    """
    now = datetime.now(timezone.utc)
    blocked_at = now.isoformat()
    expires = (now + timedelta(seconds=config.BLOCK_DURATION_SECONDS)).isoformat()

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO blocklist (
                ip, reason, blocked_at, expires_at,
                attempts_at_block, blocked_requests, active
            ) VALUES (?, ?, ?, ?, ?, ?, 1);
            """,
            (
                ip,
                reason,
                blocked_at,
                expires,
                attempts_at_block,
                0,
            ),
        )
        conn.commit()


def is_blocked(
    ip: str,
    db_path: Optional[str] = None,
) -> bool:
    """
    Return True if the IP is currently blocked (active and not expired).

    Lazy expiry: if the block's expiry time has passed, the row is marked
    inactive and False is returned.

    Args:
        ip: The IP address to check.
        db_path: Optional custom path to the SQLite database.

    Returns:
        True if the IP is currently blocked, False otherwise.
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT active, expires_at FROM blocklist WHERE ip = ?;
            """,
            (ip,),
        )
        row = cursor.fetchone()
        if not row:
            return False
        if row["active"] == 0:
            return False
        # Lazy expiry check.
        expires_at = row["expires_at"]
        if expires_at and datetime.now(timezone.utc).isoformat() >= expires_at:
            conn.execute(
                "UPDATE blocklist SET active = 0 WHERE ip = ?;",
                (ip,),
            )
            conn.commit()
            return False
        return True


def increment_blocked_requests(
    ip: str,
    db_path: Optional[str] = None,
) -> None:
    """
    Increment the blocked_requests counter for a blocked IP.

    Args:
        ip: The IP address whose counter to increment.
        db_path: Optional custom path to the SQLite database.
    """
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE blocklist SET blocked_requests = blocked_requests + 1
            WHERE ip = ? AND active = 1;
            """,
            (ip,),
        )
        conn.commit()


def get_active_blocklist(
    limit: int = 50,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Return active blocklist entries, ordered by blocked_at DESC.

    Args:
        limit: Maximum number of entries to return.
        db_path: Optional custom path to the SQLite database.

    Returns:
        List of dicts with keys: ip, reason, blocked_at, expires_at,
        attempts_at_block, blocked_requests, active.
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT ip, reason, blocked_at, expires_at,
                   attempts_at_block, blocked_requests, active
            FROM blocklist
            WHERE active = 1
            ORDER BY blocked_at DESC
            LIMIT ?;
            """,
            (limit,),
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# Alert functions (Phase 6 Part A)
# ---------------------------------------------------------------------------

def add_alert(
    kind: str,
    level: str,
    ip: str,
    message: str,
    telegram_status: str,
    db_path: Optional[str] = None,
) -> int:
    """
    Insert an alert record into the alerts table.

    Args:
        kind: Alert category (e.g. "ip_blocked", "first_sql_injection",
              "scanner_detected").
        level: Severity level (e.g. "high", "medium").
        ip: The IP address associated with the alert.
        message: Human-readable alert message (no passwords).
        telegram_status: One of "sent", "failed", "disabled", "suppressed".
        db_path: Optional custom path to the SQLite database.

    Returns:
        The integer primary key of the inserted alert.
    """
    now = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO alerts (
                timestamp, kind, level, ip, message, telegram_status
            ) VALUES (?, ?, ?, ?, ?, ?);
            """,
            (
                now,
                kind,
                level,
                ip,
                message,
                telegram_status,
            ),
        )
        conn.commit()
        return cursor.lastrowid


def get_recent_alerts(
    limit: int = 50,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Return the most recent alerts, newest first.

    Args:
        limit: Maximum number of alerts to return.
        db_path: Optional custom path to the SQLite database.

    Returns:
        List of dicts with keys: id, timestamp, kind, level, ip,
        message, telegram_status.
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, timestamp, kind, level, ip, message, telegram_status
            FROM alerts
            ORDER BY id DESC
            LIMIT ?;
            """,
            (limit,),
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]


def count_recent_attempts_by_ip_and_type(
    ip: str,
    seconds: int,
    attack_type: str,
    db_path: Optional[str] = None,
) -> int:
    """
    Count attempts from a given IP of a given attack type within the last N
    seconds.

    Args:
        ip: The IP address to count attempts for.
        seconds: The lookback window in seconds.
        attack_type: The attack_type label to match.
        db_path: Optional custom path to the SQLite database.

    Returns:
        The integer count of matching rows.
    """
    cutoff = (
        datetime.now(timezone.utc) - timedelta(seconds=seconds)
    ).isoformat()

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM attempts
            WHERE ip = ? AND attack_type = ? AND timestamp >= ?;
            """,
            (ip, attack_type, cutoff),
        )
        row = cursor.fetchone()
        return row["cnt"] if row else 0
