"""
scripts/manage_blocklist.py - Manage the honeypot blocklist (Phase 6 Part A)

CLI-only tool for inspecting and clearing blocked IPs. Works directly on the
SQLite database file. Never sends HTTP requests.

Usage:
    python scripts/manage_blocklist.py --list
    python scripts/manage_blocklist.py --unblock 1.2.3.4
    python scripts/manage_blocklist.py --clear --yes
"""

import argparse
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "honeypot.db"


def _connect():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def cmd_list():
    """List active blocklist entries."""
    conn = _connect()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT ip, reason, blocked_at, expires_at,
                   attempts_at_block, blocked_requests, active
            FROM blocklist
            WHERE active = 1
            ORDER BY blocked_at DESC
            """
        )
        rows = cursor.fetchall()
        if not rows:
            print("No active blocked IPs.")
            return
        print(f"{'IP':<20} {'Reason':<20} {'Blocked At':<28} {'Expires At':<28} {'Reqs':<6}")
        print("-" * 90)
        for row in rows:
            print(
                f"{row['ip']:<20} {row['reason']:<20} {row['blocked_at']:<28} "
                f"{row['expires_at']:<28} {row['blocked_requests']:<6}"
            )
    finally:
        conn.close()


def cmd_unblock(ip):
    """Unblock (deactivate) a specific IP."""
    conn = _connect()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE blocklist SET active = 0 WHERE ip = ? AND active = 1;",
            (ip,),
        )
        conn.commit()
        if cursor.rowcount > 0:
            print(f"Unblocked {ip}.")
        else:
            print(f"No active block for {ip}.")
    finally:
        conn.close()


def cmd_clear(yes):
    """Clear all active blocklist entries."""
    if not yes:
        print("Refusing to clear without --yes.")
        return
    conn = _connect()
    try:
        cursor = conn.cursor()
        cursor.execute("UPDATE blocklist SET active = 0 WHERE active = 1;")
        conn.commit()
        print(f"Cleared {cursor.rowcount} blocklist entry(ies).")
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(
        description="Manage the honeypot blocklist."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--list",
        action="store_true",
        help="List active blocked IPs.",
    )
    group.add_argument(
        "--unblock",
        metavar="IP",
        help="Unblock (deactivate) the given IP.",
    )
    group.add_argument(
        "--clear",
        action="store_true",
        help="Clear (deactivate) all active blocked IPs. Requires --yes.",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Confirm destructive --clear operation.",
    )
    args = parser.parse_args()

    if args.list:
        cmd_list()
    elif args.unblock:
        cmd_unblock(args.unblock)
    elif args.clear:
        cmd_clear(args.yes)


if __name__ == "__main__":
    main()
