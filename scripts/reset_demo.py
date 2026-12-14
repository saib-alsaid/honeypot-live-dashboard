"""
scripts/reset_demo.py - Reset the honeypot database (Phase 6 Part B)

Copies honeypot.db to backups/honeypot-<timestamp>.db first, then clears
attempts, blocklist, alerts, and ip_geo tables.

Usage:
    python scripts/reset_demo.py --yes
"""

import argparse
import shutil
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "honeypot.db"
BACKUP_DIR = PROJECT_ROOT / "backups"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Reset the honeypot database (clears all data).",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Confirm the destructive reset operation.",
    )
    args = parser.parse_args()

    if not args.yes:
        print("Refusing to reset without --yes.")
        print("Usage: python scripts/reset_demo.py --yes")
        return 1

    if not DB_PATH.exists():
        print(f"Database file not found: {DB_PATH}")
        print("Nothing to reset.")
        return 0

    # Create backups directory
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)

    # Copy database to backup with timestamp
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = BACKUP_DIR / f"honeypot-{timestamp}.db"
    shutil.copy2(str(DB_PATH), str(backup_path))
    print(f"[+] Backup created: {backup_path}")

    # Clear all data tables
    conn = sqlite3.connect(str(DB_PATH))
    try:
        cursor = conn.cursor()
        tables = ["attempts", "blocklist", "alerts", "ip_geo"]
        total_cleared = 0
        for table in tables:
            try:
                cursor.execute(f"DELETE FROM {table};")
                total_cleared += cursor.rowcount
            except sqlite3.OperationalError:
                # Table might not exist yet
                pass
        conn.commit()
        print(f"[+] Cleared {total_cleared} row(s) from: {', '.join(tables)}")
    finally:
        conn.close()

    print("[+] Database reset complete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
