"""
scripts/export_ioc.py - Export Indicators of Compromise from the honeypot DB

Read-only export: only SELECT queries, never writes to any database.
Exports three artifacts into the output folder (default `exports/`):
  - ips.csv / ips.json        -> attacker IPs + attack type, count, first/last seen, blocked
  - payloads.csv / payloads.json -> detected SQLi/XSS payload strings + counts + attack type
  - scanners.csv / scanners.json -> scanner tool User-Agent names + counts
  - ioc_report.json           -> combined summary of all three

Usage:
    python scripts/export_ioc.py --db honeypot_demo.db --format csv --out exports/
    python scripts/export_ioc.py --db honeypot.db --format json
"""

import argparse
import csv
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import db  # noqa: E402
from db import get_connection  # noqa: E402
from detector import SQLI_PATTERNS, XSS_PATTERNS  # noqa: E402


# ---------------------------------------------------------------------------
# Data collection (read-only)
# ---------------------------------------------------------------------------

def _ioc_ips(db_path: Optional[str]) -> List[dict]:
    """Return attacker IPs with attack type, count, first_seen, last_seen, blocked."""
    sql = """
        SELECT
            ip,
            attack_type,
            COUNT(*) AS cnt,
            MIN(timestamp) AS first_seen,
            MAX(timestamp) AS last_seen
        FROM attempts
        GROUP BY ip, attack_type
        ORDER BY cnt DESC, ip;
    """
    with get_connection(db_path) as conn:
        conn.row_factory = conn.row_factory  # preserve
        cursor = conn.cursor()
        cursor.execute(sql)
        rows = cursor.fetchall()
    # Aggregate by IP: take the dominant attack_type
    per_ip = {}
    for r in rows:
        ip = r["ip"]
        if ip not in per_ip or r["cnt"] > per_ip[ip]["count"]:
            per_ip[ip] = {
                "ip": ip,
                "attack_type": r["attack_type"],
                "count": r["cnt"],
                "first_seen": r["first_seen"],
                "last_seen": r["last_seen"],
            }
    # Block status (table may not exist in some DBs)
    blocked_map = {}
    try:
        with get_connection(db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT ip, active, reason FROM blocklist;"
            )
            blocked_map = {r["ip"]: bool(r["active"]) for r in cursor.fetchall()}
    except Exception:
        pass
    for ip_info in per_ip.values():
        ip_info["blocked"] = blocked_map.get(ip_info["ip"], False)
    return list(per_ip.values())


def _ioc_payloads(db_path: Optional[str]) -> List[dict]:
    """Return detected SQLi/XSS payload strings with counts and attack type."""
    sql = """
        SELECT ip, username, password, attack_type
        FROM attempts
        WHERE attack_type IN ('sql_injection', 'xss');
    """
    pattern_map = []
    for p in SQLI_PATTERNS + XSS_PATTERNS:
        pattern_map.append(p)
    # Collect raw values that match patterns
    with get_connection(db_path) as conn:
        conn.row_factory = conn.row_factory
        cursor = conn.cursor()
        cursor.execute(sql)
        rows = cursor.fetchall()

    found = {}
    for r in rows:
        for field in ("username", "password"):
            val = r[field] or ""
            for pat in SQLI_PATTERNS + XSS_PATTERNS:
                if pat.search(val):
                    key = (val, r["attack_type"])
                    if key not in found:
                        found[key] = {"payload": val, "attack_type": r["attack_type"], "count": 0}
                    found[key]["count"] += 1
                    break
    return sorted(found.values(), key=lambda x: (-x["count"], x["payload"]))


def _ioc_scanners(db_path: Optional[str]) -> List[dict]:
    """Return scanner tool User-Agent names with counts."""
    from detector import config

    sql = """
        SELECT user_agent, COUNT(*) AS cnt
        FROM attempts
        WHERE attack_type = 'scanner_tool'
        GROUP BY user_agent
        ORDER BY cnt DESC, user_agent;
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(sql)
        rows = cursor.fetchall()

    # Extract just the tool name portion (e.g., "sqlmap/1.7" from "sqlmap/1.7 (http://...)")
    scanner_names = []
    for name in config.SCANNER_USER_AGENTS:
        if name not in scanner_names:
            scanner_names.append(name)
    # Map by matching in UA
    result = []
    for r in rows:
        ua = r["user_agent"] or ""
        matched = next((s for s in scanner_names if s.lower() in ua.lower()), ua[:40])
        result.append({"scanner_tool": matched, "count": r["cnt"]})
    # Aggregate by matched tool name
    agg = {}
    for entry in result:
        key = entry["scanner_tool"]
        if key not in agg:
            agg[key] = {"scanner_tool": key, "count": 0}
        agg[key]["count"] += entry["count"]
    return sorted(agg.values(), key=lambda x: -x["count"])


# ---------------------------------------------------------------------------
# Writers
# ---------------------------------------------------------------------------

def _write_csv(path: Path, rows: List[dict]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    headers = list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        writer.writerows(rows)


def _write_json(path: Path, data) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description="Export IOCs from honeypot DB (read-only).")
    parser.add_argument("--db", default=None, help="Database path (default: honeypot_demo.db or honeypot.db)")
    parser.add_argument("--format", choices=["csv", "json"], default="json")
    parser.add_argument("--out", default=None, help="Output folder (default: exports/)")
    args = parser.parse_args()

    # Determine DB path
    db_path = args.db
    if db_path is None:
        import os
        env_db = os.environ.get("HONEYPOT_DB_PATH")
        if env_db:
            db_path = env_db
        else:
            demo = PROJECT_ROOT / "honeypot_demo.db"
            if demo.exists():
                db_path = str(demo)
            else:
                db_path = str(PROJECT_ROOT / "honeypot.db")

    out_dir = Path(args.out) if args.out else PROJECT_ROOT / "exports"
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[export_ioc] Reading database: {db_path}")
    print(f"[export_ioc] Output directory: {out_dir}")

    try:
        ips = _ioc_ips(db_path)
        payloads = _ioc_payloads(db_path)
        scanners = _ioc_scanners(db_path)
    except Exception as exc:
        print(f"[export_ioc] ERROR reading database: {exc}")
        return 1

    now = datetime.now().isoformat()
    report = {
        "generated_at": now,
        "db": db_path,
        "ips": ips,
        "payloads": payloads,
        "scanners": scanners,
        "totals": {
            "attacker_ips": len(ips),
            "payloads": len(payloads),
            "scanners": len(scanners),
        },
    }

    # Write files
    fmt = args.format
    if fmt == "csv":
        _write_csv(out_dir / "ips.csv", ips)
        _write_csv(out_dir / "payloads.csv", payloads)
        _write_csv(out_dir / "scanners.csv", scanners)
    else:
        _write_json(out_dir / "ips.json", ips)
        _write_json(out_dir / "payloads.json", payloads)
        _write_json(out_dir / "scanners.json", scanners)

    _write_json(out_dir / "ioc_report.json", report)

    print(f"[export_ioc] Export complete:")
    print(f"  - ips:        {len(ips)} records -> {fmt}")
    print(f"  - payloads:   {len(payloads)} records -> {fmt}")
    print(f"  - scanners:   {len(scanners)} records -> {fmt}")
    print(f"  - combined:   ioc_report.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
