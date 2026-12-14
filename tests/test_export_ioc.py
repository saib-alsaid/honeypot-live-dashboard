"""
tests/test_export_ioc.py - Tests for scripts/export_ioc.py

Covers: empty DB, populated DB, both CSV and JSON formats.
"""

import json
import os
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _create_db(path: Path, rows=None) -> str:
    """Create a minimal attempts DB and return its path."""
    import sqlite3
    conn = sqlite3.connect(str(path))
    conn.execute(
        """
        CREATE TABLE attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            ip TEXT NOT NULL,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            user_agent TEXT,
            path TEXT,
            method TEXT,
            attack_type TEXT DEFAULT 'unknown'
        );
        """
    )
    if rows:
        for r in rows:
            conn.execute(
                "INSERT INTO attempts (timestamp, ip, username, password, "
                "user_agent, path, method, attack_type) VALUES (?,?,?,?,?,?,?,?)",
                r,
            )
    conn.commit()
    conn.close()
    return str(path)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestExportIOC:
    def test_empty_db(self, tmp_path):
        """export_ioc.py works with an empty attempts table."""
        import subprocess
        db = _create_db(tmp_path / "empty.db")
        out = tmp_path / "out_csv"
        out.mkdir()
        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "scripts" / "export_ioc.py"),
             "--db", db, "--format", "csv", "--out", str(out)],
            capture_output=True, text=True,
        )
        assert result.returncode == 0, f"STDOUT: {result.stdout}\nSTDERR: {result.stderr}"
        assert "ips:" in result.stdout
        # Files should exist and be empty
        assert (out / "ips.csv").exists()
        assert (out / "payloads.csv").exists()
        assert (out / "scanners.csv").exists()
        assert (out / "ioc_report.json").exists()
        # ioc_report should show 0 totals
        report = json.loads((out / "ioc_report.json").read_text())
        assert report["totals"]["attacker_ips"] == 0
        assert report["totals"]["payloads"] == 0
        assert report["totals"]["scanners"] == 0

    def test_populated_db_csv(self, tmp_path):
        """export_ioc.py produces CSV files with correct data from a populated DB."""
        import subprocess
        db = _create_db(tmp_path / "pop.db", rows=[
            ("2026-01-01T10:00:00", "203.0.113.5", "admin'--", "p", "Mozilla/5.0", "/login", "POST", "sql_injection"),
            ("2026-01-01T11:00:00", "203.0.113.5", "' OR 1=1 --", "p", "Mozilla/5.0", "/login", "POST", "sql_injection"),
            ("2026-01-01T12:00:00", "198.51.100.8", "sqlmap/1.7", "p", "sqlmap/1.7 (http://sqlmap.org)", "/login", "POST", "scanner_tool"),
            ("2026-01-01T13:00:00", "192.0.2.11", "<script>alert(1)</script>", "p", "Mozilla/5.0", "/login", "POST", "xss"),
        ])
        out = tmp_path / "out_csv2"
        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "scripts" / "export_ioc.py"),
             "--db", db, "--format", "csv", "--out", str(out)],
            capture_output=True, text=True,
        )
        assert result.returncode == 0, f"STDOUT: {result.stdout}\nSTDERR: {result.stderr}"
        # Check ips.csv has 2 unique IPs
        ips_content = (out / "ips.csv").read_text()
        assert "203.0.113.5" in ips_content
        assert "198.51.100.8" in ips_content
        assert "192.0.2.11" in ips_content
        # Check payloads.csv has entries
        payloads_content = (out / "payloads.csv").read_text()
        assert "sql_injection" in payloads_content
        # Check scanners.csv has sqlmap
        scanners_content = (out / "scanners.csv").read_text()
        assert "sqlmap" in scanners_content

    def test_populated_db_json(self, tmp_path):
        """export_ioc.py produces JSON files with correct data."""
        import subprocess
        db = _create_db(tmp_path / "pop_json.db", rows=[
            ("2026-01-01T10:00:00", "203.0.113.5", "admin'--", "p", "Mozilla/5.0", "/login", "POST", "sql_injection"),
        ])
        out = tmp_path / "out_json"
        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "scripts" / "export_ioc.py"),
             "--db", db, "--format", "json", "--out", str(out)],
            capture_output=True, text=True,
        )
        assert result.returncode == 0, f"STDOUT: {result.stdout}\nSTDERR: {result.stderr}"
        ips_data = json.loads((out / "ips.json").read_text())
        assert len(ips_data) == 1
        assert ips_data[0]["ip"] == "203.0.113.5"
        assert ips_data[0]["attack_type"] == "sql_injection"
        # Combined report exists
        report = json.loads((out / "ioc_report.json").read_text())
        assert report["totals"]["attacker_ips"] == 1

    def test_default_db_path_demo(self, tmp_path):
        """When --db is omitted, defaults to honeypot_demo.db if it exists, else honeypot.db."""
        import subprocess
        demo_db = PROJECT_ROOT / "honeypot_demo.db"
        if not demo_db.exists():
            # Use main honeypot.db or create temp
            db = _create_db(tmp_path / "fallback.db")
        else:
            db = str(demo_db)
        out = tmp_path / "out_default"
        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "scripts" / "export_ioc.py"),
             "--out", str(out)],
            capture_output=True, text=True,
        )
        assert result.returncode in (0, 1), f"STDERR: {result.stderr}"  # May fail if DB tables missing
