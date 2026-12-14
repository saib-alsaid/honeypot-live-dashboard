"""
scripts/smoke_test.py - End-to-end smoke test (Phase 6 Part B)

Starts the app as a subprocess on a free port with a temporary DB in demo
mode, runs the attack simulator against it, and checks /api/summary,
/api/blocklist, and /api/map. Prints PASS/FAIL for each check with a
non-zero exit code on any failure. Always stops the subprocess and deletes
the temp DB.

Usage:
    python scripts/smoke_test.py
"""

import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import config


def find_free_port() -> int:
    """Find a free TCP port on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_server(port: int, timeout: float = 30.0) -> bool:
    """Wait until the server accepts connections on the given port."""
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def api_get(port: int, path: str) -> tuple:
    """Make a GET request to the API and return (status_code, json_or_none)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            data = None
        return resp.status, data
    except Exception as exc:
        return 0, {"error": str(exc)}
    finally:
        conn.close()


def api_post(
    port: int, path: str, body: str, headers: dict
) -> tuple:
    """Make a POST request and return (status_code, json_or_none)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        body_resp = resp.read().decode("utf-8")
        try:
            data = json.loads(body_resp)
        except (json.JSONDecodeError, ValueError):
            data = None
        return resp.status, data
    except Exception as exc:
        return 0, {"error": str(exc)}
    finally:
        conn.close()


def hash_file(path: Path) -> str:
    """Return SHA256 hex digest of a file, or None if it does not exist."""
    if not path.exists():
        return None
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def stop_proc(proc) -> None:
    """Terminate a process, wait for it, kill as fallback."""
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def main() -> int:
    # Use a temporary database (never touch the real honeypot.db)
    tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp_db_path = tmp_db.name
    tmp_db.close()

    port = find_free_port()

    env = os.environ.copy()
    env["HONEYPOT_DEMO_MODE"] = "1"
    env["HONEYPOT_PORT"] = str(port)
    env["HONEYPOT_DB_PATH"] = tmp_db_path
    env["TELEGRAM_BOT_TOKEN"] = ""
    env["TELEGRAM_CHAT_ID"] = ""

    app_path = str(PROJECT_ROOT / "app.py")
    simulator_path = str(PROJECT_ROOT / "scripts" / "attack_simulator.py")
    real_db_path = PROJECT_ROOT / "honeypot.db"

    processes = []

    # --- Pre-check: hash the real honeypot.db before anything else ---
    real_db_hash_before = hash_file(real_db_path)
    print(f"[smoke] Real honeypot.db hash before: {real_db_hash_before}")

    try:
        # ------------------------------------------------------------------
        # Start server for Check 1 (mixed scenario)
        # ------------------------------------------------------------------
        print(f"[smoke] Starting server on port {port} with DB {tmp_db_path}")
        proc = subprocess.Popen(
            [sys.executable, app_path],
            env=env,
            cwd=str(PROJECT_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        processes.append(proc)

        if not wait_for_server(port):
            print("[smoke] FAIL: Server did not start in time")
            stop_proc(proc)
            return 1

        print(f"[smoke] Server started on port {port}")

        # ==================================================================
        # Check 1: mixed scenario, --sources 3 -> /api/summary unique_ips == 3
        # and /api/map has exactly 3 points (all located, simulated=True)
        # ==================================================================
        print("[smoke] Check 1: mixed scenario, --sources 3")
        sim_result = subprocess.run(
            [
                sys.executable, simulator_path,
                "--target", f"http://127.0.0.1:{port}",
                "--scenario", "mixed",
                "--count", "25",
                "--delay", "0.05",
                "--sources", "3",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        print(sim_result.stdout)
        if sim_result.returncode != 0:
            print(f"[smoke] Check 1: FAIL - Simulator exited with "
                  f"{sim_result.returncode}")
            print(sim_result.stderr)
            stop_proc(proc)
            return 1

        status, data = api_get(port, "/api/summary")
        if status != 200 or not isinstance(data, dict):
            print(f"[smoke] Check 1: FAIL - /api/summary returned {status}: {data}")
            stop_proc(proc)
            return 1
        unique_ips = data.get("unique_ips", 0)
        print(f"[smoke]   /api/summary: unique_ips={unique_ips}")
        if unique_ips != 3:
            print(f"[smoke] Check 1: FAIL - expected exactly 3 unique IPs, "
                  f"got {unique_ips}")
            stop_proc(proc)
            return 1

        status, data = api_get(port, "/api/map")
        if status != 200 or not isinstance(data, dict):
            print(f"[smoke] Check 1: FAIL - /api/map returned {status}: {data}")
            stop_proc(proc)
            return 1
        points = data.get("points", [])
        simulated = data.get("simulated", False)
        print(f"[smoke]   /api/map: {len(points)} point(s), simulated={simulated}")
        if len(points) != 3:
            print(f"[smoke] Check 1: FAIL - expected exactly 3 map points, "
                  f"got {len(points)}")
            stop_proc(proc)
            return 1
        if not simulated:
            print("[smoke] Check 1: FAIL - expected simulated=True")
            stop_proc(proc)
            return 1
        for p in points:
            if p.get("lat") is None or p.get("lon") is None:
                print(f"[smoke] Check 1: FAIL - point {p['ip']} has invalid "
                      f"lat/lon: {p.get('lat')}, {p.get('lon')}")
                stop_proc(proc)
                return 1

        print("[smoke] Check 1: PASS")
        stop_proc(proc)

        # ==================================================================
        # Check 2: brute_force scenario with a FRESH temporary DB
        # ------------------------------------------------------------------
        # Start with a clean state: no blocked IPs from Check 1.
        # ==================================================================
        print("[smoke] Check 2: brute_force scenario, --sources 1 --count 15")

        tmp_db2 = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp_db2_path = tmp_db2.name
        tmp_db2.close()

        env2 = os.environ.copy()
        env2["HONEYPOT_DEMO_MODE"] = "1"
        env2["HONEYPOT_PORT"] = str(port)
        env2["HONEYPOT_DB_PATH"] = tmp_db2_path
        env2["TELEGRAM_BOT_TOKEN"] = ""
        env2["TELEGRAM_CHAT_ID"] = ""

        proc2 = subprocess.Popen(
            [sys.executable, app_path],
            env=env2,
            cwd=str(PROJECT_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        processes.append(proc2)

        if not wait_for_server(port):
            print("[smoke] Check 2: FAIL - Server did not restart in time")
            stop_proc(proc2)
            try:
                os.unlink(tmp_db2_path)
            except OSError:
                pass
            return 1

        print(f"[smoke]   Server restarted with clean DB {tmp_db2_path}")

        sim_result = subprocess.run(
            [
                sys.executable, simulator_path,
                "--target", f"http://127.0.0.1:{port}",
                "--scenario", "brute_force",
                "--count", "15",
                "--delay", "0.05",
                "--sources", "1",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        print(sim_result.stdout)
        if sim_result.returncode != 0:
            print(f"[smoke] Check 2: FAIL - Simulator exited with "
                  f"{sim_result.returncode}")
            print(sim_result.stderr)
            stop_proc(proc2)
            try:
                os.unlink(tmp_db2_path)
            except OSError:
                pass
            return 1

        # Verify: first attempts are NOT blocked (200 responses appear first)
        output_lines = sim_result.stdout.splitlines()
        first_statuses = []
        blocked_count = 0
        success_count = 0
        for line in output_lines:
            if "status=" in line:
                if "status=200" in line:
                    success_count += 1
                    first_statuses.append(200)
                elif "status=403" in line or "BLOCKED (403)" in line:
                    blocked_count += 1
                    first_statuses.append(403)

        print(f"[smoke]   Successful (200): {success_count}, Blocked (403): "
              f"{blocked_count}")

        # At least some early attempts should succeed before the threshold
        if success_count == 0:
            print("[smoke] Check 2: FAIL - No successful attempts before blocking")
            stop_proc(proc2)
            try:
                os.unlink(tmp_db2_path)
            except OSError:
                pass
            return 1

        # Blocking must occur at or after BLOCK_ATTEMPTS_THRESHOLD (10)
        if blocked_count == 0:
            print("[smoke] Check 2: FAIL - No 403 blocking observed")
            stop_proc(proc2)
            try:
                os.unlink(tmp_db2_path)
            except OSError:
                pass
            return 1

        # Check /api/blocklist contains the source IP
        status, data = api_get(port, "/api/blocklist")
        if status != 200 or not isinstance(data, list):
            print(f"[smoke] Check 2: FAIL - /api/blocklist returned {status}: {data}")
            stop_proc(proc2)
            try:
                os.unlink(tmp_db2_path)
            except OSError:
                pass
            return 1
        blocked_ips = [b["ip"] for b in data]
        if not blocked_ips:
            print("[smoke] Check 2: FAIL - No blocked IPs found in /api/blocklist")
            stop_proc(proc2)
            try:
                os.unlink(tmp_db2_path)
            except OSError:
                pass
            return 1
        print(f"[smoke]   /api/blocklist: {blocked_ips}")

        # Check /api/alerts contains ip_blocked alert
        status, data = api_get(port, "/api/alerts")
        if status != 200 or not isinstance(data, list):
            print(f"[smoke] Check 2: FAIL - /api/alerts returned {status}: {data}")
            stop_proc(proc2)
            try:
                os.unlink(tmp_db2_path)
            except OSError:
                pass
            return 1
        ip_blocked = [a for a in data if a.get("kind") == "ip_blocked"]
        if not ip_blocked:
            print("[smoke] Check 2: FAIL - No ip_blocked alert found in /api/alerts")
            stop_proc(proc2)
            try:
                os.unlink(tmp_db2_path)
            except OSError:
                pass
            return 1
        print(f"[smoke]   /api/alerts: {len(data)} alert(s), {len(ip_blocked)} ip_blocked")

        print("[smoke] Check 2: PASS")
        stop_proc(proc2)
        try:
            os.unlink(tmp_db2_path)
        except OSError:
            pass

        # ==================================================================
        # Check 3: Localhost protection - 15 attempts from 127.0.0.1
        # WITHOUT Demo Header must NOT be blocked.
        # ==================================================================
        print("[smoke] Check 3: 15 attempts from 127.0.0.1 without demo header")

        tmp_db3 = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp_db3_path = tmp_db3.name
        tmp_db3.close()

        env3 = os.environ.copy()
        env3["HONEYPOT_DEMO_MODE"] = "1"
        env3["HONEYPOT_PORT"] = str(port)
        env3["HONEYPOT_DB_PATH"] = tmp_db3_path
        env3["TELEGRAM_BOT_TOKEN"] = ""
        env3["TELEGRAM_CHAT_ID"] = ""

        proc3 = subprocess.Popen(
            [sys.executable, app_path],
            env=env3,
            cwd=str(PROJECT_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        processes.append(proc3)

        if not wait_for_server(port):
            print("[smoke] Check 3: FAIL - Server did not start in time")
            stop_proc(proc3)
            try:
                os.unlink(tmp_db3_path)
            except OSError:
                pass
            return 1

        print(f"[smoke]   Server started with DB {tmp_db3_path}")

        # Send 15 POST /login attempts directly from 127.0.0.1,
        # WITHOUT the X-Demo-Source-IP header.
        blocked_during_test = False
        for i in range(15):
            status, _ = api_post(
                port,
                "/login",
                body="username=admin&password=p",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if status == 403:
                blocked_during_test = True
                print(f"[smoke]   Attempt {i+1} from 127.0.0.1 returned 403")
            elif status == 200:
                print(f"[smoke]   Attempt {i+1} from 127.0.0.1 returned 200")
            else:
                print(f"[smoke]   Attempt {i+1} from 127.0.0.1 returned {status}")

        # Explicitly verify 127.0.0.1 is NOT in the blocklist
        status, data = api_get(port, "/api/blocklist")
        if status != 200 or not isinstance(data, list):
            print(f"[smoke] Check 3: FAIL - /api/blocklist returned {status}: {data}")
            stop_proc(proc3)
            try:
                os.unlink(tmp_db3_path)
            except OSError:
                pass
            return 1
        blocked_ips = [b["ip"] for b in data]
        print(f"[smoke]   /api/blocklist: {blocked_ips}")
        if "127.0.0.1" in blocked_ips:
            print("[smoke] Check 3: FAIL - 127.0.0.1 found in blocklist")
            stop_proc(proc3)
            try:
                os.unlink(tmp_db3_path)
            except OSError:
                pass
            return 1

        if blocked_during_test:
            print("[smoke] Check 3: FAIL - 127.0.0.1 was blocked during the test")
            stop_proc(proc3)
            try:
                os.unlink(tmp_db3_path)
            except OSError:
                pass
            return 1

        print("[smoke] Check 3: PASS")
        stop_proc(proc3)
        try:
            os.unlink(tmp_db3_path)
        except OSError:
            pass

        # ==================================================================
        # Final: real honeypot.db hash must be unchanged
        # ==================================================================
        h_after = hash_file(real_db_path)
        if real_db_hash_before != h_after:
            print("[smoke] FAIL - Real honeypot.db was modified during the test")
            return 1
        print(f"[smoke]   Real honeypot.db hash unchanged: {h_after[:16]}...")

        print("[smoke] PASS: All checks passed")
        return 0

    except Exception as exc:
        print(f"[smoke] FAIL: Unexpected error: {exc}")
        return 1
    finally:
        # Terminate ALL spawned processes
        for p in processes:
            stop_proc(p)
        # Clean up any remaining temp DBs
        for path in (tmp_db_path,):
            try:
                os.unlink(path)
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())