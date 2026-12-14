"""
scripts/attack_simulator.py - Attack simulator for the Honeypot (Phase 6 Part B)

Sends simulated attack POST /login requests to the honeypot for testing and
demo purposes. Supports multiple attack scenarios:

  brute-force|brute_force|brute    - Repeated login attempts with common passwords
  credential-stuffing|credential_stuffing|stuffing  - Common username/password pairs
  sqli|sql-injection|sql_injection - SQL injection payloads in username/password
  xss                              - XSS payloads in username/password
  scanner                          - Scanner tool User-Agent strings
  mixed                            - Mix of all the above

HARD SAFETY RULE:
  Before sending anything, resolves the target host and aborts unless ALL
  resolved addresses are loopback (127.0.0.0/8 or ::1). This prevents
  accidentally attacking external hosts.

Usage:
    python scripts/attack_simulator.py --target http://127.0.0.1:5000 \
        --scenario brute-force --count 20 --delay 0.3
    python scripts/attack_simulator.py --scenario mixed --count 30 \
        --sources 3 --delay 0.5
"""

import argparse
import ipaddress
import random
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import urllib.request
import urllib.error

# Allow importing from project root
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# Generic payload lists for each scenario.
SQLI_PAYLOADS = [
    "admin'--",
    "' OR 1=1 --",
    "admin'; DROP TABLE users; --",
    "' UNION SELECT * FROM users --",
    "admin' OR '1'='1",
]

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
]

SCANNER_UAS = [
    "sqlmap/1.7 (http://sqlmap.org)",
    "nikto/2.1.6",
    "hydra/9.1",
    "Mozilla/5.0 (compatible; nmap/7.9)",
    "gobuster/3.1.0",
]

COMMON_USERNAMES = [
    "admin", "root", "administrator", "test", "user",
    "guest", "info", "adm", "mysql", "oracle",
    "postgres", "ubuntu", "centos", "ansible", "ec2-user",
    "support", "demo", "operator", "manager", "service",
]

COMMON_PASSWORDS = [
    "123456", "password", "admin123", "qwerty", "12345678",
    "letmein", "welcome", "monkey", "1234567890", "abc123",
]

# Import DEMO_GEO for source IP selection
from geo_demo import DEMO_GEO  # noqa: E402

# All DEMO_GEO IPs, sorted for deterministic selection
ALL_DEMO_IPS = sorted(DEMO_GEO.keys())

# Scenario name normalization: maps aliases to canonical names
SCENARIO_ALIASES = {
    "brute-force": "brute_force",
    "brute_force": "brute_force",
    "brute": "brute_force",
    "credential-stuffing": "credential_stuffing",
    "credential_stuffing": "credential_stuffing",
    "stuffing": "credential_stuffing",
    "sqli": "sql_injection",
    "sql-injection": "sql_injection",
    "sql_injection": "sql_injection",
    "xss": "xss",
    "scanner": "scanner",
    "mixed": "mixed",
}


def validate_target_host(target_url: str) -> None:
    """
    Abort unless ALL resolved addresses of the target host are loopback.

    Raises SystemExit with a clear message if the target resolves to any
    non-loopback address. This is a hard safety rule with no override.
    """
    parsed = urlparse(target_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    try:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        print(f"ERROR: Cannot resolve target host '{host}': {exc}")
        sys.exit(1)

    for family, socktype, proto, canonname, sockaddr in infos:
        addr = sockaddr[0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if not ip.is_loopback:
            print(
                f"ERROR: Target host '{host}' resolves to {addr}, which is "
                "not a loopback address. Refusing to send attacks.",
            )
            sys.exit(1)


def normalize_scenario(name: str) -> str:
    """Normalize a scenario name alias to its canonical form."""
    key = name.strip().lower().replace("-", "_")
    if key in SCENARIO_ALIASES:
        return SCENARIO_ALIASES[key]
    return name


def build_payload(scenario: str, rng: random.Random) -> tuple:
    """
    Build a (username, password, user_agent) tuple for the given scenario.
    """
    if scenario == "sql_injection":
        username = rng.choice(SQLI_PAYLOADS)
        password = rng.choice(COMMON_PASSWORDS)
        user_agent = "Mozilla/5.0 (compatible; test/1.0)"
    elif scenario == "xss":
        username = rng.choice(XSS_PAYLOADS)
        password = rng.choice(COMMON_PASSWORDS)
        user_agent = "Mozilla/5.0 (compatible; test/1.0)"
    elif scenario == "scanner":
        username = rng.choice(COMMON_USERNAMES)
        password = rng.choice(COMMON_PASSWORDS)
        user_agent = rng.choice(SCANNER_UAS)
    elif scenario == "credential_stuffing":
        username = rng.choice(COMMON_USERNAMES)
        password = rng.choice(COMMON_PASSWORDS)
        user_agent = "Mozilla/5.0 (compatible; test/1.0)"
    elif scenario == "brute_force":
        username = "admin"
        password = rng.choice(COMMON_PASSWORDS)
        user_agent = "Mozilla/5.0 (compatible; test/1.0)"
    else:  # mixed
        choice = rng.choice(
            ["sql_injection", "xss", "scanner", "credential_stuffing", "brute_force"],
        )
        return build_payload(choice, rng)

    return username, password, user_agent


def send_login(target_url: str, username: str, password: str,
               user_agent: str, source_ip: str | None = None) -> int:
    """
    Send a POST /login request and return the HTTP status code.

    If source_ip is provided, it is sent as the X-Demo-Source-IP header
    (requires HONEYPOT_DEMO_MODE=1 on the server).
    """
    data = (
        f"username={username}&password={password}".encode("utf-8")
    )
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": user_agent,
    }
    if source_ip:
        headers["X-Demo-Source-IP"] = source_ip

    req = urllib.request.Request(
        f"{target_url}/login",
        data=data,
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception:
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Attack simulator for the Honeypot (localhost only).",
    )
    parser.add_argument(
        "--target",
        default="http://127.0.0.1:5000",
        help="Target URL (default: http://127.0.0.1:5000).",
    )
    parser.add_argument(
        "--scenario",
        default="mixed",
        choices=[
            "brute_force", "credential_stuffing", "sql_injection",
            "xss", "scanner", "mixed",
        ],
        help="Attack scenario to simulate.",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=20,
        help="Number of attempts to send (default: 20).",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.3,
        help="Delay in seconds between attempts (default: 0.3).",
    )
    parser.add_argument(
        "--sources",
        type=int,
        default=1,
        help="Number of simulated source IPs to rotate through (default: 1).",
    )
    args = parser.parse_args()

    rng = random.Random()
    # Normalize scenario name
    scenario = normalize_scenario(args.scenario)
    if scenario != args.scenario:
        print(f"Note: scenario '{args.scenario}' normalized to '{scenario}'")

    # HARD SAFETY RULE: resolve target host and abort unless ALL addresses
    # are loopback.
    validate_target_host(args.target)

    # Select exactly N distinct source IPs from DEMO_GEO, sorted deterministically.
    n_sources = max(1, args.sources)
    if n_sources > len(ALL_DEMO_IPS):
        print(f"Note: --sources {n_sources} exceeds available demo IPs "
              f"({len(ALL_DEMO_IPS)}), using all of them.")
        source_ips = list(ALL_DEMO_IPS)
    else:
        source_ips = ALL_DEMO_IPS[:n_sources]

    sent = 0
    blocked = 0
    source_idx = 0

    print(f"Attack simulator: {scenario}, {args.count} attempts, "
          f"target={args.target}")
    print(f"Delay: {args.delay}s, Sources: {n_sources}")
    print(f"Source IPs: {', '.join(source_ips)}")
    print("-" * 60)

    for i in range(args.count):
        username, password, user_agent = build_payload(scenario, rng)

        # Select source IP: cycle through the selected source IPs,
        # advancing only on a 403 (blocked) response.
        source_ip = source_ips[source_idx % len(source_ips)]

        status = send_login(
            args.target, username, password, user_agent, source_ip,
        )
        sent += 1

        status_str = str(status)
        if status == 403:
            blocked += 1
            status_str = "BLOCKED (403)"
            # Rotate to next source IP on block
            source_idx += 1

        print(
            f"[{i+1:3d}/{args.count}] scenario={scenario:15s} "
            f"src={source_ip or '127.0.0.1':<15s} "
            f"user={username[:12]:<12s} status={status_str}"
        )

        if i < args.count - 1 and args.delay > 0:
            time.sleep(args.delay)

    print("-" * 60)
    print(f"Sent: {sent}, Blocked: {blocked}, "
          f"Success (200): {sent - blocked}")
    return 0


if __name__ == "__main__":
    sys.exit(main())