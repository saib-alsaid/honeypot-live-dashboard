# Threat Model - Honeypot-based Attack Detection System

This document describes the threat model for the honeypot project, including
assets, trust boundaries, threat scenarios, mitigations, and residual risks.

## 1. Assets

| Asset | Description | Sensitivity |
|-------|-------------|-------------|
| SQLite database (`honeypot.db`) | Stores all captured login attempts (IP, username, password, user-agent, timestamps) and classification labels | High (contains attacker credentials) |
| Attack classification rules (`detector.py`) | Heuristics used to classify attack types | Low |
| Dashboard API endpoints (`/api/*`) | Read-only JSON endpoints for dashboard data | Medium (reveals attack patterns) |
| Flask application (`app.py`) | The web server serving the honeypot | Medium |

## 2. Trust Boundaries

| Boundary | Description |
|----------|-------------|
| Client ↔ Honeypot | Attacker submits login credentials; honeypot never grants access |
| Honeypot ↔ Database | All data written via parameterized SQL; no ORM |
| Honeypot ↔ Dashboard | JSON API, localhost-only, strict CSP |
| Dashboard ↔ User | Admin views logs/charts; data rendered via textContent only |

## 3. STRIDE Threat Model

| Threat | Asset | Attack Vector | Mitigation | File / Function |
|--------|-------|---------------|------------|-----------------|
| **Spoofing** | Dashboard API | Attacker spoofs localhost to access /api | `is_localhost()` checks `request.remote_addr`; /dashboard and /api return 404/403 from non-localhost | `utils.py:is_localhost`, `dashboard/routes.py:_require_localhost`, `dashboard/api.py:_require_localhost` |
| **Tampering** | SQLite DB | Attacker injects SQL via login fields | Parameterized SQL queries only; no string formatting | `db.py:get_connection`, `db.py:log_attempt` |
| **Repudiation** | Attempt logs | Attacker denies submitting credentials | Every POST /login logged with IP, timestamp, user-agent; timestamps in ISO 8601 UTC | `db.py:log_attempt`, `honeypot/routes.py:login` |
| **Information Disclosure** | Credentials in DB | Stored passwords leaked via API | API returns JSON only (textContent rendering in frontend); truncation to 200 chars in API output; truncation to 500 chars at insert | `db.py:_truncate`, `dashboard/api.py:_truncate` |
| **Denial of Service** | Honeypot server | Flood of login requests exhausts resources | `MAX_CONTENT_LENGTH = 16 KB`; `MAX_ATTEMPT_ROWS = 50000` retention; active blocking of brute-force IPs | `config.py:MAX_CONTENT_LENGTH`, `config.py:MAX_ATTEMPT_ROWS`, `db.py:get_ip_aggregation`, `honeypot/routes.py:blocking logic` |
| **Elevation of Privilege** | Debug endpoints | Attacker accesses /_debug/* to extract data | `/_debug/*` returns 404 unless `HONEYPOT_DEBUG=1`; localhost-only | `app.py:debug_attempts`, `app.py:debug_stats` |

## 4. Detection Rules

| Label | MITRE ATT&CK | Trigger Rule | Config Source |
|-------|-------------|--------------|---------------|
| `sql_injection` | T1190 | Username/password matches SQLi patterns (`' OR 1=1`, `UNION SELECT`, `--`, `DROP TABLE`, `SLEEP(`, etc.) | `detector.py:SQLI_PATTERNS` (compiled regexes) |
| `xss` | T1190 | Username/password contains XSS patterns (`<script`, `javascript:`, `onerror=`, `onload=`, `<img`, `<svg`) | `detector.py:XSS_PATTERNS` (compiled regexes) |
| `scanner_tool` | T1595.002 | User-Agent contains known scanner tool substring (`sqlmap`, `nikto`, `hydra`, `nmap`, `curl`, etc.) | `config.py:SCANNER_USER_AGENTS` |
| `brute_force` | T1110.001 | 5+ attempts from one IP within 60 seconds | `config.py:BRUTE_FORCE_THRESHOLD`, `config.py:BRUTE_FORCE_WINDOW_SECONDS` |
| `credential_stuffing` | T1110.004 | Common username + common password pair | `config.py:COMMON_USERNAMES`, `config.py:COMMON_PASSWORDS` |
| `suspicious_login` | T1110 | Default catch-all | `detector.py:classify_attempt` |

## 5. Blocking Rules (Active Response)

| Label | Trigger | Threshold | Window | Duration |
|-------|---------|-----------|--------|----------|
| Brute force block | 10+ attempts from one IP | `BLOCK_ATTEMPTS_THRESHOLD = 10` | `BLOCK_WINDOW_SECONDS = 60` | `BLOCK_DURATION_SECONDS = 900` |
| SQL injection block | 3+ SQLi attempts from one IP | `BLOCK_SQLI_THRESHOLD = 3` | `BLOCK_SQLI_WINDOW_SECONDS = 300` | `BLOCK_DURATION_SECONDS = 900` |

Allowlisted IPs (`127.0.0.1`, `::1`) are never blocked.

## 6. Residual Risks and Honest Limitations

| Risk | Description | Mitigation Status |
|------|-------------|-------------------|
| Simulated geolocation | `geo_demo.DEMO_GEO` maps IPs to simulated locations; not real geolocation data | Documented; only used in demo mode |
| Rule-based detection | No ML; signature-based detection can be evaded by novel payloads | Documented; rules are intentionally simple for educational purposes |
| Single-process SQLite | No concurrent write handling beyond SQLite's built-in locking; may bottleneck under high load | Documented; suitable for lab/demo scale |
| No TLS | All traffic is HTTP over localhost; no encryption in transit | Acceptable for localhost-only deployment; never expose to internet |
| Localhost-only | Server binds to 127.0.0.1 only; not accessible from other machines | Intentional design; must not be changed without security review |
| Demo mode (X-Demo-Source-IP) | Allows simulating attacks from different IPs on localhost; must never be enabled in production | Documented; gated by `HONEYPOT_DEMO_MODE=1` |

## 7. Security Rules Summary

- **No ORM**: All database access uses parameterized `?` placeholders in `sqlite3`.
- **No `eval`/`exec`/`innerHTML`**: Attacker input is never executed or reflected as HTML.
- **textContent only**: All DOM insertion uses `document.createElement` + `.textContent`.
- **localhost only**: Server binds to `127.0.0.1`; `/api/*` and `/dashboard/*` are localhost-restricted.
- **CSP strict**: `script-src 'self'`; no CDN URLs (Chart.js and Leaflet vendored locally).
- **No secrets in code**: Telegram credentials come from environment variables only.
