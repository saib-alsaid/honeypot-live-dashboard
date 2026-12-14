# Honeypot-based Attack Detection System

A fake "admin panel" login page (the honeypot) that looks real but never grants
access. Every attempt (IP, username, password, user-agent, path, timestamp) is
logged to SQLite. A detector classifies attacks (brute force, SQL injection,
common-credential stuffing, scanner tools, XSS). A live dashboard shows the
results with charts, a map, and active blocking/alerting.

**Status: Complete (Phases 1-6 Part A)**

> ⚠️ Educational use only. This honeypot binds to `127.0.0.1` (localhost) and is
> intended for a controlled university lab/demo. Only attack your own system.
> Never enable demo mode in production.

---

## Quick Start (5 Commands)

```powershell
# 1. Create virtual environment
python -m venv .venv

# 2. Activate
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Start the honeypot
python app.py

# 5. Open http://127.0.0.1:5000/dashboard in your browser
```

For a demo with simulated source IPs:
```powershell
.\scripts\start_demo.ps1
```

---

## Tech stack

- Python 3.11+
- Flask
- SQLite (built-in `sqlite3` module, no ORM)
- Frontend: plain HTML/CSS/JS
- Chart.js 4.4.1 (vendored locally under `dashboard/static/vendor/`)
- Leaflet 1.9.4 (vendored locally under `dashboard/static/vendor/leaflet/`)
- Natural Earth 110m countries GeoJSON (vendored locally)

---

## Folder structure

```
honeypot-project/
├── app.py                    # Flask entry point, wires everything together
├── config.py                 # settings (DB path, thresholds, port, blocking)
├── db.py                     # all SQLite functions
├── detector.py               # attack classification rules
├── notifier.py               # Telegram alert delivery
├── utils.py                  # shared helpers (localhost check, client IP, log sanitize)
├── honeypot/
│   ├── __init__.py
│   └── routes.py             # fake login routes + active blocking
├── dashboard/
│   ├── __init__.py
│   ├── routes.py             # dashboard page + localhost restriction + CSP
│   ├── api.py                # JSON API endpoints (/api/*)
│   ├── templates/
│   │   └── dashboard.html    # live analysis dashboard page
│   └── static/
│       ├── dashboard.css     # dashboard styles (dark theme)
│       ├── dashboard.js      # dashboard frontend (charts, polling, tables)
│       ├── map.js            # Leaflet attack map
│       └── vendor/
│           ├── chart.umd.min.js
│           ├── leaflet/
│           │   ├── leaflet.js
│           │   ├── leaflet.css
│           │   └── images/
│           └── world.geojson
├── scripts/
│   ├── seed_demo_data.py     # standalone demo data seeder
│   ├── manage_blocklist.py   # CLI: list/unblock/clear blocked IPs
│   ├── attack_simulator.py   # simulated attack traffic generator
│   ├── reset_demo.py         # backup + clear all data
│   ├── start_demo.ps1        # PowerShell: start in demo mode
│   └── smoke_test.py         # end-to-end smoke test
├── templates/
│   └── login.html            # fake admin panel page
├── static/
│   └── style.css
├── requirements.txt
├── README.md
├── .gitignore
├── tests/
│   ├── __init__.py
│   ├── test_app.py
│   ├── test_api.py
│   ├── test_dashboard.py
│   ├── test_detector.py
│   ├── test_geoip.py
│   └── test_blocking.py
├── docs/
│   ├── THREAT_MODEL.md
│   ├── ARCHITECTURE.md
│   └── DEMO_SCRIPT.md
└── backups/                  # database backups (created by reset_demo.py)
```

---

## Setup (one-time)

### 1. Create a virtual environment

```powershell
python -m venv .venv
```

### 2. Activate the virtual environment

Windows (PowerShell):

```powershell
.\.venv\Scripts\Activate.ps1
```

macOS / Linux:

```bash
source .venv/bin/activate
```

### 3. Install dependencies

```powershell
pip install -r requirements.txt
```

`requirements.txt` contains only `Flask` and `pytest`.

---

## Running the honeypot

### Normal mode

```powershell
python app.py
```

The server starts on `http://127.0.0.1:5000/`.

- Fake login page: `http://127.0.0.1:5000/login`
- Live dashboard: `http://127.0.0.1:5000/dashboard` (localhost only)

### Demo mode (simulated source IPs)

Demo mode lets you simulate attacks from different source IPs while running on
localhost. Use only for classroom demonstrations.

```powershell
.\scripts\start_demo.ps1
```

Or manually:

```powershell
$env:HONEYPOT_DEMO_MODE="1"
python app.py
```

In demo mode, the `X-Demo-Source-IP` header is honored (only when the real
connection is from localhost and the header IP is in `geo_demo.DEMO_GEO`).

---

## Manual test (verify logging works)

1. Start the server: `python app.py`
2. Open your browser and go to `http://127.0.0.1:5000/login`
3. Enter any username/password (e.g. `admin` / `password123`) and click **Sign In**.
4. You will always see `Invalid username or password` with HTTP 200 — access is never granted.
5. Open a second tab and go to `http://127.0.0.1:5000/_debug/attempts`
   (only when `HONEYPOT_DEBUG=1`; restricted to localhost).

---

## Running the tests

From the project root, with the virtual environment activated:

```powershell
pytest tests/
```

Expected output: 69 passed.

Tests cover:
- The login page loads (HTTP 200, expected title/form fields).
- A POST /login attempt is recorded in the SQLite database.
- The response never indicates success (no welcome/dashboard/access-granted text).
- Active blocking (brute force, SQL injection).
- Demo mode behavior (X-Demo-Source-IP header).
- API endpoints (summary, attack-types, timeline, top-*, recent, map, blocklist, alerts, status).
- Notifier (disabled mode, mocked urlopen, rate limit, dedupe).
- Dashboard security (no innerHTML, CSP, localhost-only).

---

## Configuration (`config.py`)

| Setting | Default | Purpose |
|---------|---------|---------|
| `DB_PATH` | `honeypot.db` | SQLite database file location |
| `HOST` | `127.0.0.1` | Bind address (localhost only) |
| `PORT` | `5000` | HTTP port |
| `DEBUG` | `False` (via `HONEYPOT_DEBUG=1`) | Flask debug mode; gates `/_debug/*` |
| `MAX_CONTENT_LENGTH` | 16384 | Max request body size (16 KB) |
| `MAX_ATTEMPT_ROWS` | 50000 | Max rows in `attempts` table |
| `MAX_ATTEMPT_ROWS_PRUNE_EVERY` | 200 | Prune every N inserts |

### Attack detection settings

| Setting | Default | Purpose |
|---------|---------|---------|
| `BRUTE_FORCE_THRESHOLD` | 5 | Attempts from one IP within window → `brute_force` |
| `BRUTE_FORCE_WINDOW_SECONDS` | 60 | Time window for brute force |
| `BLOCK_ENABLED` | `True` | Enable active blocking |
| `BLOCK_ATTEMPTS_THRESHOLD` | 10 | Attempts from one IP → block |
| `BLOCK_WINDOW_SECONDS` | 60 | Block window seconds |
| `BLOCK_SQLI_THRESHOLD` | 3 | SQLi attempts from one IP → block |
| `BLOCK_SQLI_WINDOW_SECONDS` | 300 | SQLi block window seconds |
| `BLOCK_DURATION_SECONDS` | 900 | How long an IP stays blocked |
| `ALLOWLIST_IPS` | `127.0.0.1`, `::1` | IPs never blocked |

### Alerting settings

| Setting | Default | Purpose |
|---------|---------|---------|
| `ALERT_MIN_INTERVAL_SECONDS` | 10 | Min seconds between alerts |
| `ALERT_MAX_PER_HOUR` | 20 | Max alerts per hour |
| `ALERT_DEDUPE_SECONDS` | 300 | Dedupe window for same (kind, IP) |
| `TELEGRAM_TIMEOUT_SECONDS` | 5 | Telegram send timeout |
| `TELEGRAM_BOT_TOKEN` | `None` | From `TELEGRAM_BOT_TOKEN` env var |
| `TELEGRAM_CHAT_ID` | `None` | From `TELEGRAM_CHAT_ID` env var |

### Demo mode

| Setting | Default | Purpose |
|---------|---------|---------|
| `HONEYPOT_DEMO_MODE` | `False` | Honor `X-Demo-Source-IP` header on localhost |

---

## Attack types (Phase 2)

Each login attempt is classified into exactly one label. Rules are checked in
priority order; the first match wins.

| Label | MITRE ATT&CK | Trigger rule |
|-------|-----------|-------------|
| `sql_injection` | T1190 | Username/password matches SQLi patterns |
| `xss` | T1190 | Username/password contains XSS patterns |
| `scanner_tool` | T1595.002 | User-Agent contains known scanner tool |
| `brute_force` | T1110.001 | 5+ attempts from one IP within 60s |
| `credential_stuffing` | T1110.004 | Common username + common password |
| `suspicious_login` | T1110 | Default catch-all |

---

## API endpoints (Phase 3 + Phase 6 Part A)

All endpoints are under `/api`, return JSON, are restricted to `127.0.0.1`,
and include `Cache-Control: no-store`.

| Endpoint | Parameters | Returns |
|----------|-----------|---------|
| `GET /api/summary` | none | Aggregate counts |
| `GET /api/attack-types` | none | All 6 labels with counts |
| `GET /api/timeline` | `minutes` (1-1440), `bucket` (1,5,15,60) | Time-bucketed attack data |
| `GET /api/top-usernames` | `limit` (1-100) | Top attempted usernames |
| `GET /api/top-passwords` | `limit` (1-100) | Top attempted passwords |
| `GET /api/top-ips` | `limit` (1-100) | Top IPs with main attack type |
| `GET /api/recent` | `limit` (1-100) | Latest attempts |
| `GET /api/map` | `minutes` (1-1440) | Geolocated attack points |
| `GET /api/blocklist` | `limit` (1-100) | Active blocked IPs |
| `GET /api/alerts` | `limit` (1-100) | Recent alerts |
| `GET /api/status` | none | Runtime status (demo_mode, telegram, blocking) |

All `limit` values are clamped to 1-100; invalid values fall back to the default.
Attacker-controlled strings are truncated to 200 characters in API output.

---

## Dashboard (Phase 4 + Phase 6 Part A)

The live dashboard is at `http://127.0.0.1:5000/dashboard` (localhost only).

| Section | Shows | Fed by |
|---------|-------|---------|
| Stat cards | Total attempts, unique IPs, unique usernames, attacks (last hour), last attempt | `GET /api/summary` |
| Doughnut chart | Attack type distribution | `GET /api/attack-types` |
| Timeline chart | Stacked bars per bucket | `GET /api/timeline` |
| Top usernames/passwords | Top 10 attempted credentials | `GET /api/top-usernames`, `/api/top-passwords` |
| Top attacker IPs | Top IPs with count and main attack type badge | `GET /api/top-ips` |
| Recent attempts | Latest 20 attempts | `GET /api/recent` |
| Attack Map | Circle markers per located IP | `GET /api/map` |
| Top Countries | Top 10 countries by attempts | `GET /api/map` |
| Blocked IPs | Currently blocked IPs with remaining time | `GET /api/blocklist` |
| Alerts | Recent alerts with level and Telegram status | `GET /api/alerts` |

The dashboard polls the API every 3 seconds. It pauses when the Pause button is
pressed or when the browser tab is hidden.

---

## Map and GeoIP (Phase 5)

The live dashboard includes an offline attack map at `http://127.0.0.1:5000/dashboard`.
The map shows one circle marker per located attack IP, sized by attempt count and
colored by attack type.

### Offline design

- **No tile server:** The map uses a dark background with country polygons
  drawn from a vendored GeoJSON file
  (`dashboard/static/vendor/world.geojson`, ~257 KB). Source:
  https://github.com/johan/world.geo.json (raw:
  https://raw.githubusercontent.com/johan/world.geo.json/master/countries.geo.json).
  The repository's license is declared as `"Other"` / `NOASSERTION` on GitHub,
  with no LICENSE file present; this project does **not** claim it is
  "Natural Earth" or "public domain".
- **Leaflet 1.9.4 vendored locally:** `dashboard/static/vendor/leaflet/`
  (leaflet.js, leaflet.css). No external requests are made at runtime.
- **Strict CSP:** `script-src 'self'`; no CDN URLs are used.

### GeoIP provider order

`geoip.locate(ip)` resolves IPs in this order, never raising and never sending
IPs to any external service:

1. **Private / loopback / link-local / reserved** → `{"private": True, ...}`
2. **SQLite cache** (`ip_geo` table) — cached lookups are reused
3. **Optional MaxMind GeoLite2 City** — only if `config.GEOLITE2_DB_PATH` is set,
   the `.mmdb` file exists, and `geoip2` imports successfully (OFF by default)
4. **Simulated demo data** (`geo_demo.DEMO_GEO`) — source `"demo"`
5. **None** — IP could not be located

### Simulated demo locations

All IPs used by `scripts/seed_demo_data.py` are mapped to simulated locations
in `geo_demo.py`. These are for demo purposes only — several are documentation
/ TEST-NET ranges with no real-world location. The map displays a banner
when demo (simulated) locations are shown.

---

## Active response (Phase 6 Part A)

The honeypot actively blocks IPs that exhibit attack patterns. Blocked IPs
receive HTTP 403 "Access denied" on all subsequent requests and are listed in
the dashboard's "Blocked IPs" card.

### Blocking rules

| Rule | Trigger | Threshold | Window | Block duration |
|------|---------|-----------|--------|----------------|
| Brute force | Attempts from one IP | 10 | 60 seconds | 900 seconds |
| SQL injection | SQLi attempts from one IP | 3 | 300 seconds | 900 seconds |

All thresholds are configurable in `config.py`. IPs in `ALLOWLIST_IPS`
(default: `127.0.0.1`, `::1`) are never blocked.

Blocklist management is CLI-only (`scripts/manage_blocklist.py`); there are no
state-changing HTTP endpoints for blocking.

## Alerts and Telegram (optional)

When an IP is blocked or a first-time attack pattern is detected (SQL
injection, scanner tool), an alert is recorded. Alerts can be delivered via
Telegram if `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` environment variables
are set.

### Alert rate limiting

- Minimum interval between alerts: `ALERT_MIN_INTERVAL_SECONDS` (10s)
- Maximum alerts per hour: `ALERT_MAX_PER_HOUR` (20)
- Dedupe window for the same (kind, IP): `ALERT_DEDUPE_SECONDS` (300s)

Suppressed alerts are still stored in the database with `telegram_status =
"suppressed"`.

### Telegram setup

```powershell
# Linux/macOS
export TELEGRAM_BOT_TOKEN="your_bot_token"
export TELEGRAM_CHAT_ID="your_chat_id"

# Windows PowerShell
$env:TELEGRAM_BOT_TOKEN="your_bot_token"
$env:TELEGRAM_CHAT_ID="your_chat_id"
```

If credentials are not set, Telegram alerts are disabled (one startup message
printed). No secrets are ever stored in files, logs, or API responses.

## Demo mode (simulated source IPs, never use in production)

Set `HONEYPOT_DEMO_MODE=1` to simulate attacks from different source IPs while
running on localhost. In demo mode, the `X-Demo-Source-IP` header is honored
(only when the real connection is from localhost and the header IP is an IP
present in `geo_demo.DEMO_GEO`).

```powershell
# Linux/macOS
export HONEYPOT_DEMO_MODE=1

# Windows PowerShell
$env:HONEYPOT_DEMO_MODE="1"
```

Demo mode is for classroom demonstrations only. It must never be used in
production.

---

## Demo data script

`scripts/seed_demo_data.py` inserts ~300 fake sample attempts for development:

```powershell
# Insert demo data
python scripts/seed_demo_data.py

# Clear only demo rows (marked with [DEMO] in user_agent)
python scripts/seed_demo_data.py --clear
```

`scripts/reset_demo.py` backs up and clears all data:

```powershell
python scripts/reset_demo.py --yes
```

---

## IOC Export (`scripts/export_ioc.py`)

Exports Indicators of Compromise from the SQLite database — read-only, no writes.

```powershell
# CSV format (default)
python scripts/export_ioc.py --db honeypot_demo.db --format csv --out exports/

# JSON format
python scripts/export_ioc.py --db honeypot_demo.db --format json --out exports/

# Defaults: --db honeypot_demo.db, --out exports/
python scripts/export_ioc.py
```

**Output files** (one per IOC type plus combined report):
- `ips.csv` / `ips.json` — attacker IPs, attack type, count, first/last seen, blocked status
- `payloads.csv` / `payloads.json` — detected SQLi/XSS payload strings with counts
- `scanners.csv` / `scanners.json` — scanner tool names from User-Agent, with counts
- `ioc_report.json` — combined summary

> **Honest limitation:** Detection is rule-based (regex + User-Agent matching), not
> network port scanning. Port-scanning behavior is detected only at the web level
> (scanner tools identified via their User-Agent strings); real network port
> enumeration is not performed by this honeypot.

---

## Security notes (read before demo)

- The honeypot **never grants access**, no matter the credentials.
- It **never reveals** that it is a honeypot to the client.
- All attacker input is stored using **parameterized SQL queries** only — never
  string-formatted into SQL — to prevent SQL injection in our own database.
- Attacker input is **never executed or reflected**; it is escaped when rendered.
- All DOM insertion uses `document.createElement` + `.textContent` — never
  `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, or `eval()`.
- The server binds to **127.0.0.1** by default so it is not exposed externally.
- `DEBUG` defaults to `False`; enable only via `HONEYPOT_DEBUG=1`.
- `/_debug/*` endpoints return 404 unless `HONEYPOT_DEBUG=1`.
- All responses include `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, and `Cache-Control: no-store`.
- `MAX_CONTENT_LENGTH` is 16 KB to prevent excessively large submissions.
- `MAX_ATTEMPT_ROWS` is 50,000; oldest rows are pruned automatically.
