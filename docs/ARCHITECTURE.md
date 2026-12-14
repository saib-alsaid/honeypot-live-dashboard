# Architecture - Honeypot-based Attack Detection System

## 1. Components

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Attacker (localhost only)                       │
└─────────────────────────────┬───────────────────────────────────────┘
                              │ HTTP POST /login
                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│                     Flask Application (app.py)                      │
│  ┌──────────────┐  ┌──────────────────┐  ┌──────────────────┐     │
│  │ honeypot_bp  │  │   api_bp         │  │ dashboard_bp       │     │
│  │  (/, /login) │  │ (/api/*)         │  │ (/dashboard)       │     │
│  └──────────────┘  └──────────────────┘  └──────────────────┘     │
│           │                  │                  │                  │
│           ▼                  ▼                  ▼                  │
│     db.log_attempt()   db.get_*()          jinja2 render       │
│           │                  │                  │                  │
│           ▼                  ▼                  │                  │
│     ┌─────────────────────────────────────────┐                  │
│     │         SQLite Database                 │                  │
│     │  attempts, blocklist, alerts, ip_geo   │                  │
│     └─────────────────────────────────────────┘                  │
│           ▲                                                      │
│           │                                                      │
│     notifier.py (Telegram, daemon thread)                        │
└─────────────────────────────────────────────────────────────────────┘
                              │ HTTP GET /api/*
                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    Dashboard Frontend (JS)                          │
│  dashboard.js + map.js + Chart.js + Leaflet (vendored)              │
└─────────────────────────────────────────────────────────────────────┘
```

## 2. Module Overview

| Module | Responsibility |
|--------|--------------|
| `app.py` | Flask application factory; registers blueprints; configures DEBUG, MAX_CONTENT_LENGTH, security headers; gates `/_debug/*` endpoints |
| `config.py` | All configuration constants (DB path, host, port, thresholds, Telegram credentials, demo mode) |
| `db.py` | All SQLite operations: `log_attempt`, `get_recent_attempts`, `get_attack_counts`, `get_timeline`, `get_top_*`, `get_ip_aggregation`, blocklist CRUD, alerts CRUD |
| `detector.py` | `classify_attempt()` — rule-based attack classification (6 labels, priority-ordered) |
| `utils.py` | `is_localhost()`, `get_client_ip()` (demo-mode IP override), `sanitize_for_log()` |
| `honeypot/routes.py` | Fake login page; POST /login logging; active blocking; alert generation |
| `dashboard/api.py` | Read-only JSON API: `/api/summary`, `/api/attack-types`, `/api/timeline`, `/api/top-*`, `/api/recent`, `/api/map`, `/api/blocklist`, `/api/alerts`, `/api/status` |
| `dashboard/routes.py` | `/dashboard` page; localhost-only restriction; CSP headers |
| `dashboard/static/dashboard.js` | Frontend polling (3s), Chart.js rendering, table rendering, XSS-safe DOM |
| `dashboard/static/map.js` | Leaflet map with country polygons, circle markers, tooltips (DOM elements) |
| `notifier.py` | Telegram alert delivery via daemon thread; rate limiting; dedupe; token redaction |
| `detector.py` | Attack classification rules (compiled regexes for SQLi/XSS) |
| `geoip.py` | IP geolocation: private → cache → GeoLite2 → DEMO_GEO → None |
| `geo_demo.py` | Simulated demo geolocation data for 15 fake IPs |
| `scripts/seed_demo_data.py` | Inserts ~300 fake attempts for development |
| `scripts/manage_blocklist.py` | CLI: list/unblock/clear blocked IPs |
| `scripts/attack_simulator.py` | Simulated attack traffic generator (localhost-only safety check) |
| `scripts/reset_demo.py` | Backup + clear all data tables |
| `scripts/start_demo.ps1` | PowerShell: activate venv, set HONEYPOT_DEMO_MODE=1, run app.py |
| `scripts/smoke_test.py` | End-to-end smoke test (subprocess + simulator + API checks) |

## 3. Data Flow

1. **Attacker submits login** → `honeypot/routes.py:login()`
2. **IP resolution** → `utils.py:get_client_ip()` (honors `X-Demo-Source-IP` only in demo mode on localhost)
3. **Blocking check** → `db.py:is_blocked()` → if blocked, return 403 immediately
4. **Classification** → `detector.py:classify_attempt()` returns one of 6 labels
5. **Logging** → `db.py:log_attempt()` stores attempt (truncated to 500 chars)
6. **Active response** → If thresholds exceeded → `db.py:block_ip()` + `db.py:add_alert()`
7. **Alert delivery** → `notifier.py:send_alert()` (Telegram in daemon thread)
8. **Dashboard polling** → `dashboard.js:fetchAndRender()` every 3s → `/api/*` endpoints
9. **Dashboard rendering** → Chart.js + Leaflet + DOM tables (textContent only)

## 4. Security Boundaries

- **Network**: Flask binds to `127.0.0.1:5000` only
- **API**: All `/api/*` endpoints return 403 from non-loopback addresses
- **Dashboard**: `/dashboard/*` returns 404 from non-localhost addresses
- **Debug**: `/_debug/*` returns 404 unless `HONEYPOT_DEBUG=1`
- **CSP**: `script-src 'self'`; Chart.js and Leaflet are vendored locally
- **Input**: All attacker strings truncated to 500 chars at insert; parameterized SQL only
- **Output**: All DOM insertion via `textContent` only; no `innerHTML`/`eval`
