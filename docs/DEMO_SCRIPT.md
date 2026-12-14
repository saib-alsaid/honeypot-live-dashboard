# Demo Script - 7-Minute Live Demo

Honeypot-based Attack Detection System with Live Analysis Dashboard

## Presenters

- **Student A (Software)**: Explains the code, architecture, and how the system works
- **Student B (Security)**: Runs attacks, explains attack classification, interprets dashboard results

## Pre-Demo Checklist

- [ ] Virtual environment activated (`.venv/Scripts/Activate.ps1`)
- [ ] Dependencies installed (`pip install -r requirements.txt`)
- [ ] Database cleared (`python scripts/reset_demo.py --yes`)
- [ ] Server running in demo mode (`.\scripts\start_demo.ps1`)
- [ ] Dashboard open at `http://127.0.0.1:5000/dashboard`
- [ ] Fake login open at `http://127.0.0.1:5000/login`
- [ ] Attack simulator ready (`python scripts/attack_simulator.py --help`)

## Timeline (7 Minutes)

| Time | Presenter | Action | What Appears on Dashboard | Talking Point |
|------|-----------|--------|---------------------------|---------------|
| 0:00 | A | Open dashboard | Empty stat cards, "No attacks recorded yet" | "This is our honeypot - a fake admin panel that logs everything but never grants access." |
| 0:30 | B | Open login page, submit `admin`/`password123` | Stat cards: Total=1; Recent Attempts shows the attempt | "Every attempt is logged - IP, username, password, user-agent, timestamp - but access is always denied." |
| 1:00 | B | Submit SQLi: `admin` / `' OR 1=1 --` | Attack Types doughnut: `sql_injection: 1`; Recent: attack_type=`sql_injection` | "SQL injection attempts are detected and classified automatically." |
| 1:30 | B | Submit XSS: `test` / `<script>alert(1)</script>` | Attack Types: `xss: 1`; Recent shows the payload as plain text | "XSS payloads are captured but never executed - rendered as plain text only." |
| 2:00 | B | Submit scanner UA: `sqlmap/1.7` | Attack Types: `scanner_tool: 1` | "Automated tools like sqlmap are identified by their User-Agent." |
| 2:30 | B | Rapid-fire 10 attempts from same IP | Attack Types: `brute_force: N`; Blocked IPs card shows the IP | "10+ attempts from one IP triggers brute-force detection and blocking." |
| 3:00 | B | Submit common creds: `admin`/`123456` | Attack Types: `credential_stuffing: 1` | "Common credential pairs are flagged as credential stuffing." |
| 3:30 | A | Explain code structure | (Points to code editor) | "The detector is ~140 lines of pure Python - no ML, just rules." |
| 4:00 | B | Run attack simulator mixed mode | Dashboard populates rapidly with mixed attack types | "Here's what automated attack traffic looks like in real time." |
| 4:30 | A | Show /api/attack-types JSON | JSON with all 6 labels | "All data is available via localhost-only JSON API." |
| 5:00 | B | Click Reset view on map | Map re-centers on attack markers | "Geolocation is simulated for demo IPs - never real user data." |
| 5:30 | A | Pause polling | Dashboard stops updating | "The dashboard can be paused for closer inspection." |
| 6:00 | B | Show /api/blocklist | JSON with blocked IPs and reasons | "Blocked IPs are tracked with reason, timestamp, and blocked request count." |
| 6:30 | B | Run reset_demo.py | Dashboard clears to empty state | "Everything can be reset for the next demo." |
| 7:00 | A | Q&A | - | "Questions?" |

## 12 Likely Professor Questions & Answers

| # | Question | Short Answer |
|---|----------|--------------|
| 1 | Is this a real honeypot? | It's a fake login page for educational purposes - it logs attempts but never grants access. |
| 2 | Is it safe to run? | Yes - binds to 127.0.0.1 only, never exposes to the internet. |
| 3 | How is SQL injection prevented? | Parameterized SQL queries only - never string formatting. |
| 4 | How is XSS prevented? | All output uses `textContent` - never `innerHTML` or `eval`. |
| 5 | Can attackers exfiltrate data via the API? | No - API is localhost-only with strict CSP. |
| 6 | What if someone blocks themselves? | Use `scripts/manage_blocklist.py --unblock IP` or `--clear --yes`. |
| 7 | Is demo mode safe? | Demo mode only works on localhost; never enable in production. |
| 8 | How is data retained? | Max 50,000 rows; oldest pruned automatically. |
| 9 | What about Telegram alerts? | Optional; credentials from environment variables only. |
| 10 | Is geolocation real? | No - demo data uses simulated locations for TEST-NET IPs. |
| 11 | Can this be deployed publicly? | No - designed for localhost lab/demo use only. |
| 12 | What are the limitations? | Rule-based detection (no ML), single-process SQLite, no TLS. |

## Plan B (If Something Fails)

| Problem | Fix |
|---------|-----|
| Server won't start | Check `.venv` is activated; run `pip install -r requirements.txt` |
| Dashboard empty | Run `python scripts/seed_demo_data.py` to populate test data |
| Map not showing | Check browser console for errors; ensure `vendor/` files exist |
| Attack not detected | Check `detector.py` rules; verify payload matches a pattern |
| IP not blocked | Check `BLOCK_ENABLED=True` in config.py; IP not in `ALLOWLIST_IPS` |
| Telegram not sending | Check `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` env vars |
