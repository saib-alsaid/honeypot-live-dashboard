/*
 * dashboard.js - Live Dashboard Frontend (Phase 4)
 *
 * Fetches JSON from the /api endpoints every 3 seconds and renders charts,
 * stat cards, and tables. All attacker-controlled data (username, password,
 * user_agent, IP) is inserted into the DOM using document.createElement and
 * .textContent only — never by setting HTML directly or by evaluating code —
 * to prevent XSS. No inline event handlers are used.
 *
 * All visible UI text lives in the STRINGS object at the top so it can be
 * translated (e.g. to Turkish) without touching the rendering logic.
 */

// ---------------------------------------------------------------------------
// STRINGS — all visible UI text (English, translate here)
// ---------------------------------------------------------------------------

const STRINGS = {
    dashboardTitle: "Honeypot Live Dashboard",
    live: "LIVE",
    disconnected: "DISCONNECTED",
    paused: "PAUSED",
    lastUpdated: "Last updated:",
    pause: "Pause",
    resume: "Resume",
    statTotal: "Total attempts",
    statUniqueIps: "Unique IPs",
    statUniqueUsernames: "Unique usernames",
    statAttacksHour: "Attacks (last hour)",
    statLastAttempt: "Last attempt",
    chartAttackTypes: "Attack Types",
    chartTopUsernames: "Top Usernames",
    chartTopPasswords: "Top Passwords",
    tableTopIps: "Top Attacker IPs",
    tableRecent: "Recent Attempts",
    timerange: "Time range:",
    opt15min: "15 min",
    opt1hour: "1 hour",
    opt6hours: "6 hours",
    opt24hours: "24 hours",
    colIp: "IP",
    colCount: "Count",
    colMainAttack: "Main Attack Type",
    colTime: "Time",
    colUsername: "Username",
    colPassword: "Password",
    colAttackType: "Attack Type",
    colUserAgent: "User Agent",
    emptyData: "No attacks recorded yet.",
    fetchError: "Fetch failed (status {{status}}). Retrying...",
    footer: "Educational honeypot demo &mdash; localhost only.",
    mapTitle: "Attack Map",
    mapReset: "Reset view",
    colCountryCode: "Code",
    colCountry: "Country",
    colCountryCount: "Attempts",
    colBlockIp: "IP",
    colBlockReason: "Reason",
    colBlockRemaining: "Remaining",
    colBlockRequests: "Blocked Requests",
    colAlertTime: "Time",
    colAlertLevel: "Level",
    colAlertKind: "Kind",
    colAlertMessage: "Message",
    colAlertTg: "Telegram",
    badgeDemo: "DEMO MODE",
    badgeTelegramOn: "Telegram: ON",
    badgeTelegramOff: "Telegram: OFF",
    emptyBlocked: "No blocked IPs.",
    emptyAlerts: "No alerts.",
};

// ---------------------------------------------------------------------------
// ATTACK_LABELS — fixed order of the six classification labels
// Matches the order used by the backend (config.py / db.py).
// ---------------------------------------------------------------------------

const ATTACK_LABELS = [
    "sql_injection",
    "xss",
    "scanner_tool",
    "brute_force",
    "credential_stuffing",
    "suspicious_login",
];

// ---------------------------------------------------------------------------
// COLORS — one fixed color per attack type (dark-theme friendly)
// ---------------------------------------------------------------------------

const COLORS = {
    sql_injection:        { bg: "#ef4444",   border: "#b91c1c" },   // red
    xss:                  { bg: "#f59e0b",   border: "#b45309" },   // amber
    scanner_tool:         { bg: "#8b5cf6",   border: "#6d28d9" },   // violet
    brute_force:          { bg: "#3b82f6",   border: "#1d4ed8" },   // blue
    credential_stuffing:  { bg: "#22c55e",   border: "#15803d" },   // green
    suspicious_login:     { bg: "#64748b",   border: "#334155" },   // slate
};

// Mapping from selector option value -> API (minutes, bucket) params
const TIMERANGE_OPTIONS = [
    { minutes: 15,  bucket: 1 },
    { minutes: 60,  bucket: 5 },
    { minutes: 360, bucket: 15 },
    { minutes: 1440,bucket: 60 },
];

// ---------------------------------------------------------------------------
// Defensive helpers
// ---------------------------------------------------------------------------

// asArray returns the array if x is an array, otherwise []. Prevents
// TypeError when an API endpoint returns an unexpected shape (object vs array).
function asArray(x) {
    return Array.isArray(x) ? x : [];
}

// attackTypesObjectToArray converts the /api/attack-types OBJECT
// {"sql_injection": n, ...} into a fixed-order array of {label, count} pairs,
// using 0 for any missing label. Never throws on a wrong shape.
function attackTypesObjectToArray(obj) {
    const result = [];
    if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        for (const label of ATTACK_LABELS) {
            result.push({ label: label, count: obj[label] || 0 });
        }
    }
    return result;
}

// colorFor returns the bg/border colors for a label, defaulting to slate.
function colorFor(label) {
    const c = COLORS[label] || COLORS.suspicious_login;
    return { bg: c.bg, border: c.border };
}

// ---------------------------------------------------------------------------
// Application state
// ---------------------------------------------------------------------------

let isPaused = false;
let isPolling = false;
let pollTimeoutId = null;

// Chart.js instances (created once, updated with chart.update())
let doughnutChart = null;
let timelineChart = null;
let usernamesChart = null;
let passwordsChart = null;

// Track the last error-banner message so we only update the DOM when it changes.
let lastErrorMessage = null;

// Blocklist / alerts data (refreshed each poll).
let blocklistData = [];
let alertsData = [];

// ---------------------------------------------------------------------------
// DOM element references (cached on first use)
// ---------------------------------------------------------------------------

const els = {};
function cacheElements() {
    els.liveDot = document.getElementById("live-dot");
    els.liveText = document.getElementById("live-text");
    els.lastUpdatedTime = document.getElementById("last-updated-time");
    els.pauseBtn = document.getElementById("pause-btn");
    els.pauseBtnText = document.getElementById("str-pause");
    els.statTotal = document.getElementById("stat-total");
    els.statUniqueIps = document.getElementById("stat-unique-ips");
    els.statUniqueUsernames = document.getElementById("stat-unique-usernames");
    els.statAttacksHour = document.getElementById("stat-attacks-hour");
    els.statLastAttempt = document.getElementById("stat-last-attempt");
    els.topIpsBody = document.getElementById("topIpsBody");
    els.recentBody = document.getElementById("recentBody");
    els.emptyMessage = document.getElementById("empty-message");
    els.timerangeSelect = document.getElementById("timerange-select");
    els.errorBanner = document.getElementById("error-banner");
    els.errorBannerText = document.getElementById("error-banner-text");
    els.blockedBody = document.getElementById("blockedBody");
    els.alertsBody = document.getElementById("alertsBody");
    els.emptyBlocked = document.getElementById("str-empty-blocked");
    els.emptyAlerts = document.getElementById("str-empty-alerts");
    els.badgeDemo = document.getElementById("str-badge-demo");
    els.badgeTelegram = document.getElementById("str-badge-telegram");
}

// ---------------------------------------------------------------------------
// Safe DOM helpers (no direct HTML setting, no inline handlers)
// ---------------------------------------------------------------------------

function createTextEl(tag, text, className) {
    const el = document.createElement(tag);
    el.textContent = text === null || text === undefined ? "" : String(text);
    if (className) el.className = className;
    return el;
}

function setText(el, text) {
    if (el) el.textContent = text === null || text === undefined ? "" : String(text);
}

// Replace all children of a parent in one stable operation (replaceChildren).
function replaceChildren(parent, children) {
    if (!parent) return;
    parent.replaceChildren(...children);
}

// Error banner: only update the DOM when the message actually changes, and
// the banner is position: fixed (overlay) so showing/hiding never shifts layout.
function setErrorBanner(message) {
    if (message === lastErrorMessage) return;
    lastErrorMessage = message;
    if (!els.errorBanner || !els.errorBannerText) return;
    if (message) {
        setText(els.errorBannerText, message);
        els.errorBanner.hidden = false;
    } else {
        els.errorBanner.hidden = true;
    }
}

// ---------------------------------------------------------------------------
// Time helpers (UTC API strings -> local display)
// ---------------------------------------------------------------------------

function utcToLocalTime(utcIsoString) {
    // Convert an ISO 8601 UTC string to "HH:MM" in the viewer's local time zone.
    if (!utcIsoString) return "";
    const d = new Date(utcIsoString);
    if (isNaN(d.getTime())) return String(utcIsoString);
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    return `${hh}:${mm}`;
}

function utcToLocalDateTime(utcIsoString) {
    // Convert an ISO 8601 UTC string to local "YYYY-MM-DD HH:MM".
    if (!utcIsoString) return "-";
    const d = new Date(utcIsoString);
    if (isNaN(d.getTime())) return "-";
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, "0");
    const day = String(d.getDate()).padStart(2, "0");
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    return `${y}-${m}-${day} ${hh}:${mm}`;
}

// ---------------------------------------------------------------------------
// Label helpers
// ---------------------------------------------------------------------------

function labelForAttackType(attackType) {
    // Return a human-readable label for an attack type.
    const labels = {
        sql_injection: "SQL Injection",
        xss: "XSS",
        scanner_tool: "Scanner Tool",
        brute_force: "Brute Force",
        credential_stuffing: "Credential Stuffing",
        suspicious_login: "Suspicious Login",
    };
    return labels[attackType] || attackType;
}

// ---------------------------------------------------------------------------
// Chart creation — each chart created exactly once, in its own try/catch
// ---------------------------------------------------------------------------

function createDoughnutChart(attackTypesObj) {
    // /api/attack-types returns an OBJECT; convert to fixed-order array first.
    const data = attackTypesObjectToArray(attackTypesObj);
    const ctx = document.getElementById("doughnutChart").getContext("2d");
    doughnutChart = new Chart(ctx, {
        type: "doughnut",
        data: {
            labels: data.map(d => labelForAttackType(d.label)),
            datasets: [{
                data: data.map(d => d.count),
                backgroundColor: data.map(d => colorFor(d.label).bg),
                borderColor: data.map(d => colorFor(d.label).border),
                borderWidth: 2,
            }],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: "bottom", labels: { color: "#94a3b8", font: { size: 12 } } },
                title: { display: false },
            },
        },
    });
}

function createTimelineChart(timelineData) {
    const ctx = document.getElementById("timelineChart").getContext("2d");
    timelineChart = new Chart(ctx, {
        type: "bar",
        data: buildTimelineChartData(timelineData),
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: "index", intersect: false },
            stacked: true,
            plugins: {
                legend: { position: "top", labels: { color: "#94a3b8", font: { size: 11 } } },
                title: { display: false },
            },
            scales: {
                x: {
                    ticks: { color: "#94a3b8", font: { size: 10 }, autoSkip: true, maxTicksLimit: 8, maxRotation: 0 },
                    grid: { display: false },
                },
                y: {
                    beginAtZero: true,
                    ticks: { color: "#94a3b8", font: { size: 10 }, precision: 0 },
                    grid: { color: "#334155" },
                },
            },
        },
    });
}

function createUsernamesChart(usernames) {
    const ctx = document.getElementById("usernamesChart").getContext("2d");
    usernamesChart = new Chart(ctx, {
        type: "bar",
        data: {
            labels: asArray(usernames).map(d => d.value),
            datasets: [{
                label: STRINGS.colCount,
                data: asArray(usernames).map(d => d.count),
                backgroundColor: COLORS.brute_force.bg,
                borderColor: COLORS.brute_force.border,
                borderWidth: 1,
            }],
        },
        options: {
            indexAxis: "y",
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                title: { display: true, text: STRINGS.chartTopUsernames, color: "#f8fafc", font: { size: 14 } },
            },
            scales: {
                x: { beginAtZero: true, ticks: { color: "#94a3b8", font: { size: 10 }, precision: 0 }, grid: { color: "#334155" } },
                y: { ticks: { color: "#94a3b8", font: { size: 11 } }, grid: { drawBorder: false } },
            },
        },
    });
}

function createPasswordsChart(passwords) {
    const ctx = document.getElementById("passwordsChart").getContext("2d");
    passwordsChart = new Chart(ctx, {
        type: "bar",
        data: {
            labels: asArray(passwords).map(d => d.value),
            datasets: [{
                label: STRINGS.colCount,
                data: asArray(passwords).map(d => d.count),
                backgroundColor: COLORS.credential_stuffing.bg,
                borderColor: COLORS.credential_stuffing.border,
                borderWidth: 1,
            }],
        },
        options: {
            indexAxis: "y",
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                title: { display: true, text: STRINGS.chartTopPasswords, color: "#f8fafc", font: { size: 14 } },
            },
            scales: {
                x: { beginAtZero: true, ticks: { color: "#94a3b8", font: { size: 10 }, precision: 0 }, grid: { color: "#334155" } },
                y: { ticks: { color: "#94a3b8", font: { size: 11 } }, grid: { drawBorder: false } },
            },
        },
    });
}

// ---------------------------------------------------------------------------
// Chart update helpers — called on every poll after charts exist
// ---------------------------------------------------------------------------

function updateDoughnutChart(attackTypesObj) {
    if (!doughnutChart) return;
    const data = attackTypesObjectToArray(attackTypesObj);
    doughnutChart.data.labels = data.map(d => labelForAttackType(d.label));
    doughnutChart.data.datasets[0].data = data.map(d => d.count);
    doughnutChart.data.datasets[0].backgroundColor = data.map(d => colorFor(d.label).bg);
    doughnutChart.data.datasets[0].borderColor = data.map(d => colorFor(d.label).border);
    doughnutChart.update();
}

function updateTimelineChart(timelineData) {
    if (!timelineChart) return;
    timelineChart.data = buildTimelineChartData(timelineData);
    timelineChart.update();
}

function updateUsernamesChart(usernames) {
    if (!usernamesChart) return;
    usernamesChart.data.labels = asArray(usernames).map(d => d.value);
    usernamesChart.data.datasets[0].data = asArray(usernames).map(d => d.count);
    usernamesChart.update();
}

function updatePasswordsChart(passwords) {
    if (!passwordsChart) return;
    passwordsChart.data.labels = asArray(passwords).map(d => d.value);
    passwordsChart.data.datasets[0].data = asArray(passwords).map(d => d.count);
    passwordsChart.update();
}

// ---------------------------------------------------------------------------
// Timeline data builder
// ---------------------------------------------------------------------------

function buildTimelineChartData(timelineData) {
    // Build Chart.js stacked bar data from /api/timeline response.
    const buckets = asArray(timelineData && timelineData.buckets ? timelineData.buckets : []);
    const labels = buckets.map(b => utcToLocalTime(b.time));

    const datasets = [
        { label: "sql_injection", data: [], bg: COLORS.sql_injection.bg, border: COLORS.sql_injection.border },
        { label: "xss",           data: [], bg: COLORS.xss.bg,           border: COLORS.xss.border },
        { label: "scanner_tool",  data: [], bg: COLORS.scanner_tool.bg,  border: COLORS.scanner_tool.border },
        { label: "brute_force",   data: [], bg: COLORS.brute_force.bg,   border: COLORS.brute_force.border },
        { label: "credential_stuffing", data: [], bg: COLORS.credential_stuffing.bg, border: COLORS.credential_stuffing.border },
        { label: "suspicious_login", data: [], bg: COLORS.suspicious_login.bg, border: COLORS.suspicious_login.border },
    ];

    for (const bucket of buckets) {
        const byType = bucket && bucket.by_type ? bucket.by_type : {};
        for (const ds of datasets) {
            ds.data.push(byType[ds.label] || 0);
        }
    }

    return {
        labels: labels,
        datasets: datasets.map(ds => ({
            label: labelForAttackType(ds.label),
            data: ds.data,
            backgroundColor: ds.bg,
            borderColor: ds.border,
            borderWidth: 1,
            maxBarThickness: 28,
        })),
    };
}

// ---------------------------------------------------------------------------
// Renderers (each wrapped in try/catch so one failure does not stop the others)
// ---------------------------------------------------------------------------

function renderStatCards(summary) {
    // Update the 5 stat cards.
    try {
        setText(els.statTotal, summary.total_attempts ?? 0);
        setText(els.statUniqueIps, summary.unique_ips ?? 0);
        setText(els.statUniqueUsernames, summary.unique_usernames ?? 0);
        setText(els.statAttacksHour, summary.attacks_last_hour ?? 0);
        setText(els.statLastAttempt, summary.last_attempt_time ? utcToLocalDateTime(summary.last_attempt_time) : "-");
    } catch (e) {
        console.error("renderStatCards failed:", e);
    }
}

function renderDoughnutChart(attackTypesObj) {
    // Update the doughnut chart (or create it once).
    try {
        if (!doughnutChart) {
            createDoughnutChart(attackTypesObj);
        } else {
            updateDoughnutChart(attackTypesObj);
        }
    } catch (e) {
        console.error("renderDoughnutChart failed:", e);
    }
}

function renderTimelineChartData(timelineData) {
    // Update or create the timeline chart.
    try {
        if (!timelineChart) {
            createTimelineChart(timelineData);
        } else {
            updateTimelineChart(timelineData);
        }
    } catch (e) {
        console.error("renderTimelineChartData failed:", e);
    }
}

function renderUsernamesChart(usernames) {
    // Update the top usernames bar chart (or create it once).
    try {
        if (!usernamesChart) {
            createUsernamesChart(usernames);
        } else {
            updateUsernamesChart(usernames);
        }
    } catch (e) {
        console.error("renderUsernamesChart failed:", e);
    }
}

function renderPasswordsChart(passwords) {
    // Update the top passwords bar chart (or create it once).
    try {
        if (!passwordsChart) {
            createPasswordsChart(passwords);
        } else {
            updatePasswordsChart(passwords);
        }
    } catch (e) {
        console.error("renderPasswordsChart failed:", e);
    }
}

function renderTopIpsTable(ips) {
    // Render the top attacker IPs table using safe DOM methods.
    try {
        const tbody = els.topIpsBody;
        const rows = [];

        if (!ips || ips.length === 0) {
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 3;
            td.textContent = STRINGS.emptyData;
            td.style.color = "#94a3b8";
            tr.appendChild(td);
            rows.push(tr);
        } else {
            for (const row of ips) {
                const tr = document.createElement("tr");

                const tdIp = document.createElement("td");
                tdIp.textContent = row.ip;
                tr.appendChild(tdIp);

                const tdCount = document.createElement("td");
                tdCount.textContent = row.count;
                tr.appendChild(tdCount);

                const tdType = document.createElement("td");
                const badge = document.createElement("span");
                badge.className = "attack-badge";
                const style = COLORS[row.main_attack_type] || COLORS.suspicious_login;
                badge.style.backgroundColor = style.bg;
                badge.style.color = "#ffffff";
                badge.textContent = labelForAttackType(row.main_attack_type);
                tdType.appendChild(badge);
                tr.appendChild(tdType);

                rows.push(tr);
            }
        }
        replaceChildren(tbody, rows);
    } catch (e) {
        console.error("renderTopIpsTable failed:", e);
    }
}

function renderRecentTable(attempts) {
    // Render the recent attempts table using safe DOM methods.
    try {
        const tbody = els.recentBody;
        const rows = [];

        if (!attempts || attempts.length === 0) {
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 6;
            td.textContent = STRINGS.emptyData;
            td.style.color = "#94a3b8";
            tr.appendChild(td);
            rows.push(tr);
        } else {
            for (const row of attempts) {
                const tr = document.createElement("tr");

                const tdTime = document.createElement("td");
                tdTime.className = "time-col";
                tdTime.textContent = utcToLocalDateTime(row.timestamp);
                tr.appendChild(tdTime);

                const tdIp = document.createElement("td");
                tdIp.textContent = row.ip;
                tr.appendChild(tdIp);

                const tdUser = document.createElement("td");
                tdUser.textContent = row.username;
                tr.appendChild(tdUser);

                const tdPass = document.createElement("td");
                tdPass.textContent = row.password;
                tr.appendChild(tdPass);

                const tdType = document.createElement("td");
                const badge = document.createElement("span");
                badge.className = "attack-badge";
                const style = COLORS[row.attack_type] || COLORS.suspicious_login;
                badge.style.backgroundColor = style.bg;
                badge.style.color = "#ffffff";
                badge.textContent = labelForAttackType(row.attack_type);
                tdType.appendChild(badge);
                tr.appendChild(tdType);

                const tdUa = document.createElement("td");
                tdUa.className = "user-agent-cell";
                tdUa.textContent = row.user_agent || "-";
                tdUa.title = row.user_agent || "-"; // full text as tooltip
                tr.appendChild(tdUa);

                rows.push(tr);
            }
        }
        replaceChildren(tbody, rows);
    } catch (e) {
        console.error("renderRecentTable failed:", e);
    }
}

function renderTopCountriesTable(countries) {
    // Render the Top Countries table using safe DOM methods.
    try {
        const tbody = document.getElementById("topCountriesBody");
        if (!tbody) return;
        const rows = [];

        if (!countries || countries.length === 0) {
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 3;
            td.textContent = STRINGS.emptyData;
            td.style.color = "#94a3b8";
            tr.appendChild(td);
            rows.push(tr);
        } else {
            for (const c of countries) {
                const tr = document.createElement("tr");

                const tdCode = document.createElement("td");
                tdCode.textContent = c.country_code || "-";
                tr.appendChild(tdCode);

                const tdCountry = document.createElement("td");
                tdCountry.textContent = c.country || "-";
                tr.appendChild(tdCountry);

                const tdCount = document.createElement("td");
                tdCount.textContent = c.count;
                tr.appendChild(tdCount);

                rows.push(tr);
            }
        }
        replaceChildren(tbody, rows);
    } catch (e) {
        console.error("renderTopCountriesTable failed:", e);
    }
}

function renderBlockedIpsTable(blocklist) {
    // Render the Blocked IPs table using safe DOM methods.
    try {
        const tbody = els.blockedBody;
        const empty = els.emptyBlocked;
        const rows = [];

        if (!blocklist || blocklist.length === 0) {
            empty.hidden = false;
            tbody.textContent = "";
            return;
        }
        empty.hidden = true;

        const now = new Date();
        for (const row of blocklist) {
            const tr = document.createElement("tr");

            const tdIp = document.createElement("td");
            tdIp.textContent = row.ip;
            tr.appendChild(tdIp);

            const tdReason = document.createElement("td");
            tdReason.textContent = row.reason;
            tr.appendChild(tdReason);

            const tdRemaining = document.createElement("td");
            tdRemaining.className = "remaining-col";
            // Compute remaining seconds from expires_at.
            let remainingText = "--";
            if (row.expires_at) {
                const exp = new Date(row.expires_at);
                const diffSec = Math.max(0, Math.floor((exp - now) / 1000));
                const m = Math.floor(diffSec / 60);
                const s = diffSec % 60;
                remainingText = `${m}:${String(s).padStart(2, "0")}`;
            }
            tdRemaining.textContent = remainingText;
            tr.appendChild(tdRemaining);

            const tdReqs = document.createElement("td");
            tdReqs.textContent = row.blocked_requests;
            tr.appendChild(tdReqs);

            rows.push(tr);
        }
        replaceChildren(tbody, rows);
    } catch (e) {
        console.error("renderBlockedIpsTable failed:", e);
    }
}

function renderAlertsTable(alerts) {
    // Render the Alerts table using safe DOM methods.
    try {
        const tbody = els.alertsBody;
        const empty = els.emptyAlerts;
        const rows = [];

        if (!Array.isArray(alerts) || alerts.length === 0) {
            empty.hidden = false;
            tbody.textContent = "";
            return;
        }
        empty.hidden = true;

        for (const row of alerts) {
            const tr = document.createElement("tr");

            const tdTime = document.createElement("td");
            tdTime.className = "time-col";
            tdTime.textContent = utcToLocalDateTime(row.timestamp);
            tr.appendChild(tdTime);

            const tdLevel = document.createElement("td");
            tdLevel.textContent = row.level;
            tr.appendChild(tdLevel);

            const tdKind = document.createElement("td");
            tdKind.textContent = row.kind;
            tr.appendChild(tdKind);

            const tdMsg = document.createElement("td");
            tdMsg.textContent = row.message;
            tr.appendChild(tdMsg);

            const tdTg = document.createElement("td");
            tdTg.textContent = row.telegram_status;
            tr.appendChild(tdTg);

            rows.push(tr);
        }
        replaceChildren(tbody, rows);
    } catch (e) {
        console.error("renderAlertsTable failed:", e);
    }
}

function updateBadges(statusData) {
    // Update header badges based on /api/status.
    try {
        const demoBadge = els.badgeDemo;
        const tgBadge = els.badgeTelegram;

        if (demoBadge) {
            if (statusData && statusData.demo_mode) {
                demoBadge.hidden = false;
            } else {
                demoBadge.hidden = true;
            }
        }

        if (tgBadge) {
            const on = statusData && statusData.telegram === "configured";
            if (on) {
                tgBadge.textContent = STRINGS.badgeTelegramOn;
                tgBadge.className = "badge badge-telegram on";
                tgBadge.hidden = false;
            } else {
                tgBadge.textContent = STRINGS.badgeTelegramOff;
                tgBadge.className = "badge badge-telegram";
                tgBadge.hidden = false;
            }
        }
    } catch (e) {
        console.error("updateBadges failed:", e);
    }
}

// ---------------------------------------------------------------------------
// Main data fetch & render
// ---------------------------------------------------------------------------

function fetchAndRender() {
    // Fetch all API endpoints and render the dashboard.
    if (isPolling) return; // never start a new poll while previous is running
    isPolling = true;

    const summaryPromise = fetch("/api/summary", { cache: "no-store" }).then(r => r.json());
    const attackTypesPromise = fetch("/api/attack-types", { cache: "no-store" }).then(r => r.json());
    const usernamesPromise = fetch("/api/top-usernames?limit=10", { cache: "no-store" }).then(r => r.json());
    const passwordsPromise = fetch("/api/top-passwords?limit=10", { cache: "no-store" }).then(r => r.json());
    const ipsPromise = fetch("/api/top-ips?limit=10", { cache: "no-store" }).then(r => r.json());
    const recentPromise = fetch("/api/recent?limit=20", { cache: "no-store" }).then(r => r.json());
    const mapPromise = fetch("/api/map?minutes=1440", { cache: "no-store" }).then(r => r.json());
    const blocklistPromise = fetch("/api/blocklist?limit=20", { cache: "no-store" }).then(r => r.json());
    const alertsPromise = fetch("/api/alerts?limit=20", { cache: "no-store" }).then(r => r.json());
    const statusPromise = fetch("/api/status", { cache: "no-store" }).then(r => r.json());

    // Timeline uses the current selector value
    const minutes = els.timerangeSelect ? els.timerangeSelect.value : "60";
    const bucketMap = { "15": 1, "60": 5, "360": 15, "1440": 60 };
    const bucket = bucketMap[minutes] || 5;
    const timelinePromise = fetch(`/api/timeline?minutes=${minutes}&bucket=${bucket}`, { cache: "no-store" }).then(r => r.json());

    Promise.all([
        summaryPromise,
        attackTypesPromise,
        usernamesPromise,
        passwordsPromise,
        ipsPromise,
        recentPromise,
        timelinePromise,
        mapPromise,
        blocklistPromise,
        alertsPromise,
        statusPromise,
    ])
        .then(([
            summary,
            attackTypes,
            usernames,
            passwords,
            ips,
            recent,
            timeline,
            mapData,
            blocklistData,
            alertsData,
            statusData,
        ]) => {
            // Update live indicator
            setLiveStatus("live");

            // Update last updated time (local)
            const now = new Date();
            const hh = String(now.getHours()).padStart(2, "0");
            const mm = String(now.getMinutes()).padStart(2, "0");
            setText(els.lastUpdatedTime, `${hh}:${mm}`);

            // Render all sections (each wrapped in its own try/catch)
            renderStatCards(summary);
            renderDoughnutChart(attackTypes);
            renderTimelineChartData(timeline);
            renderUsernamesChart(usernames);
            renderPasswordsChart(passwords);
            renderTopIpsTable(ips);
            renderRecentTable(recent);

            // Render map + countries
            try {
                if (window.__honeypotMap && window.__honeypotMap.updateMap) {
                    window.__honeypotMap.updateMap(mapData);
                }
                renderTopCountriesTable(mapData.countries || []);
            } catch (e) {
                console.error("renderMap failed:", e);
            }

            // Render blocklist + alerts + badges
            try {
                renderBlockedIpsTable(blocklistData);
                renderAlertsTable(alertsData);
                updateBadges(statusData);
            } catch (e) {
                console.error("renderBlocklistAlerts failed:", e);
            }

            // Show/hide empty message
            const total = summary.total_attempts || 0;
            if (total === 0) {
                els.emptyMessage.hidden = false;
            } else {
                els.emptyMessage.hidden = true;
            }

            setErrorBanner(null);
            isPolling = false;
            schedulePoll();
        })
        .catch(err => {
            setLiveStatus("disconnected");
            setErrorBanner("Fetch failed. Retrying...");
            console.error("fetchAndRender failed:", err);
            isPolling = false;
            schedulePoll(); // always reschedule, even on failure
        });
}

// ---------------------------------------------------------------------------
// Status indicator
// ---------------------------------------------------------------------------

function setLiveStatus(state) {
    // Update the LIVE / PAUSED / DISCONNECTED indicator.
    // state: "live", "paused", "disconnected"
    if (els.liveDot && els.liveText) {
        els.liveDot.classList.remove("disconnected", "paused");
        if (state === "disconnected") {
            els.liveDot.classList.add("disconnected");
            els.liveText.textContent = STRINGS.disconnected;
        } else if (state === "paused") {
            els.liveDot.classList.add("paused");
            els.liveText.textContent = STRINGS.paused;
        } else {
            els.liveText.textContent = STRINGS.live;
        }
    }
}

// ---------------------------------------------------------------------------
// Polling loop
// ---------------------------------------------------------------------------

function schedulePoll() {
    // Schedule the next poll (3 seconds) if not paused.
    if (isPaused) return;
    pollTimeoutId = setTimeout(() => {
        fetchAndRender();
    }, 3000);
}

function startPolling() {
    // Start the initial poll and recurring schedule.
    fetchAndRender();
}

function pausePolling() {
    // Pause polling.
    isPaused = true;
    if (pollTimeoutId) {
        clearTimeout(pollTimeoutId);
        pollTimeoutId = null;
    }
    setText(els.pauseBtnText, STRINGS.resume);
    els.pauseBtn.classList.add("paused");
    setLiveStatus("paused");
}

function resumePolling() {
    // Resume polling.
    isPaused = false;
    setText(els.pauseBtnText, STRINGS.pause);
    els.pauseBtn.classList.remove("paused");
    setLiveStatus("live");
    schedulePoll();
}

function togglePause() {
    // Toggle pause/resume.
    if (isPaused) resumePolling();
    else pausePolling();
}

// ---------------------------------------------------------------------------
// Initialization
// ---------------------------------------------------------------------------

function applyStrings() {
    // Apply all STRINGS to the static HTML (textContent only).
    const mappings = {
        "str-dashboard-title": STRINGS.dashboardTitle,
        "str-last-updated": STRINGS.lastUpdated,
        "str-pause": STRINGS.pause,
        "str-stat-total": STRINGS.statTotal,
        "str-stat-unique-ips": STRINGS.statUniqueIps,
        "str-stat-unique-usernames": STRINGS.statUniqueUsernames,
        "str-stat-attacks-hour": STRINGS.statAttacksHour,
        "str-stat-last-attempt": STRINGS.statLastAttempt,
        "str-chart-attack-types": STRINGS.chartAttackTypes,
        "str-chart-top-usernames": STRINGS.chartTopUsernames,
        "str-chart-top-passwords": STRINGS.chartTopPasswords,
        "str-table-top-ips": STRINGS.tableTopIps,
        "str-table-recent": STRINGS.tableRecent,
        "str-timerange": STRINGS.timerange,
        "str-col-ip": STRINGS.colIp,
        "str-col-count": STRINGS.colCount,
        "str-col-main-attack": STRINGS.colMainAttack,
        "str-col-time": STRINGS.colTime,
        "str-col-username": STRINGS.colUsername,
        "str-col-password": STRINGS.colPassword,
        "str-col-attack-type": STRINGS.colAttackType,
        "str-col-user-agent": STRINGS.colUserAgent,
        "str-empty-data": STRINGS.emptyData,
        "str-footer": STRINGS.footer,
        "str-map-title": STRINGS.mapTitle,
        "str-map-reset": STRINGS.mapReset,
        "str-col-country-code": STRINGS.colCountryCode,
        "str-col-country": STRINGS.colCountry,
        "str-col-country-count": STRINGS.colCountryCount,
    };
    for (const [id, text] of Object.entries(mappings)) {
        setText(document.getElementById(id), text);
    }

    // Set timerange option labels
    const labelMap = {
        "15": STRINGS.opt15min,
        "60": STRINGS.opt1hour,
        "360": STRINGS.opt6hours,
        "1440": STRINGS.opt24hours,
    };
    for (const [value, label] of Object.entries(labelMap)) {
        const opt = document.querySelector(`#timerange-select option[value="${value}"]`);
        if (opt) setText(opt, label);
    }
}

function init() {
    // Initialize the dashboard: cache elements, apply strings, start polling.
    cacheElements();
    applyStrings();

    // Attach event listeners FIRST (before any polling).
    els.pauseBtn.addEventListener("click", togglePause);
    els.timerangeSelect.addEventListener("change", () => {
        // When timerange changes, fetch new timeline immediately
        const minutes = els.timerangeSelect.value;
        const bucketMap = { "15": 1, "60": 5, "360": 15, "1440": 60 };
        const bucket = bucketMap[minutes] || 5;
        fetch(`/api/timeline?minutes=${minutes}&bucket=${bucket}`, { cache: "no-store" })
            .then(r => r.json())
            .then(data => renderTimelineChartData(data))
            .catch(() => {});
    });

    // Pause when tab is hidden, resume when visible
    document.addEventListener("visibilitychange", () => {
        if (document.hidden) {
            pausePolling();
        } else {
            resumePolling();
        }
    });

    // Start polling
    startPolling();
}

// Start when DOM is ready
if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
} else {
    init();
}
