/*
 * map.js - Attack Map with Leaflet (Phase 5)
 *
 * Loaded AFTER dashboard.js, so STRINGS and COLORS globals are available.
 * Leaflet (L) is loaded from vendor/leaflet/leaflet.js.
 *
 * Renders a dark-background map with no tile layer. Country polygons are
 * drawn from the vendored world GeoJSON. One circleMarker per located attack
 * IP, updated in place on each poll. New points flash once.
 *
 * Security: all tooltip text is set via document.createElement + textContent.
 * Leaflet's bindTooltip is passed a DOM element, never a string.
 */

// ---------------------------------------------------------------------------
// Map state
// ---------------------------------------------------------------------------

let map = null;
let markers = new Map();   // ip -> L.circleMarker
let previousIPs = new Set();
let hasFitBounds = false;
let mapContainer = null;
let statusMessageEl = null;
let countriesLayer = null;
let attackerRenderer = null;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function colorForAttackType(attackType) {
    const c = COLORS[attackType] || COLORS.suspicious_login;
    return c;
}

function radiusForCount(count) {
    // sqrt scaling: min 5, max 22
    const r = Math.sqrt(count) * 3.5;
    return Math.min(22, Math.max(5, r));
}

function utcToLocalDateTimeMap(utcIsoString) {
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

function createTooltipElement(p) {
    // Build a DOM element (never a string) for Leaflet bindTooltip.
    const div = document.createElement("div");
    div.style.fontSize = "12px";
    div.style.lineHeight = "1.4";
    div.style.whiteSpace = "nowrap";
    div.style.minWidth = "160px";

    const ipLine = document.createElement("div");
    ipLine.textContent = p.ip;
    ipLine.style.fontWeight = "600";
    div.appendChild(ipLine);

    const locLine = document.createElement("div");
    locLine.textContent = p.city ? `${p.city}, ${p.country}` : p.country;
    div.appendChild(locLine);

    const countLine = document.createElement("div");
    countLine.textContent = `Attempts: ${p.count}`;
    div.appendChild(countLine);

    const typeLine = document.createElement("div");
    typeLine.textContent = `Type: ${p.main_attack_type}`;
    div.appendChild(typeLine);

    const timeLine = document.createElement("div");
    timeLine.textContent = `Last seen: ${utcToLocalDateTimeMap(p.last_seen)}`;
    div.appendChild(timeLine);

    return div;
}

function flashMarker(marker) {
    // Short expanding ring animation (~12 frames).
    let frame = 0;
    const maxFrames = 12;
    const startRadius = marker.options.radius || 10;

    const ring = L.circleMarker(marker.getLatLng(), {
        pane: "attackers",
        interactive: false,
        renderer: attackerRenderer,
        radius: startRadius,
        fillColor: "#ffffff",
        color: "#ffffff",
        weight: 2,
        fillOpacity: 0,
        opacity: 1,
    }).addTo(map);

    const timer = setInterval(() => {
        frame++;
        const progress = frame / maxFrames;
        const newRadius = startRadius * (1 + progress * 1.5);
        const newOpacity = Math.max(0, 1 - progress);

        ring.setRadius(newRadius);
        ring.setStyle({ opacity: newOpacity });

        if (frame >= maxFrames) {
            clearInterval(timer);
            try {
                map.removeLayer(ring);
            } catch (e) {
                // ignore
            }
        }
    }, 40);
}

// ---------------------------------------------------------------------------
// Map init / teardown
// ---------------------------------------------------------------------------

function initMap() {
    if (typeof L === "undefined") {
        showMapError("Leaflet not loaded. Map is disabled.");
        return false;
    }

    try {
        mapContainer = document.getElementById("mapBox");
        if (!mapContainer) {
            showMapError("Map container not found.");
            return false;
        }

        // Dark background, no tiles.
        map = L.map(mapContainer, {
            preferCanvas: true,
            minZoom: 1,
            maxZoom: 6,
            zoom: 2,
            center: [20, 0],
            attributionControl: false,
        });

        // Dark map pane background.
        mapContainer.style.backgroundColor = "#0f172a";

        // Create panes BEFORE any layer is added so the GeoJSON load order
        // no longer determines what is on top.
        // countries: zIndex 300 (below markers, above tile pane).
        // attackers: zIndex 620 (above countries, below tooltip pane at 650).
        map.createPane("countries").style.zIndex = 300;
        map.createPane("attackers").style.zIndex = 620;

        // Shared canvas renderer for attacker markers so small circles are
        // easy to hit and all markers share the same pane.
        attackerRenderer = L.canvas({ tolerance: 6 });

        // Country polygons: non-interactive so they never swallow hover/click.
        const countryStyle = {
            color: "#334155",
            weight: 0.5,
            fillColor: "#1e293b",
            fillOpacity: 0.6,
        };

        // Load country polygons from vendored GeoJSON.
        fetch("/dashboard/static/vendor/world.geojson", { cache: "no-store" })
            .then((r) => {
                if (!r.ok) throw new Error("GeoJSON fetch failed");
                return r.json();
            })
            .then((geojson) => {
                countriesLayer = L.geoJSON(geojson, {
                    style: countryStyle,
                    pane: "countries",
                    interactive: false,
                }).addTo(map);
            })
            .catch((e) => {
                console.error("Failed to load world GeoJSON:", e);
                showMapError("World map data failed to load.");
            });

        hideMapError();
        return true;
    } catch (e) {
        console.error("Map init failed:", e);
        showMapError("Map initialization failed: " + String(e));
        return false;
    }
}

function showMapError(message) {
    if (statusMessageEl) {
        setText(statusMessageEl, message);
        statusMessageEl.hidden = false;
    }
}

function hideMapError() {
    if (statusMessageEl) {
        statusMessageEl.hidden = true;
    }
}

// ---------------------------------------------------------------------------
// Map update — called on every poll
// ---------------------------------------------------------------------------

function updateMap(data) {
    try {
        if (!map) return;

        const points = data.points || [];
        const currentIPs = new Set(points.map((p) => p.ip));

        // Remove vanished markers.
        for (const [ip, marker] of markers) {
            if (!currentIPs.has(ip)) {
                try {
                    map.removeLayer(marker);
                } catch (e) {
                    // ignore
                }
                markers.delete(ip);
            }
        }

        // Add or update markers.
        const newIPs = new Set();
        for (const p of points) {
            const existing = markers.get(p.ip);
            const latLng = L.latLng(p.lat, p.lon);

            if (existing) {
                existing.setLatLng(latLng);
                existing.setRadius(radiusForCount(p.count));
                existing.setStyle({
                    fillColor: colorForAttackType(p.main_attack_type).bg,
                    color: colorForAttackType(p.main_attack_type).border,
                });
            } else {
                const marker = L.circleMarker(latLng, {
                    pane: "attackers",
                    renderer: attackerRenderer,
                    radius: radiusForCount(p.count),
                    fillColor: colorForAttackType(p.main_attack_type).bg,
                    color: colorForAttackType(p.main_attack_type).border,
                    weight: 2,
                    fillOpacity: 0.7,
                }).addTo(map);
                marker.bindTooltip(createTooltipElement(p), {
                    sticky: true,
                    direction: "top",
                    opacity: 1,
                });
                markers.set(p.ip, marker);
                newIPs.add(p.ip);
            }
        }

        // Flash new markers.
        for (const ip of newIPs) {
            const marker = markers.get(ip);
            if (marker) flashMarker(marker);
        }

        previousIPs = currentIPs;

        // Fit bounds ONLY once after first data.
        if (!hasFitBounds && points.length > 0) {
            const bounds = L.latLngBounds(
                points.map((p) => [p.lat, p.lon])
            );
            map.fitBounds(bounds);
            hasFitBounds = true;
        }

        // Update status messages.
        updateStatusMessages(data);
    } catch (e) {
        console.error("updateMap failed:", e);
    }
}

function updateStatusMessages(data) {
    const messages = [];

    if (data.simulated) {
        messages.push(
            "Locations of demo IPs are simulated."
        );
    }
    if (data.private_attempts > 0) {
        messages.push(
            `${data.private_attempts} local/private attempts (not mapped).`
        );
    }
    if (data.unlocated_attempts > 0) {
        messages.push(
            `${data.unlocated_attempts} unlocated attempts.`
        );
    }
    if (!data.points || data.points.length === 0) {
        messages.push("No located attackers yet.");
    }

    const text = messages.join(" ");
    if (statusMessageEl) {
        if (text) {
            setText(statusMessageEl, text);
            statusMessageEl.hidden = false;
        } else {
            statusMessageEl.hidden = true;
        }
    }
}

// ---------------------------------------------------------------------------
// Map polling
// ---------------------------------------------------------------------------

let mapPollTimeoutId = null;
let mapIsPolling = false;

function scheduleMapPoll() {
    if (mapIsPolling) return;
    mapPollTimeoutId = setTimeout(() => {
        fetchMapData();
    }, 5000);
}

function fetchMapData() {
    if (mapIsPolling) return;
    mapIsPolling = true;

    const minutes = "1440";
    const url = `/api/map?minutes=${minutes}`;

    fetch(url, { cache: "no-store" })
        .then((r) => {
            if (!r.ok) throw new Error("map fetch failed: " + r.status);
            return r.json();
        })
        .then((data) => {
            updateMap(data);
            mapIsPolling = false;
            scheduleMapPoll();
        })
        .catch((err) => {
            console.error("map poll failed:", err);
            mapIsPolling = false;
            scheduleMapPoll();
        });
}

function stopMapPolling() {
    if (mapPollTimeoutId) {
        clearTimeout(mapPollTimeoutId);
        mapPollTimeoutId = null;
    }
}

function resetMapView() {
    if (!map) return;
    const points = [];
    for (const [, marker] of markers) {
        points.push(marker.getLatLng());
    }
    if (points.length > 0) {
        const bounds = L.latLngBounds(points);
        map.fitBounds(bounds);
    }
}

// ---------------------------------------------------------------------------
// Initialization
// ---------------------------------------------------------------------------

function initMapModule() {
    mapContainer = document.getElementById("mapBox");
    statusMessageEl = document.getElementById("mapStatus");

    const resetBtn = document.getElementById("mapResetBtn");
    if (resetBtn) {
        resetBtn.addEventListener("click", resetMapView);
    }

    window.addEventListener("resize", () => {
        if (map) {
            // Small delay to let CSS settle.
            setTimeout(() => map.invalidateSize(), 100);
        }
    });

    initMap();
    // Map is driven by dashboard.js polling; do not start our own poll here.
}

// Start when DOM ready.
if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initMapModule);
} else {
    initMapModule();
}

// Expose for dashboard.js to drive polling.
window.__honeypotMap = {
    updateMap,
    stopMapPolling: stopMapPolling,
    resetMapView,
};
