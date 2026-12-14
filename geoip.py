"""
geoip.py - IP geolocation lookup (Phase 5)

Provides locate(ip) -> dict | None, which never raises.
Lookup order:
  1. Loopback / private / link-local / reserved -> {"private": True, "source": "private"}
  2. SQLite cache table `ip_geo`
  3. Optional MaxMind GeoLite2 City .mmdb (only if config.GEOLITE2_DB_PATH is set,
     the file exists, and `geoip2` imports successfully; otherwise skipped)
  4. DEMO_GEO (simulated demo locations) -> source "demo"
  5. None

Successful lookups are cached in the ip_geo table.  IP addresses are NEVER
sent to any external service.
"""

import ipaddress
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import config
import db
import geo_demo

# Cache of successful lookups in memory for the lifetime of the process.
_memory_cache: Dict[str, Optional[Dict[str, Any]]] = {}

# GeoLite2 reader (lazy-initialized, None if unavailable).
_geoip2_reader: Optional[Any] = None


def _get_geoip2_reader():
    """Lazily initialize and return the GeoLite2 reader, or None if unavailable."""
    global _geoip2_reader
    if _geoip2_reader is not None:
        return _geoip2_reader
    if not config.GEOLITE2_DB_PATH:
        _geoip2_reader = False  # sentinel: "tried and unavailable"
        return None
    mmdb_path = Path(config.GEOLITE2_DB_PATH)
    if not mmdb_path.is_file():
        _geoip2_reader = False
        return None
    try:
        import geoip2  # type: ignore
        reader = geoip2.Reader(str(mmdb_path))
        _geoip2_reader = reader
        return reader
    except Exception:
        _geoip2_reader = False
        return None


def _is_private(ip_str: str) -> bool:
    """Return True if the IP is loopback, private, link-local, or reserved."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
    )


def _lookup_cache(ip: str, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Look up an IP in the ip_geo cache table."""
    with db.get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT country, country_code, city, lat, lon, source FROM ip_geo WHERE ip = ?;",
            (ip,),
        )
        row = cursor.fetchone()
        if row:
            return {
                "country": row["country"],
                "country_code": row["country_code"],
                "city": row["city"],
                "lat": row["lat"],
                "lon": row["lon"],
                "source": row["source"],
            }
        return None


def _save_cache(
    ip: str,
    location: Dict[str, Any],
    db_path: Optional[str] = None,
) -> None:
    """Save a resolved location to the ip_geo cache table."""
    now = datetime.now(timezone.utc).isoformat()
    with db.get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO ip_geo
            (ip, country, country_code, city, lat, lon, source, resolved_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                ip,
                location.get("country"),
                location.get("country_code"),
                location.get("city"),
                location.get("lat"),
                location.get("lon"),
                location.get("source"),
                now,
            ),
        )
        conn.commit()


def _lookup_geoip2(ip: str) -> Optional[Dict[str, Any]]:
    """Look up an IP using the optional MaxMind GeoLite2 database."""
    reader = _get_geoip2_reader()
    if reader is None:
        return None
    try:
        response = reader.city(ip)
        return {
            "country": response.country.name or "",
            "country_code": response.country.iso_code or "",
            "city": response.city.name or "",
            "lat": float(response.location.latitude) if response.location.latitude else None,
            "lon": float(response.location.longitude) if response.location.longitude else None,
            "source": "geolite2",
        }
    except Exception:
        return None


def _lookup_demo(ip: str) -> Optional[Dict[str, Any]]:
    """Look up an IP in the simulated DEMO_GEO data."""
    entry = geo_demo.DEMO_GEO.get(ip)
    if entry is None:
        return None
    return {
        "country": entry["country"],
        "country_code": entry["country_code"],
        "city": entry["city"],
        "lat": entry["lat"],
        "lon": entry["lon"],
        "source": "demo",
    }


def locate(ip: str, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Resolve an IP address to a geographic location.

    Never raises.  Returns a dict with keys:
        country, country_code, city, lat, lon, source
    or None if the IP cannot be located.

    Lookup priority:
        1. Simulated demo data (DEMO_GEO) -> source "demo"
        2. Private / loopback / link-local / reserved -> {"private": True, ...}
        3. SQLite cache table `ip_geo`
        4. Optional MaxMind GeoLite2 City .mmdb
        5. None

    Successful non-private lookups are cached in ip_geo.
    IP addresses are never sent to any external service.
    """
    if not ip:
        return None

    # Only use in-memory cache when no specific db_path is provided,
    # since the same IP may resolve differently in different databases.
    if db_path is None and ip in _memory_cache:
        return _memory_cache[ip]

    # 1. Simulated demo data (checked first so documentation/TEST-NET ranges
    #    resolve even though they fall in reserved ranges).
    demo = _lookup_demo(ip)
    if demo is not None:
        _save_cache(ip, demo, db_path=db_path)
        if db_path is None:
            _memory_cache[ip] = demo
        return demo

    # 2. Private / reserved ranges.
    if _is_private(ip):
        result = {"private": True, "source": "private"}
        if db_path is None:
            _memory_cache[ip] = result
        return result

    # 3. SQLite cache.
    cached = _lookup_cache(ip, db_path=db_path)
    if cached is not None:
        if db_path is None:
            _memory_cache[ip] = cached
        return cached

    # 4. Optional MaxMind GeoLite2 City .mmdb.
    geo = _lookup_geoip2(ip)
    if geo is not None:
        _save_cache(ip, geo, db_path=db_path)
        if db_path is None:
            _memory_cache[ip] = geo
        return geo

    # 5. Not found.
    if db_path is None:
        _memory_cache[ip] = None
    return None