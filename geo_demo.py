"""
geo_demo.py - Simulated demo GeoIP data (Phase 5)

Provides DEMO_GEO, a mapping of every IP address used by scripts/seed_demo_data.py
to a simulated geographic location.  These locations are SIMULATED for demo
purposes only: several of the IPs below are documentation / TEST-NET ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) that have no real-world
geolocation, and the other IPs are mapped to representative cities purely for
illustration.  Never use this data for anything other than the local demo.
"""

# Mapping of demo IP -> simulated location.
# Each entry: {country, country_code, city, lat, lon}
# Spread across many countries and continents for a realistic demo map.
DEMO_GEO = {
    "203.0.113.5": {
        "country": "United States",
        "country_code": "US",
        "city": "New York",
        "lat": 40.7128,
        "lon": -74.0060,
    },
    "203.0.113.12": {
        "country": "United Kingdom",
        "country_code": "GB",
        "city": "London",
        "lat": 51.5074,
        "lon": -0.1278,
    },
    "203.0.113.47": {
        "country": "Germany",
        "country_code": "DE",
        "city": "Berlin",
        "lat": 52.5200,
        "lon": 13.4050,
    },
    "198.51.100.8": {
        "country": "Japan",
        "country_code": "JP",
        "city": "Tokyo",
        "lat": 35.6762,
        "lon": 139.6503,
    },
    "198.51.100.23": {
        "country": "Australia",
        "country_code": "AU",
        "city": "Sydney",
        "lat": -33.8688,
        "lon": 151.2093,
    },
    "198.51.100.91": {
        "country": "Brazil",
        "country_code": "BR",
        "city": "Sao Paulo",
        "lat": -23.5505,
        "lon": -46.6333,
    },
    "192.0.2.11": {
        "country": "South Africa",
        "country_code": "ZA",
        "city": "Cape Town",
        "lat": -33.9249,
        "lon": 18.4241,
    },
    "192.0.2.33": {
        "country": "India",
        "country_code": "IN",
        "city": "Mumbai",
        "lat": 19.0760,
        "lon": 72.8777,
    },
    "192.0.2.67": {
        "country": "Canada",
        "country_code": "CA",
        "city": "Toronto",
        "lat": 43.6532,
        "lon": -79.3832,
    },
    "185.220.101.4": {
        "country": "Russia",
        "country_code": "RU",
        "city": "Moscow",
        "lat": 55.7558,
        "lon": 37.6173,
    },
    "185.220.101.19": {
        "country": "China",
        "country_code": "CN",
        "city": "Shanghai",
        "lat": 31.2304,
        "lon": 121.4737,
    },
    "45.142.120.3": {
        "country": "Argentina",
        "country_code": "AR",
        "city": "Buenos Aires",
        "lat": -34.6037,
        "lon": -58.3816,
    },
    "45.142.120.17": {
        "country": "Mexico",
        "country_code": "MX",
        "city": "Mexico City",
        "lat": 19.4326,
        "lon": -99.1332,
    },
    "91.219.84.9": {
        "country": "Nigeria",
        "country_code": "NG",
        "city": "Lagos",
        "lat": 6.5244,
        "lon": 3.3792,
    },
    "91.219.84.22": {
        "country": "Egypt",
        "country_code": "EG",
        "city": "Cairo",
        "lat": 30.0444,
        "lon": 31.2357,
    },
}
