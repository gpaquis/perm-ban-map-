import glob
import hashlib
try:
    import maxminddb
except Exception:
    maxminddb = None
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse
from zoneinfo import ZoneInfo

NFT_FILE = os.environ.get("NFT_FILE", "/data/perm_ban_v4.nft")
CACHE_FILE = os.environ.get("CACHE_FILE", "/cache/rdap_cache.json")
STATS_FILE = os.environ.get("STATS_FILE", "/cache/stats_history.json")
TZ_NAME = os.environ.get("TZ_NAME", "Europe/Paris")
PORT = int(os.environ.get("PORT", "8080"))
RDAP_TTL_SECONDS = int(os.environ.get("RDAP_TTL_SECONDS", str(7 * 86400)))
RDAP_ERR_TTL_SECONDS = int(os.environ.get("RDAP_ERR_TTL_SECONDS", "300"))
RDAP_SCAN_DELAY = float(os.environ.get("RDAP_SCAN_DELAY", "0.6"))

COUNTRY_COORDS = {
    "FR": (46.6, 2.2), "US": (39.8, -98.5), "DE": (51.1, 10.4), "GB": (54.0, -2.0),
    "NL": (52.1, 5.3), "CN": (35.8, 104.1), "RU": (61.5, 105.3), "BR": (-14.2, -51.9),
    "IN": (20.5, 78.9), "JP": (36.2, 138.2), "CA": (56.1, -106.3), "AU": (-25.2, 133.7),
    "HK": (22.3, 114.2), "SG": (1.35, 103.8), "KR": (35.9, 127.8), "SE": (60.1, 18.6),
    "ES": (40.4, -3.7), "IT": (41.9, 12.6), "PL": (51.9, 19.1), "CH": (46.8, 8.2),
}

US_STATE_COORDS = {
    "AL": (32.8, -86.8), "AZ": (34.0, -111.1), "CA": (36.8, -119.4), "CO": (39.1, -105.5),
    "CT": (41.6, -72.7), "DC": (38.9, -77.0), "DE": (39.0, -75.5), "FL": (27.8, -81.7),
    "GA": (33.0, -83.6), "IA": (42.0, -93.2), "IL": (40.3, -89.0), "IN": (39.8, -86.3),
    "KS": (38.5, -98.3), "KY": (37.7, -84.7), "LA": (31.2, -91.9), "MA": (42.2, -71.5),
    "MD": (39.1, -76.8), "ME": (45.3, -69.0), "MI": (43.3, -84.5), "MN": (45.7, -93.9),
    "MO": (38.5, -92.3), "NC": (35.6, -79.8), "NJ": (40.3, -74.5), "NV": (38.5, -117.1),
    "NY": (42.2, -74.9), "OH": (40.4, -82.8), "OK": (35.6, -96.9), "OR": (44.6, -122.1),
    "PA": (40.6, -77.2), "SC": (33.8, -80.9), "TN": (35.7, -86.7), "TX": (31.0, -99.9),
    "UT": (40.2, -111.9), "VA": (37.8, -78.2), "WA": (47.4, -121.5), "WI": (44.3, -89.6),
}

CA_PROV_COORDS = {
    "AB": (55.0, -115.0), "BC": (53.7, -127.6), "MB": (53.8, -98.8), "NB": (46.6, -66.2),
    "NS": (45.0, -63.0), "ON": (50.0, -85.0), "QC": (52.9, -73.5), "SK": (52.9, -106.5),
}

COUNTRY_REGION = {
    "FR": "Europe", "DE": "Europe", "GB": "Europe", "NL": "Europe", "SE": "Europe",
    "ES": "Europe", "IT": "Europe", "PL": "Europe", "CH": "Europe", "RU": "Europe / Eurasie",
    "US": "Amerique du Nord", "CA": "Amerique du Nord",
    "BR": "Amerique du Sud",
    "CN": "Asie-Pacifique", "IN": "Asie-Pacifique", "JP": "Asie-Pacifique", "AU": "Asie-Pacifique",
    "HK": "Asie-Pacifique", "SG": "Asie-Pacifique", "KR": "Asie-Pacifique",
}

RIR_ENDPOINTS = (
    "https://rdap.org/ip/{ip}",
    "https://rdap.ripe.net/ip/{ip}",
    "https://rdap.arin.net/rest/ip/{ip}",
    "https://rdap.apnic.net/ip/{ip}",
    "https://rdap.lacnic.net/rdap/ip/{ip}",
    "https://rdap.afrinic.net/rdap/ip/{ip}",
)

LOCK = threading.Lock()
SCAN_LOCK = threading.Lock()
SCAN_THREAD = None
SCAN_STATE = {"running": False, "done": 0, "total": 0, "current_ip": "", "mode": ""}
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
GEOLOC_RE = re.compile(r"(-?\d{1,2}\.\d+)\s*[,;\s]\s*(-?\d{1,3}\.\d+)")


def region_for_country(cc):
    if not cc or cc == "XX":
        return "Inconnue"
    return COUNTRY_REGION.get(cc, "Autre / RIR")


def normalize_state(cc, raw_state):
    s = re.sub(r"\s+", " ", (raw_state or "").strip().upper())
    if not s:
        return "N/A"
    if len(s) > 24:
        s = s[:24]
    if cc == "US" and len(s) > 2:
        names = {
            "CALIFORNIA": "CA", "TEXAS": "TX", "NEW YORK": "NY", "FLORIDA": "FL",
            "WASHINGTON": "WA", "VIRGINIA": "VA", "ILLINOIS": "IL", "OREGON": "OR",
            "OHIO": "OH", "GEORGIA": "GA", "MASSACHUSETTS": "MA", "NEW JERSEY": "NJ",
        }
        return names.get(s, s[:2])
    return s


def parse_geoloc(text):
    m = GEOLOC_RE.search(text or "")
    if not m:
        return None
    lat, lon = float(m.group(1)), float(m.group(2))
    if -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0:
        return round(lat, 4), round(lon, 4)
    return None


CITY_COORDS = {
    "LONDON": (51.5074, -0.1278),
    "PARIS": (48.8566, 2.3522),
    "FRANKFURT": (50.1109, 8.6821),
    "AMSTERDAM": (52.3676, 4.9041),
    "MADRID": (40.4168, -3.7038),
    "MILAN": (45.4642, 9.1900),
    "BERLIN": (52.5200, 13.4050),
    "ZURICH": (47.3769, 8.5417),
    "NEW YORK": (40.7128, -74.0060),
    "ASHBURN": (39.0438, -77.4874),
    "SEATTLE": (47.6062, -122.3321),
    "SAN FRANCISCO": (37.7749, -122.4194),
    "LOS ANGELES": (34.0522, -118.2437),
    "DALLAS": (32.7767, -96.7970),
    "CHICAGO": (41.8781, -87.6298),
    "TORONTO": (43.6532, -79.3832),
    "MONTREAL": (45.5017, -73.5673),
    "TOKYO": (35.6762, 139.6503),
    "SINGAPORE": (1.3521, 103.8198),
    "SYDNEY": (-33.8688, 151.2093),
}

ADDRESS_COUNTRY_HINTS = {
    "UNITED KINGDOM": "GB",
    "GREAT BRITAIN": "GB",
    "ENGLAND": "GB",
    "SCOTLAND": "GB",
    "WALES": "GB",
    "FRANCE": "FR",
    "GERMANY": "DE",
    "NETHERLANDS": "NL",
    "UNITED STATES": "US",
    "CANADA": "CA",
    "SWITZERLAND": "CH",
}


def resolve_country_from_geo(cc, address):
    addr_u = (address or "").upper()
    for hint, hint_cc in ADDRESS_COUNTRY_HINTS.items():
        if hint in addr_u:
            return hint_cc
    if cc == "UK":
        return "GB"
    return cc or "XX"


def resolve_city_name(address):
    addr_u = (address or "").upper()
    for city in CITY_COORDS:
        if re.search(rf"\b{re.escape(city)}\b", addr_u):
            return city.title()
    return None


def resolve_city_coords(address):
    city = resolve_city_name(address)
    return CITY_COORDS.get(city.upper()) if city else None


def coords_for_location(cc, state, address, geoloc, key_seed):
    if geoloc and len(geoloc) == 2:
        return float(geoloc[0]), float(geoloc[1])
    city_coords = resolve_city_coords(address)
    if city_coords:
        lat, lon = city_coords
        jitter = 0.08
    elif cc == "US" and state in US_STATE_COORDS:
        lat, lon = US_STATE_COORDS[state]
        jitter = 0.7
    elif cc == "CA" and state in CA_PROV_COORDS:
        lat, lon = CA_PROV_COORDS[state]
        jitter = 0.7
    else:
        lat, lon = COUNTRY_COORDS.get(cc, (0.0, 0.0))
        jitter = 0.9
    if lat == 0.0 and lon == 0.0:
        return lat, lon
    seed = f"{key_seed}|{address or ''}"
    digest = hashlib.md5(seed.encode("utf-8")).digest()
    dlat = ((digest[0] / 255.0) - 0.5) * jitter
    dlon = ((digest[1] / 255.0) - 0.5) * jitter
    return round(lat + dlat, 3), round(lon + dlon, 3)


def load_cache():
    if not os.path.exists(CACHE_FILE):
        return {}
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_cache(cache):
    os.makedirs(os.path.dirname(CACHE_FILE), exist_ok=True)
    tmp = CACHE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2)
    os.replace(tmp, CACHE_FILE)


def extract_entries(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()
    seen = {}
    for token in IP_RE.findall(content):
        cidr = token if "/" in token else f"{token}/32"
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            ip_str = str(net.network_address)
            if not (net.is_private or net.is_loopback or net.is_reserved or net.is_multicast):
                seen[str(net)] = {"ip": ip_str, "cidr": str(net), "host_count": int(net.num_addresses)}
        except ValueError:
            continue
    return [
        seen[k]
        for k in sorted(
            seen,
            key=lambda x: tuple(int(p) for p in x.split("/")[0].split(".")) + (int(x.split("/")[1]),),
        )
    ]


def _extract_vcard_fn(entity):
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return ""
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
            return str(item[3]).strip()
    return ""


def _extract_abuse_email(entities):
    for ent in entities or []:
        if not isinstance(ent, dict):
            continue
        if "abuse" in (ent.get("roles") or []):
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "email":
                        return str(item[3]).strip()
        nested = _extract_abuse_email(ent.get("entities") or [])
        if nested:
            return nested
    return ""


def _extract_address(entities):
    parts = []
    for ent in entities or []:
        if not isinstance(ent, dict):
            continue
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "adr":
                    val = item[3]
                    if isinstance(val, list):
                        parts.extend(str(x).strip() for x in val if str(x).strip())
        if parts:
            break
    return " | ".join(parts[:3])[:140]


def _rir_order_for_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return RIR_ENDPOINTS
    first = addr.packed[0] if addr.version == 4 else None
    preferred = []
    if first in (
        2, 5, 31, 37, 46, 62, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89,
        90, 91, 92, 93, 94, 95, 109, 128, 130, 141, 144, 145, 146, 147, 148, 149,
        150, 151, 152, 153, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165,
        166, 167, 168, 171, 172, 176, 178, 185, 188, 192, 193, 194, 195, 212, 213, 217,
    ):
        preferred.append("https://rdap.ripe.net/ip/{ip}")
    elif first in (
        1, 14, 27, 36, 39, 42, 43, 49, 58, 59, 60, 61, 101, 103, 110, 111, 112,
        113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 133,
        150, 153, 163, 175, 180, 182, 183, 202, 203, 210, 211, 218, 219, 220, 221, 222, 223,
    ):
        preferred.append("https://rdap.apnic.net/ip/{ip}")
    return (
        ["https://rdap.org/ip/{ip}"]
        + preferred
        + [u for u in RIR_ENDPOINTS if u != "https://rdap.org/ip/{ip}" and u not in preferred]
    )


def query_rdap(ip, timeout=6.0):
    now = int(time.time())
    fallback_url = f"https://rdap.org/ip/{ip}"
    headers = {
        "Accept": "application/rdap+json, application/json",
        "User-Agent": "perm-ban-map/alpine",
    }
    last_exc = "unknown error"

    for idx, tmpl in enumerate(_rir_order_for_ip(ip)):
        url = tmpl.format(ip=ip)
        for attempt in range(2):
            try:
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    final_url = resp.geturl() or url
                    payload = json.loads(resp.read().decode("utf-8", errors="replace"))

                entities = payload.get("entities") or []
                org = ""
                for ent in entities:
                    if isinstance(ent, dict) and "registrant" in (ent.get("roles") or []):
                        org = _extract_vcard_fn(ent)
                        if org:
                            break
                if not org and entities and isinstance(entities[0], dict):
                    org = _extract_vcard_fn(entities[0])
                org = (org or payload.get("name") or "unknown")[:80]

                country = (payload.get("country") or "XX").upper()
                address = _extract_address(entities)
                geoloc = parse_geoloc(address)
                abuse_email = _extract_abuse_email(entities)
                handle = payload.get("handle") or ""
                start_addr = payload.get("startAddress") or ""
                end_addr = payload.get("endAddress") or ""
                cidr_list = [
                    f"{n['v4prefix']}/{n['length']}"
                    for n in (payload.get("cidr0_cidrs") or [])
                    if isinstance(n, dict) and n.get("v4prefix") and n.get("length") is not None
                ]

                lines = [
                    "source: rdap",
                    f"rdap_url: {final_url}",
                    f"handle: {handle}",
                    f"name: {payload.get('name') or ''}",
                    f"range: {start_addr} - {end_addr}".strip(" -"),
                    f"cidrs: {', '.join(cidr_list)}",
                    f"org: {org}",
                    f"country: {country}",
                    f"abuse: {abuse_email}",
                ]
                if address:
                    lines.append(f"address: {address}")

                return {
                    "source": "rdap",
                    "country": country,
                    "state": "N/A",
                    "address": address,
                    "geoloc": list(geoloc) if geoloc else None,
                    "org": org,
                    "handle": handle,
                    "range": f"{start_addr} - {end_addr}".strip(" -"),
                    "cidrs": cidr_list,
                    "abuse_email": abuse_email,
                    "rdap_url": final_url,
                    "raw_text": "\n".join(lines),
                    "updated": now,
                }
            except urllib.error.HTTPError as exc:
                last_exc = f"HTTP Error {exc.code}: {exc.reason}"
                if exc.code == 429 and attempt == 0:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    sleep_s = min(6.0, float(retry_after)) if (retry_after and retry_after.isdigit()) else 2.0
                    time.sleep(sleep_s)
                    continue
                if exc.code in (404, 429, 500, 502, 503, 504):
                    break
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                last_exc = str(exc)
                if attempt == 0:
                    time.sleep(0.5)
                    continue
                break
        if idx >= 2 and "429" not in last_exc:
            break

    return {
        "source": "rdap",
        "country": "XX",
        "state": "N/A",
        "address": "",
        "geoloc": None,
        "org": "error",
        "handle": "",
        "abuse_email": "",
        "rdap_url": fallback_url,
        "error": last_exc,
        "updated": now,
    }


def needs_rdap_retry(info, force_refresh=False):
    if not isinstance(info, dict):
        return True
    if force_refresh:
        return True
    now = int(time.time())
    updated = int(info.get("updated") or 0)
    if info.get("error"):
        return (now - updated) >= RDAP_ERR_TTL_SECONDS
    if (now - updated) >= RDAP_TTL_SECONDS:
        return True
    cc = (info.get("country") or "XX").upper()
    org = (info.get("org") or "").lower()
    return cc == "XX" or org in ("timeout", "error", "pending")


def scan_worker(entries, force_refresh, retry_unknown=False):
    global SCAN_STATE
    ips = [e["ip"] for e in entries]
    try:
        with LOCK:
            cache = load_cache()
            missing = [ip for ip in ips if needs_rdap_retry(cache.get(ip), force_refresh=force_refresh)]
            mode = "refresh" if force_refresh else ("retry_unknown" if retry_unknown else "auto")
            SCAN_STATE = {"running": True, "done": 0, "total": len(missing), "current_ip": "", "mode": mode}

        for idx, ip in enumerate(missing, 1):
            with LOCK:
                SCAN_STATE["current_ip"] = ip
            info = query_rdap(ip)
            with LOCK:
                cache[ip] = info
                SCAN_STATE["done"] = idx
                if idx % 10 == 0 or idx == len(missing):
                    save_cache(cache)
            sleep_s = RDAP_SCAN_DELAY * (2.0 if info.get("error") and "429" in str(info.get("error")) else 1.0)
            time.sleep(sleep_s)

        with LOCK:
            save_cache(cache)
            SCAN_STATE = {"running": False, "done": len(missing), "total": len(missing), "current_ip": "", "mode": ""}
    finally:
        SCAN_LOCK.release()


def trigger_scan_if_needed(entries, force_refresh=False, retry_unknown=False):
    global SCAN_THREAD
    ips = [e["ip"] for e in entries]
    with LOCK:
        cache = load_cache()
        missing = [ip for ip in ips if needs_rdap_retry(cache.get(ip), force_refresh=force_refresh)]
        if not missing:
            return
    if not SCAN_LOCK.acquire(blocking=False):
        return
    SCAN_THREAD = threading.Thread(target=scan_worker, args=(entries, force_refresh, retry_unknown), daemon=True)
    SCAN_THREAD.start()


def sanitize_target(raw):
    raw = (raw or "").strip()
    cidr = raw if "/" in raw else f"{raw}/32"
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version != 4:
        raise ValueError("IPv4 only")
    return str(net.network_address), str(net)


def run_tool(cmd, timeout=15):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="ignore")
        out = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
        return proc.returncode, out.strip()
    except subprocess.TimeoutExpired:
        return 124, "Timeout atteint"
    except Exception as exc:
        return 1, str(exc)


def resolve_mmdb_path():
    env_p = os.environ.get("MMDB_FILE", "").strip()
    if env_p and os.path.exists(env_p):
        return env_p
    for pattern in ("/app/dbip-city-lite-*.mmdb", "/cache/dbip-city-lite-*.mmdb", "/app/*.mmdb"):
        matches = sorted(glob.glob(pattern), reverse=True)
        if matches:
            return matches[0]
    return None


MMDB_PATH = resolve_mmdb_path()
MMDB_READER = maxminddb.open_database(MMDB_PATH) if (maxminddb and MMDB_PATH) else None


def lookup_mmdb(ip):
    if not MMDB_READER:
        return None
    try:
        rec = MMDB_READER.get(ip)
    except Exception:
        return None
    if not isinstance(rec, dict):
        return None
    country = ((rec.get("country") or {}).get("iso_code") or "").upper()
    subs = rec.get("subdivisions") or []
    state = ""
    if subs and isinstance(subs, list):
        state = ((subs[0].get("iso_code") or (subs[0].get("names") or {}).get("en") or "")).upper()
    city = ((rec.get("city") or {}).get("names") or {}).get("en") or ""
    loc = rec.get("location") or {}
    lat = loc.get("latitude")
    lon = loc.get("longitude")
    if not country and lat is None:
        return None
    return {
        "country": country or "XX",
        "state": state or "N/A",
        "city": city,
        "lat": float(lat) if lat is not None else None,
        "lon": float(lon) if lon is not None else None,
    }


def build_payload(refresh=False, retry_unknown=False):
    entries = extract_entries(NFT_FILE)
    with LOCK:
        cache = load_cache()
    if retry_unknown:
        changed = False
        for e in entries:
            ip = e["ip"]
            info = cache.get(ip)
            if not info or info.get("error") or (info.get("country") or "XX").upper() == "XX" or (info.get("org") or "").lower() in ("timeout", "error", "pending", "unknown"):
                if ip in cache:
                    del cache[ip]
                    changed = True
        if changed:
            with LOCK:
                save_cache(cache)

    trigger_scan_if_needed(entries, force_refresh=refresh, retry_unknown=retry_unknown)
    with LOCK:
        cache = load_cache()
        scan = dict(SCAN_STATE)
    grouped = {}
    country_sums = {}
    region_sums = {}
    items = []
    cached_count = 0
    total_addresses = 0
    with LOCK:
        stats_known = (load_stats() or {}).get("known_cidrs", {})

    for e in entries:
        ip = e["ip"]
        cidr = e["cidr"]
        host_count = e["host_count"]
        total_addresses += host_count
        info = cache.get(ip)
        if info is not None:
            cached_count += 1
        else:
            info = {"country": "XX", "state": "N/A", "address": "", "geoloc": None, "org": "pending"}

        mmdb_info = lookup_mmdb(ip)
        if mmdb_info:
            cc = mmdb_info["country"] or "XX"
            state = normalize_state(cc, mmdb_info.get("state") or info.get("state", "N/A"))
            city = mmdb_info.get("city") or ""
            address = info.get("address") or city
            geoloc = (mmdb_info["lat"], mmdb_info["lon"]) if (mmdb_info.get("lat") is not None and mmdb_info.get("lon") is not None) else info.get("geoloc")
        else:
            cc = resolve_country_from_geo(info.get("country", "XX"), info.get("address", ""))
            state = normalize_state(cc, info.get("state", "N/A"))
            city = resolve_city_name(info.get("address", "")) or ""
            address = info.get("address", "")
            geoloc = info.get("geoloc")

        org = info.get("org", "unknown")
        region = region_for_country(cc)
        lat, lon = coords_for_location(cc, state, address, geoloc, f"{cc}:{state}:{ip}")
        first_seen = stats_known.get(cidr) or info.get("updated") or 0
        items.append({
            "ip": ip, "cidr": cidr, "host_count": host_count,
            "country": cc, "state": state, "city": city, "address": address,
            "region": region, "org": org, "lat": lat, "lon": lon,
            "first_seen": int(first_seen) if first_seen else 0,
        })
        c_row = country_sums.setdefault(cc, {"country": cc, "region": region, "count": 0, "addresses": 0})
        c_row["count"] += 1
        c_row["addresses"] += host_count
        r_row = region_sums.setdefault(region, {"region": region, "count": 0, "addresses": 0})
        r_row["count"] += 1
        r_row["addresses"] += host_count
        key = (cc, state, round(lat, 1), round(lon, 1))
        if key not in grouped:
            grouped[key] = {
                "country": cc, "state": state, "address": address, "region": region,
                "org": org, "lat": lat, "lon": lon, "count": 0, "addresses": 0, "orgs": [], "ips": [],
            }
        grouped[key]["count"] += 1
        grouped[key]["addresses"] += host_count
        if org not in grouped[key]["orgs"] and len(grouped[key]["orgs"]) < 5:
            grouped[key]["orgs"].append(org)
        grouped[key]["ips"].append(cidr)
    by_country = sorted(country_sums.values(), key=lambda x: (-x["count"], x["country"]))
    by_region = sorted(region_sums.values(), key=lambda x: (-x["count"], x["region"]))
    return {
        "source": NFT_FILE,
        "total_ips": len(entries),
        "total_addresses": total_addresses,
        "cached_ips": cached_count,
        "scan": scan,
        "by_country": by_country,
        "by_region": by_region,
        "markers": list(grouped.values()),
        "items": items,
    }


def load_stats():
    if not os.path.exists(STATS_FILE):
        return {"known_cidrs": {}, "events": [], "snapshots": []}
    try:
        with open(STATS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            data.setdefault("known_cidrs", {})
            data.setdefault("events", [])
            data.setdefault("snapshots", [])
            return data
    except Exception:
        return {"known_cidrs": {}, "events": [], "snapshots": []}


def save_stats(stats):
    os.makedirs(os.path.dirname(STATS_FILE), exist_ok=True)
    stats["events"] = stats["events"][-15000:]
    stats["snapshots"] = stats["snapshots"][-2000:]
    tmp = STATS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(stats, f)
    os.replace(tmp, STATS_FILE)


def record_stats_snapshot(entries, cache):
    now = int(time.time())
    country_counts = {}
    addr_total = 0
    current_cidrs = {}

    for e in entries:
        cidr = e["cidr"]
        ip = e["ip"]
        addr_total += e["host_count"]
        mmdb = lookup_mmdb(ip)
        cc = (mmdb or {}).get("country") or (cache.get(ip) or {}).get("country", "XX")
        country_counts[cc] = country_counts.get(cc, 0) + 1
        current_cidrs[cidr] = cc

    with LOCK:
        stats = load_stats()
        known = stats["known_cidrs"]
        first_run = len(known) == 0

        new_count = 0
        if not first_run:
            for cidr, cc in current_cidrs.items():
                if cidr not in known:
                    stats["events"].append({"ts": now, "cidr": cidr, "country": cc})
                    new_count += 1
        else:
            for cidr in current_cidrs:
                known[cidr] = now

        for cidr in current_cidrs:
            if cidr not in known:
                known[cidr] = now

        for cidr in list(known.keys()):
            if cidr not in current_cidrs:
                del known[cidr]

        last_ts = stats["snapshots"][-1]["ts"] if stats["snapshots"] else 0
        if new_count > 0 or (now - last_ts) >= 300:
            stats["snapshots"].append({
                "ts": now,
                "total_ips": len(entries),
                "total_addresses": addr_total,
                "new_ips": new_count,
                "by_country": country_counts,
            })
        save_stats(stats)


def backfill_events_from_cache(entries, cache):
    now = int(time.time())
    with LOCK:
        stats = load_stats()
        if stats.get("events"):
            return
        events = []
        for e in entries:
            info = cache.get(e["ip"]) or {}
            ts = int(info.get("updated") or now)
            mmdb = lookup_mmdb(e["ip"])
            cc = (mmdb or {}).get("country") or resolve_country_from_geo(info.get("country", "XX"), info.get("address", ""))
            events.append({"ts": ts, "cidr": e["cidr"], "country": cc, "estimated": True})
        stats["events"] = events[-15000:]
        save_stats(stats)


def build_stats_payload(bucket="1h", tz_name=None):
    tz_str = tz_name or TZ_NAME
    try:
        tz = ZoneInfo(tz_str)
    except Exception:
        try:
            tz = ZoneInfo("Europe/Paris")
            tz_str = "Europe/Paris"
        except Exception:
            tz = timezone.utc
            tz_str = "UTC"

    bucket_seconds = {"1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800}.get(bucket, 3600)
    fmt_map = {"1h": "%d/%m %Hh", "6h": "%d/%m %Hh", "24h": "%d/%m", "7d": "%Y-%m-%d"}
    label_fmt = fmt_map.get(bucket, "%d/%m %Hh")

    with LOCK:
        stats = load_stats()
        cache = load_cache()

    snapshots = stats.get("snapshots", [])
    events = stats.get("events", [])
    now = int(time.time())

    buckets = {}
    for s in snapshots:
        b_ts = (s["ts"] // bucket_seconds) * bucket_seconds
        row = buckets.setdefault(b_ts, {"ts": b_ts, "total_ips": s["total_ips"], "new_ips": 0, "by_country": s.get("by_country", {})})
        row["total_ips"] = max(row["total_ips"], s["total_ips"])
        row["new_ips"] += s.get("new_ips", 0)
        row["by_country"] = s.get("by_country", row["by_country"])

    trend = []
    for b_ts in sorted(buckets.keys())[-72:]:
        dt = datetime.fromtimestamp(b_ts, tz=timezone.utc).astimezone(tz)
        trend.append({
            "ts": b_ts,
            "label": dt.strftime(label_fmt),
            "total_ips": buckets[b_ts]["total_ips"],
            "new_ips": buckets[b_ts]["new_ips"],
        })

    hourly_total = [0] * 24
    hourly_by_country = {}
    day_country = {}
    for ev in events:
        dt = datetime.fromtimestamp(ev["ts"], tz=timezone.utc).astimezone(tz)
        cc = ev.get("country", "XX")
        h = dt.hour
        hourly_total[h] += 1
        hourly_by_country.setdefault(cc, [0] * 24)[h] += 1
        day_key = dt.strftime("%Y-%m-%d")
        day_country.setdefault(day_key, {})
        day_country[day_key][cc] = day_country[day_key].get(cc, 0) + 1

    day_night = []
    for cc, hours in hourly_by_country.items():
        day_sum = sum(hours[8:20])
        night_sum = sum(hours[0:8]) + sum(hours[20:24])
        total = day_sum + night_sum
        if total == 0:
            continue
        profile = "Jour" if day_sum > night_sum * 1.3 else ("Nuit" if night_sum > day_sum * 1.3 else "Mixte 24h")
        day_night.append({
            "country": cc,
            "day": day_sum,
            "night": night_sum,
            "total": total,
            "profile": profile,
            "night_pct": round(100.0 * night_sum / total, 1),
        })
    day_night.sort(key=lambda x: (-x["total"], x["country"]))

    days_sorted = sorted(day_country.keys())[-7:]
    daily_top_countries = sorted(
        {cc for d in days_sorted for cc in day_country[d].keys()},
        key=lambda cc: -sum(day_country[d].get(cc, 0) for d in days_sorted),
    )[:8]
    daily_series = {
        "days": days_sorted,
        "countries": {
            cc: [day_country[d].get(cc, 0) for d in days_sorted]
            for cc in daily_top_countries
        },
    }

    recent_1h = {}
    for ev in events:
        if now - ev["ts"] <= 3600:
            cc = ev.get("country", "XX")
            recent_1h[cc] = recent_1h.get(cc, 0) + 1

    current_cc = {}
    for v in cache.values():
        cc = (v.get("country") or "XX").upper()
        current_cc[cc] = current_cc.get(cc, 0) + 1

    burst_alerts = []
    for cc, cnt in sorted(recent_1h.items(), key=lambda x: -x[1]):
        if cnt >= 5:
            burst_alerts.append({"country": cc, "new_last_1h": cnt, "severity": "ELEVEE" if cnt >= 15 else "MODERE"})

    return {
        "tz": tz_str,
        "bucket": bucket,
        "events_count": len(events),
        "snapshots_count": len(snapshots),
        "trend": trend,
        "hourly_total": hourly_total,
        "hourly_by_country": hourly_by_country,
        "day_night": day_night,
        "daily_series": daily_series,
        "recent_1h": recent_1h,
        "burst_alerts": burst_alerts,
        "current_by_country": dict(sorted(current_cc.items(), key=lambda x: -x[1])[:12]),
    }


def stats_worker():
    while True:
        try:
            entries = extract_entries(NFT_FILE)
            with LOCK:
                cache = load_cache()
            record_stats_snapshot(entries, cache)
        except Exception:
            pass
        time.sleep(300)


class Handler(BaseHTTPRequestHandler):
    def send_json(self, code, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/stats.json":
            qs = parse_qs(parsed.query)
            bucket = qs.get("bucket", ["1h"])[0]
            tz_name = qs.get("tz", [TZ_NAME])[0]
            if qs.get("backfill", ["0"])[0] == "1":
                _entries = extract_entries(NFT_FILE)
                with LOCK:
                    _cache = load_cache()
                backfill_events_from_cache(_entries, _cache)
            self.send_json(200, build_stats_payload(bucket=bucket, tz_name=tz_name))
            return
        if parsed.path == "/api/map.json":
            qs = parse_qs(parsed.query)
            refresh = qs.get("refresh", ["0"])[0] == "1"
            retry_unknown = qs.get("retry_unknown", ["0"])[0] == "1"
            self.send_json(200, build_payload(refresh=refresh, retry_unknown=retry_unknown))
            return
        if parsed.path in ("/api/whois", "/api/rdap", "/api/mtr"):
            qs = parse_qs(parsed.query)
            target = qs.get("target", [""])[0]
            try:
                ip, cidr = sanitize_target(target)
            except ValueError as exc:
                self.send_json(400, {"error": str(exc)})
                return
            if parsed.path in ("/api/whois", "/api/rdap"):
                with LOCK:
                    cache = load_cache()
                    info = cache.get(ip)
                if needs_rdap_retry(info):
                    info = query_rdap(ip)
                    with LOCK:
                        cache[ip] = info
                        save_cache(cache)
                out = info.get("raw_text") or json.dumps(info, indent=2, ensure_ascii=False)
                rc = 1 if info.get("error") else 0
                self.send_json(200, {"target": cidr, "ip": ip, "rc": rc, "output": out, "rdap": info})
            else:
                rc, out = run_tool(["mtr", "-rwc", "3", ip], timeout=20)
                self.send_json(200, {"target": cidr, "ip": ip, "rc": rc, "output": out})
            return
        with open("/app/index.html", "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    threading.Thread(target=stats_worker, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
