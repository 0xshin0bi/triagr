"""Censys Search 2.0 host lookup.

Uses the `censys` Python SDK (not censys-platform).
Only fires for IPv4 addresses.
"""
from config import CENSYS_OLD_API_ID, CENSYS_OLD_API_SECRET
from utils import health


# ── API call ─────────────────────────────────────────────────────────────────

def censys_get_host(ip):
    """Return raw Censys host view dict for *ip*, or None on any error."""
    try:
        from censys.search import CensysHosts
        h = CensysHosts(api_id=CENSYS_OLD_API_ID, api_secret=CENSYS_OLD_API_SECRET)
        res = h.view(ip)
        health.report("ok")
        return res
    except Exception as e:
        health.report(health.classify_exception(e))
        print(f"[-] Censys: request failed — {e}")
        return None


# ── parser ───────────────────────────────────────────────────────────────────

def censys_parse_host(raw):
    """Extract ports, service details, identity, and timestamps from a raw host dict.

    Returns a dict shaped as:
        {
          "censys": {
            "ports":            [80, 443, 22, ...],
            "service_details":  {"80": {"service_name": "HTTP", "transport": "TCP",
                                        "observed_at": "2024-07-03"}, ...},
            "country_code":     "US",
            "country":          "United States",
            "asn":              15169,
            "as_org":           "Google LLC",
            "bgp_prefix":       "8.8.8.0/24",
            "last_updated_at":  "2026-05-28T...",
          }
        }
    """
    if not raw:
        return None

    c = {}

    # ── ports + services ─────────────────────────────────────────────────────
    services = raw.get("services") or []
    ports = []
    service_details = {}
    for svc in services:
        if not isinstance(svc, dict):
            continue
        port = svc.get("port")
        if port is None:
            continue
        if port not in ports:
            ports.append(port)
        service_details[str(port)] = {
            "service_name":       svc.get("service_name") or "",
            "transport_protocol": svc.get("transport_protocol") or "",
            "observed_at":        (svc.get("observed_at") or "")[:10],
        }
    if ports:
        c["ports"] = ports
    if service_details:
        c["service_details"] = service_details

    # ── location ─────────────────────────────────────────────────────────────
    loc = raw.get("location") or {}
    if loc.get("country_code"):
        c["country_code"] = loc["country_code"]
    if loc.get("country"):
        c["country"] = loc["country"]

    # ── autonomous system ────────────────────────────────────────────────────
    asn_info = raw.get("autonomous_system") or {}
    if asn_info.get("asn"):
        c["asn"] = asn_info["asn"]
    # prefer description (e.g. "GOOGLE") over name (e.g. "AS15169")
    org = asn_info.get("description") or asn_info.get("name")
    if org:
        c["as_org"] = org
    if asn_info.get("bgp_prefix"):
        c["bgp_prefix"] = asn_info["bgp_prefix"]

    # ── timestamp ────────────────────────────────────────────────────────────
    if raw.get("last_updated_at"):
        c["last_updated_at"] = raw["last_updated_at"]

    if not c:
        return None
    return {"censys": c}
