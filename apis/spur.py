"""Spur IP context enrichment (IPv4 only)."""
from utils import http

from config import SPUR_API_DOMAIN, SPUR_SECRET
from utils.errors import handle_error


def spur_get_ip_context(ip):
    try:
        return http.get(
            f"{SPUR_API_DOMAIN}/context/{ip}",
            headers={"Token": SPUR_SECRET},
        )
    except Exception as e:
        return handle_error("[-] Spur: lookup failed:", e, return_value=None)


def spur_parse_relevant_res_fields_to_dict(res):
    if res is None:
        return None
    if res.status_code == 404:
        return None
    if res.status_code != 200:
        print(f"[-] Spur: bad status code: {res.status_code}")
        return None
    try:
        data = res.json()
        client = data.get("client") or {}
        raw_tunnels = data.get("tunnels") or []
        tunnels = [
            {
                "type":      t.get("type", "N/A"),
                "operator":  t.get("operator", "N/A"),
                "anonymous": t.get("anonymous", "N/A"),
                "entries":   t.get("entries") or [],
            }
            for t in raw_tunnels
        ]
        is_vpn = any(t.get("type", "").upper() == "VPN" for t in raw_tunnels)
        return {
            "spur": {
                "is_vpn":           is_vpn,
                "as_number":        (data.get("as") or {}).get("number", "N/A"),
                "as_organization":  (data.get("as") or {}).get("organization", "N/A"),
                "organization":     data.get("organization", "N/A"),
                "infrastructure":   data.get("infrastructure", "N/A"),
                "tunnels":          tunnels,
                "services":         data.get("services") or [],
                "client_count":     client.get("count", "N/A"),
                "client_countries": client.get("countries", "N/A"),
                "client_spread":    client.get("spread", "N/A"),
                "client_types":     client.get("types") or [],
                "client_proxies":   client.get("proxies") or [],
                "client_behaviors": client.get("behaviors") or [],
            }
        }
    except Exception as e:
        print(f"[-] Spur: failed to parse response. Error: {e}")
        return None
