"""Shodan enrichment.

Module is suffixed `_client` to avoid shadowing the third-party `shodan`
package, which is imported below.
"""
import datetime
import shodan

from config import SHODAN_SECRET
from utils import health
from utils.general import general_get_value_from_dictchain


def sh_search_ports(ip_address):
    try:
        api = shodan.Shodan(SHODAN_SECRET)
        results = api.host(ip_address)
        health.report("ok")
        return results
    except shodan.exception.APIError as e:
        health.report(health.classify_exception(e))
        return None


def sh_parse_relevant_fields_to_dict(sh_dict):
    try:
        if not sh_dict or "data" not in sh_dict.keys():
            return None
        wanted_data_dict = {"shodan": {}}
        sh_data_dict = sh_dict.get("data", [])
        last_update_time = datetime.datetime.strptime(
            general_get_value_from_dictchain(sh_dict, "last_update"),
            "%Y-%m-%dT%H:%M:%S.%f",
        ).strftime("%Y-%m-%d, %H:%M")
        wanted_data_dict["shodan"]["last_update"]         = last_update_time
        wanted_data_dict["shodan"]["country_code"]        = general_get_value_from_dictchain(sh_dict, "country_code")
        wanted_data_dict["shodan"]["domains"]             = general_get_value_from_dictchain(sh_dict, "domains")
        wanted_data_dict["shodan"]["general_ports"]       = general_get_value_from_dictchain(sh_dict, "ports")
        wanted_data_dict["shodan"]["specific_ports_dict"] = sh_parse_all_ports_to_dict(sh_data_dict)
        return wanted_data_dict
    except Exception as E:
        print(f"[-]SH: failed to parse response to string. Error: {E}")


def sh_parse_all_ports_to_dict(sh_data_dict):
    """Parse every port from Shodan data: service name, transport, timestamp, and extras."""
    try:
        result = {}
        for port_dict in sh_data_dict:
            port = port_dict.get("port")
            if port is None:
                continue
            pkey = str(port)

            # Service name: product value → "http" if http key present → "UNKNOWN"
            if port_dict.get("product"):
                service_name = port_dict["product"]
            elif "http" in port_dict:
                service_name = "http"
            else:
                service_name = "UNKNOWN"

            entry = {
                "service_name": service_name,
                "transport":    (port_dict.get("transport") or "").upper() or None,
                "timestamp":    port_dict.get("timestamp"),
            }

            # Port-specific extras (SSH / HTTP / HTTPS / RDP)
            if port == 22:
                entry["hash"]            = general_get_value_from_dictchain(port_dict, "hash")
                entry["ssh_fingerprint"] = general_get_value_from_dictchain(port_dict, "ssh", "fingerprint")
                entry["ssh_public_key"]  = general_get_value_from_dictchain(port_dict, "ssh", "key")
                entry["datalen"]         = sh_calc_data_len(general_get_value_from_dictchain(port_dict, "data") or "")
            elif port == 80:
                entry["title"]   = general_get_value_from_dictchain(port_dict, "http", "title")
                entry["datalen"] = sh_calc_data_len(general_get_value_from_dictchain(port_dict, "data") or "")
            elif port == 443:
                entry["hash"]                               = general_get_value_from_dictchain(port_dict, "hash")
                entry["ssl_certificate_expired"]            = general_get_value_from_dictchain(port_dict, "ssl", "cert", "expired")
                entry["ssl_certificate_issue_date"]         = sh_get_formatted_time(port_dict, "issued")
                entry["ssl_certificate_issue_expiry_date"]  = sh_get_formatted_time(port_dict, "expires")
                entry["ssl_certificate_fingerprint_sha1"]   = general_get_value_from_dictchain(port_dict, "ssl", "cert", "fingerprint", "sha1")
                entry["ssl_certificate_fingerprint_sha256"] = general_get_value_from_dictchain(port_dict, "ssl", "cert", "fingerprint", "sha256")
                entry["ssl_certificate_fingerprint_serial"] = general_get_value_from_dictchain(port_dict, "ssl", "cert", "serial")
                entry["datalen"]                            = sh_calc_data_len(general_get_value_from_dictchain(port_dict, "data") or "")
            elif port == 3389:
                entry["os"]  = general_get_value_from_dictchain(port_dict, "os")
                entry["isp"] = general_get_value_from_dictchain(port_dict, "isp")

            result[pkey] = entry

        return result if result else None
    except Exception as E:
        print(f"[-] SH: failed to parse port information. Error: {E}")
        return None


def sh_get_formatted_time(port_dict, key_to_check):
    if "ssl" in port_dict.keys():
        issued_formatted_date = datetime.datetime.strptime(port_dict["ssl"]["cert"][key_to_check], "%Y%m%d%H%M%S%z").strftime("%Y-%m-%d %H:%M:%S %Z")
        return issued_formatted_date
    else:
        return "N/A"


def sh_calc_data_len(data_from_dict):
    return len(data_from_dict)
