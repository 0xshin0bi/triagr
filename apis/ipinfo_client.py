"""IPInfo enrichment.

Module is suffixed `_client` to avoid shadowing the third-party `ipinfo`
package, which is imported below.
"""
import ipinfo

from config import II_SECRET
from utils import health
from utils.errors import handle_error


def ii_get_attribute_safe(obj, attribute, default="N/A"):
    if type(obj) is dict:
        try:
            if attribute in obj.keys():
                return obj.get(attribute)
            else:
                return "N/A"
        except AttributeError:
            return default
    else:
        return False


def ii_get_relevant_info(ip_addr):
    relevant_dict = {}
    relevant_dict["ipinfo"] = {}
    handler = ipinfo.getHandler(II_SECRET)
    ip_address = ip_addr
    try:
        details = handler.getDetails(ip_address)
        health.report("ok")
    except Exception as E:
        health.report(health.classify_exception(E))
        return handle_error("[-] IPINFO: failed to retrieve details:", E, return_value=None)
    relevant_dict["ipinfo"]["ip_address"] = ii_get_attribute_safe(details, "ip")
    relevant_dict["ipinfo"]["country"] = ii_get_attribute_safe(details, "country", "N/A")
    relevant_dict["ipinfo"]["hostname"] = ii_get_attribute_safe(details, "hostname", "N/A")
    if hasattr(details, "asn"):
        relevant_dict["ipinfo"]["company_name"] = ii_get_attribute_safe(details.asn, "name", "N/A")
        relevant_dict["ipinfo"]["domain"] = ii_get_attribute_safe(details.asn, "domain", "N/A")
        relevant_dict["ipinfo"]["cidr"] = ii_get_attribute_safe(details.asn, "route", "N/A")
    else:
        relevant_dict["ipinfo"]["company_name"] = "N/A"
        relevant_dict["ipinfo"]["domain"] = "N/A"
        relevant_dict["ipinfo"]["cidr"] = "N/A"

    if hasattr(details, "privacy"):
        relevant_dict["ipinfo"]["ishosting"] = ii_get_attribute_safe(details.privacy, "hosting", "N/A")
        relevant_dict["ipinfo"]["isproxy"] = ii_get_attribute_safe(details.privacy, "proxy", "N/A")
        relevant_dict["ipinfo"]["isrelay"] = ii_get_attribute_safe(details.privacy, "relay", "N/A")
        relevant_dict["ipinfo"]["service_name"] = ii_get_attribute_safe(details.privacy, "service", "N/A")
        relevant_dict["ipinfo"]["istor"] = ii_get_attribute_safe(details.privacy, "tor", "N/A")
        relevant_dict["ipinfo"]["isvpn"] = ii_get_attribute_safe(details.privacy, "vpn", "N/A")
    else:
        relevant_dict["ipinfo"]["ishosting"] = "N/A"
        relevant_dict["ipinfo"]["isproxy"] = "N/A"
        relevant_dict["ipinfo"]["isrelay"] = "N/A"
        relevant_dict["ipinfo"]["service_name"] = "N/A"
        relevant_dict["ipinfo"]["istor"] = "N/A"
        relevant_dict["ipinfo"]["isvpn"] = "N/A"
    return relevant_dict
