"""Team Cymru enrichment."""
import os
import time

import requests

from utils import http

from config import CM_API_DOMAIN, CM_SECRET
from utils.errors import safe_get
from utils.general import general_get_value_from_dictchain

# The /details endpoint returns the full communications (netflow) set, which for
# high-volume IPs — public resolvers, large CDNs — is several megabytes and takes
# the API 40-90s to build. That is well past the shared 20s default in utils.http,
# so Cymru gets its own budget; otherwise those IPs always read-timeout.
# Override with TRIAGR_CYMRU_TIMEOUT=<seconds>.
_CM_TIMEOUT = float(os.environ.get("TRIAGR_CYMRU_TIMEOUT", "120"))


def cm_get_foundation_res(ip, ioc_type):
    if ioc_type != "ipv4":
        return None
    # Brief pace: both Cymru targets fire at once from the orchestrator.
    time.sleep(4)
    CM_HEADERS = {"Authorization": f"Token {CM_SECRET}"}
    foundation_params = {"ips": ip}
    try:
        cm_foundation_res = http.get(f"{CM_API_DOMAIN}/api/scout/ip/foundation", headers=CM_HEADERS,
                                     params=foundation_params, timeout=_CM_TIMEOUT)
        return cm_foundation_res.json()
    except requests.exceptions.RequestException as e:
        print(f"[-] Cymru: foundation lookup failed for {ip}: {type(e).__name__}")
        return None


def cm_main_parse_foundation_res(foundation_res):
    if foundation_res and not "error_message" in foundation_res.keys():
        data_dicts = safe_get(foundation_res, "data", [])
        foundation_relevant_data_dict = {}
        foundation_relevant_data_dict["foundation"] = {}
        if isinstance(data_dicts, list) and len(data_dicts) == 1:
            data_dicts = data_dicts[0]
            foundation_relevant_data_dict["insights"] = cm_parse_foundationres_insights(general_get_value_from_dictchain(data_dicts, "insights"))
            return foundation_relevant_data_dict
        elif isinstance(data_dicts, list) and len(data_dicts) > 1:
            count = 0
            for data_dict in data_dicts:
                foundation_relevant_data_dict["foundation"][count] = {}
                foundation_relevant_data_dict["foundation"][count]["insights"] = cm_parse_foundationres_insights(general_get_value_from_dictchain(data_dict, "insights"))
                count += 1
            return foundation_relevant_data_dict
    else:
        return {"insights": None}


def cm_parse_foundationres_insights(foundation_insights_dict):
    total_insights_dict = {}
    total_insights_dict["overall_rating"] = safe_get(foundation_insights_dict, "overall_rating")
    if not safe_get(foundation_insights_dict, "insights"):
        total_insights_dict["overall_rating"] = None
        return total_insights_dict
    elif len(safe_get(foundation_insights_dict, "insights", [])) == 1:
        insight = safe_get(foundation_insights_dict, "insights")[0]
        total_insights_dict["rating"] = general_get_value_from_dictchain(insight, "rating")
        total_insights_dict["message"] = general_get_value_from_dictchain(insight, "message")
        return total_insights_dict
    elif len(safe_get(foundation_insights_dict, "insights", [])) > 1:
        count = 0
        for insight_dict in safe_get(foundation_insights_dict, "insights", []):
            total_insights_dict[count] = {}
            total_insights_dict[count]["rating"] = general_get_value_from_dictchain(insight_dict, "rating")
            total_insights_dict[count]["message"] = general_get_value_from_dictchain(insight_dict, "message")
            count += 1
        return total_insights_dict


def cm_get_ip_details_res(ip, ioc_type):
    if ioc_type != "ipv4":
        return None
    CM_HEADERS = {"Authorization": f"Token {CM_SECRET}"}
    # No 'sections' filter — the default response includes all sections,
    # plus 'communications' and 'identity' which are only returned when
    # no section filter is applied.
    ip_details_params = {"ip": ip}
    try:
        cm_ipdetails_res = http.get(f"{CM_API_DOMAIN}/api/scout/ip/{ip}/details", headers=CM_HEADERS,
                                    params=ip_details_params, timeout=_CM_TIMEOUT)
        return cm_ipdetails_res.json()
    except requests.exceptions.ReadTimeout:
        print(f"[-] Cymru: details lookup for {ip} exceeded {_CM_TIMEOUT:.0f}s - skipping Cymru details "
              f"for this IOC.\n"
              f"    High-volume IPs return a very large netflow set; raise it with "
              f"TRIAGR_CYMRU_TIMEOUT=<seconds> if you need this data.")
        return None
    except requests.exceptions.RequestException as e:
        print(f"[-] Cymru: details lookup failed for {ip}: {type(e).__name__}")
        return None


def cm_main_parse_ip_details_res(ip_details_res):
    if ip_details_res:
        cm_relevant_ipinfo_details_dict = {}
        cm_relevant_ipinfo_details_dict["ipdetails"] = {}
        cm_relevant_ipinfo_details_dict["ipdetails"]["summary"] = {}
        cm_relevant_ipinfo_details_dict["ipdetails"]["summary"]["start_date"] = general_get_value_from_dictchain(ip_details_res, "summary", "start_date")
        cm_relevant_ipinfo_details_dict["ipdetails"]["summary"]["end_date"] = general_get_value_from_dictchain(ip_details_res, "summary", "end_date")
        cm_relevant_ipinfo_details_dict["ipdetails"]["summary"]["reverse_hostnames"] = general_get_value_from_dictchain(ip_details_res, "summary", "reverse_hostnames")
        summary_tags = general_get_value_from_dictchain(ip_details_res, "summary", "tags") or []
        cm_relevant_ipinfo_details_dict["ipdetails"]["summary"]["is_vpn"] = _cymru_summary_has_tag(summary_tags, "vpn")
        cm_relevant_ipinfo_details_dict["ipdetails"]["summary"]["is_tor"] = _cymru_summary_has_tag(summary_tags, "tor")
        cm_relevant_ipinfo_details_dict["ipdetails"]["summary"]["vpn_operator"] = _cymru_vpn_operator(summary_tags)
        cm_relevant_ipinfo_details_dict["ipdetails"]["summary"]["tags_flat"] = _flatten_tags(summary_tags)
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"] = {}
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["asn"] = general_get_value_from_dictchain(ip_details_res, "whois", "asn")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["cidr"] = general_get_value_from_dictchain(ip_details_res, "whois", "cidr")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["as_name"] = general_get_value_from_dictchain(ip_details_res, "whois", "as_name")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["description"] = general_get_value_from_dictchain(ip_details_res, "whois", "description")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["city"] = general_get_value_from_dictchain(ip_details_res, "whois", "city")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["address"] = general_get_value_from_dictchain(ip_details_res, "whois", "address")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["about_role"] = general_get_value_from_dictchain(ip_details_res, "whois", "about_contact_role")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["about_person"] = general_get_value_from_dictchain(ip_details_res, "whois", "about_contact_person")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["about_email"] = general_get_value_from_dictchain(ip_details_res, "whois", "about_contact_email")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["about_phone"] = general_get_value_from_dictchain(ip_details_res, "whois", "about_contact_phone")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["about_city"] = general_get_value_from_dictchain(ip_details_res, "whois", "about_contact_city")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["about_address"] = general_get_value_from_dictchain(ip_details_res, "whois", "about_contact_address")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["admin_role"] = general_get_value_from_dictchain(ip_details_res, "whois", "admin_contact_role")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["admin_person"] = general_get_value_from_dictchain(ip_details_res, "whois", "admin_contact_person")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["admin_email"] = general_get_value_from_dictchain(ip_details_res, "whois", "admin_contact_email")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["admin_phone"] = general_get_value_from_dictchain(ip_details_res, "whois", "admin_contact_phone")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["admin_city"] = general_get_value_from_dictchain(ip_details_res, "whois", "admin_contact_city")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["admin_address"] = general_get_value_from_dictchain(ip_details_res, "whois", "admin_contact_address")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["tech_role"] = general_get_value_from_dictchain(ip_details_res, "whois", "tech_contact_role")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["tech_person"] = general_get_value_from_dictchain(ip_details_res, "whois", "tech_contact_person")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["tech_email"] = general_get_value_from_dictchain(ip_details_res, "whois", "tech_contact_email")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["tech_phone"] = general_get_value_from_dictchain(ip_details_res, "whois", "tech_contact_phone")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["tech_city"] = general_get_value_from_dictchain(ip_details_res, "whois", "tech_contact_city")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["tech_address"] = general_get_value_from_dictchain(ip_details_res, "whois", "tech_contact_address")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["org_name"] = general_get_value_from_dictchain(ip_details_res, "whois", "org_name")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["org_email"] = general_get_value_from_dictchain(ip_details_res, "whois", "org_email")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["org_phone"] = general_get_value_from_dictchain(ip_details_res, "whois", "org_phone")
        cm_relevant_ipinfo_details_dict["ipdetails"]["whois"]["org_address"] = general_get_value_from_dictchain(ip_details_res, "whois", "org_address")
        cm_relevant_ipinfo_details_dict["ipdetails"]["fingerprints"] = {}
        cm_relevant_ipinfo_details_dict["ipdetails"]["fingerprints"] = cm_parse_ipdetails_fingerprints_information_to_dict(general_get_value_from_dictchain(ip_details_res, "fingerprints", "fingerprints"))
        cm_relevant_ipinfo_details_dict["ipdetails"]["pdns"] = {}
        cm_relevant_ipinfo_details_dict["ipdetails"]["pdns"] = cm_parse_ipdetails_get_pdns_information(general_get_value_from_dictchain(ip_details_res, "pdns", "pdns"))
        cm_relevant_ipinfo_details_dict["ipdetails"]["ports_info"] = {}
        cm_relevant_ipinfo_details_dict["ipdetails"]["ports_info"] = cm_parse_ipdetails_openports_info_to_dict(general_get_value_from_dictchain(ip_details_res, "open_ports", "open_ports"))
        cm_relevant_ipinfo_details_dict["ipdetails"]["x509"] = general_get_value_from_dictchain(ip_details_res, "x509")
        cm_relevant_ipinfo_details_dict["ipdetails"]["communications"] = cm_parse_communications(
            general_get_value_from_dictchain(ip_details_res, "communications")
        )
        return cm_relevant_ipinfo_details_dict
    else:
        return {"summary": None, "whois": None, "fingerprints": None, "pdns": None, "ports_info": None, "x509": None}


def cm_parse_ipdetails_get_pdns_information(pdns_list):
    pdns_dict = {}
    if pdns_list is None:
        return None
    elif len(pdns_list) == 1:
        pdns_list = pdns_list[0]
        pdns_dict["first_seen"] = general_get_value_from_dictchain(pdns_list, "first_seen")
        pdns_dict["last_seen"] = general_get_value_from_dictchain(pdns_list, "last_seen")
        pdns_dict["dns_type"] = general_get_value_from_dictchain(pdns_list, "type")
        pdns_dict["registrar"] = general_get_value_from_dictchain(pdns_list, "registrar")
        pdns_dict["root_server"] = general_get_value_from_dictchain(pdns_list, "root")
        pdns_dict["ptr"] = general_get_value_from_dictchain(pdns_list, "domain")
        pdns_dict["domain_created"] = general_get_value_from_dictchain(pdns_list, "domain_created")
        pdns_dict["domain_expires"] = general_get_value_from_dictchain(pdns_list, "domain_expires")
        pdns_dict["distinct_ips"] = general_get_value_from_dictchain(pdns_list, "distinct_ips")
        pdns_dict["event_count"] = general_get_value_from_dictchain(pdns_list, "event_count")
        pdns_dict["active_days"] = general_get_value_from_dictchain(pdns_list, "active_days")
        pdns_dict["tags"] = general_get_value_from_dictchain(pdns_list, "tags")
        return pdns_dict
    elif len(pdns_list) > 1:
        count = 0
        for pdns_single_dict in pdns_list:
            pdns_dict[count] = {}
            pdns_dict[count]["first_seen"] = general_get_value_from_dictchain(pdns_single_dict, "first_seen")
            pdns_dict[count]["last_seen"] = general_get_value_from_dictchain(pdns_single_dict, "last_seen")
            pdns_dict[count]["dns_type"] = general_get_value_from_dictchain(pdns_single_dict, "type")
            pdns_dict[count]["registrar"] = general_get_value_from_dictchain(pdns_single_dict, "registrar")
            pdns_dict[count]["root_server"] = general_get_value_from_dictchain(pdns_single_dict, "root")
            pdns_dict[count]["ptr"] = general_get_value_from_dictchain(pdns_single_dict, "domain")
            pdns_dict[count]["domain_created"] = general_get_value_from_dictchain(pdns_single_dict, "domain_created")
            pdns_dict[count]["domain_expires"] = general_get_value_from_dictchain(pdns_single_dict, "domain_expires")
            pdns_dict[count]["distinct_ips"] = general_get_value_from_dictchain(pdns_single_dict, "distinct_ips")
            pdns_dict[count]["event_count"] = general_get_value_from_dictchain(pdns_single_dict, "event_count")
            pdns_dict[count]["active_days"] = general_get_value_from_dictchain(pdns_single_dict, "active_days")
            pdns_dict[count]["tags"] = general_get_value_from_dictchain(pdns_single_dict, "tags")
            count += 1
        return pdns_dict


def cm_parse_ipdetails_openports_info_to_dict(openports_list):
    seen_ports = set()

    if openports_list:
        total_port_dict = {}
        count = 0

        for port_dict in openports_list:

            if port_dict["port"] in seen_ports:
                continue

            seen_ports.add(port_dict["port"])

            total_port_dict[count] = {}
            total_port_dict[count]["protocol_type"] = general_get_value_from_dictchain(port_dict, "protocol_text")
            total_port_dict[count]["port_number"] = general_get_value_from_dictchain(port_dict, "port")
            total_port_dict[count]["first_seen"] = general_get_value_from_dictchain(port_dict, "first_seen")
            total_port_dict[count]["last_seen"] = general_get_value_from_dictchain(port_dict, "last_seen")
            total_port_dict[count]["service"] = general_get_value_from_dictchain(port_dict, "service")
            total_port_dict[count]["banner_sha1"] = general_get_value_from_dictchain(port_dict, "banner_sha1")
            total_port_dict[count]["tags_list"] = cm_parse_ipdetails_openports_taginfo_to_list(
                general_get_value_from_dictchain(port_dict, "tags")
            )

            count += 1

        return total_port_dict

    else:
        return None


def cm_parse_ipdetails_openports_taginfo_to_list(tags_list):
    if tags_list:
        names = []
        for tag in tags_list:
            names.append(tag["name"])
            if tag["children"] is not None:
                names.extend(cm_parse_ipdetails_openports_taginfo_to_list(tag["children"]))
        return names
    else:
        return None


def cm_parse_ipdetails_fingerprints_information_to_dict(fingerprint_list):
    fingerprint_total_dict = {}
    if fingerprint_list is None:
        return None
    elif len(fingerprint_list) == 1:
        fingerprint_list = fingerprint_list[0]
        fingerprint_total_dict["ip_address"] = general_get_value_from_dictchain(fingerprint_list, "ip")
        fingerprint_total_dict["fingerprint_type"] = general_get_value_from_dictchain(fingerprint_list, "type")
        fingerprint_total_dict["port"] = general_get_value_from_dictchain(fingerprint_list, "port")
        fingerprint_total_dict["fingerprint_value"] = general_get_value_from_dictchain(fingerprint_list, "fingerprint")
        fingerprint_total_dict["first_seen"] = general_get_value_from_dictchain(fingerprint_list, "first_seen")
        fingerprint_total_dict["last_seen"] = general_get_value_from_dictchain(fingerprint_list, "last_seen")
        fingerprint_total_dict["distinct_ips"] = general_get_value_from_dictchain(fingerprint_list, "distinct_ips")
        fingerprint_total_dict["event_count"] = general_get_value_from_dictchain(fingerprint_list, "event_count")
        return fingerprint_total_dict
    elif len(fingerprint_list) > 1:
        count = 0
        for fingerprint_dict in fingerprint_list:
            if general_get_value_from_dictchain(fingerprint_dict, "distinct_ips") > 1000 or general_get_value_from_dictchain(fingerprint_dict, "distinct_ips") < 5:
                pass
            else:
                fingerprint_total_dict[count] = {}
                fingerprint_total_dict[count]["ip_address"] = general_get_value_from_dictchain(fingerprint_dict, "ip")
                fingerprint_total_dict[count]["fingerprint_type"] = general_get_value_from_dictchain(fingerprint_dict, "type")
                fingerprint_total_dict[count]["port"] = general_get_value_from_dictchain(fingerprint_dict, "port")
                fingerprint_total_dict[count]["fingerprint_value"] = general_get_value_from_dictchain(fingerprint_dict, "fingerprint")
                fingerprint_total_dict[count]["first_seen"] = general_get_value_from_dictchain(fingerprint_dict, "first_seen")
                fingerprint_total_dict[count]["last_seen"] = general_get_value_from_dictchain(fingerprint_dict, "last_seen")
                fingerprint_total_dict[count]["distinct_ips"] = general_get_value_from_dictchain(fingerprint_dict, "distinct_ips")
                fingerprint_total_dict[count]["event_count"] = general_get_value_from_dictchain(fingerprint_dict, "event_count")
                count += 1
        return fingerprint_total_dict


def _cymru_summary_has_tag(tags_list, tag_name):
    """Return True if tag_name appears at top level of a Cymru summary tags list."""
    if not tags_list:
        return False
    return any(
        isinstance(t, dict) and t.get("name", "").lower() == tag_name.lower()
        for t in tags_list
    )


def _cymru_vpn_operator(tags_list):
    """Return the first child name under the 'vpn' tag (e.g. 'protonvpn'), uppercased."""
    if not tags_list:
        return None
    for t in tags_list:
        if isinstance(t, dict) and t.get("name", "").lower() == "vpn":
            for child in (t.get("children") or []):
                if isinstance(child, dict) and child.get("name"):
                    return child["name"].upper()
    return None


def _flatten_tags(tags_list):
    """Recursively collect tag names (parent + children) into a flat list."""
    names = []
    if not tags_list:
        return names
    for tag in tags_list:
        if not isinstance(tag, dict):
            continue
        name = tag.get("name")
        if name:
            names.append(name)
        children = tag.get("children")
        if children:
            names.extend(_flatten_tags(children))
    return names


def cm_parse_communications(comms_dict):
    """Parse the communications block into a compact summary.

    Returns:
        {
          "event_count": int,
          "peers": [
            {
              "peer_ip":      str,
              "proto":        str,   # ICMP / TCP / UDP
              "country":      str,   # first country code
              "org":          str,
              "peer_tags":    [str],
              "dst_min_port":      int | None,   # destination (peer-side) min port
              "dst_max_port":      int | None,   # destination (peer-side) max port
              "top_services":      [str],        # named services targeted (e.g. ssh, http)
              "local_unique_ports": int | None,  # number of unique source ports used locally
              "event_count":       int,
              "first_seen":        str,
              "last_seen":         str,
            }, ...
          ]
        }
    or None if no data.
    """
    if not comms_dict or not isinstance(comms_dict, dict):
        return None

    event_count = comms_dict.get("event_count")
    raw_peers   = comms_dict.get("peers") or []
    if not event_count and not raw_peers:
        return None

    # Sort by event_count descending, keep top 8
    sorted_peers = sorted(raw_peers, key=lambda p: p.get("event_count", 0), reverse=True)[:8]

    parsed_peers = []
    for p in sorted_peers:
        peer = p.get("peer") or {}
        as_info = (peer.get("as_info") or [{}])[0]
        whois   = peer.get("whois") or {}
        org = (whois.get("org_name") or as_info.get("as_name") or "")
        country = (peer.get("country_codes") or [""])[0]
        # Use peer-side (destination) ports — these are the ports the queried IP
        # was communicating TO, which is meaningful for scanner / threat intel.
        # local.min_port / local.max_port are ephemeral source ports (useless).
        dst_min_p = peer.get("min_port")
        dst_max_p = peer.get("max_port")
        # Named services from the peer side (e.g. ssh, http, websm)
        top_svcs = [
            s.get("service_name")
            for s in (peer.get("top_services") or [])[:4]
            if s.get("service_name")
        ]
        # Number of unique source ports used on the local (queried IP) side
        local           = p.get("local") or {}
        local_unique_ports = local.get("unique_ports")
        local_min_p     = local.get("min_port")
        local_max_p     = local.get("max_port")
        # Determine role using three corroborating signals:
        #   1. few unique local ports (fixed listening vs many ephemeral source ports)
        #   2. local port range is narrow (single or near-single listening port)
        #   3. peer's port range is high-ephemeral (peer is the initiating client)
        local_ports_fixed    = (local_min_p is not None and local_max_p is not None
                                and (local_max_p - local_min_p) < 10)
        peer_ports_ephemeral = dst_min_p is not None and dst_min_p > 32768
        few_local_ports      = local_unique_ports is not None and local_unique_ports < 20
        is_server_role       = few_local_ports and (local_ports_fixed or peer_ports_ephemeral)
        parsed_peers.append({
            "peer_ip":            peer.get("ip", ""),
            "proto":              p.get("proto_text", ""),
            "country":            country,
            "org":                org,
            "peer_tags":          _flatten_tags(peer.get("tags")),
            "dst_min_port":       dst_min_p if dst_min_p else None,
            "dst_max_port":       dst_max_p if dst_max_p else None,
            "local_min_port":     local_min_p,
            "local_max_port":     local_max_p,
            "is_server_role":     is_server_role,
            "top_services":       top_svcs,
            "local_unique_ports": local_unique_ports,
            "event_count":        p.get("event_count", 0),
            "first_seen":         p.get("first_seen", ""),
            "last_seen":          p.get("last_seen", ""),
        })

    return {
        "event_count": event_count,
        "peers":       parsed_peers,
    }


def cm_combine_parsed_dicts(dict1, dict2):
    if not dict1:
        dict1 = {}
        dict1["foundation"] = None
    if not dict2:
        dict2 = {}
        dict2["ipdetails"] = None
    combined_dict = {}
    combined_dict.update(dict1)
    combined_dict.update(dict2)
    return combined_dict
