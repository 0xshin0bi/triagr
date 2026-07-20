"""VirusTotal enrichment (file, ip, and file-relations)."""
import time
import threading
import requests

from config import VT_API_DOMAIN
from utils.errors import safe_get
from utils.general import general_convert_unix_timestamp, general_modify_string
from utils import http


def vt_ip_get_ip_information(secret, ip):
    headers = {"x-apikey": secret}
    return http.get(f'{VT_API_DOMAIN}/api/v3/ip_addresses/{ip}', headers=headers).json()


def vt_file_get_attribute_safe(obj, attribute, default="N/A"):
    if type(obj) is dict:
        try:
            if attribute in obj.keys():
                return obj.get(attribute)
            else:
                return default
        except AttributeError:
            return default
    else:
        return None


def vt_file_parse_relevant_information(vt_res):
    if "error" in vt_res.keys():
        return None
    else:
        try:
            vt_dict = {}
            attributes_dict = safe_get(safe_get(vt_res, "data", {}), "attributes", {})
            vt_dict["vt_file"] = {}
            exiftools_dict = attributes_dict.get("exiftool") or {}
            signature_dict = attributes_dict.get("signature_info", None)
            threat_severity_dict = attributes_dict.get("threat_severity", None)
            # --------------------------------------------------------------
            vt_dict["vt_file"]["names"] = attributes_dict.get("names", "NA")[:5]
            vt_dict["vt_file"]["first_submitted"] = general_convert_unix_timestamp(attributes_dict.get("first_submission_date"))
            vt_dict["vt_file"]["last_submitted"] = general_convert_unix_timestamp(attributes_dict.get("last_submission_date"))
            vt_dict["vt_file"]["last_analyzed"] = general_convert_unix_timestamp(attributes_dict.get("last_analysis_date"))
            vt_dict["vt_file"]["times_submitted"] = attributes_dict.get("times_submitted", "NA")
            vt_dict["vt_file"]["unique_sources"] = attributes_dict.get("unique_sources", "NA")
            vt_dict["vt_file"]["type_tags"] = attributes_dict.get("type_tags", "NA")
            vt_dict["vt_file"]["md5"] = attributes_dict.get("md5")
            vt_dict["vt_file"]["sha1"] = attributes_dict.get("sha1")
            vt_dict["vt_file"]["sha256"] = attributes_dict.get("sha256")
            last_analysis_results = attributes_dict.get("last_analysis_results", {})
            vt_engine_score = vt_calculate_engine_score(last_analysis_results)
            vt_dict["vt_file"]["vt_engine_score"] = vt_engine_score
            vt_dict["vt_file"]["vt_engine_total"] = len(last_analysis_results)
            vt_dict["vt_file"]["threat_severity_level"] = vt_file_get_attribute_safe(threat_severity_dict, "threat_severity_level")
            vt_dict["vt_file"]["file_size_in_mb"] = vt_bytes_to_mb(attributes_dict.get("size", "NA"))
            vt_dict["vt_file"]["type_description"] = attributes_dict.get("type_description", "NA")
            vt_dict["vt_file"]["file_description"] = exiftools_dict.get("FileDescription", "NA")
            vt_dict["vt_file"]["mimetype"] = exiftools_dict.get("MIMEType", "NA")
            vt_dict["vt_file"]["subsystem"] = exiftools_dict.get("Subsystem", "NA")
            if "tags" in attributes_dict.keys():
                vt_dict["vt_file"]["tags"] = attributes_dict.get("tags", "NA")
            else:
                vt_dict["vt_file"]["tags"] = "NA"
            if signature_dict:
                vt_dict["vt_file"]["signature_verified"] = signature_dict.get("verified", "NA")
                vt_dict["vt_file"]["signature_description"] = signature_dict.get("description", "NA")
            else:
                vt_dict["vt_file"]["signature_verified"] = "NA"
                vt_dict["vt_file"]["signature_description"] = "NA"
            if "crowdsourced_yara_results" in attributes_dict.keys():
                crowdsourced_yara_information_dict = vt_get_crowdsourced_yara_information_dict(attributes_dict["crowdsourced_yara_results"])
                vt_dict["vt_file"]["crowdsourced_yara_information_dict"] = crowdsourced_yara_information_dict
            else:
                vt_dict["vt_file"]["crowdsourced_yara_information_dict"] = "NA"
            if "pe_info" in attributes_dict.keys():
                pe_section_dict = vt_get_pe_section_information(safe_get(safe_get(attributes_dict, "pe_info", {}), "sections", []))
                vt_dict["vt_file"]["pe_section_info"] = pe_section_dict
            else:
                vt_dict["vt_file"]["pe_section_info"] = "NA"
            if "packers" in attributes_dict.keys():
                vt_dict["vt_file"]["file_packers"] = attributes_dict.get("packers")
            else:
                vt_dict["vt_file"]["file_packers"] = "NA"
            return vt_dict

        except Exception:
            print("[-]VT: Failed to parse relevant file information")


def vt_file_relation_get_res(secret: str, hash: str):
    headers = {"x-apikey": secret}
    return http.get(f'{VT_API_DOMAIN}/api/v3/files/{hash}?relationships=contacted_domains,contacted_ips,contacted_urls,embedded_domains,embedded_ips,embedded_urls,itw_domains,itw_ips,itw_urls,clues,related_reports,related_threat_actors,associations&limit=50', headers=headers).json()


def vt_file_relation_is_specific_relation_dict_empty(specific_relation_dict: dict):
    if len(specific_relation_dict["data"]) == 0:
        return True
    return False


def _fetch_association_details(items, secret):
    """Fetch /collections/{id} for each association item in parallel.

    Filters to malware-family collections only.
    Returns (malware_names: list|None, malware_roles: list|None).
    """
    if not items or not secret:
        return None, None
    malware_names = []
    malware_roles = []
    lock = threading.Lock()

    def _fetch_one(item):
        cid = item.get("id")
        if not cid:
            return
        try:
            headers = {"x-apikey": secret}
            r = http.get(
                f"{VT_API_DOMAIN}/api/v3/collections/{cid}",
                headers=headers,
            ).json()
            if "error" in r:
                return
            attrs = ((r.get("data") or {}).get("attributes") or {})
            if attrs.get("collection_type") != "malware-family":
                return
            name = attrs.get("name")
            roles = [
                role.get("value")
                for role in (attrs.get("malware_roles") or [])
                if isinstance(role, dict) and role.get("value")
            ]
            with lock:
                if name and name not in malware_names:
                    malware_names.append(name)
                for role in roles:
                    if role not in malware_roles:
                        malware_roles.append(role)
        except Exception:
            pass

    threads = [
        threading.Thread(target=_fetch_one, args=(item,))
        for item in items[:10]
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    return (malware_names if malware_names else None,
            malware_roles if malware_roles else None)


def _vt_fetch_object_associations(secret, object_type, object_id):
    """Fetch the associations relationship for an IP or domain object.

    Called as a separate request rather than bundled into the main relationship
    URL — an invalid relationship name causes a 400 that wipes all other
    relationship data in a combined response.
    Returns the raw data list, or None on any error / empty result.
    """
    try:
        headers = {"x-apikey": secret}
        r = http.get(
            f"{VT_API_DOMAIN}/api/v3/{object_type}/{object_id}?relationships=associations",
            headers=headers,
        ).json()
        if "error" in r:
            return None
        rels = safe_get(safe_get(r, "data", {}), "relationships", {}) or {}
        assoc = rels.get("associations")
        if not isinstance(assoc, dict):
            return None
        items = assoc.get("data") or []
        return items if items else None
    except Exception:
        return None


def _vt_fetch_resolutions(secret, object_type, object_id, limit=40):
    """Fetch DNS resolutions for an IP or domain via the dedicated relationship
    endpoint.

    The combined ``?relationships=resolutions`` response returns resolution
    items without their attributes, so ``date`` / ``host_name`` / ``ip_address``
    require this separate call (same reasoning as _vt_fetch_object_associations).

    Returns a list of ``{host_name, ip_address, date}`` dicts (date as
    ``YYYY-MM-DD``, the last time the resolution was observed), or None.
    """
    try:
        headers = {"x-apikey": secret}
        r = http.get(
            f"{VT_API_DOMAIN}/api/v3/{object_type}/{object_id}/resolutions?limit={limit}",
            headers=headers,
        ).json()
        if "error" in r:
            return None
        items = r.get("data") or []
        result = []
        for item in items:
            attrs = item.get("attributes") or {}
            date_val = attrs.get("date")
            date_str = None
            if date_val is not None:
                try:
                    date_str = general_convert_unix_timestamp(date_val)[:10]
                except Exception:
                    date_str = None
            result.append({
                "host_name":  attrs.get("host_name"),
                "ip_address": attrs.get("ip_address"),
                "date":       date_str,
            })
        return result if result else None
    except Exception:
        return None


def vt_file_relation_main_parse_dict(vt_relation_res: requests, counts_30d=None, secret=None):
    general_relationship_dict = {}
    general_relationship_dict["vt_file_relation"] = {}
    relationships_dicts = safe_get(safe_get(vt_relation_res, "data", {}), "relationships", {})
    counts_30d = counts_30d or {}
    for relationship_type, relationship_dict in relationships_dicts.items():
        items = relationship_dict.get("data", [])
        meta_count = (relationship_dict.get("meta") or {}).get("count")

        if relationship_type == "related_reports":
            result = _parse_report_items(items, secret=secret)
            if result:
                general_relationship_dict["vt_file_relation"][relationship_type] = result
        elif relationship_type == "related_threat_actors":
            result = _parse_threat_actor_items(items, secret=secret)
            if result:
                general_relationship_dict["vt_file_relation"][relationship_type] = result
        elif relationship_type == "associations":
            names, roles = _fetch_association_details(items, secret)
            if names:
                general_relationship_dict["vt_file_relation"]["association_malware_names"] = names
            if roles:
                general_relationship_dict["vt_file_relation"]["association_malware_roles"] = roles
        elif relationship_type == "submissions":
            result = _parse_submission_items(items, meta_count, counts_30d.get("submissions"))
            if result:
                general_relationship_dict["vt_file_relation"][relationship_type] = result
        else:
            parsed = vt_file_relations_parse_all_dicts_to_list(relationship_type, relationship_dict)
            general_relationship_dict["vt_file_relation"][relationship_type] = parsed
            if meta_count is not None:
                general_relationship_dict["vt_file_relation"][f"{relationship_type}_count"] = meta_count
                general_relationship_dict["vt_file_relation"][f"{relationship_type}_has_more"] = meta_count > len(items)
            elif len(items) >= 50:
                general_relationship_dict["vt_file_relation"][f"{relationship_type}_has_more"] = True
            if relationship_type in counts_30d:
                general_relationship_dict["vt_file_relation"][f"{relationship_type}_30d_count"] = counts_30d[relationship_type]

    return general_relationship_dict


def vt_file_relation_return_na_if_none_or_data_if_dict(dict_or_none, get_parameter):
    if dict_or_none is None:
        return "N/A"
    elif type(dict_or_none) == dict:
        return dict_or_none.get(get_parameter)


def vt_get_file_information(secret, hash):
    headers = {"x-apikey": secret}
    return http.get(f'{VT_API_DOMAIN}/api/v3/files/{hash}', headers=headers).json()


def vt_file_relations_parse_all_dicts_to_list(relationship_type: str, general_specific_relation_dict: dict):
    is_contact_domain_dict_empty = vt_file_relation_is_specific_relation_dict_empty(general_specific_relation_dict)
    if not is_contact_domain_dict_empty:
        try:
            general_relation_id_list = []
            vt_data_list = general_specific_relation_dict.get("data", [])
            if len(vt_data_list) == 0:
                return "None"
            else:
                if relationship_type == "embedded_urls" or relationship_type == "contacted_urls" or relationship_type == "itw_urls":
                    if len(vt_data_list) == 1:
                        return safe_get(safe_get(vt_data_list[0], "context_attributes", {}), "url")
                    else:
                        for specific_data_dict in vt_data_list:
                            id_value = safe_get(safe_get(specific_data_dict, "context_attributes", {}), "url")
                            balmased_value = general_modify_string(id_value)
                            general_relation_id_list.append(balmased_value)
                        return general_relation_id_list
                else:
                    if len(vt_data_list) == 1:
                        return safe_get(vt_data_list[0], "id")
                    else:
                        for specific_data_dict in vt_data_list:
                            id_value = safe_get(specific_data_dict, "id")
                            balmased_value = general_modify_string(id_value)
                            general_relation_id_list.append(balmased_value)
                    return general_relation_id_list
        except Exception as E:
            print(f"[-] VT_F_R: Failed to parse contacted domain list. Error: {E}")
    else:
        return None


def vt_ip_main_parse_relevant_logs(vt_main_ip_res):
    vt_ip_relevant_main_information_dict = {}
    vt_ip_relevant_main_information_dict["vt_ip"] = {}
    vt_ip_relevant_main_information_dict["vt_ip"]["main"] = {}
    if vt_main_ip_res == None or len(vt_main_ip_res) == 0:
        vt_ip_relevant_main_information_dict["vt_ip"]["main"] = None
        return vt_ip_relevant_main_information_dict
    else:
        attributes_dict = safe_get(safe_get(vt_main_ip_res, "data", {}), "attributes", {})
        vt_ip_threat_severity = attributes_dict.get("threat_severity", None)
        vt_ip_threat_severity_data = vt_file_relation_return_na_if_none_or_data_if_dict(vt_ip_threat_severity, "threat_severity_data")
        vt_ip_relevant_main_information_dict["vt_ip"]["main"]["ip"] = safe_get(safe_get(vt_main_ip_res, "data", {}), "id")
        vt_ip_relevant_main_information_dict["vt_ip"]["main"]["cidr"] = attributes_dict.get("network")
        vt_ip_relevant_main_information_dict["vt_ip"]["main"]["threat_severity_level"] = vt_file_relation_return_na_if_none_or_data_if_dict(vt_ip_threat_severity, "threat_severity_level")
        vt_ip_relevant_main_information_dict["vt_ip"]["main"]["num_detections"] = vt_file_relation_return_na_if_none_or_data_if_dict(vt_ip_threat_severity_data, "num_detections")
        vt_ip_relevant_main_information_dict["vt_ip"]["main"]["severity_level_description"] = vt_file_relation_return_na_if_none_or_data_if_dict(vt_ip_threat_severity, "level_description")
        vt_ip_relevant_main_information_dict["vt_ip"]["main"]["last_analysis_state"] = attributes_dict.get("last_analysis_stats")
        vt_ip_relevant_main_information_dict["vt_ip"]["main"]["last_analysis_date"] = general_convert_unix_timestamp(attributes_dict.get("last_analysis_date"))
        return vt_ip_relevant_main_information_dict


def vt_get_crowdsourced_yara_information_dict(crowdsources_yara_list):
    try:
        if not crowdsources_yara_list:
            return None
        else:
            crowdsourced_finished_dict = {}
            for index, single_yara_dict in enumerate(crowdsources_yara_list, start=1):
                crowdsourced_finished_dict[index] = {}
                crowdsourced_finished_dict[index]["rule_name"] = single_yara_dict.get("rule_name")
                crowdsourced_finished_dict[index]["description"] = single_yara_dict.get("description")
                crowdsourced_finished_dict[index]["source"] = single_yara_dict.get("source")
            return crowdsourced_finished_dict
    except Exception:
        print("[-]VT: Failed to get crowdsourced yara information")


def vt_get_pe_section_information(pe_section_list):
    try:
        if not pe_section_list:
            return None
        else:
            pe_section_finished_dict = {}
            for num, dict_value in enumerate(pe_section_list):
                pe_section_finished_dict[num] = {}
                pe_section_finished_dict[num]["section_name"] = dict_value.get("name")
                pe_section_finished_dict[num]["raw_size"] = dict_value.get("raw_size")
                pe_section_finished_dict[num]["virtual_size"] = dict_value.get("virtual_size")
            return pe_section_finished_dict
    except Exception:
        print("[-]VT: Failed to get crowdsourced yara information")


def vt_calculate_engine_score(last_analysis_result_dict):
    score_counter = 0
    for av_veridct in last_analysis_result_dict.values():
        if av_veridct["category"] == "malicious":
            score_counter += 1
    return score_counter


def vt_bytes_to_mb(byte_size):
    mb_size = byte_size / (1024.0 ** 2)
    return round(mb_size, 2)


# IP addresses: submissions is not a valid relationship per VT docs — including
# it causes a 400 error that wipes out the entire response (incl. threat actors).
_IP_RELATIONS = "communicating_files,downloaded_files,referrer_files,related_threat_actors,related_reports,urls"
# Domains: related_reports is also absent from VT domain-object docs — keep only
# the confirmed valid set to avoid the same all-or-nothing error response.
_DOMAIN_RELATIONS = "communicating_files,downloaded_files,referrer_files,related_threat_actors,urls"
_COUNT_RELATIONS = ("communicating_files", "downloaded_files", "referrer_files", "urls")
_FILE_COUNT_RELATIONS = (
    "contacted_domains", "contacted_ips", "contacted_urls",
    "embedded_domains", "embedded_ips", "embedded_urls",
    "itw_domains", "itw_ips", "itw_urls",
)


def _vt_fetch_30d_count(secret, endpoint, filter_str="ls:30d%2B"):
    """Return meta.count for a single relationship endpoint filtered to last 30 days."""
    try:
        headers = {"x-apikey": secret}
        r = http.get(f"{endpoint}?limit=1&filter={filter_str}", headers=headers).json()
        if "error" in r:
            return None
        return (r.get("meta") or {}).get("count")
    except Exception:
        return None


def _vt_fetch_all_30d_counts(secret, base_url):
    """Fetch 30-day counts for all countable relationships in parallel."""
    counts = {}
    lock = threading.Lock()

    def fetch(rel):
        count = _vt_fetch_30d_count(secret, f"{base_url}/{rel}")
        if count is not None:
            with lock:
                counts[rel] = count

    threads = [threading.Thread(target=fetch, args=(rel,)) for rel in _COUNT_RELATIONS]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return counts


def vt_fetch_file_submissions(secret, hash_val, limit=15):
    """Fetch file submissions from the dedicated endpoint (combined endpoint omits attributes).

    The 30-day filter uses an epoch timestamp because VT rejects the generic
    'date:30d+' shorthand for this endpoint — it requires 'date:{epoch}+'.
    """
    try:
        headers = {"x-apikey": secret}
        r = http.get(
            f"{VT_API_DOMAIN}/api/v3/files/{hash_val}/submissions?limit={limit}",
            headers=headers,
        ).json()
        if "error" in r:
            return None
        items = r.get("data") or []
        meta_count = (r.get("meta") or {}).get("count")

        # 30d count — VT requires a concrete epoch timestamp here
        ts_30d = int(time.time()) - (30 * 24 * 3600)
        r30 = http.get(
            f"{VT_API_DOMAIN}/api/v3/files/{hash_val}/submissions?limit=1&filter=date:{ts_30d}%2B",
            headers=headers,
        ).json()
        count_30d = (r30.get("meta") or {}).get("count") if "error" not in r30 else None

        return _parse_submission_items(items, meta_count, count_30d)
    except Exception as e:
        print(f"[-] VT: Failed to fetch file submissions. Error: {e}")
        return None


def _vt_fetch_file_30d_counts(secret, hash_val):
    """Fetch 30-day counts for file hash relationships in parallel."""
    counts = {}
    lock = threading.Lock()

    def fetch(rel):
        count = _vt_fetch_30d_count(secret, f"{VT_API_DOMAIN}/api/v3/files/{hash_val}/{rel}")
        if count is not None:
            with lock:
                counts[rel] = count

    threads = [threading.Thread(target=fetch, args=(rel,)) for rel in _FILE_COUNT_RELATIONS]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return counts


def vt_ip_get_relationships(secret, ip):
    headers = {"x-apikey": secret}
    res = http.get(
        f'{VT_API_DOMAIN}/api/v3/ip_addresses/{ip}?relationships={_IP_RELATIONS}',
        headers=headers,
    ).json()
    res["_30d_counts"] = _vt_fetch_all_30d_counts(
        secret, f"{VT_API_DOMAIN}/api/v3/ip_addresses/{ip}"
    )
    assoc_items = _vt_fetch_object_associations(secret, "ip_addresses", ip)
    if assoc_items is not None:
        res["_association_items"] = assoc_items
    resolutions = _vt_fetch_resolutions(secret, "ip_addresses", ip)
    if resolutions is not None:
        res["_resolutions"] = resolutions
    return res


def vt_domain_get_information(secret, domain):
    headers = {"x-apikey": secret}
    res = http.get(
        f'{VT_API_DOMAIN}/api/v3/domains/{domain}?relationships={_DOMAIN_RELATIONS}',
        headers=headers,
    ).json()
    res["_30d_counts"] = _vt_fetch_all_30d_counts(
        secret, f"{VT_API_DOMAIN}/api/v3/domains/{domain}"
    )
    assoc_items = _vt_fetch_object_associations(secret, "domains", domain)
    if assoc_items is not None:
        res["_association_items"] = assoc_items
    resolutions = _vt_fetch_resolutions(secret, "domains", domain)
    if resolutions is not None:
        res["_resolutions"] = resolutions
    return res


def _vt_fetch_report_info(secret, report_id):
    """Fetch a report's name and link from its collection ID."""
    try:
        headers = {"x-apikey": secret}
        r = http.get(f"{VT_API_DOMAIN}/api/v3/collections/{report_id}", headers=headers).json()
        if "error" in r:
            return None, None
        attrs = ((safe_get(r, "data", {}) or {}).get("attributes") or {})
        return attrs.get("name"), attrs.get("link")
    except Exception:
        return None, None


def _parse_report_items(items, limit=5, secret=None):
    """Extract name + link from report relationship items (up to `limit`).

    VT relationship responses return reports with only id/type inline;
    attributes (name, link) require a separate /collections/{id} fetch.
    """
    result = []
    for item in items[:limit]:
        attrs = item.get("attributes") or {}
        report_id = safe_get(item, "id")
        name = attrs.get("name")
        link = attrs.get("link")
        if not name:
            if report_id and secret:
                name, link = _vt_fetch_report_info(secret, report_id)
            if not name:
                name = report_id  # final fallback: show raw id
        if not link and report_id:
            link = f"https://www.virustotal.com/gui/collection/{report_id}"
        if name:
            result.append({"name": name, "link": link})
    return result if result else None


def _vt_fetch_threat_actor_name(secret, actor_id):
    """Fetch a threat actor's display name from its collection ID."""
    try:
        headers = {"x-apikey": secret}
        r = http.get(f"{VT_API_DOMAIN}/api/v3/collections/{actor_id}", headers=headers).json()
        if "error" in r:
            return None
        return (safe_get(r, "data", {}) or {}).get("attributes", {}).get("name")
    except Exception:
        return None


def _parse_threat_actor_items(items, secret=None):
    """Extract name + tags from threat actor relationship items.

    VT relationship responses return threat actors with only id/type inline;
    attributes (including name) require a separate /collections/{id} fetch.
    """
    result = []
    for item in items:
        attrs = item.get("attributes") or {}
        name = attrs.get("name")
        if not name:
            actor_id = safe_get(item, "id")
            if actor_id and secret:
                name = _vt_fetch_threat_actor_name(secret, actor_id)
            if not name:
                name = actor_id  # final fallback: show raw id
        tags = attrs.get("tags") or []
        if name:
            result.append({"name": name, "tags": tags})
    return result if result else None


def _parse_submission_items(items, meta_count, count_30d):
    """Aggregate submission stats from a list of submission items."""
    if not items:
        return None
    countries = {}
    interfaces = {}
    for item in items[:15]:
        attrs = item.get("attributes") or {}
        country = attrs.get("country")
        interface = attrs.get("interface")
        if country:
            countries[country] = countries.get(country, 0) + 1
        if interface:
            interfaces[interface] = interfaces.get(interface, 0) + 1
    total = meta_count if meta_count is not None else len(items)
    has_more = (meta_count is not None and meta_count > len(items)) or len(items) >= 15
    return {
        "total":      total,
        "has_more":   has_more,
        "count_30d":  count_30d,
        "countries":  countries,
        "interfaces": interfaces,
    }


def _vt_parse_relation_items(rel_type, items):
    result = []
    url_types = {"urls"}
    for item in items:
        if rel_type in url_types:
            val = (safe_get(safe_get(item, "context_attributes", {}), "url")
                   or safe_get(item, "id"))
        else:
            val = safe_get(item, "id")
        if val:
            result.append(general_modify_string(val))
    return result if result else None


def vt_ip_domain_parse_relationships(vt_res, key, secret=None):
    if not vt_res or "error" in vt_res:
        return None
    rels = safe_get(safe_get(vt_res, "data", {}), "relationships", {})
    if not rels:
        return None
    counts_30d = vt_res.get("_30d_counts") or {}
    parsed = {}
    for rel_type, rel_data in rels.items():
        if not isinstance(rel_data, dict):
            continue
        items = rel_data.get("data", [])
        count = (rel_data.get("meta") or {}).get("count")

        if rel_type == "related_reports":
            result = _parse_report_items(items, secret=secret)
            if result:
                parsed[rel_type] = result
        elif rel_type == "related_threat_actors":
            result = _parse_threat_actor_items(items, secret=secret)
            if result:
                parsed[rel_type] = result
        elif rel_type == "submissions":
            result = _parse_submission_items(items, count, counts_30d.get("submissions"))
            if result:
                parsed[rel_type] = result
        else:
            items_parsed = _vt_parse_relation_items(rel_type, items)
            if items_parsed:
                parsed[rel_type] = items_parsed
            if count is not None:
                parsed[f"{rel_type}_count"] = count
                parsed[f"{rel_type}_has_more"] = count > len(items)
            elif len(items) >= 20:
                parsed[f"{rel_type}_has_more"] = True
            if rel_type in counts_30d:
                parsed[f"{rel_type}_30d_count"] = counts_30d[rel_type]

    # Associations (malware families / roles) — fetched separately to avoid a
    # 400 on the main relationship URL; injected as _association_items by
    # vt_ip_get_relationships / vt_domain_get_information.
    assoc_items = vt_res.get("_association_items")
    if assoc_items:
        names, roles = _fetch_association_details(assoc_items, secret)
        if names:
            parsed["association_malware_names"] = names
        if roles:
            parsed["association_malware_roles"] = roles

    # DNS resolutions (passive DNS) — fetched separately via the dedicated
    # endpoint so the date/host_name/ip_address attributes are populated.
    resolutions = vt_res.get("_resolutions")
    if resolutions:
        parsed["resolutions"] = resolutions

    # For domain lookups also extract identity attributes (registrar, creation /
    # expiration dates) from data.attributes — the relationships-only path above
    # ignores these entirely.
    if key == "vt_domain":
        attrs = (safe_get(safe_get(vt_res, "data", {}), "attributes") or {})
        registrar = attrs.get("registrar")
        if registrar and str(registrar).strip() not in ("", "N/A", "NA"):
            parsed["registrar"] = registrar
        for ts_key in ("creation_date", "expiration_date"):
            val = attrs.get(ts_key)
            if val is not None:
                try:
                    parsed[ts_key] = general_convert_unix_timestamp(val)[:10]
                except Exception:
                    pass

    return {key: parsed} if parsed else None
