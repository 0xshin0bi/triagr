"""Threaded fan-out: enrich a single IOC across every connected API."""
import threading
from concurrent.futures import ThreadPoolExecutor

from config import (
    ABUSE_SECRET,
    IS_FILE,
    MISP_SECRET,
    RUNTIME_FILENAME,
    THREATFOX_API_DOMAIN,
    THREATFOX_SECRET,
    VT_SECRET,
    is_module_enabled,
)
from utils.general import general_identify_string
from utils.runtime import is_runtime_more_than_20_minutes
from utils import health

from apis.abuseipdb import (
    abuse_get_ip_information,
    abuse_get_ip_usage,
    abuse_parse_relevant_results,
    abuse_usage_is_cdn,
)
from apis.crowdstrike import (
    cs_get_indicator_information,
    cs_parse_relevant_res_fields_to_dict,
)
from apis.cymru import (
    cm_combine_parsed_dicts,
    cm_get_foundation_res,
    cm_get_ip_details_res,
    cm_main_parse_foundation_res,
    cm_main_parse_ip_details_res,
)
from apis.greynoise_client import (
    gn_get_correct_ip_index_dict_for_enrichment,
    gn_get_raw_ip_information_for_multi,
    gn_parse_relevant_fields_from_raw_dict,
    gn_quick_res_and_context_riot,
)
from apis.ipinfo_client import ii_get_relevant_info
from apis.misp import (
    misp_attribute_parse_relevant_res_fields_to_dict,
    misp_get_indicator_information,
)
from apis.shodan_client import sh_parse_relevant_fields_to_dict, sh_search_ports
from apis.threatfox import (
    tf_get_indicator_information,
    tf_parse_relevant_res_fields_to_dict,
)
from apis.urlscan import us_get_information_res, us_parse_relevant_information
from apis.spur import spur_get_ip_context, spur_parse_relevant_res_fields_to_dict
from apis.censys_client import censys_get_host, censys_parse_host
from apis.mdti import (
    mdti_check_and_renew_token_validity,
    mdti_get_cached_token,
    mdti_get_domain_whois,
    mdti_get_host_information,
    mdti_get_passive_dns,
    mdti_get_passive_dns_reverse,
    mdti_get_reputation,
    mdti_parse_relevant_res_fields_to_dict,
)
from apis.virustotal import (
    vt_domain_get_information,
    vt_file_parse_relevant_information,
    vt_file_relation_get_res,
    vt_file_relation_main_parse_dict,
    vt_get_file_information,
    vt_ip_domain_parse_relationships,
    vt_ip_get_ip_information,
    vt_ip_get_relationships,
    vt_ip_main_parse_relevant_logs,
    _vt_fetch_file_30d_counts,
    vt_fetch_file_submissions,
)


def _bind_run(collector, name, target):
    """Wrap an enrichment target so calls on its thread report health under `name`.

    The orchestrator runs one thread per API; binding here means every ``utils.http``
    call (and any direct ``health.report``) inside ``target`` records into the right
    API slot of ``collector`` with no per-module wiring. ``collector`` is ``None`` on
    the CLI path, which makes the reporting a harmless no-op.
    """
    def runner():
        health.bind(collector, name)
        try:
            target()
        except Exception as exc:
            # A module raising must not dump a thread traceback or sink the IOC — its
            # result just stays None. The http/SDK layers already recorded the
            # connectivity status (e.g. "unreachable") before the exception propagated.
            print(f"[-] {name}: enrichment thread failed: {type(exc).__name__}: {exc}")
        finally:
            health.unbind()
    return runner


def main_enrich_get_single_ioc_information(ioc, gn_session, gn_ips_enrichment_dict=None, collector=None):
    """Enrich a single IOC across every API in parallel threads.

    `gn_ips_enrichment_dict` was previously a module-level global that
    `main()` mutated for CSV-batch mode. It now flows explicitly through
    this function instead.
    """
    # -------initialize args-------#
    cs_single_result_dict = None
    misp_single_result_dict = None
    abuse_general_info_dict = None
    gn_single_result_dict = None
    cs_indicator_res = None
    misp_indicator_res = None
    abuse_res = None
    ioc_noise_riot_index_dict = None
    raw_gn_output = None
    tf_res = None
    tf_result_dict = None
    shodan_raw_res = None
    sh_result_dict = None
    vt_res = None
    vt_file_parsed_info_dict = None
    vt_ip_res = None
    vt_ip_parsed_info_dict = None
    vt_file_relation_res = None
    vt_file_relation_parsed_info_dict = None
    ii_result_dict = None
    us_res = None
    us_relevant_data = None
    cm_foundation_res = None
    cm_parsed_foundation_dict = None
    cm_ipdetails_res = None
    parsed_ip_details_dict = None
    mdti_result_dict = None
    spur_result_dict = None
    censys_result_dict = None
    vt_ip_relation_parsed_info_dict = None
    vt_domain_parsed_info_dict = None

    # --------------------------ioc preperation for enrichment------------------------#
    stripped_ioc = ioc.strip()
    ioc_type = general_identify_string(stripped_ioc)
    if not ioc_type:
        return
    # ----------bearer token validation---------------------#
    if is_runtime_more_than_20_minutes(RUNTIME_FILENAME) is True:
        if is_module_enabled("mdti"):
            mdti_check_and_renew_token_validity()
    def cm_ipfoundation_enrich():
        nonlocal cm_foundation_res
        nonlocal cm_parsed_foundation_dict
        cm_foundation_res = cm_get_foundation_res(stripped_ioc, ioc_type)
        cm_parsed_foundation_dict = cm_main_parse_foundation_res(cm_foundation_res)

    def cm_ipdetails_enrich():
        nonlocal cm_ipdetails_res
        nonlocal parsed_ip_details_dict
        cm_ipdetails_res = cm_get_ip_details_res(stripped_ioc, ioc_type)
        parsed_ip_details_dict = cm_main_parse_ip_details_res(cm_ipdetails_res)

    def us_enrich():
        nonlocal us_res
        nonlocal us_relevant_data
        us_res = us_get_information_res(stripped_ioc, ioc_type)
        if us_res:
            us_relevant_data = us_parse_relevant_information(us_res)

    def cs_enrich():
        nonlocal cs_indicator_res
        nonlocal cs_single_result_dict
        cs_indicator_res = cs_get_indicator_information(stripped_ioc)
        cs_single_result_dict = cs_parse_relevant_res_fields_to_dict(cs_indicator_res)

    def misp_enrich():
        nonlocal misp_indicator_res
        nonlocal misp_single_result_dict
        misp_indicator_res = misp_get_indicator_information(MISP_SECRET, stripped_ioc)
        misp_single_result_dict = misp_attribute_parse_relevant_res_fields_to_dict(misp_indicator_res)

    def tf_enrich():
        nonlocal tf_res
        nonlocal tf_result_dict
        tf_res = tf_get_indicator_information(THREATFOX_API_DOMAIN, THREATFOX_SECRET, stripped_ioc)
        tf_result_dict = tf_parse_relevant_res_fields_to_dict(tf_res)

    def abuse_enrich():
        nonlocal abuse_res
        nonlocal abuse_general_info_dict
        abuse_res = abuse_get_ip_information(ABUSE_SECRET, stripped_ioc, ioc_type)
        if abuse_res:
            abuse_general_info_dict = abuse_parse_relevant_results(abuse_res)

    def gn_enrich():
        nonlocal ioc_noise_riot_index_dict
        nonlocal raw_gn_output
        nonlocal gn_single_result_dict
        if ioc_type == "ipv4":
            if gn_ips_enrichment_dict:  # multi ips enrichment - based on noise_riot_index_dict
                ioc_noise_riot_index_dict = gn_get_correct_ip_index_dict_for_enrichment(stripped_ioc, gn_ips_enrichment_dict)
                raw_gn_output = gn_get_raw_ip_information_for_multi(ioc_noise_riot_index_dict, gn_session)
                gn_single_result_dict = gn_parse_relevant_fields_from_raw_dict(raw_gn_output, gn_ips_enrichment_dict)
            else:
                raw_gn_output = gn_quick_res_and_context_riot(gn_session, stripped_ioc)  # single ip enrichment
                gn_single_result_dict = gn_parse_relevant_fields_from_raw_dict(raw_gn_output, gn_ips_enrichment_dict)

    def sh_enrich():
        nonlocal shodan_raw_res
        nonlocal sh_result_dict
        if ioc_type == "ipv4":
            shodan_raw_res = sh_search_ports(stripped_ioc)
            sh_result_dict = sh_parse_relevant_fields_to_dict(shodan_raw_res)

    def vt_ip_enrich():
        nonlocal vt_ip_res
        nonlocal vt_ip_parsed_info_dict
        if ioc_type == "ipv4":
            vt_ip_res = vt_ip_get_ip_information(VT_SECRET, stripped_ioc)
            vt_ip_parsed_info_dict = vt_ip_main_parse_relevant_logs(vt_ip_res)

    def ii_ip_enrich():
        nonlocal ii_result_dict
        if ioc_type == "ipv4":
            ii_result_dict = ii_get_relevant_info(stripped_ioc)

    def spur_enrich():
        nonlocal spur_result_dict
        if ioc_type == "ipv4":
            spur_res = spur_get_ip_context(stripped_ioc)
            spur_result_dict = spur_parse_relevant_res_fields_to_dict(spur_res)

    def censys_enrich():
        nonlocal censys_result_dict
        if ioc_type == "ipv4":
            raw = censys_get_host(stripped_ioc)
            censys_result_dict = censys_parse_host(raw)

    def mdti_enrich():
        nonlocal mdti_result_dict
        if ioc_type not in ("ipv4", "domain", "fqdn"):
            return
        token = mdti_get_cached_token()
        host_res = mdti_get_host_information(token, stripped_ioc)
        rep_res = mdti_get_reputation(token, stripped_ioc)
        if ioc_type == "ipv4":
            pdns_res = mdti_get_passive_dns_reverse(token, stripped_ioc)
            whois_res = None
        else:
            pdns_res = mdti_get_passive_dns(token, stripped_ioc)
            whois_res = mdti_get_domain_whois(token, stripped_ioc)
        mdti_result_dict = mdti_parse_relevant_res_fields_to_dict(host_res, rep_res, pdns_res, ioc_type,
                                                                   whois_res=whois_res)

    def vt_file_enrich():
        if ioc_type in IS_FILE:
            nonlocal vt_res
            nonlocal vt_file_parsed_info_dict
            vt_res = vt_get_file_information(VT_SECRET, stripped_ioc)
            vt_file_parsed_info_dict = vt_file_parse_relevant_information(vt_res)

    def vt_file_relation_enrich():
        if ioc_type in IS_FILE:
            nonlocal vt_file_relation_res
            nonlocal vt_file_relation_parsed_info_dict
            if ioc_type in IS_FILE:
                vt_file_relation_res = vt_file_relation_get_res(VT_SECRET, stripped_ioc)
                file_30d_counts = _vt_fetch_file_30d_counts(VT_SECRET, stripped_ioc)
                vt_file_relation_parsed_info_dict = vt_file_relation_main_parse_dict(vt_file_relation_res, file_30d_counts, VT_SECRET)
                # Submissions must be fetched separately — the combined endpoint
                # returns items without attributes (country, interface, date).
                subs = vt_fetch_file_submissions(VT_SECRET, stripped_ioc)
                if subs and vt_file_relation_parsed_info_dict:
                    vt_file_relation_parsed_info_dict["vt_file_relation"]["submissions"] = subs

    def vt_ip_relation_enrich():
        nonlocal vt_ip_relation_parsed_info_dict
        if ioc_type == "ipv4":
            res = vt_ip_get_relationships(VT_SECRET, stripped_ioc)
            vt_ip_relation_parsed_info_dict = vt_ip_domain_parse_relationships(res, "vt_ip_relation", VT_SECRET)

    def vt_domain_enrich():
        nonlocal vt_domain_parsed_info_dict
        if ioc_type in ("domain", "fqdn"):
            res = vt_domain_get_information(VT_SECRET, stripped_ioc)
            vt_domain_parsed_info_dict = vt_ip_domain_parse_relationships(res, "vt_domain", VT_SECRET)

    # --------threads initialization---------
    # Map each enrichment task to the system_name that controls whether it
    # runs. Disabled modules (no .env secrets) are skipped entirely, so
    # their result variables stay as None from the init block above.
    enrich_targets = [
        ("crowdstrike",    cs_enrich),
        ("misp",           misp_enrich),
        ("threatfox",      tf_enrich),
        ("abuseipdb",      abuse_enrich),
        ("greynoise",      gn_enrich),
        ("shodan",         sh_enrich),
        ("virustotal",     vt_ip_enrich),
        ("ipinfo",         ii_ip_enrich),
        ("virustotal",     vt_file_enrich),
        ("virustotal",     vt_file_relation_enrich),
        ("virustotal",     vt_ip_relation_enrich),
        ("virustotal",     vt_domain_enrich),
        ("urlscan",        us_enrich),
        ("cymru",          cm_ipfoundation_enrich),
        ("cymru",          cm_ipdetails_enrich),
        ("spur",           spur_enrich),
        ("mdti",           mdti_enrich),
        ("censys",         censys_enrich),
    ]
    threads = []
    for system_name, target in enrich_targets:
        if is_module_enabled(system_name):
            threads.append(threading.Thread(target=_bind_run(collector, system_name, target)))

    # ----------THREAD START-------------#
    for t in threads:
        t.start()
    # -----------THREAD JOIN--------------#
    for t in threads:
        t.join()
    cm_combined_dict = cm_combine_parsed_dicts(cm_parsed_foundation_dict, parsed_ip_details_dict)
    return (
        cs_single_result_dict,
        misp_single_result_dict,
        abuse_general_info_dict,
        gn_single_result_dict,
        ioc_type,
        tf_result_dict,
        sh_result_dict,
        vt_file_parsed_info_dict,
        vt_ip_parsed_info_dict,
        vt_file_relation_parsed_info_dict,
        ii_result_dict,
        us_relevant_data,
        cm_combined_dict,
        mdti_result_dict,
        spur_result_dict,
        censys_result_dict,
        vt_ip_relation_parsed_info_dict,
        vt_domain_parsed_info_dict,
    )


# Matches the A-record print cap in normalized_printer.py / pdf_renderer.py so we
# only spend AbuseIPDB quota on resolutions that actually appear in the report.
_RESOLUTION_USAGE_CAP = 10


def enrich_resolution_usage(normalized, ioc_type):
    """Annotate FQDN/domain passive-DNS A records with AbuseIPDB usageType + isp.

    Runs *after* normalization (it needs the merged, deduped resolution list).
    For each of the first ``_RESOLUTION_USAGE_CAP`` resolved IPs — the ones that
    will be printed — it looks up the IP on AbuseIPDB and writes ``usage_type``,
    ``isp`` and ``is_cdn`` onto the record. Mutates ``normalized`` in place and
    is a no-op unless the IOC is a domain/fqdn and the AbuseIPDB module is
    configured.
    """
    if ioc_type not in ("domain", "fqdn"):
        return
    if not is_module_enabled("abuseipdb"):
        return
    hist = normalized.get("historical") or {}
    pdns = hist.get("passive_dns")
    if not (isinstance(pdns, tuple) and pdns and isinstance(pdns[0], dict)):
        return
    a_recs = pdns[0].get("A") or []
    targets = [rec for rec in a_recs[:_RESOLUTION_USAGE_CAP]
               if isinstance(rec, dict) and rec.get("ip")]
    if not targets:
        return

    def _lookup(rec):
        info = abuse_get_ip_usage(ABUSE_SECRET, rec["ip"])
        if info:
            rec["usage_type"] = info.get("usage_type")
            rec["isp"] = info.get("isp")
            rec["is_cdn"] = abuse_usage_is_cdn(info.get("usage_type"))

    # Each thread mutates a distinct record, so no shared-state coordination is
    # needed. Width capped at the number of targets (≤ _RESOLUTION_USAGE_CAP).
    with ThreadPoolExecutor(max_workers=len(targets)) as pool:
        list(pool.map(_lookup, targets))
