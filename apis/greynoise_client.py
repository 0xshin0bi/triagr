"""GreyNoise enrichment (SDK v3+).

Module is suffixed `_client` to avoid shadowing the third-party
`greynoise` package, which is imported below.

This module targets greynoise SDK v3+ (``api_client.quick`` /
``api_client.ip``). The v3 response shape differs significantly from
the older API this script was originally written against:

* The old top-level ``noise`` / ``riot`` booleans now live on
  ``internet_scanner_intelligence.found`` and
  ``business_service_intelligence.found`` respectively.
* The old hex ``code`` field (``0x00``..``0x10``) is no longer returned.
  We synthesize one here (``0x01``/``0x09``/``0x10``) purely to drive the
  noise-vs-riot branching below; it is no longer consumed downstream.
* IP metadata (ASN, country, sensor counts, etc.) and scan data (ports,
  HTTP paths, useragents, tags) all moved under
  ``internet_scanner_intelligence.{metadata, raw_data, tags}``.
* Tag definitions now arrive inline on each IP response, so the old
  separate ``api.metadata()`` lookup is no longer needed.

The OUTPUT of ``gn_parse_relevant_fields_from_raw_dict`` is kept
identical to the prior shape so the downstream renderers do not change.
"""
try:
    from greynoise import GreyNoise
    from greynoise.api import APIConfig
    _GN_SDK_COMPATIBLE = True
except ImportError:
    # Pre-3.0 greynoise SDKs don't expose APIConfig. This is caught here
    # (rather than left to propagate) so a stale SDK only disables GreyNoise
    # for this run instead of crashing the whole CLI on import.
    GreyNoise = None
    APIConfig = None
    _GN_SDK_COMPATIBLE = False

from config import GN_SECRET
from utils import health


def gn_open_session():
    """Open a GreyNoise client session.

    The greynoise SDK (v3+) constructor no longer accepts ``api_key=...``
    directly; it takes a single ``APIConfig`` dataclass.
    """
    if not _GN_SDK_COMPATIBLE:
        print(
            "[-] GN: the installed 'greynoise' package is too old (pre-3.0, "
            "missing APIConfig) - skipping GreyNoise for this run.\n"
            "    Fix: pip install --upgrade greynoise   "
            "(requirements.txt now pins greynoise>=3.0.0)."
        )
        return None
    try:
        config = APIConfig(
            api_key=GN_SECRET,
            integration_name="sdk-enrichmentscript_magma",
        )
        return GreyNoise(config)
    except Exception as E:
        print(f"[-] GN: failed to create greynoise session \n Error: {E}")


def gn_get_correct_ip_index_dict_for_enrichment(ip_address, gn_ips_enrichment_dict):
    """Look up an IP's ``{ip, noise, riot}`` entry inside the multi-quick result."""
    try:
        if not gn_ips_enrichment_dict:
            return None
        for gn_single_ip_dict in gn_ips_enrichment_dict:
            if gn_single_ip_dict["ip"] == ip_address:
                return gn_single_ip_dict
    except Exception as E:
        print(f"[-] GN: failed to fetch correct ip dict for GN enrichment \n Error: {E}")


def gn_get_raw_ip_information_for_multi(gn_ip_address_dict, gn_session):
    """Multi-IP path: only fetch full context when quick said noise or riot."""
    if not gn_ip_address_dict or gn_session is None:
        return None
    if not gn_ip_address_dict.get("noise") and not gn_ip_address_dict.get("riot"):
        return None
    try:
        res = gn_session.ip(gn_ip_address_dict["ip"])
        health.report("ok")
        return res
    except Exception as E:
        health.report(health.classify_exception(E))
        print(f"[-] GN: failed to get raw ip information \n Error: {E}")


def gn_quick_res_and_context_riot(gn_session, ip_address):
    """Single-IP path: fetch full v3 context directly."""
    if gn_session is None:
        return None
    try:
        res = gn_session.ip(ip_address)
        health.report("ok")
        return res
    except Exception as E:
        health.report(health.classify_exception(E))
        print(f"[-]GN: Failed to perform context lookup. Error: {E}")


def gn_parse_relevant_fields_from_raw_dict(raw_response, gn_ips_enrichment_dict=None):
    """Convert a v3 ``api_client.ip()`` response into the legacy parsed shape.

    Returned shape (preserved from the prior SDK adapter so the printers
    and csv-string renderers remain compatible)::

        {
          "greynoise": {
            "code": "0x01" | "0x09" | "0x10",
            "isnoise": bool,
            "isriot":  bool,
            # noise-path keys: ip, seen, first_seen, last_seen, actor,
            # classification, cve, bot, vpn, vpn_service, tor,
            # sensor_count, sensor_hits, destination_countries,
            # ports_scanning, total_ports_count, web_scanning,
            # total_web_information_count
            # riot-path keys: last_updated, name, category, description,
            # explanation, trust_level, reference
          },
          "tags": {0: {"name": ..., "cves": ...}, ...}  # only on noise path
        }

    Returns ``None`` if the IP was never observed (neither noise nor riot).
    The ``gn_ips_enrichment_dict`` parameter is accepted for backward
    compatibility with the orchestrator's call site but is no longer
    needed — the v3 response always carries the found flags.
    """
    if not raw_response or not isinstance(raw_response, dict):
        return None
    try:
        isi = raw_response.get("internet_scanner_intelligence", {}) or {}
        bsi = raw_response.get("business_service_intelligence", {}) or {}
        is_noise = bool(isi.get("found"))
        is_riot = bool(bsi.get("found"))

        if not is_noise and not is_riot:
            # NEVER_OBSERVED in old terms — nothing to display.
            return None

        # Synthesize the old hex `code` field; used only for the
        # noise-vs-riot branching below.
        if is_noise and is_riot:
            code = "0x10"   # OBSERVED_AND_IS_IN_RIOT
        elif is_riot:
            code = "0x09"   # FOUND_IN_RIOT
        else:
            code = "0x01"   # OBSERVED_IN_GN

        # RIOT-only path.
        if is_riot and not is_noise:
            return {
                "greynoise": {
                    "code": code,
                    "isnoise": is_noise,
                    "isriot": is_riot,
                    "last_updated": bsi.get("last_updated", "N/A"),
                    "name": bsi.get("name", "N/A"),
                    "category": bsi.get("category", "N/A"),
                    "description": bsi.get("description", "N/A"),
                    "explanation": bsi.get("explanation", "N/A"),
                    "trust_level": bsi.get("trust_level", "N/A"),
                    "reference": bsi.get("reference", "N/A"),
                    # vpn / vpn_service / tor still live on isi even when
                    # the IP is RIOT-only (they're populated as false/"" by
                    # the v3 API). Surface them so the renderers can show
                    # the same VPN/TOR diagnostic across both code paths.
                    "bot": isi.get("bot", False),
                    "vpn": isi.get("vpn", "N/A"),
                    "vpn_service": isi.get("vpn_service", "N/A"),
                    "tor": isi.get("tor", "N/A"),
                }
            }

        # Noise path (also used when both flags set: keeps the richer view).
        metadata = isi.get("metadata", {}) or {}
        raw_data = isi.get("raw_data", {}) or {}
        http = raw_data.get("http", {}) or {}

        ports_scanning_list = raw_data.get("scan") or []
        total_ports_count = len(ports_scanning_list)
        ports_scanning = ports_scanning_list[:10]

        paths_list = http.get("path") or []
        useragents_list = http.get("useragent") or []
        total_web_information_count = len(paths_list) + len(useragents_list)
        # Shape paths/useragents as index→value dicts so downstream
        # rendering helpers that expect dict-like access still work.
        web_scanning = {
            "paths": {i: p for i, p in enumerate(paths_list[:5])},
            "useragents": {i: ua for i, ua in enumerate(useragents_list[:5])},
        }

        tags_list = isi.get("tags") or []
        tags_dict = {}
        for i, tag in enumerate(tags_list):
            tags_dict[i] = {
                "name": tag.get("name", "N/A"),
                "cves": tag.get("cves", "N/A"),
            }

        return {
            "greynoise": {
                "code": code,
                "ip": raw_response.get("ip"),
                "isnoise": is_noise,
                "isriot": is_riot,
                "seen": is_noise,  # legacy `seen` field — v3 has no direct equivalent
                "first_seen": isi.get("first_seen", "N/A"),
                "last_seen": isi.get("last_seen", "N/A"),
                "last_seen_malicious": isi.get("last_seen_malicious", "N/A"),
                "actor": isi.get("actor", "N/A"),
                "classification": isi.get("classification", "N/A"),
                "cve": isi.get("cves", "N/A"),
                "bot": isi.get("bot", False),
                "vpn": isi.get("vpn", "N/A"),
                "vpn_service": isi.get("vpn_service", "N/A"),
                "tor": isi.get("tor", "N/A"),
                "destination_countries": metadata.get("destination_countries", "N/A"),
                "ports_scanning": ports_scanning,
                "total_ports_count": total_ports_count,
                "web_scanning": web_scanning,
                "total_web_information_count": total_web_information_count,
            },
            "tags": tags_dict,
        }
    except Exception as E:
        print(f"[-] GN: failed to parse relevant fields to dict \n Error: {E}")
        return None
