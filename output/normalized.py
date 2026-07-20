"""Category-centric normalization of multi-API enrichment results.

Value shapes used throughout:
  (value, "Source")          — single-source fact or block
  [(value, "Source"), ...]   — multi-source distinct list  (from _distinct)
  (bool, ["Src1", "Src2"])   — consensus boolean           (from _consensus)
"""

from datetime import datetime, timezone

from config import is_module_enabled

# ── primitives ──────────────────────────────────────────────────────────────

_EMPTY = frozenset({None, "N/A", "NA", "n/a", "N/a", ""})


def _v(val):
    if val is None:
        return None
    if isinstance(val, (list, dict)):
        return None if len(val) == 0 else val
    if val in _EMPTY:
        return None
    return val


def _get(d, *keys):
    cur = d
    for k in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return _v(cur)


def _fallback(pairs):
    for value, source in pairs:
        v = _v(value)
        if v is not None:
            return v, source
    return None, None


def _distinct(pairs):
    seen = set()
    result = []
    for raw, source in pairs:
        items = raw if isinstance(raw, list) else [raw]
        for item in items:
            v = _v(item)
            if v is None:
                continue
            key = str(v).strip().lower()
            if key and key not in seen:
                seen.add(key)
                result.append((v, source))
    return result


def _consensus(pairs):
    """Return (bool, confirmed_sources, all_queried_sources).

    confirmed_sources — sources that explicitly returned True.
    all_queried_sources — all sources that returned a non-None value.
    A dispute exists when the result is True but len(queried) > len(confirmed).
    """
    queried = []
    confirmed = []
    for val, source in pairs:
        v = _v(val)
        if v is None:
            continue   # module not enabled / no data
        queried.append(source)
        if v is True or str(v).lower() in ("true", "1"):
            confirmed.append(source)
    if confirmed:
        return (True, confirmed, queried)
    return (False, [], queried)


# ── date aggregation ─────────────────────────────────────────────────────────

_DATE_FMTS = (
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S.%f",   # Shodan: no timezone suffix
    "%Y-%m-%d %H:%M:%S %Z",
    "%Y-%m-%d, %H:%M",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
)


def _parse_dt(s):
    if not _v(s):
        return None
    s = str(s).strip().replace("Z", "+00:00")
    for fmt in _DATE_FMTS:
        try:
            dt = datetime.strptime(s, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _earliest(pairs):
    best_dt, best = None, (None, None)
    for date_str, source in pairs:
        dt = _parse_dt(date_str)
        if dt and (best_dt is None or dt < best_dt):
            best_dt, best = dt, (date_str, source)
    return best


def _latest(pairs):
    best_dt, best = None, (None, None)
    for date_str, source in pairs:
        dt = _parse_dt(date_str)
        if dt and (best_dt is None or dt > best_dt):
            best_dt, best = dt, (date_str, source)
    return best


def _resolution_recency(rec):
    """Comparable recency key for a passive-DNS record (most recent first).

    Uses last_seen, falling back to first_seen; undated records sort oldest so a
    dated record from any source always wins the cross-source dedup.
    """
    return (_parse_dt(rec.get("last_seen")) or _parse_dt(rec.get("first_seen"))
            or datetime.min.replace(tzinfo=timezone.utc))


def _dedup_resolutions_by_recency(records, key_field):
    """Collapse passive-DNS records sharing the same resolved value, keeping the
    one closest to the current date; return them sorted most-recent first."""
    best = {}
    for rec in records:
        key = str(rec.get(key_field, "")).strip().lower()
        if not key:
            continue
        cur = best.get(key)
        if cur is None or _resolution_recency(rec) > _resolution_recency(cur):
            best[key] = rec
    return sorted(best.values(), key=_resolution_recency, reverse=True)


# ── API-specific shape helpers ───────────────────────────────────────────────

def _tf_entries(tf):
    """Flatten ThreatFox result into a list of entry dicts."""
    if not tf:
        return []
    inner = tf.get("threatfox")
    if not inner or not isinstance(inner, dict):
        return []
    if "ioc" in inner or "malware" in inner:
        return [inner]
    return [v for v in inner.values() if isinstance(v, dict)]


def _misp_tags(misp):
    if not misp:
        return []
    inner = (misp or {}).get("misp")
    if not inner or not isinstance(inner, dict):
        return []
    tags = []
    for tag_list in inner.values():
        if isinstance(tag_list, list):
            for tag_dict in tag_list:
                if isinstance(tag_dict, dict):
                    name = _v(tag_dict.get("name"))
                    if name and name not in tags:
                        tags.append(name)
    return tags


def _parse_misp_structured_tags(misp):
    """Extract Malware, Actor Name, and Source qualifier from MISP tags.

    Returns (malware_entries, actor_entries, source_qualifier).
    source_qualifier is appended in parentheses to every extracted value.
    """
    tags = _misp_tags(misp)
    malware_entries = []
    actor_entries = []
    source_qualifier = None
    for tag in tags:
        if tag.startswith("Malware: "):
            name = tag[len("Malware: "):].strip()
            if name:
                malware_entries.append(name)
        elif tag.startswith("Actor Name: "):
            name = tag[len("Actor Name: "):].strip()
            if name:
                actor_entries.append(name)
        elif tag.startswith("Source: "):
            source_qualifier = tag[len("Source: "):].strip() or None
    return malware_entries, actor_entries, source_qualifier


# ── IDENTITY ─────────────────────────────────────────────────────────────────

def _identity(ioc_type, abuseipdb, gn, vt_file, vt_ip, ipinfo, cymru, mdti, spur, shodan, censys, vt_domain=None):
    d = {}

    if ioc_type == "ipv4":
        d["asn"] = _fallback([
            (_get(cymru, "ipdetails", "whois", "asn"), "Cymru"),
            (_get(spur, "spur", "as_number"), "Spur"),
            (_get(mdti, "mdti", "as_value"), "MDTI"),
            (_get(censys, "censys", "asn"), "Censys"),
        ])
        d["as_org"] = _fallback([
            (_get(cymru, "ipdetails", "whois", "as_name"), "Cymru"),
            (_get(spur, "spur", "as_organization"), "Spur"),
            (_get(ipinfo, "ipinfo", "company_name"), "IPInfo"),
            (_get(censys, "censys", "as_org"), "Censys"),
        ])
        d["cidr"] = _fallback([
            (_get(cymru, "ipdetails", "whois", "cidr"), "Cymru"),
            (_get(ipinfo, "ipinfo", "cidr"), "IPInfo"),
            (_get(vt_ip, "vt_ip", "main", "cidr"), "VirusTotal"),
        ])
        d["country"] = _fallback([
            (_get(ipinfo, "ipinfo", "country"), "IPInfo"),
            (_get(abuseipdb, "abuseipdb", "countryName"), "AbuseIPDB"),
            (_get(shodan, "shodan", "country_code"), "Shodan"),
        ])
        d["hostname"]       = (_get(ipinfo, "ipinfo", "hostname"), "IPInfo")
        d["isp"] = _fallback([
            (_get(abuseipdb, "abuseipdb", "isp"), "AbuseIPDB"),
            (_get(spur, "spur", "organization"), "Spur"),
        ])
        d["domain"] = _fallback([
            (_get(abuseipdb, "abuseipdb", "domain"), "AbuseIPDB"),
            (_get(ipinfo, "ipinfo", "domain"), "IPInfo"),
        ])
        d["usage_type"]     = (_get(abuseipdb, "abuseipdb", "usageType"), "AbuseIPDB")
        d["infrastructure"] = (_get(spur, "spur", "infrastructure"), "Spur")

        # WHOIS — IPv4: Cymru is the only structured WHOIS source.
        # MDTI has no IP-level WHOIS endpoint; VT raw string is excluded (performance).
        _whois_list = []
        cymru_whois = _get(cymru, "ipdetails", "whois")
        if cymru_whois:
            _whois_list.append((cymru_whois, "Cymru"))
        if _whois_list:
            d["whois"] = _whois_list

        if _v(_get(gn, "greynoise", "isriot")):
            d["greynoise_riot"] = ({
                "name":        _get(gn, "greynoise", "name"),
                "category":    _get(gn, "greynoise", "category"),
                "description": _get(gn, "greynoise", "description"),
                "explanation": _get(gn, "greynoise", "explanation"),
                "trust_level": _get(gn, "greynoise", "trust_level"),
                "reference":   _get(gn, "greynoise", "reference"),
            }, "GreyNoise")

        sp = _get(shodan, "shodan", "specific_ports_dict")
        if isinstance(sp, dict) and sp.get("3389"):
            os_val = _get(sp, "3389", "os")
            if os_val:
                d["os"] = (os_val, "Shodan")

    elif ioc_type in ("domain", "fqdn"):
        # Registrar — MDTI first, VT domain attributes as fallback
        d["registrar"] = _fallback([
            (_get(mdti, "mdti", "registrar"),           "MDTI"),
            (_get(vt_domain, "vt_domain", "registrar"), "VirusTotal"),
        ])
        d["registrant"] = (_get(mdti, "mdti", "registrant"), "MDTI")
        # WHOIS — domain: MDTI is the only structured WHOIS source.
        # VT provides only registrar/dates, already surfaced via domain_created/
        # domain_expires/registrar in _IDENTITY_SIMPLE (putting them here too would
        # duplicate the same values under different labels).
        # Cymru Scout has no domain WHOIS endpoint.
        _whois_list = []
        mdti_whois = _get(mdti, "mdti", "whois_record")
        if mdti_whois:
            _whois_list.append((mdti_whois, "MDTI"))
        if _whois_list:
            d["whois"] = _whois_list
        # Domain lifecycle dates — prefer MDTI WHOIS record, fall back to VT attributes
        created = _fallback([
            (_get(mdti, "mdti", "whois_record", "registration_date"), "MDTI"),
            (_get(vt_domain, "vt_domain", "creation_date"),           "VirusTotal"),
        ])
        if created[0]:
            d["domain_created"] = created
        expires = _fallback([
            (_get(mdti, "mdti", "whois_record", "expiration_date"), "MDTI"),
            (_get(vt_domain, "vt_domain", "expiration_date"),       "VirusTotal"),
        ])
        if expires[0]:
            d["domain_expires"] = expires

    elif ioc_type in ("md5", "sha1", "sha256"):
        vf = (_get(vt_file, "vt_file") or {}) if vt_file else {}
        for api_key, norm_key in (
            ("md5",                   "md5"),
            ("sha1",                  "sha1"),
            ("sha256",                "sha256"),
            ("names",                 "file_names"),
            ("file_size_in_mb",       "file_size_mb"),
            ("type_description",      "type_description"),
            ("file_description",      "file_description"),
            ("mimetype",              "mimetype"),
            ("subsystem",             "subsystem"),
            ("type_tags",             "type_tags"),
            ("signature_verified",    "signature_verified"),
            ("signature_description", "signature_description"),
        ):
            val = _v(vf.get(api_key))
            if val is not None:
                d[norm_key] = (val, "VirusTotal")

    return {k: v for k, v in d.items()
            if v is not None
            and not (isinstance(v, tuple) and v[0] is None)
            and not (isinstance(v, list) and len(v) == 0)}


# ── RISK / REPUTATION ────────────────────────────────────────────────────────

def _risk_reputation(ioc_type, abuseipdb, cs, gn, vt_file, vt_ip, cymru, mdti, tf, misp=None):
    d = {}

    if ioc_type == "ipv4" and abuseipdb:
        ab = _get(abuseipdb, "abuseipdb") or {}
        score = _v(ab.get("abuseConfidenceScore"))
        if score is not None:
            d["abuse_score"] = (score, "AbuseIPDB")
        total_rep = _v(ab.get("totalReports"))
        if total_rep is not None:
            d["abuse_detail"] = ({
                "total_reports":   total_rep,
                "distinct_users":  _v(ab.get("numDistinctUsers")),
                "last_reported":   _v(ab.get("lastReportedAt")),
                "is_whitelisted":  _v(ab.get("isWhitelisted")),
                "reports":         _v(abuseipdb.get("first_reports_comment_dict")),
                "countries":       _v(abuseipdb.get("unique_countries_values_dict")),
            }, "AbuseIPDB")

    if ioc_type == "ipv4":
        gn_class  = _get(gn, "greynoise", "classification")
        gn_noise  = _get(gn, "greynoise", "isnoise")
        gn_riot   = _get(gn, "greynoise", "isriot")
        gn_trust  = _get(gn, "greynoise", "trust_level")
        if gn_class is not None or gn_noise is not None:
            d["gn_verdict"] = ({
                "is_noise":       gn_noise,
                "is_riot":        gn_riot,
                "classification": gn_class,
                "trust_level":    gn_trust,
            }, "GreyNoise")

    if ioc_type in ("md5", "sha1", "sha256") and vt_file:
        vf = _get(vt_file, "vt_file") or {}
        engine = _v(vf.get("vt_engine_score"))
        sev    = _v(vf.get("threat_severity_level"))
        if engine is not None or sev is not None:
            d["vt_file_verdict"] = ({
                "engine_score":    engine,
                "engine_total":    _v(vf.get("vt_engine_total")),
                "threat_severity": sev,
                "times_submitted": _v(vf.get("times_submitted")),
                "unique_sources":  _v(vf.get("unique_sources")),
            }, "VirusTotal")

    if ioc_type == "ipv4" and vt_ip:
        main = _get(vt_ip, "vt_ip", "main") or {}
        sev  = _v(main.get("threat_severity_level"))
        nd   = _v(main.get("num_detections"))
        if sev is not None or nd is not None:
            d["vt_ip_verdict"] = ({
                "threat_severity":      sev,
                "num_detections":       nd,
                "severity_description": _v(main.get("severity_level_description")),
                "last_analysis_date":   _v(main.get("last_analysis_date")),
                "last_analysis_state":  _v(main.get("last_analysis_state")),
            }, "VirusTotal")

    if ioc_type == "ipv4":
        mdti_score = _get(mdti, "mdti", "score")
        mdti_class = _get(mdti, "mdti", "classification")
        mdti_rules = _get(mdti, "mdti", "rule_severities")
        if mdti_score is not None or mdti_class is not None:
            d["mdti_verdict"] = ({
                "score":           mdti_score,
                "classification":  mdti_class,
                "rule_severities": mdti_rules,
            }, "MDTI")

    if ioc_type == "ipv4":
        rating  = _get(cymru, "insights", "overall_rating") or _get(cymru, "insights", "rating")
        message = _get(cymru, "insights", "message")
        if rating:
            d["cymru_rating"] = ({"rating": rating, "message": message}, "Cymru")

    tf_entries = _tf_entries(tf)
    confs = [_v(e.get("confidence_level")) for e in tf_entries if _v(e.get("confidence_level")) is not None]
    if confs:
        d["tf_confidence"] = (confs[0] if len(confs) == 1 else confs, "ThreatFox")

    if is_module_enabled("misp"):
        d["misp_found"] = misp is not None

    return d


# ── ATTRIBUTION ──────────────────────────────────────────────────────────────

def _attribution(ioc_type, cs, gn, misp, tf, vt_file, vt_file_relation, urlscan,
                 vt_ip_relation=None, vt_domain=None, cymru=None):
    d = {}

    _misp_malware, _misp_actors, _misp_source = _parse_misp_structured_tags(misp)

    actors = _distinct([
        (_get(cs, "crowdstrike", "threat_actor"),     "CrowdStrike"),
        (_get(gn, "greynoise", "actor"),              "GreyNoise"),
    ])
    if actors:
        d["threat_actors"] = actors

    misp_actors_display = [
        f"{name} ({_misp_source})" if _misp_source else name
        for name in _misp_actors
    ]
    if is_module_enabled("misp"):
        d["misp_threat_actors"] = misp_actors_display

    tf_malware = []
    for entry in _tf_entries(tf):
        for field in ("malware", "malware_alias"):
            val = _v(entry.get(field))
            if val and val not in tf_malware:
                tf_malware.append(val)

    if ioc_type in ("md5", "sha1", "sha256") and vt_file_relation:
        _vt_malware = _get(vt_file_relation, "vt_file_relation", "association_malware_names")
    elif ioc_type == "ipv4" and vt_ip_relation:
        _vt_malware = _get(vt_ip_relation, "vt_ip_relation", "association_malware_names")
    elif ioc_type in ("domain", "fqdn") and vt_domain:
        _vt_malware = _get(vt_domain, "vt_domain", "association_malware_names")
    else:
        _vt_malware = None
    # Build per-source — dedup within each source but not across, so VT
    # entries appear even when ThreatFox/CS report the same family name.
    malware = []
    for _mw_raw, _mw_src in [
        (tf_malware or None,                           "ThreatFox"),
        (_get(cs, "crowdstrike", "malware_families"),  "CrowdStrike"),
        (_vt_malware,                                  "VirusTotal"),
    ]:
        if _mw_raw is None:
            continue
        _mw_items = _mw_raw if isinstance(_mw_raw, list) else [_mw_raw]
        _mw_seen: set = set()
        for item in _mw_items:
            v = _v(item)
            if v is not None:
                key = str(v).strip().lower()
                if key and key not in _mw_seen:
                    _mw_seen.add(key)
                    malware.append((v, _mw_src))
    for mw_name in _misp_malware:
        val = f"{mw_name} ({_misp_source})" if _misp_source else mw_name
        malware.append((val, "MISP"))
    if malware:
        d["malware_families"] = malware

    cs_conf = _get(cs, "crowdstrike", "malicious_confidence")
    if cs_conf:
        d["cs_malicious_confidence"] = (cs_conf, "CrowdStrike")

    kill_chain = _get(cs, "crowdstrike", "kill_chain")
    if kill_chain:
        d["kill_chain"] = (kill_chain, "CrowdStrike")

    if ioc_type in ("md5", "sha1", "sha256") and vt_file_relation:
        _vt_malware_roles = _get(vt_file_relation, "vt_file_relation", "association_malware_roles")
    elif ioc_type == "ipv4" and vt_ip_relation:
        _vt_malware_roles = _get(vt_ip_relation, "vt_ip_relation", "association_malware_roles")
    elif ioc_type in ("domain", "fqdn") and vt_domain:
        _vt_malware_roles = _get(vt_domain, "vt_domain", "association_malware_roles")
    else:
        _vt_malware_roles = None
    # threat_types: preserve each source as its own line — no cross-source deduplication.
    _threat_type_list = []
    _cs_tt = _get(cs, "crowdstrike", "threat_types")
    if _cs_tt:
        for val in (_cs_tt if isinstance(_cs_tt, list) else [_cs_tt]):
            if _v(val):
                _threat_type_list.append((val, "CrowdStrike"))
    if _vt_malware_roles:
        for val in (_vt_malware_roles if isinstance(_vt_malware_roles, list) else [_vt_malware_roles]):
            if _v(val):
                _threat_type_list.append((val, "VirusTotal"))
    for entry in _tf_entries(tf):
        val = _v(entry.get("threat_type"))
        if val and (val, "ThreatFox") not in _threat_type_list:
            _threat_type_list.append((val, "ThreatFox"))
    if _threat_type_list:
        d["threat_types"] = _threat_type_list

    cs_reports = _get(cs, "crowdstrike", "reports")
    if cs_reports:
        d["cs_reports"] = (cs_reports, "CrowdStrike")

    cves = _get(gn, "greynoise", "cve")
    if cves:
        d["cves"] = (cves, "GreyNoise")

    tf_context = []
    for entry in _tf_entries(tf):
        ctx = {k: _v(entry.get(k)) for k in
               ("ioc", "threat_type", "ioc_type_desc", "malware", "malware_malpedia", "reference", "tags")}
        ctx = {k: v for k, v in ctx.items() if v is not None}
        if ctx:
            tf_context.append(ctx)
    if tf_context:
        d["threatfox_context"] = (tf_context, "ThreatFox")

    if ioc_type in ("md5", "sha1", "sha256") and vt_file:
        vf = _get(vt_file, "vt_file") or {}
        yara    = _v(vf.get("crowdsourced_yara_information_dict"))
        pe      = _v(vf.get("pe_section_info"))
        packers = _v(vf.get("file_packers"))
        if yara and yara != "NA":
            d["yara_rules"] = (yara, "VirusTotal")
        if pe and pe != "NA":
            d["pe_sections"] = (pe, "VirusTotal")
        if packers and packers != "NA":
            d["file_packers"] = (packers, "VirusTotal")

    if ioc_type in ("md5", "sha1", "sha256") and vt_file_relation:
        rel = _get(vt_file_relation, "vt_file_relation") or {}
        for key in ("embedded_domains", "embedded_ips", "embedded_urls",
                    "itw_domains", "itw_ips", "itw_urls", "clues"):
            total = _v(rel.get(f"{key}_count"))
            has_more = rel.get(f"{key}_has_more", False)
            raw = _v(rel.get(key))
            if total is None and isinstance(raw, list):
                total = len(raw)
                has_more = len(raw) >= 50
            count_30d = _v(rel.get(f"{key}_30d_count"))
            if total is not None or count_30d is not None:
                d[key] = ((count_30d, total, has_more), "VirusTotal")

        reports = _v(rel.get("related_reports"))
        if reports:
            d["vt_related_reports"] = (reports, "VirusTotal")
        ta = _v(rel.get("related_threat_actors"))
        if ta:
            d["vt_related_threat_actors"] = (ta, "VirusTotal")
        subs = rel.get("submissions")
        if isinstance(subs, dict) and subs:
            d["vt_submissions"] = (subs, "VirusTotal")

    vt_rel = None
    if ioc_type == "ipv4" and vt_ip_relation:
        vt_rel = _get(vt_ip_relation, "vt_ip_relation")
    elif ioc_type in ("domain", "fqdn") and vt_domain:
        vt_rel = _get(vt_domain, "vt_domain")
    if vt_rel:
        actors = _v(vt_rel.get("related_threat_actors"))
        if actors:
            d["vt_related_threat_actors"] = (actors, "VirusTotal")
        reports = _v(vt_rel.get("related_reports"))
        if reports:
            d["vt_related_reports"] = (reports, "VirusTotal")
        subs = vt_rel.get("submissions")
        if isinstance(subs, dict) and subs:
            d["vt_submissions"] = (subs, "VirusTotal")

    # ── Associated tags (all sources consolidated) ───────────────────────────
    tags_by_source = {}

    cymru_tags = _get(cymru, "ipdetails", "summary", "tags_flat")
    if isinstance(cymru_tags, list) and cymru_tags:
        tags_by_source["Cymru"] = cymru_tags

    gn_tags_raw = _v((gn or {}).get("tags"))
    if isinstance(gn_tags_raw, dict) and gn_tags_raw:
        names = [t.get("name") for t in gn_tags_raw.values()
                 if isinstance(t, dict) and _v(t.get("name"))]
        if names:
            tags_by_source["GreyNoise"] = names

    tf_tags = []
    for entry in _tf_entries(tf):
        for tag in (entry.get("tags") or []):
            if _v(tag) and tag not in tf_tags:
                tf_tags.append(tag)
    if tf_tags:
        tags_by_source["ThreatFox"] = tf_tags

    if ioc_type in ("md5", "sha1", "sha256") and vt_file:
        vf_tags = _v((_get(vt_file, "vt_file") or {}).get("tags"))
        if vf_tags and vf_tags != "NA":
            tags_by_source["VirusTotal"] = vf_tags if isinstance(vf_tags, list) else [vf_tags]

    if tags_by_source:
        d["associated_tags"] = (tags_by_source, "")

    return d


# ── ANONYMIZATION ────────────────────────────────────────────────────────────

def _anonymization(ioc_type, abuseipdb, gn, ipinfo, spur, cymru=None):
    if ioc_type != "ipv4":
        return {}
    d = {}

    vpn_bool, vpn_sources, _vpn_queried = _consensus([
        (_get(gn,          "greynoise",   "vpn"),                      "GreyNoise"),
        (_get(ipinfo,      "ipinfo",      "isvpn"),                    "IPInfo"),
        (_get(spur,        "spur",        "is_vpn"),                   "Spur"),
        (_get(cymru,       "ipdetails",   "summary", "is_vpn"),        "Cymru"),
    ])
    d["is_vpn"] = (vpn_bool, vpn_sources, _vpn_queried)

    vpn_services = _distinct([
        (_get(gn,    "greynoise", "vpn_service"),  "GreyNoise"),
        (_get(ipinfo,"ipinfo",    "service_name"), "IPInfo"),
    ])
    tunnels_raw = _get(spur, "spur", "tunnels")
    if isinstance(tunnels_raw, list):
        existing_keys = {str(s[0]).strip().lower() for s in vpn_services}
        for t in tunnels_raw:
            if isinstance(t, dict):
                op = _v(t.get("operator"))
                if op and str(op).strip().lower() not in existing_keys:
                    vpn_services.append((op, "Spur"))
                    existing_keys.add(str(op).strip().lower())
    cymru_vpn_op = _get(cymru, "ipdetails", "summary", "vpn_operator")
    if cymru_vpn_op:
        existing_keys = {str(s[0]).strip().lower() for s in vpn_services}
        if str(cymru_vpn_op).strip().lower() not in existing_keys:
            vpn_services.append((cymru_vpn_op, "Cymru"))
    if vpn_services:
        d["vpn_services"] = vpn_services

    tor_bool, tor_sources, _tor_queried = _consensus([
        (_get(abuseipdb,   "abuseipdb",   "isTor"),                   "AbuseIPDB"),
        (_get(gn,          "greynoise",   "tor"),                      "GreyNoise"),
        (_get(ipinfo,      "ipinfo",      "istor"),                    "IPInfo"),
        (_get(cymru,       "ipdetails",   "summary", "is_tor"),        "Cymru"),
    ])
    d["is_tor"] = (tor_bool, tor_sources, _tor_queried)

    for field, label in (("isproxy", "is_proxy"), ("isrelay", "is_relay"), ("ishosting", "is_hosting")):
        val = _get(ipinfo, "ipinfo", field)
        if val is not None:
            d[label] = (val, "IPInfo")

    if isinstance(tunnels_raw, list) and tunnels_raw:
        d["tunnels"] = (tunnels_raw, "Spur")

    cp = _get(spur, "spur", "client_proxies")
    if cp:
        d["client_proxies"] = (cp, "Spur")

    return d


# ── NETWORK ACTIVITY ─────────────────────────────────────────────────────────

def _network_activity(ioc_type, gn, shodan, cymru, spur, vt_file_relation, urlscan, censys,
                      vt_ip_relation=None, vt_domain=None, ioc_value=None):
    d = {}

    if ioc_type == "ipv4":
        if ioc_value:
            d["queried_ip"] = ioc_value
        # ── collect per-port candidates from every source ──────────────────
        port_candidates = {}   # str(port) → [candidate_dict, ...]

        # Cymru — has first_seen, last_seen, service, protocol
        cymru_ports_info = _get(cymru, "ipdetails", "ports_info")
        if isinstance(cymru_ports_info, dict):
            for pinfo in cymru_ports_info.values():
                if not isinstance(pinfo, dict):
                    continue
                pnum = _v(pinfo.get("port_number"))
                if pnum is None:
                    continue
                pkey = str(pnum)
                _svc = _v(pinfo.get("service"))
                port_candidates.setdefault(pkey, []).append({
                    "port":               pnum,
                    "service_name":       "HTTP" if (_svc and "http" in str(_svc).lower()) else _svc,
                    "transport_protocol": _v(pinfo.get("protocol_type")),
                    "first_seen":         _v(pinfo.get("first_seen")),
                    "last_seen":          _v(pinfo.get("last_seen")),
                    "source":             "Cymru",
                })

        # Censys — has service_name, transport_protocol, observed_at (= last seen)
        censys_svc = _get(censys, "censys", "service_details")
        if isinstance(censys_svc, dict):
            for pkey, pdata in censys_svc.items():
                if not isinstance(pdata, dict):
                    continue
                port_candidates.setdefault(pkey, []).append({
                    "port":               int(pkey) if str(pkey).isdigit() else pkey,
                    "service_name":       _v(pdata.get("service_name")),
                    "transport_protocol": _v(pdata.get("transport_protocol")),
                    "first_seen":         None,
                    "last_seen":          _v(pdata.get("observed_at")),
                    "source":             "Censys",
                })

        # Shodan — all ports; service/transport/timestamp sourced from specific_ports_dict
        shodan_ports = _get(shodan, "shodan", "general_ports")
        sp = _get(shodan, "shodan", "specific_ports_dict")
        if isinstance(shodan_ports, list):
            for pnum in shodan_ports:
                pkey = str(pnum)
                pdata = (sp or {}).get(pkey) or {}
                ts = _v(pdata.get("timestamp"))
                port_candidates.setdefault(pkey, []).append({
                    "port":               pnum,
                    "service_name":       _v(pdata.get("service_name")),
                    "transport_protocol": _v(pdata.get("transport")),
                    "first_seen":         None,
                    "last_seen":          ts,
                    "source":             "Shodan",
                    "shodan_extras":      pdata if pdata else None,
                })

        # ── pick winner per port (most recent last_seen) ───────────────────
        unified = {}
        for pkey, candidates in port_candidates.items():
            best, best_dt = None, None
            cymru_first_seen = None
            for c in candidates:
                if c.get("source") == "Cymru":
                    cymru_first_seen = c.get("first_seen")
                dt = _parse_dt(c.get("last_seen")) if c.get("last_seen") else None
                if best is None:
                    best, best_dt = c, dt
                elif dt is not None and (best_dt is None or dt > best_dt):
                    best, best_dt = c, dt
            if best:
                best = dict(best)   # copy before mutating
                # always attach Shodan extras if present (for SSH/SSL details)
                if not best.get("shodan_extras"):
                    sh_extra = next(
                        (c.get("shodan_extras") for c in candidates
                         if c.get("source") == "Shodan" and c.get("shodan_extras")),
                        None,
                    )
                    if sh_extra:
                        best["shodan_extras"] = sh_extra
                # first_seen always sourced from Cymru; "?" when Cymru has no data for this port
                best["first_seen"] = cymru_first_seen if cymru_first_seen else "?"
                unified[pkey] = best

        if unified:
            # open_ports: simple sorted list for summary row + LLM block
            d["open_ports"] = [
                (entry["port"], entry["source"])
                for pkey, entry in sorted(unified.items(),
                                          key=lambda x: int(x[0]) if str(x[0]).isdigit() else 0)
            ]
            d["unified_port_details"] = (unified, "")

        # ── Last scanned per source (days ago from today) ─────────────────
        _today = datetime.now(timezone.utc).date()
        _last_scanned = {}

        # Cymru: no general timestamp — use the latest last_seen across all port entries
        if isinstance(cymru_ports_info, dict):
            _cymru_dates = []
            for _pinfo in cymru_ports_info.values():
                if isinstance(_pinfo, dict):
                    _dt = _parse_dt(_v(_pinfo.get("last_seen")))
                    if _dt:
                        _cymru_dates.append(_dt.date())
            if _cymru_dates:
                _last_scanned["Cymru"] = (_today - max(_cymru_dates)).days

        # Shodan: general last_update field
        _sh_last = _get(shodan, "shodan", "last_update")
        if _sh_last:
            _dt = _parse_dt(_sh_last)
            if _dt:
                _last_scanned["Shodan"] = (_today - _dt.date()).days

        # Censys: last_updated_at — truncate to date-only (field has nanoseconds)
        _cs_last = _get(censys, "censys", "last_updated_at")
        if _cs_last:
            _dt = _parse_dt(str(_cs_last)[:10])
            if _dt:
                _last_scanned["Censys"] = (_today - _dt.date()).days

        if _last_scanned:
            d["last_scanned"] = (_last_scanned, "")

        comms = _get(cymru, "ipdetails", "communications")
        if isinstance(comms, dict) and comms.get("event_count"):
            d["cymru_communications"] = (comms, "Cymru")

        x509 = _get(cymru, "ipdetails", "x509")
        if x509:
            d["x509_certs"] = (x509, "Cymru")

        fingerprints = _get(cymru, "ipdetails", "fingerprints")
        if fingerprints:
            d["fingerprints"] = (fingerprints, "Cymru")

        ports_scanning = _get(gn, "greynoise", "ports_scanning")
        total_ports    = _get(gn, "greynoise", "total_ports_count")
        web_scanning   = _get(gn, "greynoise", "web_scanning")
        total_web      = _get(gn, "greynoise", "total_web_information_count")
        if total_ports or ports_scanning:
            d["gn_scanning"] = ({
                "ports_scanning":   ports_scanning,
                "total_ports":      total_ports,
                "web_scanning":     web_scanning,
                "total_web":        total_web,
            }, "GreyNoise")

        spur_services = _get(spur, "spur", "services")
        if spur_services:
            d["spur_services"] = (spur_services, "Spur")

    if ioc_type in ("md5", "sha1", "sha256") and vt_file_relation:
        rel = _get(vt_file_relation, "vt_file_relation") or {}
        for key in ("contacted_domains", "contacted_ips", "contacted_urls"):
            total = _v(rel.get(f"{key}_count"))
            has_more = rel.get(f"{key}_has_more", False)
            raw = _v(rel.get(key))
            if total is None and isinstance(raw, list):
                total = len(raw)
                has_more = len(raw) >= 50
            count_30d = _v(rel.get(f"{key}_30d_count"))
            if total is not None or count_30d is not None:
                d[key] = ((count_30d, total, has_more), "VirusTotal")

    if ioc_type in ("ipv4", "domain", "fqdn") and urlscan:
        us_inner = _get(urlscan, "urlscan") or {}
        file_items = {k: v for k, v in us_inner.items()
                      if isinstance(k, str) and k.startswith("file_")}
        if file_items:
            d["urlscan_files"] = (file_items, "URLScan")
        url_items = {k: v for k, v in us_inner.items()
                     if isinstance(k, str) and k.startswith("url_")}
        if url_items:
            d["urlscan_urls"] = (url_items, "URLScan")

    if ioc_type in ("ipv4", "domain", "fqdn"):
        vt_rel = None
        if ioc_type == "ipv4" and vt_ip_relation:
            vt_rel = _get(vt_ip_relation, "vt_ip_relation")
        elif ioc_type in ("domain", "fqdn") and vt_domain:
            vt_rel = _get(vt_domain, "vt_domain")
        if vt_rel:
            for key in ("communicating_files", "downloaded_files", "referrer_files", "urls"):
                total = _v(vt_rel.get(f"{key}_count"))
                has_more = vt_rel.get(f"{key}_has_more", False)
                if total is None:
                    raw = vt_rel.get(key)
                    total = len(raw) if isinstance(raw, list) and raw else None
                    has_more = isinstance(raw, list) and len(raw) >= 20
                count_30d = _v(vt_rel.get(f"{key}_30d_count"))
                if total is not None or count_30d is not None:
                    d[f"vt_{key}"] = ((count_30d, total, has_more), "VirusTotal")

    return d


# ── HISTORICAL / PASSIVE DNS ─────────────────────────────────────────────────

def _historical(ioc_type, cs, gn, tf, cymru, mdti, shodan, urlscan, vt_file, censys,
                vt_ip_relation=None, vt_domain=None):
    d = {}

    first_pairs = [
        (_get(cs,    "crowdstrike",      "published_date"), "CrowdStrike"),
        (_get(gn,    "greynoise",        "first_seen"),  "GreyNoise"),
        (_get(cymru, "ipdetails", "summary", "start_date"), "Cymru"),
        (_get(mdti,  "mdti",             "first_seen"),  "MDTI"),
    ]
    for entry in _tf_entries(tf):
        fs = _v(entry.get("first_seen"))
        if fs:
            first_pairs.append((fs, "ThreatFox"))
    if ioc_type in ("md5", "sha1", "sha256") and vt_file:
        fs = _v((_get(vt_file, "vt_file") or {}).get("first_submitted"))
        if fs:
            first_pairs.append((fs, "VirusTotal"))

    earliest = _earliest(first_pairs)
    if earliest[0]:
        d["first_seen"] = earliest

    last_pairs = [
        (_get(gn,     "greynoise",        "last_seen"),       "GreyNoise"),
        (_get(gn,     "greynoise",        "last_seen_malicious"), "GreyNoise (malicious)"),
        (_get(cymru,  "ipdetails", "summary", "end_date"),    "Cymru"),
        (_get(mdti,   "mdti",             "last_seen"),       "MDTI"),
        (_get(censys, "censys",           "last_updated_at"), "Censys"),
    ]
    for entry in _tf_entries(tf):
        ls = _v(entry.get("last_seen"))
        if ls:
            last_pairs.append((ls, "ThreatFox"))
    if ioc_type in ("md5", "sha1", "sha256") and vt_file:
        ls = _v((_get(vt_file, "vt_file") or {}).get("last_submitted"))
        if ls:
            last_pairs.append((ls, "VirusTotal"))

    latest = _latest(last_pairs)
    if latest[0]:
        d["last_seen"] = latest

    gn_updated = _get(gn, "greynoise", "last_updated")
    if gn_updated:
        d["gn_last_updated"] = (gn_updated, "GreyNoise")

    if ioc_type == "ipv4":
        pdns = []
        mdti_pdns = _get(mdti, "mdti", "passive_dns_reverse")
        if isinstance(mdti_pdns, list):
            for rec in mdti_pdns:
                if isinstance(rec, dict):
                    domain_val = rec.get("domain")
                    # _v filters out None / "" / "N/A" sentinels; real domains pass through
                    if _v(domain_val):
                        pdns.append({"value": domain_val, "type": _v(rec.get("record_type")),
                                     "first_seen": _v(rec.get("first_seen")),
                                     "last_seen":  _v(rec.get("last_seen")), "source": "MDTI"})

        cymru_pdns = _get(cymru, "ipdetails", "pdns")
        if isinstance(cymru_pdns, dict):
            entries = [cymru_pdns] if "ptr" in cymru_pdns else list(cymru_pdns.values())
            for entry in entries:
                if isinstance(entry, dict) and _v(entry.get("ptr")):
                    pdns.append({"value": entry["ptr"], "type": _v(entry.get("dns_type")),
                                 "first_seen": _v(entry.get("first_seen")),
                                 "last_seen":  _v(entry.get("last_seen")), "source": "Cymru"})

        sh_domains = _get(shodan, "shodan", "domains")
        if isinstance(sh_domains, list):
            for dom in sh_domains:
                if _v(dom):
                    pdns.append({"value": dom, "type": "A", "source": "Shodan"})

        # VirusTotal resolutions — resolved hostnames for this IP (date = last seen)
        vt_resolutions = _get(vt_ip_relation, "vt_ip_relation", "resolutions")
        if isinstance(vt_resolutions, list):
            for rec in vt_resolutions:
                if isinstance(rec, dict) and _v(rec.get("host_name")):
                    pdns.append({"value": rec["host_name"], "type": "A",
                                 "first_seen": None, "last_seen": _v(rec.get("date")),
                                 "source": "VirusTotal"})

        # Dedup across sources by resolved hostname, keeping the record closest
        # to the current date (then ordered most-recent first).
        unique_pdns = _dedup_resolutions_by_recency(pdns, "value")
        if unique_pdns:
            d["passive_dns_reverse"] = unique_pdns

        rev_hosts = _get(cymru, "ipdetails", "summary", "reverse_hostnames")
        if rev_hosts:
            d["reverse_hostnames"] = (rev_hosts, "Cymru")

    elif ioc_type in ("domain", "fqdn"):
        # Forward A resolutions (domain → IP) merged across MDTI + VirusTotal,
        # deduped by IP keeping the record closest to the current date.
        a_candidates = []
        mdti_a = _get(mdti, "mdti", "passive_dns", "A")
        if isinstance(mdti_a, list):
            for rec in mdti_a:
                if isinstance(rec, dict) and _v(rec.get("ip")):
                    a_candidates.append({"ip": rec["ip"],
                                         "first_seen": _v(rec.get("first_seen")),
                                         "last_seen": _v(rec.get("last_seen")),
                                         "source": "MDTI"})
        vt_resolutions = _get(vt_domain, "vt_domain", "resolutions")
        if isinstance(vt_resolutions, list):
            for rec in vt_resolutions:
                if isinstance(rec, dict) and _v(rec.get("ip_address")):
                    a_candidates.append({"ip": rec["ip_address"],
                                         "first_seen": None, "last_seen": _v(rec.get("date")),
                                         "source": "VirusTotal"})
        a_merged = _dedup_resolutions_by_recency(a_candidates, "ip")

        mdti_ns = _get(mdti, "mdti", "passive_dns", "NS")
        total   = _get(mdti, "mdti", "passive_dns_total")
        if a_merged or mdti_ns:
            d["passive_dns"] = ({"A": a_merged, "NS": mdti_ns or [],
                                 "total_a_records": total}, "")

    if ioc_type in ("ipv4", "domain", "fqdn") and urlscan:
        us_inner = _get(urlscan, "urlscan") or {}
        timestamps = []
        for item in us_inner.values():
            if isinstance(item, dict):
                ts = _v(item.get("timestamp"))
                if ts and ts not in timestamps:
                    timestamps.append(ts)
        if timestamps:
            d["urlscan_observed"] = (timestamps, "URLScan")

    return d


# ── BEHAVIORAL ───────────────────────────────────────────────────────────────

def _behavioral(ioc_type, gn, spur):
    if ioc_type != "ipv4":
        return {}
    d = {}

    gn_bot = _get(gn, "greynoise", "bot")
    if gn_bot is None and is_module_enabled("greynoise"):
        gn_bot = False   # enabled but IP not in DB → not flagged as bot
    bot_bool, bot_sources, _bot_queried = _consensus([
        (gn_bot, "GreyNoise"),
    ])
    d["is_bot"] = (bot_bool, bot_sources, _bot_queried)

    dest = _get(gn, "greynoise", "destination_countries")
    if dest:
        d["targeted_countries"] = (dest, "GreyNoise")

    cc = _get(spur, "spur", "client_count")
    ct = _get(spur, "spur", "client_types")
    cb = _get(spur, "spur", "client_behaviors")
    if cc is not None or ct or cb:
        d["spur_clients"] = ({
            "count":     cc,
            "countries": _get(spur, "spur", "client_countries"),
            "spread":    _get(spur, "spur", "client_spread"),
            "types":     ct,
            "behaviors": cb,
        }, "Spur")

    return d


# ── main entry point ─────────────────────────────────────────────────────────

def normalize_results(
    ioc_type,
    crowdstrike, misp, abuseipdb, greynoise,
    threatfox, shodan, vt_file, vt_ip, vt_file_relation,
    ipinfo, urlscan, cymru, mdti, spur,
    censys=None, vt_ip_relation=None, vt_domain=None,
    ioc_value=None,
):
    return {
        "ioc_type":         ioc_type,
        "identity":         _identity(ioc_type, abuseipdb, greynoise, vt_file, vt_ip,
                                      ipinfo, cymru, mdti, spur, shodan, censys,
                                      vt_domain=vt_domain),
        "risk_reputation":  _risk_reputation(ioc_type, abuseipdb, crowdstrike, greynoise,
                                             vt_file, vt_ip, cymru, mdti, threatfox, misp),
        "attribution":      _attribution(ioc_type, crowdstrike, greynoise, misp,
                                         threatfox, vt_file, vt_file_relation, urlscan,
                                         vt_ip_relation, vt_domain, cymru=cymru),
        "anonymization":    _anonymization(ioc_type, abuseipdb, greynoise, ipinfo, spur, cymru),
        "network_activity": _network_activity(ioc_type, greynoise, shodan, cymru, spur,
                                              vt_file_relation, urlscan, censys,
                                              vt_ip_relation, vt_domain,
                                              ioc_value=ioc_value),
        "historical":       _historical(ioc_type, crowdstrike, greynoise, threatfox,
                                        cymru, mdti, shodan, urlscan, vt_file, censys,
                                        vt_ip_relation=vt_ip_relation, vt_domain=vt_domain),
        "behavioral":       _behavioral(ioc_type, greynoise, spur),
    }
