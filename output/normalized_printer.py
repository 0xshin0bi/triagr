"""Console renderer for the normalized enrichment dict produced by normalized.py."""

from colorama import Fore, Style, init

from config import is_module_enabled

init()

_LBL = 22   # label column width
_BAR_WIDTH = 58


def _hdr(name):
    pad = (_BAR_WIDTH - len(name) - 2) // 2
    bar = "═" * pad
    print(f"\n{Fore.BLUE}{Style.BRIGHT}{bar} {name} {bar}{Style.RESET_ALL}")


def _src_tag(source):
    if not source:
        return ""
    if isinstance(source, list):
        return Fore.LIGHTBLACK_EX + f"  [{', '.join(source)}]" + Fore.RESET
    return Fore.LIGHTBLACK_EX + f"  [{source}]" + Fore.RESET


def _row(label, value, source=None):
    lbl = Style.BRIGHT + Fore.CYAN + f"  {label:<{_LBL}}" + Style.RESET_ALL
    src = _src_tag(source)
    print(f"{lbl}{value}{src}")


def _sub(label, value, source=None):
    """Indented sub-row (for nested fields inside a block)."""
    lbl = Fore.CYAN + f"    {label:<{_LBL}}" + Fore.RESET
    src = _src_tag(source) if source else ""
    print(f"{lbl}{value}{src}")


def _continuation(value, source=None):
    """Continuation of a _row — value column aligned with _row (2 + _LBL chars)."""
    src = _src_tag(source) if source else ""
    print(f"{' ' * (2 + _LBL)}{value}{src}")


def _usage_tag(rec):
    """Colored ``(usageType - isp)`` tag for a passive-DNS resolution.

    Yellow when the resolved IP is a CDN, green otherwise. Returns "" when the
    record carries no AbuseIPDB usage data (e.g. lookup skipped or failed)."""
    usage = rec.get("usage_type")
    isp = rec.get("isp")
    inner = " - ".join(p for p in (usage, isp) if p)
    if not inner:
        return ""
    color = Fore.YELLOW if rec.get("is_cdn") else Fore.GREEN
    return f"{color}({inner}){Fore.RESET}"


# ── value-shape helpers ──────────────────────────────────────────────────────

def _is_consensus(t):
    """(bool, confirmed_sources, all_queried_sources)  — or legacy 2-tuple"""
    return (isinstance(t, tuple) and len(t) in (2, 3)
            and isinstance(t[0], bool) and isinstance(t[1], list))


def _unpack_consensus(t):
    """Return (bool_val, confirmed, queried) from a 2- or 3-tuple consensus."""
    if len(t) == 3:
        return t[0], t[1], t[2]
    return t[0], t[1], t[1]   # legacy: queried == confirmed


def _fmt_consensus(t):
    """Format a consensus tuple for plain (non-dispute) display."""
    val, confirmed, queried = _unpack_consensus(t)
    sources = confirmed if val else queried
    return _fmt_bool(val, sources)


def _is_single(t):
    """(value, "Source")"""
    return (isinstance(t, tuple) and len(t) == 2
            and isinstance(t[1], str))


def _is_multi(t):
    """[(value, "Source"), ...]"""
    return isinstance(t, list)


def _fmt_bool(val, sources):
    colour = Fore.RED if val else Fore.GREEN
    text = "TRUE" if val else "FALSE"
    src = _src_tag(sources) if sources else ""
    return colour + Style.BRIGHT + text + Style.RESET_ALL + src


def _date(s):
    """Normalize any ISO date/datetime string to YYYY-MM-DD."""
    return (s or "")[:10]


# ── IDENTITY ─────────────────────────────────────────────────────────────────

_IDENTITY_SIMPLE = [
    ("asn",             "ASN"),
    ("as_org",          "Organization"),
    ("cidr",            "CIDR"),
    ("country",         "Country"),
    ("hostname",        "Hostname"),
    ("isp",             "ISP"),
    ("domain",          "Domain"),
    ("usage_type",      "Usage type"),
    ("infrastructure",  "Infrastructure"),
    ("os",              "OS"),
    ("registrar",       "Registrar"),
    ("registrant",      "Registrant"),
    ("domain_created",  "Created"),
    ("domain_expires",  "Expires"),
    ("md5",             "MD5"),
    ("sha1",            "SHA1"),
    ("sha256",          "SHA256"),
    ("file_size_mb",    "File size (MB)"),
    ("type_description","Type"),
    ("file_description","Description"),
    ("mimetype",        "MIME type"),
    ("subsystem",       "Subsystem"),
    ("signature_verified", "Sig. verified"),
    ("signature_description", "Sig. description"),
]


def _render_identity(d):
    for key, label in _IDENTITY_SIMPLE:
        t = d.get(key)
        if not t:
            continue
        if _is_single(t) and t[0] is not None:
            _row(label, t[0], t[1])

    # file_names list
    t = d.get("file_names")
    if t and _is_single(t) and t[0]:
        names = t[0] if isinstance(t[0], list) else [t[0]]
        _row("File names", names[0], t[1])
        for n in names[1:]:
            _continuation(n)

    # type_tags list
    t = d.get("type_tags")
    if t and _is_single(t) and t[0]:
        _row("Type tags", t[0], t[1])

    # GreyNoise RIOT block
    t = d.get("greynoise_riot")
    if t and _is_single(t):
        riot, src = t
        _row("GN RIOT name",     riot.get("name", ""), src)
        if riot.get("category"):    _sub("Category",    riot["category"])
        if riot.get("description"): _sub("Description", riot["description"])
        if riot.get("trust_level"): _sub("Trust level", riot["trust_level"])

    # WHOIS block — source depends on IOC type:
    #   IPv4:   Cymru only (structured network registration data)
    #   domain: MDTI only (full contact record when available)
    # d["whois"] is a list of (whois_dict, source) tuples, rendered in order.
    t = d.get("whois")
    if t:
        whois_entries = t if isinstance(t, list) else [t]
        _WHOIS_PRIORITY = [
            ("description",       "Description"),
            ("org_name",          "Org name"),
            ("org_email",         "Org email"),
            ("org_phone",         "Org phone"),
            ("org_address",       "Org address"),
            ("city",              "City"),
            ("address",           "Address"),
            ("about_role",        "About role"),
            ("about_person",      "About person"),
            ("about_email",       "About email"),
            ("about_phone",       "About phone"),
            ("about_city",        "About city"),
            ("about_address",     "About address"),
            ("admin_role",        "Admin role"),
            ("admin_person",      "Admin person"),
            ("admin_email",       "Admin email"),
            ("admin_phone",       "Admin phone"),
            ("admin_city",        "Admin city"),
            ("admin_address",     "Admin address"),
            ("tech_role",         "Tech role"),
            ("tech_person",       "Tech person"),
            ("tech_email",        "Tech email"),
            ("tech_phone",        "Tech phone"),
            ("tech_city",         "Tech city"),
            ("tech_address",      "Tech address"),
            ("registration_date", "Reg. date"),
            ("expiration_date",   "Exp. date"),
            ("updated_date",      "Updated"),
            ("nameservers",       "Nameservers"),
        ]
        _SKIP_IN_WHOIS = {"asn", "as_name", "cidr"}
        _priority_keys = {k for k, _ in _WHOIS_PRIORITY}

        for whois, src in whois_entries:
            if not isinstance(whois, dict):
                continue
            printed_header = [False]

            def _whois_row(wlabel, val, _ph=printed_header, _src=src):
                if val and str(val).strip() not in ("N/A", "NA", ""):
                    if not _ph[0]:
                        _row("WHOIS", "", _src)
                        _ph[0] = True
                    _sub(wlabel, str(val).strip())

            # 1) Render in priority order
            for wkey, wlabel in _WHOIS_PRIORITY:
                _whois_row(wlabel, whois.get(wkey))

            # 2) Any remaining keys not in priority list and not skipped
            for wkey, val in whois.items():
                if wkey in _priority_keys or wkey in _SKIP_IN_WHOIS:
                    continue
                _whois_row(wkey.replace("_", " ").capitalize(), val)


# ── RISK / REPUTATION ────────────────────────────────────────────────────────

def _render_risk_reputation(d):
    misp_found = d.get("misp_found")
    if misp_found is not None:
        color = Fore.GREEN if misp_found else Fore.BLUE
        val_str = color + Style.BRIGHT + ("TRUE" if misp_found else "FALSE") + Style.RESET_ALL
        _row("In MISP", val_str, "MISP")

    t = d.get("abuse_score")
    if t and _is_single(t):
        _row("Abuse score", f"{t[0]}/100", t[1])

    t = d.get("abuse_detail")
    if t and _is_single(t):
        detail, src = t
        if detail.get("total_reports") is not None:
            _sub("Reports", f"{detail['total_reports']} total, {detail.get('distinct_users', '?')} distinct users")
        if detail.get("last_reported"):
            _sub("Last reported", detail["last_reported"])
        if detail.get("is_whitelisted") is not None:
            _sub("Whitelisted", detail["is_whitelisted"])
        countries = detail.get("countries")
        if isinstance(countries, dict) and countries.get("count"):
            count = countries["count"]
            suffix = "  (IL included)" if countries.get("il_included") else ""
            _sub("Reported from", f"{count} countries{suffix}")
        reports = detail.get("reports")
        if isinstance(reports, dict):
            _sub("Reporting examples", "")
            for _, rep in list(reports.items())[:3]:
                if isinstance(rep, dict):
                    ts   = (rep.get("reportedAt", "") or "")[:10]
                    comm = (rep.get("comment") or "").replace("\n", "  ").replace("\r", "")[:120]
                    _sub(f"  {ts}", comm)

    t = d.get("gn_verdict")
    if t and _is_single(t):
        verd, src = t
        parts = []
        if verd.get("classification"):  parts.append(f"classification: {verd['classification']}")
        if verd.get("is_noise") is not None: parts.append(f"noise (suspicious/malicious): {verd['is_noise']}")
        if verd.get("is_riot") is not None:  parts.append(f"riot (benign): {verd['is_riot']}")
        if verd.get("trust_level"):     parts.append(f"trust: {verd['trust_level']}")
        _row("GN verdict", "  |  ".join(parts), src)

    t = d.get("vt_file_verdict")
    if t and _is_single(t):
        verd, src = t
        parts = []
        if verd.get("engine_score") is not None:
            total = verd.get("engine_total")
            score_str = f"{verd['engine_score']}/{total}" if total else str(verd['engine_score'])
            parts.append(f"engine score: {score_str}")
        if verd.get("threat_severity"):             parts.append(f"severity: {verd['threat_severity']}")
        if verd.get("times_submitted") is not None: parts.append(f"submitted: {verd['times_submitted']}x")
        _row("VT verdict", "  |  ".join(parts), src)

    t = d.get("vt_ip_verdict")
    if t and _is_single(t):
        verd, src = t
        parts = []
        if verd.get("threat_severity"):     parts.append(f"severity: {verd['threat_severity']}")
        if verd.get("num_detections"):      parts.append(f"detections: {verd['num_detections']}")
        if verd.get("severity_description"): parts.append(verd["severity_description"])
        _row("VT verdict", "  |  ".join(parts), src)
        last_state = verd.get("last_analysis_state")
        if isinstance(last_state, dict):
            state_str = "  ".join(f"{k}: {v}" for k, v in last_state.items() if v)
            last_date = verd.get("last_analysis_date") or ""
            date_label = f"Last analysis ({last_date[:10]})   " if last_date else "Last analysis   "
            _sub(date_label, state_str)

    t = d.get("mdti_verdict")
    if t and _is_single(t):
        verd, src = t
        parts = []
        if verd.get("score") is not None:      parts.append(f"score: {verd['score']}")
        if verd.get("classification"):          parts.append(f"class: {verd['classification']}")
        _row("MDTI verdict", "  |  ".join(parts), src)
        rules = verd.get("rule_severities")
        if rules:
            _sub("Rule severities", ", ".join(rules) if isinstance(rules, list) else rules)

    t = d.get("cymru_rating")
    if t and _is_single(t):
        verd, src = t
        msg = verd.get("message", "")
        _row("Cymru verdict", f"{verd.get('rating', '')}  — {msg}" if msg else verd.get("rating", ""), src)


# ── ATTRIBUTION ──────────────────────────────────────────────────────────────

_THREAT_ACTOR_SOURCES = ["CrowdStrike", "GreyNoise", "VirusTotal"]


def _render_attribution(d):
    # Build per-source lookup from threat_actors + vt_related_threat_actors
    by_source = {}
    ta = d.get("threat_actors")
    if _is_multi(ta):
        for v, s in ta:
            by_source.setdefault(s, []).append(str(v))
    vt_a = d.get("vt_related_threat_actors")
    vt_ta_list = []
    if vt_a and _is_single(vt_a) and vt_a[0]:
        raw = vt_a[0]
        vt_ta_list = raw if isinstance(raw, list) else [raw]
        by_source["VirusTotal"] = [
            item["name"] if isinstance(item, dict) and item.get("name") else str(item)
            for item in vt_ta_list
        ]

    first_ta = True
    for src in _THREAT_ACTOR_SOURCES:
        unknown_str = "unknown"
        if src in by_source:
            vals = by_source[src]
            val_str = "  •  ".join(vals[:5]) + (f"  (+{len(vals)-5} more)" if len(vals) > 5 else "")
            colored_val = Fore.RED + Style.BRIGHT + val_str + Style.RESET_ALL
            if first_ta:
                _row("Threat actor", colored_val, src)
                first_ta = False
            else:
                _continuation(colored_val, src)
            if src == "VirusTotal":
                for ta_item in vt_ta_list[:5]:
                    if isinstance(ta_item, dict) and ta_item.get("tags"):
                        tags_str = ", ".join(str(t) for t in ta_item["tags"][:10])
                        _sub(f"  {ta_item.get('name', '')} tags", tags_str)
        else:
            if first_ta:
                _row("Threat actor", unknown_str, src)
                first_ta = False
            else:
                _continuation(unknown_str, src)

    misp_actors_data = d.get("misp_threat_actors")
    if misp_actors_data is not None:
        if misp_actors_data:
            val_str = "  •  ".join(str(v) for v in misp_actors_data[:5])
            if len(misp_actors_data) > 5:
                val_str += f"  (+{len(misp_actors_data)-5} more)"
            colored_val = Fore.RED + Style.BRIGHT + val_str + Style.RESET_ALL
        else:
            colored_val = "unknown"
        if first_ta:
            _row("Threat actor", colored_val, "MISP")
            first_ta = False
        else:
            _continuation(colored_val, "MISP")

    t = d.get("malware_families")
    if _is_multi(t) and t:
        by_src = {}
        for v, s in t:
            by_src.setdefault(s, []).append(str(v))
        first_mw = True
        for src_name, vals in by_src.items():
            val_str = "  •  ".join(vals[:5]) + (f"  (+{len(vals)-5} more)" if len(vals) > 5 else "")
            if first_mw:
                _row("Malware family", val_str, src_name)
                first_mw = False
            else:
                _continuation(val_str, src_name)

    t = d.get("cves")
    if t and _is_single(t) and t[0]:
        cve_str = ", ".join(t[0]) if isinstance(t[0], list) else t[0]
        _row("CVEs", cve_str, t[1])

    kc_t    = d.get("kill_chain")
    conf_t  = d.get("cs_malicious_confidence")
    if kc_t and _is_single(kc_t) and kc_t[0]:
        kc = ", ".join(kc_t[0]) if isinstance(kc_t[0], list) else kc_t[0]
        conf_str = (f"  |  {conf_t[0]} confidence" if conf_t and _is_single(conf_t) and conf_t[0] else "")
        _row("Kill chain", kc + conf_str, kc_t[1])
    elif conf_t and _is_single(conf_t) and conf_t[0]:
        _row("Kill chain", f"({conf_t[0]} confidence)", conf_t[1])

    t = d.get("threat_types")
    if _is_multi(t) and t:
        by_src = {}
        for v, s in t:
            by_src.setdefault(s, []).append(str(v))
        first_tt = True
        for src_name, vals in by_src.items():
            val_str = "  •  ".join(vals[:5]) + (f"  (+{len(vals)-5} more)" if len(vals) > 5 else "")
            if first_tt:
                _row("Threat types", val_str, src_name)
                first_tt = False
            else:
                _continuation(val_str, src_name)

    t = d.get("cs_reports")
    if t and _is_single(t) and t[0]:
        _row("CS reports", "", t[1])
        for report in t[0]:
            url = report.get("url", "")
            name = report.get("name", "")
            _continuation(url if url else name)


    for key, label in (("yara_rules", "YARA rules"), ("pe_sections", "PE sections"),
                        ("file_packers", "Packers")):
        t = d.get(key)
        if not t or not _is_single(t):
            continue
        val, src = t
        if isinstance(val, dict):
            _row(label, f"({len(val)} entries)", src)
            for _, item in list(val.items())[:3]:
                if isinstance(item, dict):
                    name = item.get("rule_name") or item.get("section_name") or ""
                    desc = item.get("description") or item.get("raw_size") or ""
                    _continuation(f"{name}  {desc}")
        elif isinstance(val, list):
            _row(label, ", ".join(str(v) for v in val[:5]), src)
        else:
            _row(label, val, src)

    for key in ("embedded_domains", "embedded_ips", "embedded_urls",
                "itw_domains", "itw_ips", "itw_urls", "clues"):
        t = d.get(key)
        if not t or not _is_single(t):
            continue
        counts, src = t
        if isinstance(counts, tuple) and len(counts) == 3:
            count_30d, total, has_more = counts
        else:
            count_30d, total = counts if isinstance(counts, tuple) else (None, counts)
            has_more = False
        total_str = (f"{total}+" if has_more else str(total)) if total is not None else "?"
        count_30d_str = str(count_30d) if count_30d is not None else "X"
        if total is None and count_30d is None:
            continue
        label = key.replace("_", " ").capitalize()
        _row(label, f"[30d/total]: {count_30d_str}/{total_str}", src)


    t = d.get("vt_related_reports")
    if t and _is_single(t) and t[0]:
        reports, src = t
        report_list = reports if isinstance(reports, list) else [reports]
        _row("VT reports", f"{len(report_list)} report(s)", src)
        for report in report_list[:5]:
            if isinstance(report, dict):
                link = report.get("link", "")
                name = report.get("name", "Unknown")
                _continuation(link if link else name)

    t = d.get("vt_submissions")
    if t and _is_single(t) and t[0]:
        subs, src = t
        total       = subs.get("total", 0)
        has_more    = subs.get("has_more", False)
        count_30d   = subs.get("count_30d")
        countries   = subs.get("countries") or {}
        interfaces  = subs.get("interfaces") or {}
        total_str   = f"{total}+" if has_more else str(total)
        d30_str     = str(count_30d) if count_30d is not None else "X"
        _row("Submissions", "", src)
        _sub("Total [30d/total]", f"{d30_str}/{total_str}")
        if countries:
            geo_parts = [f"[{v}]{k}" for k, v in sorted(countries.items(), key=lambda x: -x[1])]
            _sub("Geolocation", ", ".join(geo_parts))
        if interfaces:
            iface_parts = [f"[{v}]{k}" for k, v in sorted(interfaces.items(), key=lambda x: -x[1])]
            _sub("Interface", ", ".join(iface_parts))

    t = d.get("associated_tags")
    if t and _is_single(t):
        tags_by_src, _ = t
        if tags_by_src:
            _row("Associated tags", "")
            for src_name, tag_list in tags_by_src.items():
                if tag_list:
                    tags_str = ", ".join(str(tag) for tag in tag_list[:15])
                    if len(tag_list) > 15:
                        tags_str += f"  (+{len(tag_list) - 15} more)"
                    _continuation(tags_str, src_name)


# ── ANONYMIZATION ────────────────────────────────────────────────────────────

def _render_anonymization(d):
    for key, label in (("is_vpn", "VPN"), ("is_tor", "TOR")):
        t = d.get(key)
        if t is None:
            continue
        if _is_consensus(t):
            val, confirmed, queried = _unpack_consensus(t)
            disputed = [s for s in queried if s not in confirmed]
            is_dispute = val and disputed

            if is_dispute:
                src_str = _src_tag(queried)
                print(f"  {Style.BRIGHT}{Fore.CYAN}{label:<{_LBL}}{Style.RESET_ALL}"
                      f"{Fore.RED}{Style.BRIGHT}TRUE{Style.RESET_ALL}"
                      f"  {Fore.YELLOW}{Style.BRIGHT}-  DISPUTE{Style.RESET_ALL}"
                      f"{src_str}")
            else:
                print(f"  {Style.BRIGHT}{Fore.CYAN}{label:<{_LBL}}{Style.RESET_ALL}"
                      f"{_fmt_consensus(t)}")
        elif _is_single(t):
            _row(label, t[0], t[1])

        if key == "is_vpn":
            svcs = d.get("vpn_services")
            t_vpn = d.get("is_vpn")
            if _is_consensus(t_vpn):
                val, confirmed, queried = _unpack_consensus(t_vpn)
                disputed = [s for s in queried if s not in confirmed]
                is_dispute = val and disputed
                if is_dispute:
                    svc_by_source = {s: v for v, s in (svcs or [])}
                    parts = []
                    for src in disputed:
                        parts.append(f"NOT VPN{_src_tag(src)}")
                    for src in confirmed:
                        name = svc_by_source.get(src, "VPN")
                        parts.append(f"{name}{_src_tag(src)}")
                    _sub("Details", "  •  ".join(parts))
                elif _is_multi(svcs) and svcs:
                    _sub("Details", "  •  ".join(f"{v}{_src_tag(s)}" for v, s in svcs))
            elif _is_multi(svcs) and svcs:
                _sub("Details", "  •  ".join(f"{v}{_src_tag(s)}" for v, s in svcs))

        elif key == "is_tor":
            t_tor = d.get("is_tor")
            if _is_consensus(t_tor):
                val, confirmed, queried = _unpack_consensus(t_tor)
                disputed = [s for s in queried if s not in confirmed]
                is_dispute = val and disputed
                if is_dispute:
                    parts = []
                    for src in disputed:
                        parts.append(f"NOT TOR{_src_tag(src)}")
                    for src in confirmed:
                        parts.append(f"TOR{_src_tag(src)}")
                    _sub("Details", "  •  ".join(parts))

    for key, label in (("is_proxy", "Proxy"), ("is_relay", "Relay"), ("is_hosting", "Hosting")):
        t = d.get(key)
        if t and _is_single(t) and t[0] is not None:
            _row(label, t[0], t[1])


    t = d.get("client_proxies")
    if t and _is_single(t) and t[0]:
        cp = t[0]
        _row("Client proxies", ", ".join(cp) if isinstance(cp, list) else cp, t[1])


# ── NETWORK ACTIVITY ─────────────────────────────────────────────────────────

def _render_network_activity(d):
    t = d.get("open_ports")
    if _is_multi(t) and t:
        port_strs = [str(v) for v, _ in t]
        sources   = list(dict.fromkeys(s for _, s in t))
        _row("Open ports summary", ", ".join(port_strs), sources)

    t = d.get("last_scanned")
    if t and _is_single(t) and t[0]:
        ls_dict = t[0]
        parts = sorted(ls_dict.items(), key=lambda x: x[1])   # ascending = most recent first
        _row("Last scanned", ", ".join(f"{src}({days}d)" for src, days in parts))

    t = d.get("unified_port_details")
    if t and _is_single(t) and t[0]:
        up, _ = t
        for pkey in sorted(up.keys(), key=lambda x: int(x) if str(x).isdigit() else 0):
            entry = up[pkey]
            if not isinstance(entry, dict):
                continue
            parts = []
            if entry.get("service_name"):
                parts.append(entry["service_name"])
            if entry.get("transport_protocol"):
                parts.append(entry["transport_protocol"])
            fs = _date(entry.get("first_seen") or "")
            ls = _date(entry.get("last_seen")  or "")
            if fs:
                parts.append(f"first seen: {fs}")
            if ls:
                parts.append(f"last seen: {ls}")
            _sub(f"{pkey}", "  |  ".join(parts) if parts else "—",
                 entry.get("source", ""))

    t = d.get("cymru_communications")
    if t and _is_single(t) and t[0]:
        comms, src = t
        total = comms.get("event_count", 0)
        peers = comms.get("peers") or []
        queried_ip = d.get("queried_ip")
        _row("Netflow comms total", f"{total:,} flow events", src)
        printed_peers = 0
        for peer in peers:
            proto    = peer.get("proto", "")
            ip_      = peer.get("peer_ip", "")
            tags     = peer.get("peer_tags") or []
            evts     = peer.get("event_count", 0)
            fs       = _date(peer.get("first_seen") or "")
            ls       = _date(peer.get("last_seen")  or "")
            dst_min       = peer.get("dst_min_port")
            dst_max       = peer.get("dst_max_port")
            local_min     = peer.get("local_min_port")
            local_max     = peer.get("local_max_port")
            is_server     = peer.get("is_server_role", False)
            top_svcs      = peer.get("top_services") or []
            local_uports  = peer.get("local_unique_ports")

            if str(proto).upper() == "ICMP":
                continue
            # Include ONLY peers with local unique ports < 20 AND events > 50
            # (high-volume traffic from a suspiciously narrow source port range).
            if not (local_uports is not None and local_uports < 20 and evts > 50):
                continue

            # Direction label with role tag
            _row("Possibly interesting comms", "")
            if queried_ip:
                if is_server:
                    row_label = f"{ip_} -> {queried_ip}(SERVER)"
                else:
                    row_label = f"{queried_ip}(CLIENT) -> {ip_}"
            else:
                row_label = ip_

            parts = []
            if proto:   parts.append(f"  |  {proto}")
            if tags:    parts.append(f"peer tags: [{', '.join(tags[:4])}]")
            if is_server:
                # queried IP is the server — show its own source (listening) port
                if local_min is not None and local_max is not None and local_min != local_max:
                    parts.append(f"src port: {local_min}–{local_max}")
                elif local_min is not None:
                    parts.append(f"src port: {local_min}")
            else:
                # queried IP is the client — show the peer's destination port
                if dst_min is not None and dst_max is not None and dst_min != dst_max:
                    parts.append(f"dst port: {dst_min}–{dst_max}")
                elif dst_min is not None:
                    parts.append(f"dst port: {dst_min}")
            if top_svcs:
                parts.append(f"services: {', '.join(top_svcs)}")
            parts.append(f"{evts:,} events count")
            if fs and ls:
                parts.append(f"{fs} → {ls}")
            elif fs or ls:
                parts.append(fs or ls)
            _sub(row_label, "  |  ".join(parts))
            printed_peers += 1
        if printed_peers == 0:
            _sub("—", "no worth noting comms found")
    elif d.get("queried_ip") and is_module_enabled("cymru"):
        # No netflow returned for this IP — still surface the section so the
        # reader knows Cymru was queried and nothing noteworthy came back.
        _row("Netflow comms", "no worth noting comms found", "Cymru")

    t = d.get("gn_scanning")
    if t and _is_single(t) and t[0]:
        sc, src = t
        parts = []
        if sc.get("total_ports"):     parts.append(f"{sc['total_ports']} port scan(s)")
        if sc.get("total_web"):       parts.append(f"{sc['total_web']} web path(s)")
        _row("GN scanning", "  |  ".join(parts), src)
        ps = sc.get("ports_scanning")
        if isinstance(ps, list) and ps:
            port_nums = [str(p.get("port", "")) for p in ps[:5] if isinstance(p, dict)]
            _sub("Example ports", ", ".join(port_nums))
        ws = sc.get("web_scanning")
        if isinstance(ws, dict):
            paths = list((ws.get("paths") or {}).values())[:3]
            if paths:
                _sub("Example paths", "  |  ".join(str(p) for p in paths))

    t = d.get("censys_service_details")
    if t and _is_single(t) and t[0]:
        cs_svc, src = t
        for pnum, pdata in sorted(cs_svc.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 0):
            if not isinstance(pdata, dict):
                continue
            parts = []
            if pdata.get("service_name"):       parts.append(pdata["service_name"])
            if pdata.get("transport_protocol"): parts.append(pdata["transport_protocol"])
            if pdata.get("observed_at"):        parts.append(f"seen: {pdata['observed_at']}")
            _row(f"Port {pnum}", "  |  ".join(parts) if parts else "—", src)



    for key, label in (("contacted_domains", "Contacted domains"),
                        ("contacted_ips",     "Contacted IPs"),
                        ("contacted_urls",    "Contacted URLs")):
        t = d.get(key)
        if not t or not _is_single(t):
            continue
        counts, src = t
        if isinstance(counts, tuple) and len(counts) == 3:
            count_30d, total, has_more = counts
        else:
            count_30d, total = counts if isinstance(counts, tuple) else (None, counts)
            has_more = False
        total_str = (f"{total}+" if has_more else str(total)) if total is not None else "?"
        count_30d_str = str(count_30d) if count_30d is not None else "X"
        if total is None and count_30d is None:
            continue
        _row(label, f"[30d/total]: {count_30d_str}/{total_str}", src)

    t = d.get("urlscan_files")
    if t and _is_single(t) and t[0]:
        files, src = t
        _row("Related files observed", f"{len(files)} file(s) observed", src)
        for fdata in files.values():
            if not isinstance(fdata, dict):
                continue
            path = fdata.get("file_path") or ""
            ts   = (fdata.get("timestamp") or "")[:16].replace("T", " ")
            _sub("", f"{path}  ({ts})" if ts else path)
            if fdata.get("file_metadata_name"):
                _sub("Filename", fdata["file_metadata_name"])
            sha = fdata.get("file_metadata_sha256") or ""
            if sha:
                _sub("SHA256", sha)
            size = fdata.get("file_metadata_filesize")
            if size is not None:
                _sub("Size", f"{size:,} bytes" if isinstance(size, int) else str(size))
            if fdata.get("file_metadata_mimetype"):
                _sub("MIME", fdata["file_metadata_mimetype"])
            if fdata.get("file_metadata_state"):
                _sub("State", fdata["file_metadata_state"])
            if fdata.get("source"):
                _sub("Source", fdata["source"])
            tags = fdata.get("tags_list")
            if tags:
                _sub("Tags", ", ".join(tags) if isinstance(tags, list) else str(tags))

    t = d.get("urlscan_urls")
    if t and _is_single(t) and t[0]:
        items, src = t
        _row("Related URLs scanned", f"{len(items)} scan(s) observed (screenshots below each scan)", src)
        for udata in items.values():
            if not isinstance(udata, dict):
                continue
            url        = udata.get("url") or ""
            ts         = udata.get("timestamp") or ""
            screenshot = udata.get("screenshot") or ""
            _sub("", f"{url}  ({ts})" if ts else url)
            if screenshot:
                print(f"{'':37}{Fore.LIGHTBLACK_EX}{screenshot}{Fore.RESET}")

    for key, label in (
        ("vt_communicating_files", "Comm. files"),
        ("vt_downloaded_files",    "Dwnld. files"),
        ("vt_referrer_files",      "Referrer files"),
        ("vt_urls",                "URLs"),
    ):
        t = d.get(key)
        if not t or not _is_single(t):
            continue
        counts, src = t
        if isinstance(counts, tuple) and len(counts) == 3:
            count_30d, total, has_more = counts
        else:
            count_30d, total = counts if isinstance(counts, tuple) else (None, counts)
            has_more = False
        total_str = (f"{total}+" if has_more else str(total)) if total is not None else "?"
        count_30d_str = str(count_30d) if count_30d is not None else "X"
        if total is None and count_30d is None:
            continue
        val_str = f"[30d/total]: {count_30d_str}/{total_str}"
        _row(label, val_str, src)


# ── HISTORICAL / PASSIVE DNS ─────────────────────────────────────────────────

def _render_historical(d):
    for key, label in (("first_seen", "First seen"), ("last_seen", "Last seen")):
        t = d.get(key)
        if t and _is_single(t) and t[0]:
            date_str, src = t
            _row(label, _date(date_str), src)

    t = d.get("gn_last_updated")
    if t and _is_single(t) and t[0]:
        _row("GN last updated", _date(t[0]), t[1])

    pdns = d.get("passive_dns_reverse")
    if isinstance(pdns, list) and pdns:
        _row("Passive DNS (rev)", f"{len(pdns)} record(s)")
        for rec in pdns[:10]:
            fs    = rec.get("first_seen") or ""
            ls    = rec.get("last_seen")  or ""
            rtype = rec.get("type", "")   or ""
            src   = rec.get("source", "") or ""
            if fs and ls:
                date_range = f"{fs[:10]} → {ls[:10]}"
            elif fs or ls:
                date_range = (fs or ls)[:10]
            else:
                date_range = ""
            _sub(rec.get("value", ""), f"{rtype}  {date_range}".strip(), src)

    t = d.get("reverse_hostnames")
    if t and _is_single(t) and t[0]:
        rh = t[0]
        _row("Reverse hostnames", ", ".join(rh) if isinstance(rh, list) else rh, t[1])

    t = d.get("passive_dns")
    if t and _is_single(t) and t[0]:
        pdns_d, _ = t
        a_recs  = pdns_d.get("A") or []
        ns_recs = pdns_d.get("NS") or []
        total   = pdns_d.get("total_a_records")
        hint = f"  (MDTI {total}+ A records)" if total else ""
        _row("Passive DNS", f"{len(a_recs)} resolution(s){hint}")
        for rtype, records, cap in (("A", a_recs, 10), ("NS", ns_recs, 5)):
            for rec in records[:cap]:
                if isinstance(rec, dict):
                    fs = (rec.get("first_seen") or "")[:10]
                    ls = (rec.get("last_seen") or "")[:10]
                    if fs and ls:
                        date_range = f"{fs} → {ls}"
                    elif fs or ls:
                        date_range = fs or ls
                    else:
                        date_range = ""
                    rec_src = rec.get("source") or ("MDTI" if rtype == "NS" else "")
                    label = f"{rtype}  {rec.get('ip', '')}"
                    if rtype == "A":
                        tag = _usage_tag(rec)
                        if tag:
                            label = f"{label} {tag}"
                    _sub(label, date_range, rec_src)



# ── BEHAVIORAL ───────────────────────────────────────────────────────────────

def _render_behavioral(d):
    t = d.get("is_bot")
    if t is not None and _is_consensus(t):
        print(f"  {Style.BRIGHT}{Fore.CYAN}{'Bot':<{_LBL}}{Style.RESET_ALL}"
              f"{_fmt_consensus(t)}")

    for key, label in (("is_crawler", "Crawler"), ("is_mobile", "Mobile")):
        t = d.get(key)
        if t and _is_single(t) and t[0] is not None:
            print(f"  {Style.BRIGHT}{Fore.CYAN}{label:<{_LBL}}{Style.RESET_ALL}"
                  f"{_fmt_bool(t[0], [t[1]])}")

    t = d.get("targeted_countries")
    if t and _is_single(t) and t[0]:
        countries = t[0]
        country_list = countries if isinstance(countries, list) else [countries]
        il_included = any(c.strip().upper() in ("IL", "ISRAEL") for c in country_list)
        il_suffix = (f"  {Style.BRIGHT}*including Israel*{Style.RESET_ALL}" if il_included else "")
        _row("Targeted countries", f"{len(country_list)}{il_suffix}", t[1])

    t = d.get("spur_clients")
    if t and _is_single(t) and t[0]:
        cl, src = t
        parts = []
        if cl.get("count") is not None:     parts.append(f"{cl['count']} client(s)")
        if cl.get("countries") is not None: parts.append(f"from {cl['countries']} country/ies")
        if cl.get("spread") is not None:    parts.append(f"spread: {cl['spread']}")
        _row("Spur clients", "  ".join(parts), src)
        if cl.get("types"):
            types = cl["types"]
            _sub("Types", ", ".join(types) if isinstance(types, list) else types)
        if cl.get("behaviors"):
            beh = cl["behaviors"]
            _sub("Behaviors", ", ".join(beh) if isinstance(beh, list) else beh)


# ── main dispatcher ──────────────────────────────────────────────────────────

# ── AI VERDICT ───────────────────────────────────────────────────────────────

_VERDICT_COLOUR = {
    "MALICIOUS":     Fore.RED,
    "SUSPICIOUS":    Fore.YELLOW,
    "LIKELY BENIGN": Fore.GREEN,
    "UNKNOWN":       Fore.WHITE,
}


def _render_llm_verdict(d):
    verdict    = (d.get("verdict")    or "UNKNOWN").upper()
    confidence = (d.get("confidence") or "").upper()
    assessment = d.get("assessment")  or ""
    reasoning  = d.get("reasoning")  or ""
    context    = d.get("context")    or ""
    caveats    = d.get("caveats")    or ""

    colour = _VERDICT_COLOUR.get(verdict, Fore.WHITE)
    verdict_line = colour + Style.BRIGHT + verdict + Style.RESET_ALL
    if confidence:
        verdict_line += (Fore.LIGHTBLACK_EX + f"  (confidence: {confidence})"
                         + Style.RESET_ALL)
    print(f"  {verdict_line}")

    if assessment:
        _row("Assessment", assessment)
    if reasoning:
        _row("Reasoning", reasoning)
    if context:
        _row("Context", context)
    if caveats:
        _row("Caveats", caveats)


_CATEGORIES = [
    ("llm_verdict",   "AI VERDICT",               _render_llm_verdict),
    ("risk_reputation",  "RISK / REPUTATION",        _render_risk_reputation),
    ("attribution",      "ATTRIBUTION",              _render_attribution),
    ("anonymization",    "ANONYMIZATION",            _render_anonymization),
    ("behavioral",       "BEHAVIORAL INDICATORS",    _render_behavioral),
    ("network_activity", "NETWORK ACTIVITY",         _render_network_activity),
    ("historical",       "HISTORICAL / PASSIVE DNS", _render_historical),
    ("identity",         "IDENTITY",                 _render_identity),
]

# Categories rendered even when they hold no data (the renderer supplies a
# meaningful "unknown"/"none found" placeholder instead of vanishing).
_ALWAYS_SHOW = {"attribution"}


def print_normalized_result(normalized):
    ioc_type = normalized.get("ioc_type", "unknown")
    print(f"\n{Fore.BLUE}{Style.BRIGHT}IOC type: {ioc_type.upper()}{Style.RESET_ALL}")

    for cat_key, cat_label, render_fn in _CATEGORIES:
        cat_data = normalized.get(cat_key)
        # ATTRIBUTION is always shown, even with no data — its renderer fills in
        # "unknown" per threat-actor source so the section never silently vanishes.
        if not cat_data and cat_key not in _ALWAYS_SHOW:
            continue
        _hdr(cat_label)
        render_fn(cat_data or {})

    print()


# ── source connectivity summary ──────────────────────────────────────────────

# Human-facing display names for the enrichment sources (matches the [Source]
# tags used elsewhere in the report).
_SRC_DISPLAY = {
    "crowdstrike": "CrowdStrike", "misp": "MISP", "threatfox": "ThreatFox",
    "abuseipdb": "AbuseIPDB", "greynoise": "GreyNoise", "shodan": "Shodan",
    "virustotal": "VirusTotal", "ipinfo": "IPInfo", "urlscan": "URLScan",
    "cymru": "Cymru", "mdti": "MDTI",
    "spur": "Spur", "censys": "Censys",
}

# status -> (color, label). Green = reachable+authenticated; yellow = reachable
# but auth/quota problem; red = down/erroring; grey = not participating.
_STATUS_STYLE = {
    "ok":          (Fore.GREEN,        "ok"),
    "auth":        (Fore.YELLOW,       "auth failed (bad/missing key)"),
    "rate":        (Fore.YELLOW,       "rate limited"),
    "unreachable": (Fore.RED,          "unreachable"),
    "server":      (Fore.RED,          "server error"),
    "off":         (Fore.LIGHTBLACK_EX, "off (not configured)"),
    "idle":        (Fore.LIGHTBLACK_EX, "idle (not queried for this IOC type)"),
}


def print_source_connectivity(snapshot):
    """Render a per-source connectivity summary at the end of a run.

    ``snapshot`` is ``{api_name: status}`` from ``utils.health.build_api_health``.
    This distinguishes "source was down / misconfigured" from "source checked and
    found nothing" — the latter still shows ``ok`` here while its data sections are
    simply empty. It does not change any enrichment category above; it is an extra
    diagnostic block so an analyst can trust the coverage of a given triage run.
    """
    if not snapshot:
        return
    _hdr("SOURCE CONNECTIVITY")
    for api, status in snapshot.items():
        name = _SRC_DISPLAY.get(api, api.capitalize())
        color, label = _STATUS_STYLE.get(status, (Fore.LIGHTBLACK_EX, status))
        lbl = Style.BRIGHT + Fore.CYAN + f"  {name:<{_LBL}}" + Style.RESET_ALL
        print(f"{lbl}{color}{label}{Fore.RESET}")
    print()
