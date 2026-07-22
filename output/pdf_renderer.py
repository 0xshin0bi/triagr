"""ReportLab Platypus PDF renderer for Triagr enrichment reports."""
from __future__ import annotations

import datetime
from html import escape as _html_escape

from reportlab.lib import colors
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    BaseDocTemplate, Frame, PageTemplate,
    Paragraph, Spacer, Table, TableStyle, HRFlowable, PageBreak,
    KeepTogether,
)

from config import is_module_enabled

# ── Color palette ─────────────────────────────────────────────────────────────
NAVY       = HexColor('#1565C0')
TEAL       = HexColor('#00695C')
RED        = HexColor('#C62828')
GREEN      = HexColor('#2E7D32')
AMBER      = '#F9A825'   # "yellow" CDN tag, darkened for legibility on white
GRAY       = HexColor('#78909C')
NEAR_BLACK = HexColor('#212121')
ROW_ALT    = HexColor('#F8F9FA')
WHITE      = colors.white

_PAGE_W, _PAGE_H = A4
_MARGIN = 15 * mm
_COL_W  = [50 * mm, 130 * mm]   # label | value


# ── Style registry ─────────────────────────────────────────────────────────────

def _build_styles():
    base = getSampleStyleSheet()
    return {
        "normal":   ParagraphStyle("p_normal",  parent=base["Normal"],
                        fontSize=9, textColor=NEAR_BLACK, leading=13),
        "label":    ParagraphStyle("p_label",   parent=base["Normal"],
                        fontSize=9, textColor=TEAL, fontName="Helvetica-Bold", leading=13),
        "sub_lbl":  ParagraphStyle("p_sub_lbl", parent=base["Normal"],
                        fontSize=8, textColor=GRAY, leading=12),
        "header":   ParagraphStyle("p_header",  parent=base["Normal"],
                        fontSize=10, textColor=WHITE, fontName="Helvetica-Bold", leading=14),
        "ioc_banner": ParagraphStyle("p_ioc_banner", parent=base["Normal"],
                        fontSize=14, textColor=WHITE, fontName="Helvetica-Bold",
                        alignment=TA_CENTER, leading=18),
        "ioc_type": ParagraphStyle("p_ioc_type", parent=base["Normal"],
                        fontSize=10, textColor=NAVY, fontName="Helvetica-Oblique",
                        alignment=TA_CENTER, leading=14),
        "cov_title":ParagraphStyle("p_cov_title", parent=base["Normal"],
                        fontSize=24, textColor=NAVY, fontName="Helvetica-Bold",
                        alignment=TA_CENTER, leading=28),
        "cov_sub":  ParagraphStyle("p_cov_sub",  parent=base["Normal"],
                        fontSize=11, textColor=GRAY, alignment=TA_CENTER, leading=15),
    }


_S = _build_styles()

# Smaller styles used exclusively in the comparison table
_TBL_HDR_STYLE = ParagraphStyle("tbl_hdr", parent=_S["normal"],
                                 fontSize=8, textColor=WHITE,
                                 fontName="Helvetica-Bold", leading=10)
_TBL_VAL_STYLE = ParagraphStyle("tbl_val", parent=_S["normal"],
                                 fontSize=7.5, leading=10)

# Cover-page "Source Connectivity" heading + note
_COV_SECTION_STYLE = ParagraphStyle("cov_section", parent=_S["normal"],
                                    fontSize=13, textColor=NAVY,
                                    fontName="Helvetica-Bold",
                                    alignment=TA_CENTER, leading=17)
_COV_NOTE_STYLE = ParagraphStyle("cov_note", parent=_S["normal"],
                                 fontSize=8.5, textColor=GRAY,
                                 alignment=TA_CENTER, leading=12)


# ── Value-shape helpers (mirrored from normalized_printer.py, no colorama) ─────

def _is_consensus(t):
    return (isinstance(t, tuple) and len(t) in (2, 3)
            and isinstance(t[0], bool) and isinstance(t[1], list))

def _unpack_consensus(t):
    if len(t) == 3:
        return t[0], t[1], t[2]
    return t[0], t[1], t[1]

def _is_single(t):
    return isinstance(t, tuple) and len(t) == 2 and isinstance(t[1], str)

def _is_multi(t):
    return isinstance(t, list)

def _date(s):
    return (s or "")[:10]


# ── HTML / paragraph helpers ───────────────────────────────────────────────────

def _esc(text) -> str:
    return _html_escape(str(text))

def _src_html(source) -> str:
    if not source:
        return ""
    text = ", ".join(str(s) for s in source) if isinstance(source, list) else str(source)
    return f'  <font color="#78909C">[{_esc(text)}]</font>'

def _usage_tag_html(rec) -> str:
    """Colored ``(usageType - isp)`` HTML tag for a passive-DNS resolution.

    Amber ("yellow") when the resolved IP is a CDN, green otherwise. Returns ""
    when the record carries no AbuseIPDB usage data."""
    inner = " - ".join(p for p in (rec.get("usage_type"), rec.get("isp")) if p)
    if not inner:
        return ""
    color = AMBER if rec.get("is_cdn") else "#2E7D32"
    return f' <font color="{color}">({_esc(inner)})</font>'


def _bool_html(val: bool, sources=None) -> str:
    color = "#C62828" if val else "#2E7D32"
    text  = "TRUE"    if val else "FALSE"
    return f'<font color="{color}"><b>{text}</b></font>{_src_html(sources)}'

def _p(text, style="normal") -> Paragraph:
    return Paragraph(_esc(str(text)), _S[style])

def _ph(html, style="normal") -> Paragraph:
    """Paragraph from pre-formed HTML string."""
    return Paragraph(html, _S[style])


# ── Row builders ───────────────────────────────────────────────────────────────

def _row(label, value, source=None):
    """Plain-text value row."""
    return (_p(label, "label"),
            _ph(f"{_esc(str(value))}{_src_html(source)}"))

def _sub(label, value, source=None):
    """Indented sub-row (gray label)."""
    return (_ph(f"  {_esc(str(label))}", "sub_lbl"),
            _ph(f"{_esc(str(value))}{_src_html(source)}"))


# ── Table / section builders ───────────────────────────────────────────────────

def _data_table(rows: list) -> Table:
    t = Table(rows, colWidths=_COL_W)
    cmds = [
        ("VALIGN",        (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING",   (0, 0), (-1, -1), 5),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 5),
        ("TOPPADDING",    (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LINEBELOW",     (0, 0), (-1, -1), 0.25, HexColor("#E0E0E0")),
    ]
    for i in range(0, len(rows), 2):
        cmds.append(("BACKGROUND", (0, i), (-1, i), ROW_ALT))
    t.setStyle(TableStyle(cmds))
    return t


def _hdr_table(label: str, font_size: int = 10) -> Table:
    style = ParagraphStyle("_hdr_tmp", parent=_S["header"], fontSize=font_size)
    p = Paragraph(_esc(label), style)
    t = Table([[p]], colWidths=[sum(_COL_W)])
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), NAVY),
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 8),
        ("TOPPADDING",    (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return t


def _banner(ioc_value: str) -> Table:
    p = Paragraph(_esc(ioc_value), _S["ioc_banner"])
    t = Table([[p]], colWidths=[sum(_COL_W)])
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), NAVY),
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
        ("TOPPADDING",    (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    return t


# ── Per-category render functions ─────────────────────────────────────────────

_IDENTITY_SIMPLE = [
    ("asn",                   "ASN"),
    ("as_org",                "Organization"),
    ("cidr",                  "CIDR"),
    ("country",               "Country"),
    ("hostname",              "Hostname"),
    ("isp",                   "ISP"),
    ("domain",                "Domain"),
    ("usage_type",            "Usage type"),
    ("infrastructure",        "Infrastructure"),
    ("os",                    "OS"),
    ("registrar",             "Registrar"),
    ("registrant",            "Registrant"),
    ("domain_created",        "Created"),
    ("domain_expires",        "Expires"),
    ("md5",                   "MD5"),
    ("sha1",                  "SHA1"),
    ("sha256",                "SHA256"),
    ("file_size_mb",          "File size (MB)"),
    ("type_description",      "Type"),
    ("file_description",      "Description"),
    ("mimetype",              "MIME type"),
    ("subsystem",             "Subsystem"),
    ("signature_verified",    "Sig. verified"),
    ("signature_description", "Sig. description"),
]

_WHOIS_PRIORITY = [
    ("description", "Description"), ("org_name", "Org name"),
    ("org_email", "Org email"), ("org_phone", "Org phone"),
    ("org_address", "Org address"), ("city", "City"),
    ("address", "Address"), ("about_role", "About role"),
    ("about_person", "About person"), ("about_email", "About email"),
    ("about_phone", "About phone"), ("about_city", "About city"),
    ("about_address", "About address"), ("admin_role", "Admin role"),
    ("admin_person", "Admin person"), ("admin_email", "Admin email"),
    ("admin_phone", "Admin phone"), ("admin_city", "Admin city"),
    ("admin_address", "Admin address"), ("tech_role", "Tech role"),
    ("tech_person", "Tech person"), ("tech_email", "Tech email"),
    ("tech_phone", "Tech phone"), ("tech_city", "Tech city"),
    ("tech_address", "Tech address"),
    ("registration_date", "Reg. date"), ("expiration_date", "Exp. date"),
    ("updated_date", "Updated"), ("nameservers", "Nameservers"),
]


def _render_identity_pdf(d):
    rows = []
    for key, label in _IDENTITY_SIMPLE:
        t = d.get(key)
        if t and _is_single(t) and t[0] is not None:
            rows.append(_row(label, t[0], t[1]))

    t = d.get("file_names")
    if t and _is_single(t) and t[0]:
        names = t[0] if isinstance(t[0], list) else [t[0]]
        rows.append(_row("File names", names[0], t[1]))
        for n in names[1:]:
            rows.append(_sub("", n))

    t = d.get("type_tags")
    if t and _is_single(t) and t[0]:
        rows.append(_row("Type tags", t[0], t[1]))

    t = d.get("greynoise_riot")
    if t and _is_single(t):
        riot, src = t
        rows.append(_row("GN RIOT name", riot.get("name", ""), src))
        if riot.get("category"):    rows.append(_sub("Category",    riot["category"]))
        if riot.get("description"): rows.append(_sub("Description", riot["description"]))
        if riot.get("trust_level"): rows.append(_sub("Trust level", riot["trust_level"]))

    t = d.get("whois")
    if t:
        whois_entries = t if isinstance(t, list) else [t]
        _skip = {"asn", "as_name", "cidr"}
        _pkeys = {k for k, _ in _WHOIS_PRIORITY}
        for whois, src in whois_entries:
            if not isinstance(whois, dict):
                continue
            whois_rows = []
            for wkey, wlabel in _WHOIS_PRIORITY:
                val = whois.get(wkey)
                if val and val not in ("N/A", "NA", ""):
                    whois_rows.append(_sub(wlabel, val))
            for wkey, val in whois.items():
                if wkey in _pkeys or wkey in _skip:
                    continue
                if val and val not in ("N/A", "NA", ""):
                    whois_rows.append(_sub(wkey.replace("_", " ").capitalize(), val))
            if whois_rows:
                rows.append(_row("WHOIS", "", src))
                rows.extend(whois_rows)
    return rows


def _render_risk_reputation_pdf(d):
    rows = []

    misp_found = d.get("misp_found")
    if misp_found is not None:
        color = "#2E7D32" if misp_found else "#1565C0"
        val_html = f'<font color="{color}"><b>{"TRUE" if misp_found else "FALSE"}</b></font>{_src_html("MISP")}'
        rows.append((_p("In MISP", "label"), _ph(val_html)))

    t = d.get("abuse_score")
    if t and _is_single(t):
        rows.append(_row("Abuse score", f"{t[0]}/100", t[1]))

    t = d.get("abuse_detail")
    if t and _is_single(t):
        detail, src = t
        if detail.get("total_reports") is not None:
            rows.append(_sub("Reports",
                f"{detail['total_reports']} total, {detail.get('distinct_users', '?')} distinct users"))
        if detail.get("last_reported"):
            rows.append(_sub("Last reported", detail["last_reported"]))
        if detail.get("is_whitelisted") is not None:
            rows.append(_sub("Whitelisted", detail["is_whitelisted"]))
        ctrs = detail.get("countries")
        if isinstance(ctrs, dict) and ctrs.get("count"):
            suffix = "  (IL included)" if ctrs.get("il_included") else ""
            rows.append(_sub("Reported from", f"{ctrs['count']} countries{suffix}"))
        reports = detail.get("reports")
        if isinstance(reports, dict):
            rows.append(_sub("Reporting examples", ""))
            for _, rep in list(reports.items())[:3]:
                if isinstance(rep, dict):
                    ts   = (rep.get("reportedAt", "") or "")[:10]
                    comm = (rep.get("comment") or "").replace("\n", "  ").replace("\r", "")[:120]
                    rows.append(_sub(f"  {ts}", comm))

    t = d.get("gn_verdict")
    if t and _is_single(t):
        verd, src = t
        parts = []
        if verd.get("classification"):       parts.append(f"classification: {verd['classification']}")
        if verd.get("is_noise") is not None: parts.append(f"noise: {verd['is_noise']}")
        if verd.get("is_riot") is not None:  parts.append(f"riot: {verd['is_riot']}")
        if verd.get("trust_level"):          parts.append(f"trust: {verd['trust_level']}")
        rows.append(_row("GN verdict", "  |  ".join(parts), src))

    t = d.get("vt_file_verdict")
    if t and _is_single(t):
        verd, src = t
        parts = []
        if verd.get("engine_score") is not None:
            total = verd.get("engine_total")
            parts.append(f"engine score: {verd['engine_score']}/{total}" if total
                         else f"engine score: {verd['engine_score']}")
        if verd.get("threat_severity"):             parts.append(f"severity: {verd['threat_severity']}")
        if verd.get("times_submitted") is not None: parts.append(f"submitted: {verd['times_submitted']}x")
        rows.append(_row("VT verdict", "  |  ".join(parts), src))

    t = d.get("vt_ip_verdict")
    if t and _is_single(t):
        verd, src = t
        parts = []
        if verd.get("threat_severity"):      parts.append(f"severity: {verd['threat_severity']}")
        if verd.get("num_detections"):       parts.append(f"detections: {verd['num_detections']}")
        if verd.get("severity_description"): parts.append(verd["severity_description"])
        rows.append(_row("VT verdict", "  |  ".join(parts), src))
        last_state = verd.get("last_analysis_state")
        if isinstance(last_state, dict):
            state_str  = "  ".join(f"{k}: {v}" for k, v in last_state.items() if v)
            last_date  = verd.get("last_analysis_date") or ""
            date_label = f"Last analysis ({last_date[:10]})" if last_date else "Last analysis"
            rows.append(_sub(date_label, state_str))

    t = d.get("mdti_verdict")
    if t and _is_single(t):
        verd, src = t
        parts = []
        if verd.get("score") is not None: parts.append(f"score: {verd['score']}")
        if verd.get("classification"):    parts.append(f"class: {verd['classification']}")
        rows.append(_row("MDTI verdict", "  |  ".join(parts), src))
        rules = verd.get("rule_severities")
        if rules:
            rows.append(_sub("Rule severities",
                ", ".join(rules) if isinstance(rules, list) else rules))

    t = d.get("cymru_rating")
    if t and _is_single(t):
        verd, src = t
        msg = verd.get("message", "")
        rows.append(_row("Cymru verdict",
            f"{verd.get('rating', '')}  — {msg}" if msg else verd.get("rating", ""), src))

    return rows


_PDF_THREAT_ACTOR_SOURCES = ["CrowdStrike", "GreyNoise", "VirusTotal"]


def _render_attribution_pdf(d):
    rows = []

    # ── Threat actor (per-source rows, "unknown" when absent, VT folded in) ──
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
    for src in _PDF_THREAT_ACTOR_SOURCES:
        if src in by_source:
            vals = by_source[src]
            val_str = "  •  ".join(vals[:5]) + (f"  (+{len(vals)-5} more)" if len(vals) > 5 else "")
            if first_ta:
                rows.append(_row("Threat actor", val_str, src))
                first_ta = False
            else:
                rows.append(_sub("", val_str, src))
            if src == "VirusTotal":
                for ta_item in vt_ta_list[:5]:
                    if isinstance(ta_item, dict) and ta_item.get("tags"):
                        tags_str = ", ".join(str(tg) for tg in ta_item["tags"][:10])
                        rows.append(_sub(f"  {ta_item.get('name', '')} tags", tags_str))
        else:
            if first_ta:
                rows.append(_row("Threat actor", "unknown", src))
                first_ta = False
            else:
                rows.append(_sub("", "unknown", src))

    misp_actors_data = d.get("misp_threat_actors")
    if misp_actors_data is not None:
        if misp_actors_data:
            val_str = "  •  ".join(str(v) for v in misp_actors_data[:5])
            if len(misp_actors_data) > 5:
                val_str += f"  (+{len(misp_actors_data)-5} more)"
            if first_ta:
                rows.append(_row("Threat actor", val_str, "MISP"))
                first_ta = False
            else:
                rows.append(_sub("", val_str, "MISP"))
        else:
            if first_ta:
                rows.append(_row("Threat actor", "unknown", "MISP"))
                first_ta = False
            else:
                rows.append(_sub("", "unknown", "MISP"))

    t = d.get("malware_families")
    if _is_multi(t) and t:
        by_src = {}
        for v, s in t:
            by_src.setdefault(s, []).append(str(v))
        first_mw = True
        for src_name, vals in by_src.items():
            val_str = "  •  ".join(vals[:5]) + (f"  (+{len(vals)-5} more)" if len(vals) > 5 else "")
            if first_mw:
                rows.append(_row("Malware family", val_str, src_name))
                first_mw = False
            else:
                rows.append(_sub("", val_str, src_name))

    t = d.get("cves")
    if t and _is_single(t) and t[0]:
        rows.append(_row("CVEs", ", ".join(t[0]) if isinstance(t[0], list) else t[0], t[1]))

    kc_t, conf_t = d.get("kill_chain"), d.get("cs_malicious_confidence")
    if kc_t and _is_single(kc_t) and kc_t[0]:
        kc = ", ".join(kc_t[0]) if isinstance(kc_t[0], list) else kc_t[0]
        conf_str = (f"  |  {conf_t[0]} confidence"
                    if conf_t and _is_single(conf_t) and conf_t[0] else "")
        rows.append(_row("Kill chain", kc + conf_str, kc_t[1]))
    elif conf_t and _is_single(conf_t) and conf_t[0]:
        rows.append(_row("Kill chain", f"({conf_t[0]} confidence)", conf_t[1]))

    t = d.get("threat_types")
    if _is_multi(t) and t:
        by_src = {}
        for v, s in t:
            by_src.setdefault(s, []).append(str(v))
        first_tt = True
        for src_name, vals in by_src.items():
            val_str = "  •  ".join(vals[:5]) + (f"  (+{len(vals)-5} more)" if len(vals) > 5 else "")
            if first_tt:
                rows.append(_row("Threat types", val_str, src_name))
                first_tt = False
            else:
                rows.append(_sub("", val_str, src_name))

    t = d.get("cs_reports")
    if t and _is_single(t) and t[0]:
        reports, src = t
        rows.append(_row("CS reports", "", src))
        for report in reports:
            url = report.get("url", "")
            name = report.get("name", "")
            rows.append(_sub("", url if url else name))

    for key, label in (("yara_rules", "YARA rules"), ("pe_sections", "PE sections"),
                       ("file_packers", "Packers")):
        t = d.get(key)
        if not t or not _is_single(t):
            continue
        val, src = t
        if isinstance(val, dict):
            rows.append(_row(label, f"({len(val)} entries)", src))
            for _, item in list(val.items())[:3]:
                if isinstance(item, dict):
                    name = item.get("rule_name") or item.get("section_name") or ""
                    desc = item.get("description") or item.get("raw_size") or ""
                    rows.append(_sub("", f"{name}  {desc}"))
        elif isinstance(val, list):
            rows.append(_row(label, ", ".join(str(v) for v in val[:5]), src))
        else:
            rows.append(_row(label, val, src))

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
        if total is None and count_30d is None:
            continue
        total_str     = (f"{total}+" if has_more else str(total)) if total is not None else "?"
        count_30d_str = str(count_30d) if count_30d is not None else "X"
        label = key.replace("_", " ").capitalize()
        rows.append(_row(label, f"[30d/total]: {count_30d_str}/{total_str}", src))

    t = d.get("vt_related_reports")
    if t and _is_single(t) and t[0]:
        reports, src = t
        rlist = reports if isinstance(reports, list) else [reports]
        rows.append(_row("VT reports", f"{len(rlist)} report(s)", src))
        for report in rlist[:5]:
            if isinstance(report, dict):
                link = report.get("link", "")
                name = report.get("name", "Unknown")
                rows.append(_sub("", link if link else name))

    t = d.get("vt_submissions")
    if t and _is_single(t) and t[0]:
        subs, src = t
        total      = subs.get("total", 0)
        has_more   = subs.get("has_more", False)
        count_30d  = subs.get("count_30d")
        countries  = subs.get("countries") or {}
        interfaces = subs.get("interfaces") or {}
        total_str  = f"{total}+" if has_more else str(total)
        d30_str    = str(count_30d) if count_30d is not None else "X"
        rows.append(_row("Submissions", "", src))
        rows.append(_sub("Total [30d/total]", f"{d30_str}/{total_str}"))
        if countries:
            geo = ", ".join(f"[{v}]{k}" for k, v in
                            sorted(countries.items(), key=lambda x: -x[1]))
            rows.append(_sub("Geolocation", geo))
        if interfaces:
            iface = ", ".join(f"[{v}]{k}" for k, v in
                              sorted(interfaces.items(), key=lambda x: -x[1]))
            rows.append(_sub("Interface", iface))

    t = d.get("associated_tags")
    if t and _is_single(t):
        tags_by_src, _ = t
        if tags_by_src:
            rows.append(_row("Associated tags", ""))
            for src_name, tag_list in tags_by_src.items():
                if tag_list:
                    tags_str = ", ".join(str(tag) for tag in tag_list[:15])
                    if len(tag_list) > 15:
                        tags_str += f"  (+{len(tag_list) - 15} more)"
                    rows.append(_sub("", tags_str, src_name))

    return rows


def _render_anonymization_pdf(d):
    rows = []
    for key, label in (("is_vpn", "VPN"), ("is_tor", "TOR")):
        t = d.get(key)
        if t is None:
            continue
        if _is_consensus(t):
            val, confirmed, queried = _unpack_consensus(t)
            disputed = [s for s in queried if s not in confirmed]
            if val and disputed:
                disp = (f'{_bool_html(True, queried)}'
                        f'  <font color="#F57F17"><b>DISPUTE</b></font>')
                rows.append((_p(label, "label"), _ph(disp)))
            else:
                rows.append((_p(label, "label"),
                             _ph(_bool_html(val, confirmed if val else queried))))
        elif _is_single(t):
            rows.append(_row(label, t[0], t[1]))

        if key == "is_vpn":
            svcs  = d.get("vpn_services")
            t_vpn = d.get("is_vpn")
            if _is_consensus(t_vpn):
                val, confirmed, queried = _unpack_consensus(t_vpn)
                disputed = [s for s in queried if s not in confirmed]
                if val and disputed:
                    svc_by_src = {s: v for v, s in (svcs or [])}
                    parts = ([f"NOT VPN [{s}]" for s in disputed] +
                             [f"{svc_by_src.get(s, 'VPN')} [{s}]" for s in confirmed])
                    rows.append(_sub("Details", "  •  ".join(parts)))
                elif _is_multi(svcs) and svcs:
                    rows.append(_sub("Details",
                        "  •  ".join(f"{v} [{s}]" for v, s in svcs)))
            elif _is_multi(svcs) and svcs:
                rows.append(_sub("Details",
                    "  •  ".join(f"{v} [{s}]" for v, s in svcs)))

        elif key == "is_tor":
            t_tor = d.get("is_tor")
            if _is_consensus(t_tor):
                val, confirmed, queried = _unpack_consensus(t_tor)
                disputed = [s for s in queried if s not in confirmed]
                if val and disputed:
                    parts = ([f"NOT TOR [{s}]" for s in disputed] +
                             [f"TOR [{s}]" for s in confirmed])
                    rows.append(_sub("Details", "  •  ".join(parts)))

    for key, label in (("is_proxy", "Proxy"), ("is_relay", "Relay"), ("is_hosting", "Hosting")):
        t = d.get(key)
        if t and _is_single(t) and t[0] is not None:
            rows.append(_row(label, t[0], t[1]))

    t = d.get("client_proxies")
    if t and _is_single(t) and t[0]:
        cp = t[0]
        rows.append(_row("Client proxies",
            ", ".join(cp) if isinstance(cp, list) else cp, t[1]))
    return rows


def _render_behavioral_pdf(d):
    rows = []

    t = d.get("is_bot")
    if t is not None and _is_consensus(t):
        val, confirmed, queried = _unpack_consensus(t)
        rows.append((_p("Bot", "label"),
                     _ph(_bool_html(val, confirmed if val else queried))))

    for key, label in (("is_crawler", "Crawler"), ("is_mobile", "Mobile")):
        t = d.get(key)
        if t and _is_single(t) and t[0] is not None:
            rows.append((_p(label, "label"), _ph(_bool_html(t[0], [t[1]]))))

    t = d.get("targeted_countries")
    if t and _is_single(t) and t[0]:
        countries = t[0]
        clist = countries if isinstance(countries, list) else [countries]
        il = any(c.strip().upper() in ("IL", "ISRAEL") for c in clist)
        suffix = "  *including Israel*" if il else ""
        rows.append(_row("Targeted countries", f"{len(clist)}{suffix}", t[1]))

    t = d.get("spur_clients")
    if t and _is_single(t) and t[0]:
        cl, src = t
        parts = []
        if cl.get("count") is not None:     parts.append(f"{cl['count']} client(s)")
        if cl.get("countries") is not None: parts.append(f"from {cl['countries']} country/ies")
        if cl.get("spread") is not None:    parts.append(f"spread: {cl['spread']}")
        rows.append(_row("Spur clients", "  ".join(parts), src))
        if cl.get("types"):
            types = cl["types"]
            rows.append(_sub("Types", ", ".join(types) if isinstance(types, list) else types))
        if cl.get("behaviors"):
            beh = cl["behaviors"]
            rows.append(_sub("Behaviors", ", ".join(beh) if isinstance(beh, list) else beh))
    return rows


def _render_network_activity_pdf(d):
    rows = []

    t = d.get("open_ports")
    if _is_multi(t) and t:
        sources = list(dict.fromkeys(s for _, s in t))
        rows.append(_row("Open ports summary",
            ", ".join(str(v) for v, _ in t), sources))

    t = d.get("last_scanned")
    if t and _is_single(t) and t[0]:
        ls_dict = t[0]
        parts = sorted(ls_dict.items(), key=lambda x: x[1])   # ascending = most recent first
        rows.append(_row("Last scanned",
            ", ".join(f"{src}({days}d)" for src, days in parts)))

    t = d.get("unified_port_details")
    if t and _is_single(t) and t[0]:
        up, _ = t
        for pkey in sorted(up.keys(), key=lambda x: int(x) if str(x).isdigit() else 0):
            entry = up[pkey]
            if not isinstance(entry, dict):
                continue
            parts = []
            if entry.get("service_name"):       parts.append(entry["service_name"])
            if entry.get("transport_protocol"): parts.append(entry["transport_protocol"])
            fs = _date(entry.get("first_seen") or "")
            ls = _date(entry.get("last_seen")  or "")
            if fs: parts.append(f"first seen: {fs}")
            if ls: parts.append(f"last seen: {ls}")
            rows.append(_sub(str(pkey),
                "  |  ".join(parts) if parts else "—", entry.get("source", "")))

    t = d.get("cymru_communications")
    if t and _is_single(t) and t[0]:
        comms, src = t
        total      = comms.get("event_count", 0)
        peers      = comms.get("peers") or []
        queried_ip = d.get("queried_ip")
        rows.append(_row("Netflow comms total", f"{total:,} flow events", src))
        printed = 0
        for peer in peers:
            evts        = peer.get("event_count", 0)
            local_uports= peer.get("local_unique_ports")
            if not (local_uports is not None and local_uports < 20 and evts > 50):
                continue
            ip_       = peer.get("peer_ip", "")
            proto     = peer.get("proto", "")
            is_server = peer.get("is_server_role", False)
            top_svcs  = peer.get("top_services") or []
            tags      = peer.get("peer_tags") or []
            dst_min   = peer.get("dst_min_port")
            dst_max   = peer.get("dst_max_port")
            local_min = peer.get("local_min_port")
            local_max = peer.get("local_max_port")
            fs = _date(peer.get("first_seen") or "")
            ls = _date(peer.get("last_seen")  or "")
            rows.append(_row("Possibly interesting comms", ""))
            if queried_ip:
                lbl = (f"{ip_} -> {queried_ip}(SERVER)"
                       if is_server else f"{queried_ip}(CLIENT) -> {ip_}")
            else:
                lbl = ip_
            parts = []
            if proto: parts.append(proto)
            if tags:  parts.append(f"peer tags: [{', '.join(tags[:4])}]")
            if is_server:
                if local_min is not None and local_max is not None and local_min != local_max:
                    parts.append(f"src port: {local_min}-{local_max}")
                elif local_min is not None:
                    parts.append(f"src port: {local_min}")
            else:
                if dst_min is not None and dst_max is not None and dst_min != dst_max:
                    parts.append(f"dst port: {dst_min}-{dst_max}")
                elif dst_min is not None:
                    parts.append(f"dst port: {dst_min}")
            if top_svcs: parts.append(f"services: {', '.join(top_svcs)}")
            parts.append(f"{evts:,} events")
            if fs and ls: parts.append(f"{fs} -> {ls}")
            elif fs or ls: parts.append(fs or ls)
            rows.append(_sub(lbl, "  |  ".join(parts)))
            printed += 1
        if printed == 0:
            rows.append(_sub("—", "no worth noting comms found"))
    elif d.get("queried_ip") and is_module_enabled("cymru"):
        # No netflow returned for this IP — still surface the section so the
        # reader knows Cymru was queried and nothing noteworthy came back.
        rows.append(_row("Netflow comms", "no worth noting comms found", "Cymru"))

    t = d.get("gn_scanning")
    if t and _is_single(t) and t[0]:
        sc, src = t
        parts = []
        if sc.get("total_ports"): parts.append(f"{sc['total_ports']} port scan(s)")
        if sc.get("total_web"):   parts.append(f"{sc['total_web']} web path(s)")
        rows.append(_row("GN scanning", "  |  ".join(parts), src))
        ps = sc.get("ports_scanning")
        if isinstance(ps, list) and ps:
            rows.append(_sub("Example ports",
                ", ".join(str(p.get("port", "")) for p in ps[:5] if isinstance(p, dict))))
        ws = sc.get("web_scanning")
        if isinstance(ws, dict):
            paths = list((ws.get("paths") or {}).values())[:3]
            if paths:
                rows.append(_sub("Example paths", "  |  ".join(str(p) for p in paths)))

    t = d.get("censys_service_details")
    if t and _is_single(t) and t[0]:
        cs_svc, src = t
        for pnum, pdata in sorted(cs_svc.items(),
                key=lambda x: int(x[0]) if x[0].isdigit() else 0):
            if not isinstance(pdata, dict):
                continue
            parts = []
            if pdata.get("service_name"):       parts.append(pdata["service_name"])
            if pdata.get("transport_protocol"): parts.append(pdata["transport_protocol"])
            if pdata.get("observed_at"):        parts.append(f"seen: {pdata['observed_at']}")
            rows.append(_row(f"Port {pnum}",
                "  |  ".join(parts) if parts else "—", src))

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
        if total is None and count_30d is None:
            continue
        total_str     = (f"{total}+" if has_more else str(total)) if total is not None else "?"
        count_30d_str = str(count_30d) if count_30d is not None else "X"
        rows.append(_row(label, f"[30d/total]: {count_30d_str}/{total_str}", src))

    t = d.get("urlscan_files")
    if t and _is_single(t) and t[0]:
        files, src = t
        rows.append(_row("Related files observed", f"{len(files)} file(s) observed", src))
        for fdata in files.values():
            if not isinstance(fdata, dict):
                continue
            path = fdata.get("file_path") or ""
            ts   = (fdata.get("timestamp") or "")[:16].replace("T", " ")
            rows.append(_sub("", f"{path}  ({ts})" if ts else path))
            if fdata.get("file_metadata_name"):
                rows.append(_sub("Filename", fdata["file_metadata_name"]))
            sha = fdata.get("file_metadata_sha256") or ""
            if sha:
                rows.append(_sub("SHA256", sha))
            size = fdata.get("file_metadata_filesize")
            if size is not None:
                rows.append(_sub("Size",
                    f"{size:,} bytes" if isinstance(size, int) else str(size)))
            if fdata.get("file_metadata_mimetype"):
                rows.append(_sub("MIME", fdata["file_metadata_mimetype"]))
            if fdata.get("file_metadata_state"):
                rows.append(_sub("State", fdata["file_metadata_state"]))
            if fdata.get("source"):
                rows.append(_sub("Source", fdata["source"]))
            tags = fdata.get("tags_list")
            if tags:
                rows.append(_sub("Tags",
                    ", ".join(tags) if isinstance(tags, list) else str(tags)))

    t = d.get("urlscan_urls")
    if t and _is_single(t) and t[0]:
        items, src = t
        rows.append(_row("Related URLs scanned",
            f"{len(items)} scan(s) observed", src))
        for udata in items.values():
            if not isinstance(udata, dict):
                continue
            url = udata.get("url") or ""
            ts  = udata.get("timestamp") or ""
            rows.append(_sub("", f"{url}  ({ts})" if ts else url))

    for key, label in (
        ("vt_communicating_files", "VT comm. files"),
        ("vt_downloaded_files",    "VT dwnld. files"),
        ("vt_referrer_files",      "VT referrer files"),
        ("vt_urls",                "VT URLs"),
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
        if total is None and count_30d is None:
            continue
        total_str     = (f"{total}+" if has_more else str(total)) if total is not None else "?"
        count_30d_str = str(count_30d) if count_30d is not None else "X"
        rows.append(_row(label, f"[30d/total]: {count_30d_str}/{total_str}", src))
    return rows


def _render_historical_pdf(d):
    rows = []
    for key, label in (("first_seen", "First seen"), ("last_seen", "Last seen")):
        t = d.get(key)
        if t and _is_single(t) and t[0]:
            rows.append(_row(label, _date(t[0]), t[1]))

    t = d.get("gn_last_updated")
    if t and _is_single(t) and t[0]:
        rows.append(_row("GN last updated", _date(t[0]), t[1]))

    pdns = d.get("passive_dns_reverse")
    if isinstance(pdns, list) and pdns:
        rows.append(_row("Passive DNS (rev)", f"{len(pdns)} record(s)"))
        for rec in pdns[:10]:
            fs    = rec.get("first_seen") or ""
            ls    = rec.get("last_seen")  or ""
            rtype = rec.get("type", "")   or ""
            src   = rec.get("source", "") or ""
            if fs and ls:
                date_range = f"{fs[:10]} -> {ls[:10]}"
            elif fs or ls:
                date_range = (fs or ls)[:10]
            else:
                date_range = ""
            rows.append(_sub(rec.get("value", ""),
                f"{rtype}  {date_range}".strip(), src))

    t = d.get("reverse_hostnames")
    if t and _is_single(t) and t[0]:
        rh = t[0]
        rows.append(_row("Reverse hostnames",
            ", ".join(rh) if isinstance(rh, list) else rh, t[1]))

    t = d.get("passive_dns")
    if t and _is_single(t) and t[0]:
        pdns_d, _ = t
        a_recs  = pdns_d.get("A") or []
        ns_recs = pdns_d.get("NS") or []
        total   = pdns_d.get("total_a_records")
        hint = f"  (MDTI {total}+ A records)" if total else ""
        rows.append(_row("Passive DNS", f"{len(a_recs)} resolution(s){hint}"))
        for rtype, records, cap in (("A", a_recs, 10), ("NS", ns_recs, 5)):
            for rec in records[:cap]:
                if isinstance(rec, dict):
                    fs = (rec.get("first_seen") or "")[:10]
                    ls = (rec.get("last_seen")  or "")[:10]
                    if fs and ls:
                        date_range = f"{fs} -> {ls}"
                    elif fs or ls:
                        date_range = fs or ls
                    else:
                        date_range = ""
                    rec_src = rec.get("source") or ("MDTI" if rtype == "NS" else "")
                    tag_html = _usage_tag_html(rec) if rtype == "A" else ""
                    if tag_html:
                        label_html = f"  {_esc(rtype)}  {_esc(rec.get('ip', ''))}{tag_html}"
                        rows.append((_ph(label_html, "sub_lbl"),
                                     _ph(f"{_esc(date_range)}{_src_html(rec_src)}")))
                    else:
                        rows.append(_sub(f"{rtype}  {rec.get('ip', '')}", date_range, rec_src))

    return rows


_VERDICT_COLORS = {
    "MALICIOUS":     "#C62828",
    "SUSPICIOUS":    "#E65100",
    "LIKELY BENIGN": "#2E7D32",
    "UNKNOWN":       "#212121",
}


def _render_llm_verdict_pdf(d):
    rows = []
    verdict    = (d.get("verdict")    or "UNKNOWN").upper()
    confidence = (d.get("confidence") or "").upper()
    color      = _VERDICT_COLORS.get(verdict, "#212121")
    conf_html  = (f'  <font color="#78909C">(confidence: {_esc(confidence)})</font>'
                  if confidence else "")
    rows.append((_p("Verdict", "label"),
                 _ph(f'<font color="{color}"><b>{_esc(verdict)}</b></font>{conf_html}')))
    for key, label in (
        ("assessment", "Assessment"),
        ("reasoning",  "Reasoning"),
        ("context",    "Context"),
        ("caveats",    "Caveats"),
    ):
        val = d.get(key)
        if val:
            rows.append(_row(label, val))
    return rows


# ── Category dispatch ─────────────────────────────────────────────────────────

_PDF_CATEGORIES = [
    ("llm_verdict",      "AI VERDICT",               _render_llm_verdict_pdf),
    ("risk_reputation",  "RISK / REPUTATION",         _render_risk_reputation_pdf),
    ("attribution",      "ATTRIBUTION",               _render_attribution_pdf),
    ("anonymization",    "ANONYMIZATION",             _render_anonymization_pdf),
    ("behavioral",       "BEHAVIORAL INDICATORS",     _render_behavioral_pdf),
    ("network_activity", "NETWORK ACTIVITY",          _render_network_activity_pdf),
    ("historical",       "HISTORICAL / PASSIVE DNS",  _render_historical_pdf),
    ("identity",         "IDENTITY",                  _render_identity_pdf),
]

# Categories rendered even when they hold no data (the renderer supplies a
# meaningful "unknown"/"none found" placeholder instead of vanishing).
_PDF_ALWAYS_SHOW = {"attribution"}


# ── Page footer ───────────────────────────────────────────────────────────────

def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(GRAY)
    canvas.drawRightString(_PAGE_W - _MARGIN, _MARGIN * 0.4, f"Page {doc.page}")
    canvas.restoreState()


# ── Section / cover builders ─────────────────────────────────────────────────

# ── IP comparison table ───────────────────────────────────────────────────────

def _tbl_misp_bool(val):
    """In MISP bool → GREEN/TRUE or BLUE/FALSE Paragraph."""
    if val is None:
        return Paragraph("—", _TBL_VAL_STYLE)
    color = "#2E7D32" if val else "#1565C0"
    text  = "TRUE"    if val else "FALSE"
    return Paragraph(f'<font color="{color}"><b>{text}</b></font>', _TBL_VAL_STYLE)


def _tbl_bool(val):
    """Bool or consensus tuple (bool, confirmed, queried) → colored TRUE/FALSE Paragraph."""
    if val is None:
        return Paragraph("—", _TBL_VAL_STYLE)
    actual = val[0] if (isinstance(val, tuple) and len(val) >= 2
                        and isinstance(val[0], bool)) else val
    if not isinstance(actual, bool):
        return Paragraph(_esc(str(actual)), _TBL_VAL_STYLE)
    return Paragraph(_bool_html(actual), _TBL_VAL_STYLE)


def _tbl_single(t):
    """(value, src) tuple → plain value Paragraph; None → '—'."""
    if not isinstance(t, tuple) or not t:
        return Paragraph("—", _TBL_VAL_STYLE)
    val = t[0]
    if val is None or str(val).strip() in ("", "NA", "N/A"):
        return Paragraph("—", _TBL_VAL_STYLE)
    return Paragraph(_esc(str(val)), _TBL_VAL_STYLE)


def _tbl_count(t):
    """((count_30d, total, has_more), src) → '[30d/total]: X/Y' Paragraph; None → '—'."""
    if not isinstance(t, tuple) or not t:
        return Paragraph("—", _TBL_VAL_STYLE)
    counts = t[0]
    if not isinstance(counts, tuple) or len(counts) < 3:
        return Paragraph("—", _TBL_VAL_STYLE)
    count_30d, total, has_more = counts
    if total is None and count_30d is None:
        return Paragraph("—", _TBL_VAL_STYLE)
    total_str     = (f"{total}+" if has_more else str(total)) if total is not None else "?"
    count_30d_str = str(count_30d) if count_30d is not None else "X"
    return Paragraph(_esc(f"[30d/total]: {count_30d_str}/{total_str}"), _TBL_VAL_STYLE)


def _tbl_pdns(lst):
    """Passive DNS list of dicts → up to 3 hostnames joined by <br/>, '+N more' suffix."""
    if not lst:
        return Paragraph("—", _TBL_VAL_STYLE)
    vals = [entry.get("value", "") for entry in lst if entry.get("value")]
    if not vals:
        return Paragraph("—", _TBL_VAL_STYLE)
    parts = [_esc(v) for v in vals[:3]]
    if len(vals) > 3:
        parts.append(f"+{len(vals) - 3} more")
    return Paragraph("<br/>".join(parts), _TBL_VAL_STYLE)


def _comp_table(rows: list, col_widths: list) -> Table:
    """Build a comparison sub-table: first row is the header, rest are data rows."""
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    n = len(rows)
    cmds = [
        ("BACKGROUND",    (0, 0), (-1, 0),    NAVY),
        ("VALIGN",        (0, 0), (-1, -1),   "TOP"),
        ("LEFTPADDING",   (0, 0), (-1, -1),   4),
        ("RIGHTPADDING",  (0, 0), (-1, -1),   4),
        ("TOPPADDING",    (0, 0), (-1, -1),   3),
        ("BOTTOMPADDING", (0, 0), (-1, -1),   3),
        ("GRID",          (0, 0), (-1, -1),   0.25, HexColor("#BDBDBD")),
    ]
    for i in range(2, n, 2):
        cmds.append(("BACKGROUND", (0, i), (-1, i), ROW_ALT))
    t.setStyle(TableStyle(cmds))
    return t


def _build_ip_comparison_table(ip_results: list) -> list:
    """Return story elements for the two-sub-table IP comparison section."""
    story = [
        _hdr_table("IP ADDRESS COMPARISON", 10),
        Spacer(1, 3 * mm),
    ]

    # ── Sub-table 1: Identity & Flags ─────────────────────────────────────────
    # IP(30) | MISP(15) | ASN(15) | ASN Name(25) | Org/Hosting(25) | CIDR(20)
    # | Is VPN(15) | Is Bot(15) | Is TOR(15)  = 175 mm
    col_w1 = [30*mm, 15*mm, 15*mm, 25*mm, 25*mm, 20*mm, 15*mm, 15*mm, 15*mm]
    hdr1 = [Paragraph(_esc(h), _TBL_HDR_STYLE) for h in (
        "IP Address", "In MISP", "ASN", "ASN Name",
        "Org / Hosting", "CIDR", "Is VPN", "Is Bot", "Is TOR",
    )]
    rows1 = [hdr1]
    for ioc_val, norm in ip_results:
        rr    = norm.get("risk_reputation") or {}
        ident = norm.get("identity")        or {}
        anon  = norm.get("anonymization")   or {}
        behav = norm.get("behavioral")      or {}
        rows1.append([
            Paragraph(_esc(ioc_val), _TBL_VAL_STYLE),
            _tbl_misp_bool(rr.get("misp_found")),
            _tbl_single(ident.get("asn")),
            _tbl_single(ident.get("as_org")),
            _tbl_single(ident.get("isp")),
            _tbl_single(ident.get("cidr")),
            _tbl_bool(anon.get("is_vpn")),
            _tbl_bool(behav.get("is_bot")),
            _tbl_bool(anon.get("is_tor")),
        ])
    story.append(_comp_table(rows1, col_w1))
    story.append(Spacer(1, 6 * mm))

    # ── Sub-table 2: Activity ──────────────────────────────────────────────────
    # IP(30) | Passive DNS(55) | VT Comm Count(30) | VT Dwnld Count(30)
    # | VT Referrer Count(35)  = 180 mm
    col_w2 = [30*mm, 55*mm, 30*mm, 30*mm, 35*mm]
    hdr2 = [Paragraph(_esc(h), _TBL_HDR_STYLE) for h in (
        "IP Address", "Passive DNS",
        "VT Comm. Files Count", "VT Dwnld. Files Count", "VT Referrer Files Count",
    )]
    rows2 = [hdr2]
    for ioc_val, norm in ip_results:
        hist = norm.get("historical")       or {}
        net  = norm.get("network_activity") or {}
        rows2.append([
            Paragraph(_esc(ioc_val), _TBL_VAL_STYLE),
            _tbl_pdns(hist.get("passive_dns_reverse")),
            _tbl_count(net.get("vt_communicating_files")),
            _tbl_count(net.get("vt_downloaded_files")),
            _tbl_count(net.get("vt_referrer_files")),
        ])
    story.append(_comp_table(rows2, col_w2))
    story.append(Spacer(1, 3 * mm))

    return story


def _build_ioc_section(ioc_value: str, normalized: dict) -> list:
    ioc_type = normalized.get("ioc_type", "unknown")
    story = [
        _banner(ioc_value),
        Spacer(1, 2 * mm),
        Paragraph(f"IOC type: {_esc(ioc_type.upper())}", _S["ioc_type"]),
        Spacer(1, 4 * mm),
    ]
    for cat_key, cat_label, render_fn in _PDF_CATEGORIES:
        cat_data = normalized.get(cat_key)
        # ATTRIBUTION is always shown, even with no data — its renderer fills in
        # "unknown" per threat-actor source so the section never silently vanishes.
        if not cat_data and cat_key not in _PDF_ALWAYS_SHOW:
            continue
        rows = render_fn(cat_data or {})
        if not rows:
            continue
        story.append(KeepTogether([
            _hdr_table(cat_label),
            Spacer(1, 1 * mm),
            _data_table(rows),
            HRFlowable(width="100%", thickness=0.5,
                       color=HexColor("#E0E0E0"), spaceAfter=3 * mm),
        ]))
    return story


# ── Source connectivity (top-of-report summary) ────────────────────────────────

# Human-facing display names, mirrored from the console renderer.
_PDF_SRC_DISPLAY = {
    "crowdstrike": "CrowdStrike", "misp": "MISP", "threatfox": "ThreatFox",
    "abuseipdb": "AbuseIPDB", "greynoise": "GreyNoise", "shodan": "Shodan",
    "virustotal": "VirusTotal", "ipinfo": "IPInfo", "urlscan": "URLScan",
    "cymru": "Cymru", "mdti": "MDTI", "spur": "Spur", "censys": "Censys",
}

# status -> (hex color, label). Green = reachable+authenticated; amber =
# reachable but auth/quota problem; red = down/erroring; gray = not participating.
_PDF_STATUS_STYLE = {
    "ok":          ("#2E7D32", "ok"),
    "auth":        (AMBER,     "auth failed (bad/missing key)"),
    "rate":        (AMBER,     "rate limited"),
    "unreachable": ("#C62828", "unreachable"),
    "server":      ("#C62828", "server error"),
    "off":         ("#78909C", "off (not configured)"),
    "idle":        ("#78909C", "idle (not queried for this IOC type)"),
}


def _source_connectivity_table(snapshot: dict) -> Table:
    rows = [[Paragraph("Source", _TBL_HDR_STYLE), Paragraph("Status", _TBL_HDR_STYLE)]]
    for api, status in snapshot.items():
        name = _PDF_SRC_DISPLAY.get(api, api.capitalize())
        color, label = _PDF_STATUS_STYLE.get(status, ("#78909C", status))
        rows.append([_p(name),
                     _ph(f'<font color="{color}"><b>{_esc(label)}</b></font>')])
    t = Table(rows, colWidths=[55 * mm, 95 * mm], hAlign="CENTER")
    t.setStyle(TableStyle([
        ("BACKGROUND",     (0, 0), (-1, 0), NAVY),
        ("FONTSIZE",       (0, 0), (-1, -1), 8.5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ROW_ALT]),
        ("GRID",           (0, 0), (-1, -1), 0.25, HexColor("#BDBDBD")),
        ("VALIGN",         (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING",    (0, 0), (-1, -1), 6),
        ("RIGHTPADDING",   (0, 0), (-1, -1), 6),
        ("TOPPADDING",     (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING",  (0, 0), (-1, -1), 3),
    ]))
    return t


def _build_cover_page(results: list, api_health: dict | None = None) -> list:
    ts    = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    story = [
        Spacer(1, 30 * mm),
        Paragraph("Triagr IOC Report", _S["cov_title"]),
        Spacer(1, 3 * mm),
        Paragraph(f"Generated: {ts}", _S["cov_sub"]),
        Spacer(1, 10 * mm),
    ]
    header = [_p("IOC Value", "label"), _p("Type", "label")]
    data_rows = [header] + [
        [_p(ioc_value), _p((normalized.get("ioc_type") or "unknown").upper())]
        for ioc_value, normalized in results
    ]
    tbl = Table(data_rows, colWidths=[120 * mm, 60 * mm])
    tbl.setStyle(TableStyle([
        ("BACKGROUND",     (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR",      (0, 0), (-1, 0), WHITE),
        ("FONTNAME",       (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",       (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ROW_ALT]),
        ("GRID",           (0, 0), (-1, -1), 0.25, HexColor("#BDBDBD")),
        ("VALIGN",         (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING",    (0, 0), (-1, -1), 6),
        ("TOPPADDING",     (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING",  (0, 0), (-1, -1), 4),
    ]))
    story.append(tbl)

    # Source connectivity summary, right on the cover (top of the report).
    if api_health:
        story.append(Spacer(1, 12 * mm))
        story.append(Paragraph("Source Connectivity", _COV_SECTION_STYLE))
        story.append(Spacer(1, 1 * mm))
        if len(results) > 1:
            story.append(Paragraph("Aggregated across all IOCs in this report.",
                                   _COV_NOTE_STYLE))
        story.append(Spacer(1, 3 * mm))
        story.append(_source_connectivity_table(api_health))

    story.append(PageBreak())
    return story


# ── Public API ────────────────────────────────────────────────────────────────

def render_pdf_report(results: list, output_path: str, table_ip: bool = False,
                      api_health: dict | None = None) -> None:
    """
    results    = [(ioc_value, normalized_dict), ...]
    table_ip   = when True, inserts an IP comparison table after the cover page
    api_health = optional {api_name: status} snapshot; when given, a "Source
                 Connectivity" summary is rendered on the cover page. For multi-IOC
                 reports it is the aggregate across the whole run.
    """
    doc = BaseDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=_MARGIN, rightMargin=_MARGIN,
        topMargin=_MARGIN,  bottomMargin=_MARGIN * 1.5,
    )
    frame = Frame(_MARGIN, _MARGIN * 1.5,
                  _PAGE_W - 2 * _MARGIN, _PAGE_H - _MARGIN * 2.5,
                  id="main")
    doc.addPageTemplates([PageTemplate(id="main", frames=[frame], onPage=_footer)])

    story = _build_cover_page(results, api_health=api_health)

    if table_ip:
        ip_results = [(v, n) for v, n in results if n.get("ioc_type") == "ipv4"]
        if ip_results:
            story.append(PageBreak())
            story.extend(_build_ip_comparison_table(ip_results))

    for idx, (ioc_value, normalized) in enumerate(results):
        if idx > 0:
            story.append(PageBreak())
        story.extend(_build_ioc_section(ioc_value, normalized))

    doc.build(story)
