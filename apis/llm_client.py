"""LLM-based IOC verdict via direct OpenAI API call (requests).

Excluded from the prompt intentionally:
  - ThreatFox    (user preference)
  - AbuseIPDB individual report comments (user-supplied strings / prompt-injection risk)
"""
import os
import json

import requests

from config import OPENAI_API_KEY

_MODEL = "gpt-4o-mini"
_OPENAI_CHAT_URL = "https://api.openai.com/v1/chat/completions"

_SYSTEM_PROMPT = (
    "You are a senior threat intelligence researcher with extensive experience in "
    "cybersecurity analysis. You have been provided with multi-source enrichment data "
    "about an Indicator of Compromise (IOC).\n\n"
    "Follow these principles strictly:\n"
    "- A single source flagging something as malicious is NOT sufficient. Require "
    "corroboration from at least two independent sources before concluding malicious.\n"
    "- Always consider benign explanations first (CDN nodes, security scanners, "
    "research infrastructure, shared hosting, legitimate VPN exit nodes).\n"
    "- Distinguish clearly between 'actively malicious' and 'historically associated "
    "with threats'.\n"
    "- Base your reasoning ONLY on the enrichment data provided. Do not use outside "
    "knowledge about this specific IOC.\n"
    "- Be explicit when evidence is missing, conflicting, or inconclusive.\n"
    "- Do not overstate confidence when data is sparse.\n\n"
    "Respond in this exact structure with no extra text before or after:\n"
    "VERDICT: [MALICIOUS | SUSPICIOUS | LIKELY BENIGN | UNKNOWN]\n"
    "CONFIDENCE: [LOW | MEDIUM | HIGH]\n"
    "ASSESSMENT: <what type of entity or threat this IOC appears to be — e.g. mass scanner, "
    "C2 server, phishing domain, malware dropper, backdoor, botnet node, legitimate CDN, "
    "security researcher, etc. — and the specific signals that support this classification>\n"
    "REASONING: <2-4 sentences — which corroborating signals led to this verdict>\n"
    "CONTEXT: <1-2 sentences — broader context: operator, campaign, or infrastructure>\n"
    "CAVEATS: <optional — conflicting signals, missing data, or reasons to revisit>"
)


# ── curated block builder ────────────────────────────────────────────────────

def _val(t):
    """Safely extract value from a (value, source) tuple."""
    if isinstance(t, tuple) and len(t) == 2:
        v, s = t
        return v, s
    return None, None


def _is_empty(v):
    return v is None or v in ("N/A", "NA", "n/a", "")


def llm_build_curated_block(normalized, ioc_value, ioc_type):
    """Return a lean, LLM-friendly text summary (~800 token cap).

    ThreatFox and AbuseIPDB report comments are intentionally excluded.
    """
    lines = [f"IOC: {ioc_value}", f"Type: {ioc_type.upper()}", ""]

    # ── IDENTITY ────────────────────────────────────────────────────────────
    id_d = normalized.get("identity") or {}
    if id_d:
        lines.append("=== IDENTITY ===")
        for key, label in (
            ("asn",             "ASN"),
            ("as_org",          "Organization"),
            ("cidr",            "CIDR"),
            ("country",         "Country"),
            ("isp",             "ISP"),
            ("usage_type",      "Usage type"),
            ("infrastructure",  "Infrastructure"),
            ("registrar",       "Registrar"),
            ("registrant",      "Registrant"),
            ("file_size_mb",    "File size (MB)"),
            ("type_description","File type"),
            ("mimetype",        "MIME type"),
            ("md5",             "MD5"),
            ("sha256",          "SHA256"),
        ):
            v, s = _val(id_d.get(key))
            if not _is_empty(v):
                lines.append(f"  {label}: {v}  [{s}]")
        lines.append("")

    # ── RISK / REPUTATION ───────────────────────────────────────────────────
    rr_d = normalized.get("risk_reputation") or {}
    if rr_d:
        lines.append("=== RISK / REPUTATION ===")

        # AbuseIPDB — score + aggregate stats only, no individual report comments
        v, s = _val(rr_d.get("abuse_score"))
        if not _is_empty(v):
            lines.append(f"  AbuseIPDB score: {v}/100  [{s}]")
        v, s = _val(rr_d.get("abuse_detail"))
        if isinstance(v, dict):
            parts = []
            if v.get("total_reports") is not None:
                parts.append(f"{v['total_reports']} reports")
            if v.get("distinct_users") is not None:
                parts.append(f"{v['distinct_users']} distinct users")
            if v.get("is_whitelisted") is not None:
                parts.append(f"whitelisted={v['is_whitelisted']}")
            if v.get("last_reported"):
                parts.append(f"last reported {(v['last_reported'] or '')[:10]}")
            if parts:
                lines.append(f"  AbuseIPDB detail: {', '.join(parts)}  [{s}]")

        # GreyNoise verdict
        v, s = _val(rr_d.get("gn_verdict"))
        if isinstance(v, dict):
            gn_parts = [f"{k}: {val}" for k, val in v.items()
                        if not _is_empty(val)]
            if gn_parts:
                lines.append(f"  GreyNoise: {', '.join(gn_parts)}  [{s}]")

        # VirusTotal file verdict
        v, s = _val(rr_d.get("vt_file_verdict"))
        if isinstance(v, dict):
            score = v.get("engine_score")
            total = v.get("engine_total")
            score_str = f"{score}/{total}" if total else str(score)
            sev = v.get("threat_severity")
            vt_parts = [f"engine score: {score_str}"] if score is not None else []
            if sev:
                vt_parts.append(f"severity: {sev}")
            if vt_parts:
                lines.append(f"  VirusTotal file: {', '.join(vt_parts)}  [{s}]")

        # VirusTotal IP verdict
        v, s = _val(rr_d.get("vt_ip_verdict"))
        if isinstance(v, dict):
            vt_parts = []
            if v.get("threat_severity"):
                vt_parts.append(f"severity: {v['threat_severity']}")
            if v.get("communicating_files") is not None:
                vt_parts.append(f"communicating files: {v['communicating_files']}")
            if vt_parts:
                lines.append(f"  VirusTotal IP: {', '.join(vt_parts)}  [{s}]")

        # MDTI verdict
        v, s = _val(rr_d.get("mdti_verdict"))
        if isinstance(v, dict):
            mdti_parts = []
            if v.get("score") is not None:
                mdti_parts.append(f"score: {v['score']}")
            if v.get("classification"):
                mdti_parts.append(f"class: {v['classification']}")
            if mdti_parts:
                lines.append(f"  MDTI: {', '.join(mdti_parts)}  [{s}]")

        # Cymru rating
        v, s = _val(rr_d.get("cymru_rating"))
        if isinstance(v, dict) and v.get("rating"):
            lines.append(f"  Cymru: {v['rating']}  [{s}]")

        lines.append("")

    # ── ATTRIBUTION ─────────────────────────────────────────────────────────
    attr_d = normalized.get("attribution") or {}
    if attr_d:
        lines.append("=== ATTRIBUTION ===")

        t = attr_d.get("threat_actors")
        if isinstance(t, list) and t:
            actors = ", ".join(v for v, _ in t if not _is_empty(v) and v != "unknown")
            if actors:
                lines.append(f"  Threat actors: {actors}")

        t = attr_d.get("malware_families")
        if isinstance(t, list) and t:
            malware = ", ".join(v for v, _ in t if not _is_empty(v))
            if malware:
                lines.append(f"  Malware: {malware}")

        for key, label in (
            ("kill_chain",              "Kill chain"),
            ("cs_malicious_confidence", "CrowdStrike confidence"),
            ("threat_types",            "Threat types"),
            ("cves",                    "CVEs"),
        ):
            v, s = _val(attr_d.get(key))
            if not _is_empty(v):
                val_str = ", ".join(v) if isinstance(v, list) else str(v)
                lines.append(f"  {label}: {val_str}  [{s}]")

        t = attr_d.get("gn_tags")
        v, s = _val(t) if isinstance(t, tuple) else (None, None)
        if isinstance(v, list) and v:
            lines.append(f"  GreyNoise tags: {', '.join(v[:10])}")

        t = attr_d.get("misp_tags")
        v, s = _val(t) if isinstance(t, tuple) else (None, None)
        if isinstance(v, list) and v:
            lines.append(f"  MISP tags: {', '.join(v[:10])}")

        lines.append("")

    # ── ANONYMIZATION ────────────────────────────────────────────────────────
    anon_d = normalized.get("anonymization") or {}
    if anon_d:
        lines.append("=== ANONYMIZATION ===")
        for key, label in (("is_vpn", "VPN"), ("is_tor", "TOR")):
            t = anon_d.get(key)
            if isinstance(t, tuple) and isinstance(t[0], bool):
                src_str = f"  [{', '.join(t[1])}]" if t[1] else ""
                lines.append(f"  {label}: {'TRUE' if t[0] else 'FALSE'}{src_str}")
        t = anon_d.get("vpn_services")
        if isinstance(t, list) and t:
            lines.append(f"  VPN services: {', '.join(v for v, _ in t)}")
        lines.append("")

    # ── NETWORK ACTIVITY (summary) ───────────────────────────────────────────
    net_d = normalized.get("network_activity") or {}
    if net_d:
        lines.append("=== NETWORK ACTIVITY ===")
        t = net_d.get("open_ports")
        if isinstance(t, list) and t:
            lines.append(f"  Open ports: {', '.join(str(v) for v, _ in t[:12])}")
        for key, label in (
            ("contacted_domains", "Contacted domains"),
            ("contacted_ips",     "Contacted IPs"),
            ("contacted_urls",    "Contacted URLs"),
        ):
            v, s = _val(net_d.get(key))
            if isinstance(v, list) and v:
                lines.append(f"  {label}: {', '.join(str(x) for x in v[:5])}")
        lines.append("")

    # ── HISTORICAL ───────────────────────────────────────────────────────────
    hist_d = normalized.get("historical") or {}
    if hist_d:
        lines.append("=== HISTORICAL ===")
        for key, label in (("first_seen", "First seen"), ("last_seen", "Last seen")):
            v, s = _val(hist_d.get(key))
            if not _is_empty(v):
                lines.append(f"  {label}: {(str(v))[:10]}  [{s}]")
        pdns = hist_d.get("passive_dns_reverse")
        if isinstance(pdns, list) and pdns:
            lines.append(f"  Passive DNS reverse ({len(pdns)} record(s)):")
            for rec in pdns[:5]:
                lines.append(
                    f"    - {rec.get('value', '')} "
                    f"({rec.get('type', '')})  [{rec.get('source', '')}]"
                )
        lines.append("")

    text = "\n".join(lines).strip()
    # Hard cap ~3 200 chars ≈ 800 tokens
    if len(text) > 3200:
        text = text[:3200] + "\n... [truncated]"
    return text


# ── LLM call ────────────────────────────────────────────────────────────────

def llm_get_verdict(ioc_value, ioc_type, curated_block):
    """Call OpenAI gpt-4o-mini directly via requests and return the raw response text."""
    api_key = OPENAI_API_KEY or os.environ.get("OPENAI_API_KEY", "")
    if not api_key:
        print("[-] LLM: OPENAI_API_KEY is not set.")
        return None
    try:
        payload = {
            "model": _MODEL,
            "messages": [
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user",   "content": curated_block},
            ],
            "max_tokens": 500,
            "temperature": 0.1,
        }
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        resp = requests.post(
            _OPENAI_CHAT_URL,
            headers=headers,
            data=json.dumps(payload),
            timeout=30,
        )
        if resp.status_code != 200:
            print(f"[-] LLM: OpenAI returned HTTP {resp.status_code} — {resp.text[:200]}")
            return None
        return resp.json()["choices"][0]["message"]["content"]
    except Exception as e:
        print(f"[-] LLM: request failed — {e}")
        return None


# ── response parser ──────────────────────────────────────────────────────────

def llm_parse_response(text):
    """Parse the structured VERDICT / CONFIDENCE / REASONING / CONTEXT / CAVEATS
    response into a plain dict."""
    if not text:
        return None

    _KEYS = ("VERDICT", "CONFIDENCE", "ASSESSMENT", "REASONING", "CONTEXT", "CAVEATS")
    result = {}
    current_key = None
    current_lines = []

    for line in text.strip().splitlines():
        matched = False
        for prefix in _KEYS:
            if line.startswith(f"{prefix}:"):
                if current_key:
                    result[current_key.lower()] = " ".join(current_lines).strip()
                current_key = prefix
                current_lines = [line[len(prefix) + 1:].strip()]
                matched = True
                break
        if not matched and current_key:
            stripped = line.strip()
            if stripped:
                current_lines.append(stripped)

    if current_key:
        result[current_key.lower()] = " ".join(current_lines).strip()

    return result or None


# ── public entry point ───────────────────────────────────────────────────────

def llm_enrich(normalized, ioc_value, ioc_type):
    """Build curated block → call LLM → parse → return verdict dict or None."""
    block = llm_build_curated_block(normalized, ioc_value, ioc_type)
    raw   = llm_get_verdict(ioc_value, ioc_type, block)
    return llm_parse_response(raw)
