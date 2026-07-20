"""Microsoft Defender Threat Intelligence enrichment via Microsoft Graph API."""
from __future__ import annotations  # PEP 604 (X | None) annotations on Python 3.8

import threading
import requests

from utils import http
from datetime import datetime, timezone, timedelta

from config import (
    MDTI_API_DOMAIN,
    MDTI_CLIENT_ID,
    MDTI_CLIENT_SECRET,
    MDTI_TENANT_ID,
)
from utils.errors import handle_error

_mdti_token: str | None = None
_mdti_token_lock = threading.Lock()

_HOSTS_BASE       = f"{MDTI_API_DOMAIN}/security/threatIntelligence/hosts"
_WHOIS_RECORDS    = f"{MDTI_API_DOMAIN}/security/threatIntelligence/whoisRecords"


def mdti_get_auth_token(tenant_id, client_id, client_secret):
    try:
        resp = http.post(
            f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": "https://graph.microsoft.com/.default",
            },
        )
        resp.raise_for_status()
        return resp.json().get("access_token")
    except requests.exceptions.RequestException as e:
        return handle_error("[-] MDTI: token retrieval failed:", e, return_value=None)


def mdti_get_cached_token() -> str | None:
    global _mdti_token
    with _mdti_token_lock:
        if not _mdti_token:
            _mdti_token = mdti_get_auth_token(MDTI_TENANT_ID, MDTI_CLIENT_ID, MDTI_CLIENT_SECRET)
        return _mdti_token


def mdti_check_and_renew_token_validity():
    global _mdti_token
    with _mdti_token_lock:
        if not _mdti_token:
            _mdti_token = mdti_get_auth_token(MDTI_TENANT_ID, MDTI_CLIENT_ID, MDTI_CLIENT_SECRET)
            if not _mdti_token:
                handle_error("[-] MDTI: failed to obtain auth token.")
        else:
            test_res = mdti_get_reputation(_mdti_token, "8.8.8.8")
            if not test_res or test_res.status_code != 200:
                _mdti_token = mdti_get_auth_token(MDTI_TENANT_ID, MDTI_CLIENT_ID, MDTI_CLIENT_SECRET)
                if not _mdti_token:
                    handle_error("[-] MDTI: failed to obtain new auth token.")


def mdti_get_host_information(token, ioc):
    try:
        return http.get(
            f"{_HOSTS_BASE}/{ioc}",
            headers={"Authorization": f"Bearer {token}"},
        )
    except Exception as e:
        return handle_error("[-] MDTI: host lookup failed:", e, return_value=None)


def mdti_get_reputation(token, ioc):
    try:
        return http.get(
            f"{_HOSTS_BASE}/{ioc}/reputation",
            headers={"Authorization": f"Bearer {token}"},
        )
    except Exception as e:
        return handle_error("[-] MDTI: reputation lookup failed:", e, return_value=None)


def mdti_get_passive_dns_reverse(token, ioc):
    """Domains that historically resolved to this IP (top 10, sorted client-side)."""
    try:
        return http.get(
            f"{_HOSTS_BASE}/{ioc}/passiveDnsReverse",
            params={"$top": 10, "$expand": "artifact"},
            headers={"Authorization": f"Bearer {token}"},
        )
    except Exception as e:
        return handle_error("[-] MDTI: passive DNS reverse lookup failed:", e, return_value=None)


def mdti_get_passive_dns(token, ioc):
    """IPs this domain resolved to (up to 100, filtered/sorted client-side)."""
    try:
        return http.get(
            f"{_HOSTS_BASE}/{ioc}/passiveDns",
            params={"$top": 100, "$expand": "artifact"},
            headers={"Authorization": f"Bearer {token}"},
        )
    except Exception as e:
        return handle_error("[-] MDTI: passive DNS lookup failed:", e, return_value=None)


def mdti_get_domain_whois(token, ioc):
    """Fetch the WHOIS record for a domain via the v1.0 whoisRecords collection.

    WHOIS is a top-level collection resource — not a navigation property on hosts.
    Endpoint: GET /security/threatIntelligence/whoisRecords?$search="host/id:{ioc}"
    """
    try:
        return http.get(
            _WHOIS_RECORDS,
            params={
                "$search":  f'"host/id:{ioc}"',
                "$top":     1,
                "$orderby": "registrationDateTime desc",
            },
            headers={"Authorization": f"Bearer {token}"},
        )
    except Exception as e:
        return handle_error("[-] MDTI: WHOIS record lookup failed:", e, return_value=None)


def _parse_whois_contact(contact):
    """Extract flat key/value pairs from a whoisContact dict."""
    if not isinstance(contact, dict):
        return {}
    _REDACTED = {"N/A", "NA", "REDACTED FOR PRIVACY", "REDACTED", "", "n/a"}
    out = {}
    for src, dst in [
        ("name",         "person"),
        ("email",        "email"),
        ("telephone",    "phone"),
        ("fax",          "fax"),
        ("organization", "org"),
    ]:
        v = contact.get(src)
        if v and str(v).strip() not in _REDACTED:
            out[dst] = str(v).strip()
    addr = contact.get("address") or {}
    if isinstance(addr, dict):
        for src, dst in [
            ("city",            "city"),
            ("street",          "address"),
            ("countryOrRegion", "country"),
            ("postalCode",      "postal"),
        ]:
            v = addr.get(src)
            if v and str(v).strip() not in _REDACTED:
                out[dst] = str(v).strip()
    return out


def mdti_parse_whois_record(whois_res):
    """Parse the whoisRecords list response into a flat dict ready for display.

    Keys align with _WHOIS_PRIORITY in normalized_printer.py so they render
    in the standard WHOIS block without any printer changes.

    Response shape: {"value": [{...whoisRecord...}]}
    Contact shape:  {"name": ..., "organization": ..., "email": ...,
                     "telephone": ..., "fax": ..., "address": {...}}
    Nameserver shape: [{"host": {"id": "ns1.example.com"}, ...}]
    """
    try:
        if whois_res is None:
            return None
        if whois_res.status_code != 200:
            return None
        data = whois_res.json()
        if not data or "error" in data:
            return None

        # Results come wrapped in {"value": [...]}
        records = data.get("value") or []
        if not records:
            return None
        record = records[0]

        result = {}

        # Registrar — whoisContact; primary display field is organization
        reg = record.get("registrar") or {}
        reg_contact = _parse_whois_contact(reg)
        if reg_contact.get("org"):
            result["org_name"] = reg_contact["org"]
        elif reg_contact.get("person"):
            result["org_name"] = reg_contact["person"]
        if reg_contact.get("email"):
            result["org_email"] = reg_contact["email"]
        if reg_contact.get("phone"):
            result["org_phone"] = reg_contact["phone"]

        # Contacts (correct v1.0 field names):
        #   registrant → about_*
        #   admin      → admin_*    (NOT "administrator")
        #   technical  → tech_*     (NOT "technicalContact")
        for api_field, prefix in [
            ("registrant", "about"),
            ("admin",      "admin"),
            ("technical",  "tech"),
        ]:
            contact_data = _parse_whois_contact(record.get(api_field))
            for k, v in contact_data.items():
                if k != "postal":
                    result[f"{prefix}_{k}"] = v

        # Dates (ISO timestamp → YYYY-MM-DD)
        for api_field, result_key in [
            ("registrationDateTime", "registration_date"),
            ("expirationDateTime",   "expiration_date"),
            ("lastUpdateDateTime",   "updated_date"),
        ]:
            val = record.get(api_field)
            if val:
                result[result_key] = str(val)[:10]

        # Nameservers — {"host": {"id": "ns1.example.com"}, ...}
        ns_list = record.get("nameservers") or []
        ns_names = [
            (ns.get("host") or {}).get("id", "").rstrip(".")
            for ns in ns_list
            if isinstance(ns, dict) and isinstance(ns.get("host"), dict)
        ]
        ns_names = [n for n in ns_names if n]
        if ns_names:
            result["nameservers"] = ", ".join(ns_names[:6])

        return result if result else None
    except Exception as e:
        print(f"[-] MDTI: failed to parse WHOIS record. Error: {e}")
        return None


def _parse_dt(dt_str):
    if not dt_str:
        return None
    try:
        return datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
    except Exception:
        return None


def _sort_key(record):
    return _parse_dt(record.get("lastSeenDateTime")) or datetime.min.replace(tzinfo=timezone.utc)


def mdti_parse_ip_result(host_res, rep_res, pdns_res):
    try:
        if not host_res or host_res.status_code != 200:
            return None
        host = host_res.json()
        rep = rep_res.json() if rep_res and rep_res.status_code == 200 else {}

        raw_records = []
        if pdns_res and pdns_res.status_code == 200:
            raw_records = pdns_res.json().get("value", [])
        raw_records.sort(key=_sort_key, reverse=True)

        passive_dns_reverse = [
            {
                "domain":      r.get("artifact", {}).get("id", "N/A"),
                "first_seen":  r.get("firstSeenDateTime", "N/A"),
                "last_seen":   r.get("lastSeenDateTime", "N/A"),
                "record_type": r.get("recordType", "N/A"),
            }
            for r in raw_records[:5]
        ]

        return {
            "mdti": {
                "ioc_type":          "ipv4",
                "score":             rep.get("score", "N/A"),
                "classification":    rep.get("classification", "N/A"),
                "first_seen":        host.get("firstSeenDateTime", "N/A"),
                "last_seen":         host.get("lastSeenDateTime", "N/A"),
                "as_value":          (host.get("autonomousSystem") or {}).get("value", "N/A"),
                "rule_severities":   [r.get("severity", "unknown") for r in rep.get("rules", [])],
                "passive_dns_reverse": passive_dns_reverse,
            }
        }
    except Exception as e:
        print(f"[-] MDTI: failed to parse IP result. Error: {e}")
        return None


def mdti_parse_domain_result(host_res, rep_res, pdns_res, whois_res=None):
    try:
        if not host_res or host_res.status_code != 200:
            return None
        host = host_res.json()

        raw_records = []
        if pdns_res and pdns_res.status_code == 200:
            raw_records = pdns_res.json().get("value", [])

        cutoff = datetime.now(timezone.utc) - timedelta(weeks=4)

        def _recent(rtype):
            return sorted(
                [
                    r for r in raw_records
                    if r.get("recordType") == rtype
                    and (_parse_dt(r.get("lastSeenDateTime")) or datetime.min.replace(tzinfo=timezone.utc)) >= cutoff
                ],
                key=_sort_key,
                reverse=True,
            )

        a_records  = _recent("A")
        ns_records = _recent("NS")
        total_a    = len(a_records)

        def _to_entry(r):
            return {
                "ip":          r.get("artifact", {}).get("id", "N/A"),
                "first_seen":  r.get("firstSeenDateTime", "N/A"),
                "last_seen":   r.get("lastSeenDateTime", "N/A"),
                "record_type": r.get("recordType", "N/A"),
            }

        result = {
            "mdti": {
                "ioc_type":          "domain",
                "first_seen":        host.get("firstSeenDateTime", "N/A"),
                "last_seen":         host.get("lastSeenDateTime", "N/A"),
                "registrar":         host.get("registrar", "N/A"),
                "registrant":        host.get("registrant", "N/A"),
                "passive_dns_total": total_a if total_a > 10 else None,
                "passive_dns": {
                    "A":  [_to_entry(r) for r in a_records[:10]],
                    "NS": [_to_entry(r) for r in ns_records[:10]],
                },
            }
        }
        # Append full WHOIS record when available
        whois_record = mdti_parse_whois_record(whois_res)
        if whois_record:
            result["mdti"]["whois_record"] = whois_record
        return result
    except Exception as e:
        print(f"[-] MDTI: failed to parse domain result. Error: {e}")
        return None


def mdti_parse_relevant_res_fields_to_dict(host_res, rep_res, pdns_res, ioc_type, whois_res=None):
    if ioc_type == "ipv4":
        return mdti_parse_ip_result(host_res, rep_res, pdns_res)
    return mdti_parse_domain_result(host_res, rep_res, pdns_res, whois_res=whois_res)
