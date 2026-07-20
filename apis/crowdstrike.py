"""CrowdStrike enrichment via FalconPy Intel SDK."""
from __future__ import annotations  # PEP 604 (X | None) annotations on Python 3.8

from falconpy import Intel

from config import CS_CLIENT_ID, CS_CLIENT_SECRET
from utils import health
from utils.errors import handle_error
from utils.general import general_convert_unix_timestamp

_cs_intel: Intel | None = None


def _get_intel_client() -> Intel:
    global _cs_intel
    if not _cs_intel:
        _cs_intel = Intel(client_id=CS_CLIENT_ID, client_secret=CS_CLIENT_SECRET)
    return _cs_intel


# ── indicator lookup ────────────────────────────────────────────────────────

def _cs_health_status(res):
    """Map a FalconPy response dict's status_code to a health status."""
    code = (res or {}).get("status_code")
    if code == 200:
        return "ok"
    if code in (401, 403):
        return "auth"
    if code == 429:
        return "rate"
    if not code:            # 0 / None: FalconPy couldn't reach the API
        return "unreachable"
    if code >= 500:
        return "server"
    return "ok"             # other 4xx: reachable + authenticated


def cs_get_indicator_information(ioc):
    try:
        intel = _get_intel_client()
        res = intel.query_indicator_entities(
            filter=f"indicator:'{ioc}'",
            fields="__full__",
            include_relations=False,
            limit=1,
        )
        health.report(_cs_health_status(res))
        return res
    except Exception as e:
        health.report("unreachable")
        return handle_error("[-] CS: failed to retrieve indicator:", e, return_value=None)


# ── report helpers ─────────────────────────────────────────────────────────

def _cs_fetch_report(intel, report_id):
    try:
        r = intel.get_report_entities(ids=[report_id], fields="__full__")
        if (r or {}).get("status_code") != 200:
            return None, None
        resources = ((r.get("body") or {}).get("resources") or [])
        if not resources:
            return None, None
        obj = resources[0]
        return obj.get("name"), obj.get("url")
    except Exception:
        return None, None


def _cs_parse_reports(report_ids, intel, limit=5):
    result = []
    for rid in (report_ids or [])[:limit]:
        name, url = _cs_fetch_report(intel, rid)
        if name or url:
            result.append({"name": name or rid, "url": url})
    return result or None


# ── parse ──────────────────────────────────────────────────────────────────

def cs_parse_relevant_res_fields_to_dict(res):
    if not res:
        return None
    status = res.get("status_code")
    if status == 429:
        print("[-] CS: Rate limit in place. Skipping CS...\n")
        return None
    if status != 200:
        print(f"[-] CS: Status code returned is bad: {status}")
        return None

    resources = ((res.get("body") or {}).get("resources") or [])
    if not resources:
        return None

    try:
        r = resources[0]
        intel = _get_intel_client()

        # reports is a list of report IDs (strings)
        report_ids = r.get("reports") or []
        parsed_reports = _cs_parse_reports(report_ids, intel)

        # actors field name varies; handle both "actors" and "threat_actors"
        threat_actor = r.get("actors") or r.get("threat_actors")

        return {
            "crowdstrike": {
                "published_date":     general_convert_unix_timestamp(r.get("published_date", "-")),
                "last_updated":       general_convert_unix_timestamp(r.get("last_updated", "-")),
                "threat_actor":       threat_actor,
                "malicious_confidence": r.get("malicious_confidence"),
                "threat_types":       r.get("threat_types"),
                "kill_chain":         r.get("kill_chains"),
                "malware_families":   r.get("malware_families") or None,
                "reports":            parsed_reports,
            }
        }
    except Exception as e:
        print("[-] CS: Error parsing response:", e)
        return None
