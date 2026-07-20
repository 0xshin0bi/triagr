"""AbuseIPDB enrichment."""
import datetime
import json
from utils import http

from config import ABUSEIPDB_API_DOMAIN
from utils.errors import handle_error, safe_get
from utils.general import general_get_value_from_dictchain


def abuse_get_ip_information(key, ip, ioc_type):
    if ioc_type == "ipv4":
        try:
            url = f"{ABUSEIPDB_API_DOMAIN}/api/v2/check"
            querystring = {
                "ipAddress": ip,
                "maxAgeInDays": "90",
                "verbose": True
            }
            headers = {
                "Accept": "application/json",
                "Key": key
            }
            response = http.get(url=url, headers=headers, params=querystring)
            if response.status_code != 200:
                print(f"[-] AbuseIPDB: API returned status {response.status_code} for {ip}")
                return None
            else:
                return response
        except Exception as E:
            print(f"[-]ABUSE: An error occured while trying to retrieve information from  API - error: {E}")
    else:
        return None


# Usage-type substrings that mark a host as living behind a CDN.
_CDN_MARKERS = ("cdn", "content delivery network")


def abuse_usage_is_cdn(usage_type):
    """True if AbuseIPDB's usageType indicates a CDN (case-insensitive)."""
    if not usage_type:
        return False
    low = usage_type.lower()
    return any(marker in low for marker in _CDN_MARKERS)


def abuse_get_ip_usage(key, ip):
    """Lightweight AbuseIPDB lookup returning just usageType + isp for one IP.

    Used to annotate passive-DNS resolutions (CDN detection) for FQDN/domain
    IOCs. Skips `verbose` to keep the payload small. Returns
    ``{"usage_type": str|None, "isp": str|None}`` or ``None`` on any failure.
    """
    try:
        url = f"{ABUSEIPDB_API_DOMAIN}/api/v2/check"
        headers = {"Accept": "application/json", "Key": key}
        querystring = {"ipAddress": ip, "maxAgeInDays": "90"}
        response = http.get(url=url, headers=headers, params=querystring)
        if response.status_code != 200:
            return None
        data = json.loads(response.text).get("data") or {}
        return {"usage_type": data.get("usageType"), "isp": data.get("isp")}
    except Exception as E:
        print(f"[-] ABUSE: resolution usage lookup failed for {ip}: {E}")
        return None


def abuse_parse_relevant_results(res):
    if not res:
        return None
    else:
        jsoned_res = json.loads(res.text)
        data = jsoned_res.get("data")
        abuse_general_info_dict = {}
        first_reports_comment_dict = {}
        unique_countries_values_dict = {}
        abuse_general_info_dict["abuseipdb"] = {}
        first_reports_comment_dict["abuseipdb"] = {}
        unique_countries_values_dict["abuseipdb"] = {}
        try:
            abuse_general_info_dict["abuseipdb"]["abuseConfidenceScore"] = general_get_value_from_dictchain(data, "abuseConfidenceScore")
            abuse_general_info_dict["abuseipdb"]["totalReports"] = general_get_value_from_dictchain(data, "totalReports")
            abuse_general_info_dict["abuseipdb"]["numDistinctUsers"] = general_get_value_from_dictchain(data, "numDistinctUsers")
            abuse_general_info_dict["abuseipdb"]["isp"] = general_get_value_from_dictchain(data, "isp")
            abuse_general_info_dict["abuseipdb"]["domain"] = general_get_value_from_dictchain(data, "domain")
            abuse_general_info_dict["abuseipdb"]["isWhitelisted"] = general_get_value_from_dictchain(data, "isWhitelisted")
            abuse_general_info_dict["abuseipdb"]["usageType"] = general_get_value_from_dictchain(data, "usageType")
            abuse_general_info_dict["abuseipdb"]["isTor"] = general_get_value_from_dictchain(data, "isTor")
            abuse_general_info_dict["abuseipdb"]["countryName"] = general_get_value_from_dictchain(data, "countryName")
            value_of_time = general_get_value_from_dictchain(data, "lastReportedAt")
            if value_of_time:
                lastreportedat_time = datetime.datetime.strptime(general_get_value_from_dictchain(data, "lastReportedAt"), "%Y-%m-%dT%H:%M:%S%z").strftime("%Y-%m-%d, %H:%M")
                abuse_general_info_dict["abuseipdb"]["lastReportedAt"] = lastreportedat_time
            else:
                abuse_general_info_dict["abuseipdb"]["lastReportedAt"] = None
            first_reports_comment_dict = abuse_get_first_reports_comments(data, 5)
            unique_countries_values_dict = abuse_get_unique_countries_report(data)
            abuse_general_info_dict["first_reports_comment_dict"] = first_reports_comment_dict
            abuse_general_info_dict["unique_countries_values_dict"] = unique_countries_values_dict
            return abuse_general_info_dict
        except IndexError:
            print("ABUSE: failed to parse the api response.")


def abuse_get_first_reports_comments(data_res, report_amount):
    try:
        reports = safe_get(data_res, "reports", [])
        if not isinstance(reports, list) or len(reports) == 0:
            return None
        wanted_report_amount = max(0, int(report_amount)) if isinstance(report_amount, int) else 5
        reports_comments_dict = {}
        count = 0
        for report_dict in reports:
            if count >= wanted_report_amount:
                break
            if not isinstance(report_dict, dict):
                continue
            reported_at = report_dict.get("reportedAt")
            comment = report_dict.get("comment")
            reports_comments_dict[count] = {
                "reportedAt": reported_at,
                "comment": comment
            }
            count += 1
        return reports_comments_dict if len(reports_comments_dict) > 0 else None
    except IndexError:
        return None
    except Exception as E:
        handle_error("[-] ABUSE: failed parsing reports comments:", E)
        return None


def abuse_get_unique_countries_report(data_res):
    try:
        reports = safe_get(data_res, "reports", [])
        seen_codes = set()
        for report in reports:
            if not isinstance(report, dict):
                continue
            code = report.get("reporterCountryCode")
            if code:
                seen_codes.add(code.upper())
        return {
            "count":       len(seen_codes),
            "il_included": "IL" in seen_codes,
        }
    except Exception as E:
        handle_error("[-] ABUSE: failed to get unique countries:", E)
        return {"count": 0, "il_included": False}
