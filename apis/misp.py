"""MISP enrichment."""
import requests

from utils import http

from config import MISP_API_DOMAIN
from utils.errors import handle_error, safe_get
from utils.general import (
    general_convert_unix_timestamp,
    general_empty_lists_from_dict_key_removal,
)


def misp_get_indicator_information(secret, ioc):
    try:
        requests.packages.urllib3.disable_warnings()
        # The Google Cloud WAF in front of this instance blocks python-requests
        # User-Agent and strips the standard Authorization header.
        # X-MISP-AUTH passes through; a browser UA bypasses the bot filter.
        headers = {"X-MISP-AUTH": secret,
                   "Accept": "application/json",
                   "Content-Type": "application/json",
                   "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                   }
        parameters = {"returnFormat": "json", "value": f"{ioc}"}
        domain = MISP_API_DOMAIN.rstrip("/")
        misp_res = http.post(f"{domain}/attributes/restSearch", headers=headers, json=parameters,
                             verify=False)
        return misp_res
    except Exception as E:
        return handle_error("[-] An error occured while trying to retrieve information from MISP api.", E, return_value=None)


def misp_attribute_parse_relevant_res_fields_to_dict(res):
    misp_irrelevant_tags = ["Activity Indicator", "Research", "tlp:amber", "tlp:white"]
    if res is None:
        return handle_error("[-] MISP: empty response received.", None, return_value=None)
    try:
        if not hasattr(res, "status_code") or res.status_code != 200:
            body_preview = res.text[:200] if hasattr(res, "text") else "<no body>"
            return handle_error(f"[-] MISP: non-200 or invalid response. status={getattr(res,'status_code',None)} Body preview:\n{body_preview}", None, return_value=None)
        content_type = res.headers.get("Content-Type", "") if hasattr(res, "headers") else ""
        if "application/json" not in content_type.lower():
            body_preview = res.text[:200] if hasattr(res, "text") else "<no body>"
            return handle_error(f"[-] MISP: unexpected content-type '{content_type}'. Body preview:\n{body_preview}", None, return_value=None)
        jsoned_res = res.json()
    except ValueError as E:
        body_preview = res.text[:200] if hasattr(res, "text") else "<no body>"
        return handle_error(f"[-] MISP: failed to decode JSON. Body preview:\n{body_preview}", E, return_value=None)
    parsed_dict = {}
    parsed_dict['misp'] = {}
    if len(safe_get(safe_get(jsoned_res, "response", {}), "Attribute", [])) == 0:
        return None
    else:
        try:
            indicator_timestamp_unix = safe_get(safe_get(jsoned_res, "response", {}), "Attribute", [{}])[0].get("timestamp")
            indicator_time = general_convert_unix_timestamp(indicator_timestamp_unix)
            for num, attribute in enumerate(safe_get(safe_get(jsoned_res, "response", {}), "Attribute", [])):
                if "Tag" in attribute:
                    parsed_dict['misp'][num] = []
                    for tag in attribute.get("Tag", []):  # will only populate if it has tags
                        tag_dict = {}
                        if tag.get("name") in misp_irrelevant_tags:
                            pass
                        else:
                            tag_dict["timestamp"] = indicator_time
                            tag_dict["name"] = tag.get("name")
                            parsed_dict['misp'][num].append(tag_dict)
                    general_empty_lists_from_dict_key_removal(parsed_dict)
                else:
                    pass
            if len(parsed_dict) == 0:
                return None
            else:
                return parsed_dict
        except IndexError:
            return None
        except Exception as E:
            return handle_error("[-] MISP: failed to parse the misp response:", E, return_value=None)
