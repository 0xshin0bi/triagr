"""URLScan.io enrichment."""
import datetime
from utils import http

from config import US_API_DOMAIN, US_SECRET
from utils.general import general_get_value_from_dictchain


def us_get_information_res(ioc, ioc_type):
    if ioc_type == "domain" or ioc_type == "ipv4" or ioc_type == "fqdn":
        try:
            HEADERS = {"api-key": US_SECRET,
                       "Content-Type": "application/json"}
            search_res = http.get(f"{US_API_DOMAIN}?q={ioc}", headers=HEADERS)
            search_json = search_res.json()
            return search_json
        except Exception:
            print("[-] US: Error getting response from API.")
    else:
        return None


def us_parse_relevant_information(urlscan_res):
    try:
        count = 0
        interesting_info = {}
        interesting_info["urlscan"] = {}
        seen_sha = {}  # sha256 → key already stored, for dedup
        for task in urlscan_res["results"]:  # check if file
            if count == 11:
                break
            else:
                count += 1
                page_status = str((task.get("page") or {}).get("status", ""))
                if "files" in task and page_status == "200":
                    file_obj = (task["files"][0] if task["files"] else {})
                    sha256    = file_obj.get("sha256")
                    file_path = general_get_value_from_dictchain(task, "task", "url")
                    ts        = general_get_value_from_dictchain(task, "task", "time") or ""
                    # Deduplicate only when the same file is served from the same URL
                    dedup_key = (sha256, file_path) if sha256 else None
                    if dedup_key and dedup_key in seen_sha:
                        existing = interesting_info["urlscan"][seen_sha[dedup_key]]
                        if ts > (existing.get("timestamp") or ""):
                            existing["timestamp"] = ts
                        continue
                    key = f"file_{count}"
                    interesting_info["urlscan"][key] = {}
                    interesting_info["urlscan"][key]["timestamp"] = ts
                    interesting_info["urlscan"][key]["source"] = general_get_value_from_dictchain(task, "task", "source")
                    interesting_info["urlscan"][key]["file_path"] = file_path
                    interesting_info["urlscan"][key]["tags_list"] = general_get_value_from_dictchain(task, "task", "tags")
                    interesting_info["urlscan"][key]["file_metadata_name"] = file_obj.get("filename")
                    interesting_info["urlscan"][key]["file_metadata_sha256"] = sha256
                    interesting_info["urlscan"][key]["file_metadata_filesize"] = file_obj.get("filesize")
                    interesting_info["urlscan"][key]["file_metadata_state"] = file_obj.get("state")
                    interesting_info["urlscan"][key]["file_metadata_mimetype"] = file_obj.get("mimeType")
                    if dedup_key:
                        seen_sha[dedup_key] = key
                else:  # regular link
                    datalen = task["stats"]["dataLength"]
                    encoded_datalen = task["stats"]["encodedDataLength"]
                    if datalen == 0 and encoded_datalen == 0:  # skip endpoints without actual results
                        pass
                    else:
                        interesting_info["urlscan"][f"url_{count}"] = {}
                        timestamp = datetime.datetime.strptime(general_get_value_from_dictchain(task, "task", "time"), "%Y-%m-%dT%H:%M:%S.%fZ").strftime("%Y-%m-%d, %H:%M")
                        interesting_info["urlscan"][f"url_{count}"]["timestamp"] = timestamp
                        interesting_info["urlscan"][f"url_{count}"]["url"] = general_get_value_from_dictchain(task, "task", "url")
                        interesting_info["urlscan"][f"url_{count}"]["screenshot"] = general_get_value_from_dictchain(task, "screenshot")
        return interesting_info
    except Exception as E:
        print(f"[-] US: Error parsing the response. Error: {E}")
