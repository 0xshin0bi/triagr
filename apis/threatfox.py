"""ThreatFox enrichment."""
from utils import http

from utils.general import general_get_value_from_dictchain


def tf_get_indicator_information(api_url, secret, ioc):
    try:
        headers = {"Auth-Key": secret,
                   "Accept": "application/json",
                   "Content-Type": "application/json"
                   }
        data = {"query": "search_ioc",
                "search_term": ioc}
        res = http.post(api_url, headers=headers, json=data)
        return res
    except Exception as E:
        print(f"[-] TF: An error occured while trying to get ioc information. Error:{E}")


def tf_parse_relevant_res_fields_to_dict(tf_res):
    tf_jsoned_res = tf_res.json()
    tf_required_info_dict = {}
    tf_required_info_dict["threatfox"] = {}
    if tf_jsoned_res.get("query_status") == "ok":
        try:
            tf_data_res = tf_jsoned_res.get("data", [])
            if not tf_jsoned_res:
                return None
            elif len(tf_data_res) == 1:
                tf_data_res = tf_data_res[0]
                tf_required_info_dict["threatfox"]["ioc"] = general_get_value_from_dictchain(tf_data_res, "ioc")
                tf_required_info_dict["threatfox"]["threat_type"] = general_get_value_from_dictchain(tf_data_res, "threat_type")
                tf_required_info_dict["threatfox"]["ioc_type_desc"] = general_get_value_from_dictchain(tf_data_res, "ioc_type_desc")
                tf_required_info_dict["threatfox"]["malware"] = general_get_value_from_dictchain(tf_data_res, "malware")
                tf_required_info_dict["threatfox"]["malware_alias"] = general_get_value_from_dictchain(tf_data_res, "malware_alias")
                tf_required_info_dict["threatfox"]["malware_malpedia"] = general_get_value_from_dictchain(tf_data_res, "malware_malpedia")
                tf_required_info_dict["threatfox"]["confidence_level"] = general_get_value_from_dictchain(tf_data_res, "confidence_level")
                tf_required_info_dict["threatfox"]["first_seen"] = general_get_value_from_dictchain(tf_data_res, "first_seen")
                tf_required_info_dict["threatfox"]["last_seen"] = general_get_value_from_dictchain(tf_data_res, "last_seen")
                tf_required_info_dict["threatfox"]["reference"] = general_get_value_from_dictchain(tf_data_res, "reference")
                tf_required_info_dict["threatfox"]["tags"] = general_get_value_from_dictchain(tf_data_res, "tags")
                return tf_required_info_dict
            elif len(tf_data_res) > 1:
                for num, indicator in enumerate(tf_data_res):
                    tf_required_info_dict["threatfox"][num] = {}
                    tf_required_info_dict["threatfox"][num]["ioc"] = general_get_value_from_dictchain(indicator, "ioc")
                    tf_required_info_dict["threatfox"][num]["threat_type"] = general_get_value_from_dictchain(indicator, "threat_type")
                    tf_required_info_dict["threatfox"][num]["ioc_type_desc"] = general_get_value_from_dictchain(indicator, "ioc_type_desc")
                    tf_required_info_dict["threatfox"][num]["malware"] = general_get_value_from_dictchain(indicator, "malware")
                    tf_required_info_dict["threatfox"][num]["malware_alias"] = general_get_value_from_dictchain(indicator, "malware_alias")
                    tf_required_info_dict["threatfox"][num]["malware_malpedia"] = general_get_value_from_dictchain(indicator, "malware_malpedia")
                    tf_required_info_dict["threatfox"][num]["confidence_level"] = general_get_value_from_dictchain(indicator, "confidence_level")
                    tf_required_info_dict["threatfox"][num]["first_seen"] = general_get_value_from_dictchain(indicator, "first_seen")
                    tf_required_info_dict["threatfox"][num]["last_seen"] = general_get_value_from_dictchain(indicator, "last_seen")
                    tf_required_info_dict["threatfox"][num]["reference"] = general_get_value_from_dictchain(indicator, "reference")
                    tf_required_info_dict["threatfox"][num]["tags"] = general_get_value_from_dictchain(indicator, "tags")
                return tf_required_info_dict
        except Exception as E:
            print(f"[-] TF: An error occured while parsing relevant data to dict. error: {E}")
    else:
        return None
