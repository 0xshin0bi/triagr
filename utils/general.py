"""Generic helper functions used across all API modules."""
import re
import datetime


def general_modify_string(input_string):
    if "http" in input_string:
        input_string = input_string.replace("http", "hxxps")
    last_dot_index = input_string.rfind('.')
    if last_dot_index != -1:
        input_string = input_string[:last_dot_index] + "[.]" + input_string[last_dot_index + 1:]
    return input_string


def general_convert_unix_timestamp(unix_timestamp):
    """Convert a unix timestamp to a human readable string.

    NOTE: the original script defined this function twice with different
    formats. The second definition silently overrode the first, so the
    "%Y-%m-%d, %H:%M" form is the one all callers were actually using.
    """
    try:
        timestamp = int(unix_timestamp)
        dt = datetime.datetime.fromtimestamp(timestamp)
        formatted_date_time = dt.strftime("%Y-%m-%d, %H:%M")
        return formatted_date_time
    except (ValueError, TypeError):
        return "Invalid Unix timestamp"


def general_empty_lists_from_dict_key_removal(data_dict):
    try:
        keys_to_remove = []
        for key, value in data_dict.items():
            if len(value) == 0:
                keys_to_remove.append(key)
        for key in keys_to_remove:
            del data_dict[key]
    except Exception as E:
        print(f"[-] GENERAL: failed to emplty a list from dictionary.\ndict: {data_dict}\n Error: {E}")


def general_check_if_list_contains_dicts(checked_list):
    contains_dicts = False
    for organ in checked_list:
        if type(organ) == dict:
            return True
    return contains_dicts


def general_return_list_of_wanted_values_from_dict_list(dict_list, wanted_key):
    list_to_return = []
    for single_dict in dict_list:
        list_to_return.append(single_dict[wanted_key])
    return list_to_return


def general_get_value_from_dictchain(the_dict, *dict_chain_string):
    for key in dict_chain_string:
        if len(the_dict) == 0:
            return None
        elif type(the_dict) == list:
            contains_dicts = general_check_if_list_contains_dicts(the_dict)
            if not contains_dicts:
                the_dict = the_dict[key]
            else:
                the_dict = general_return_list_of_wanted_values_from_dict_list(the_dict, key)
        elif type(the_dict) == dict:
            if key in the_dict:
                the_dict = the_dict[key]
            else:
                return None
    return the_dict


def general_clean_ioc_from_bad_chars(ioc):
    try:
        # Strip defanging characters only — brackets and spaces.
        # Hyphens are NOT stripped: they are valid in domain names (e.g. net-coin-startes.zapier.app).
        not_wanted = ["[", "]", " ", "/"]
        return "".join(letter for letter in ioc.strip() if letter not in not_wanted)
    except Exception as E:
        print(f"[-]GENERAL: failed to clean ioc from brackets. Error: {E}")


def general_identify_string(input_string):
    try:
        input_string = general_clean_ioc_from_bad_chars(input_string)
        if re.match(r"^[0-9a-fA-F]{32}$", input_string):
            return "md5"
        if re.match(r"^[0-9a-fA-F]{40}$", input_string):
            return "sha1"
        if re.match(r"^[0-9a-fA-F]{64}$", input_string):
            return "sha256"
        try:
            ip_parts = input_string.split(".")
            if len(ip_parts) == 4 and all(0 <= int(part) <= 255 for part in ip_parts):
                return "ipv4"
        except ValueError:
            pass
        if re.match(r"^((?!-)[A-Za-z0-9-]{1,63}\.?)+(?:[A-Za-z]{2,})$", input_string):
            return "fqdn"
        return "unknown"
    except Exception as E:
        print(f"[-]General: problem with the identify string function. Error: {E}")


def remove_unknown_data_types_from_iocs(ioc_list):
    new_ioc_list = []
    skipped_ioc_list = []
    for single_ioc in ioc_list:
        if single_ioc == " " or len(single_ioc) == 0:
            pass
        else:
            ioc_type = general_identify_string(single_ioc)
            if ioc_type == "unknown":
                skipped_ioc_list.append(single_ioc)
            else:
                new_ioc_list.append(single_ioc)
    return skipped_ioc_list, new_ioc_list
