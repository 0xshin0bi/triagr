"""Shared error helpers."""
import sys


def handle_error(message, exception=None, exit_program=False, return_value=None):
    if exception is not None:
        print(f"{message} {exception}")
    else:
        print(f"{message}")
    if exit_program:
        sys.exit()
    return return_value


def safe_get(dct, key, default=None):
    try:
        return dct.get(key, default)
    except AttributeError:
        return default
