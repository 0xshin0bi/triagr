"""Thin ``requests`` wrapper that records per-API connectivity health.

Drop-in for ``requests.get`` / ``requests.post`` in the API modules. It records the
outcome (ok / auth / rate / server / unreachable) into the thread-bound
``HealthCollector`` via :mod:`utils.health` and returns the unmodified
``requests.Response`` (no ``raise_for_status``), so callers' existing ``.json()`` and
``status_code`` checks behave exactly as before.

It also applies a default timeout (env ``TRIAGR_HTTP_TIMEOUT``, seconds) — the raw
``requests`` calls had none and could hang a worker thread forever.
"""
import os

import requests

from utils import health

_DEFAULT_TIMEOUT = float(os.environ.get("TRIAGR_HTTP_TIMEOUT", "20"))


def _classify(status_code):
    """Map an HTTP status code to a health status.

    404 counts as ``ok``: the endpoint was reachable and accepted our credentials, it
    just had no record for this IOC (normal). Other non-special 4xx also map to ``ok``
    — they indicate a reachable, authenticated API, not a connectivity/auth problem.
    """
    if status_code in (401, 403):
        return "auth"
    if status_code == 429:
        return "rate"
    if status_code >= 500:
        return "server"
    return "ok"


def _request(method, url, **kwargs):
    kwargs.setdefault("timeout", _DEFAULT_TIMEOUT)
    try:
        resp = requests.request(method, url, **kwargs)
    except requests.exceptions.RequestException:
        # Timeout / connection error / DNS failure — the API is unreachable. Re-raise
        # so the caller's existing behavior (None result, dead thread) is unchanged;
        # we just record the outcome first.
        health.report("unreachable")
        raise
    health.report(_classify(resp.status_code))
    return resp


def get(url, **kwargs):
    return _request("GET", url, **kwargs)


def post(url, **kwargs):
    return _request("POST", url, **kwargs)
