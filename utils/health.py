"""Per-API connectivity health tracking for a single enrichment run.

Why this exists: the API modules each make their own HTTP/SDK calls and swallow
failures (returning ``None``), so downstream code cannot tell "the API is down /
misconfigured" from "the API answered and had nothing to report". This module lets
each call record its outcome into a per-IOC ``HealthCollector`` so the web UI can show
a connectivity badge.

How the collector reaches deep into module code without new parameters: the
orchestrator runs one thread per API and binds ``(collector, api_name)`` into
thread-local storage for that thread (see ``bind``). Module code then calls the free
function ``report(status)`` — directly, or indirectly via ``utils.http`` — which finds
the right collector + API slot from thread-local. When nothing is bound (the CLI path,
which passes no collector) ``report`` is a no-op, so CLI behavior is unchanged.
"""
import threading

from config import is_module_enabled

# Status values, ordered by merge priority. When one API makes several calls in a run
# we keep the highest-priority status seen: any ``ok`` wins (a single success proves
# the API is reachable and authenticated), otherwise the most severe failure. Severity
# within failures: unreachable/server (red) outrank auth/rate (yellow).
_PRIORITY = {
    "ok": 100,
    "unreachable": 5,
    "server": 4,
    "auth": 3,
    "rate": 2,
}

# Enrichment modules that participate in the fan-out, in display order. Mirrors the
# system_names in orchestrator.enrich_targets (deduped); excludes "llm" (not part of
# the IOC fan-out). Used to render every source in the UI breakdown, including ones
# that are disabled or not exercised by a given IOC type.
ENRICHMENT_MODULES = [
    "crowdstrike", "misp", "threatfox", "abuseipdb", "greynoise", "shodan",
    "virustotal", "ipinfo", "urlscan", "cymru", "mdti", "spur",
    "censys",
]


class HealthCollector:
    """Thread-safe map of ``api_name -> status`` for one enrichment run."""

    def __init__(self):
        self._lock = threading.Lock()
        self._status = {}

    def record(self, api, status):
        if status not in _PRIORITY:
            return
        with self._lock:
            current = self._status.get(api)
            if current is None or _PRIORITY[status] > _PRIORITY[current]:
                self._status[api] = status

    def observed(self):
        """Copy of the statuses recorded so far."""
        with self._lock:
            return dict(self._status)


# --- thread-local binding --------------------------------------------------------

_tls = threading.local()


def bind(collector, api):
    """Bind a collector + API name to the current thread (the orchestrator calls this)."""
    _tls.collector = collector
    _tls.api = api


def unbind():
    _tls.collector = None
    _tls.api = None


def report(status):
    """Record ``status`` for the current thread's API, if a collector is bound."""
    collector = getattr(_tls, "collector", None)
    api = getattr(_tls, "api", None)
    if collector is not None and api is not None:
        collector.record(api, status)


def classify_exception(exc):
    """Best-effort map of an SDK exception to a health status.

    The vendor SDKs (shodan, greynoise, censys, ipinfo) don't expose
    HTTP status codes uniformly, so we sniff the exception's type name and message.
    A "not found / no data" outcome counts as ``ok``: for these lookup APIs it means
    the service was reachable and our key accepted, the IOC just isn't in their data.
    """
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    if "ratelimit" in name or "quota" in name or "rate limit" in msg or "quota" in msg or "429" in msg:
        return "rate"
    if ("unauthor" in name or "forbidden" in name or "401" in msg or "403" in msg
            or "unauthor" in msg or "forbidden" in msg or "invalid api key" in msg
            or "access denied" in msg):
        return "auth"
    if "notfound" in name or "not found" in msg or "no information" in msg or "404" in msg:
        return "ok"
    if ("connection" in msg or "timed out" in msg or "timeout" in msg
            or "unable to connect" in msg or "max retries" in msg
            or "newconnectionerror" in name):
        return "unreachable"
    return "server"


def build_api_health(collector):
    """Overlay observed statuses onto the full module list for the UI snapshot.

    Disabled modules (no secrets) -> ``"off"``; enabled-but-not-exercised by this IOC
    type (e.g. Shodan on a domain) -> ``"idle"``; otherwise the observed status.
    """
    observed = collector.observed()
    snapshot = {}
    for name in ENRICHMENT_MODULES:
        if not is_module_enabled(name):
            snapshot[name] = "off"
        elif name in observed:
            snapshot[name] = observed[name]
        else:
            snapshot[name] = "idle"
    return snapshot
