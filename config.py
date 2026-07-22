"""Central configuration: env vars, API domains, constants."""
import os
from dotenv import load_dotenv

# Resolve paths relative to this file (the repo root) so the app does not depend
# on the current working directory. This matters on Linux when run as a service:
# systemd sets CWD to "/" by default, which would otherwise scatter/deny these
# files. __file__-anchored paths stay portable wherever the repo is cloned.
_BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Load the .env sitting next to this file, regardless of CWD.
load_dotenv(os.path.join(_BASE_DIR, ".env"))

RUNTIME_FILENAME = os.path.join(_BASE_DIR, "script_last_run.txt")

# ----------------------- API Secrets -----------------------------#
CS_CLIENT_ID = os.getenv("CS_CLIENT_ID")
CS_CLIENT_SECRET = os.getenv("CS_CLIENT_SECRET")
MISP_SECRET = os.getenv("MISP_SECRET")
II_SECRET = os.getenv("II_SECRET")
VT_SECRET = os.getenv("VT_SECRET")
GN_SECRET = os.getenv("GN_SECRET")
ABUSE_SECRET = os.getenv("ABUSE_SECRET")
US_SECRET = os.getenv("US_SECRET")
CM_SECRET = os.getenv("CM_SECRET")
SHODAN_SECRET = os.getenv("SHODAN_SECRET")
THREATFOX_SECRET = os.getenv("THREATFOX_SECRET")
MDTI_TENANT_ID = os.getenv("MDTI_TENANT_ID")
MDTI_CLIENT_ID = os.getenv("MDTI_CLIENT_ID")
MDTI_CLIENT_SECRET = os.getenv("MDTI_CLIENT_SECRET")
SPUR_SECRET = os.getenv("SPUR_SECRET")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
CENSYS_OLD_API_ID = os.getenv("CENSYS_OLD_API_ID")
CENSYS_OLD_API_SECRET = os.getenv("CENSYS_OLD_API_SECRET")
MISP_API_DOMAIN = os.getenv("MISP_API_DOMAIN")

# ----------------------- API Domains -----------------------------#
VT_API_DOMAIN = "https://www.virustotal.com"
ABUSEIPDB_API_DOMAIN = "https://api.abuseipdb.com"
CM_API_DOMAIN = "https://recon.cymru.com"
MDTI_API_DOMAIN = "https://graph.microsoft.com/v1.0"
US_API_DOMAIN = "https://urlscan.io/api/v1/search"
SPUR_API_DOMAIN = "https://api.spur.us/v2"
THREATFOX_API_DOMAIN = "https://threatfox-api.abuse.ch/api/v1/"

# ----------------------- Misc constants -----------------------------#
IS_FILE = ["md5", "sha1", "sha256"]


# --- Module enablement ---
# Each enrichment module is "enabled" only if every secret listed here is
# present in the .env file. AlienVault has a hardcoded API key inside the
# module (no env var) so its tuple is empty and it is always enabled.
MODULE_REQUIRED_SECRETS = {
    "misp":           (MISP_SECRET, MISP_API_DOMAIN),
    "crowdstrike":    (CS_CLIENT_ID, CS_CLIENT_SECRET),
    "threatfox":      (THREATFOX_SECRET,),
    "abuseipdb":      (ABUSE_SECRET,),
    "greynoise":      (GN_SECRET,),
    "shodan":         (SHODAN_SECRET,),
    "virustotal":     (VT_SECRET,),
    "ipinfo":         (II_SECRET,),
    "urlscan":        (US_SECRET,),
    "cymru":          (CM_SECRET,),
    "mdti":           (MDTI_TENANT_ID, MDTI_CLIENT_ID, MDTI_CLIENT_SECRET),
    "spur":           (SPUR_SECRET,),
    "llm":            (OPENAI_API_KEY,),
    "censys":         (CENSYS_OLD_API_ID, CENSYS_OLD_API_SECRET),
}


def is_module_enabled(system_name: str) -> bool:
    """Return True only if every required secret for `system_name` is set."""
    required = MODULE_REQUIRED_SECRETS.get(system_name, ())
    # all(()) is True, which is what we want for the AlienVault hardcoded case.
    return all(required)


def enabled_modules() -> list:
    """List system names whose secrets are configured in .env."""
    return [name for name in MODULE_REQUIRED_SECRETS if is_module_enabled(name)]
