"""
Tool functions the triage agent uses to enrich an alert with context.
These simulate real SOC tools: asset inventory (CMDB), threat intel feed,
and a simple incident-memory store. All data is synthetic (see data/).
"""
import json
import os

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")


def _load(name):
    with open(os.path.join(DATA_DIR, name), "r") as f:
        return json.load(f)


ASSET_INVENTORY = _load("asset_inventory.json")
THREAT_INTEL = _load("threat_intel.json")
INCIDENT_HISTORY = _load("incident_history.json")


def lookup_asset(asset_id: str) -> dict:
    """Return known context about a given asset from the CMDB."""
    return ASSET_INVENTORY.get(asset_id, {"criticality": "unknown", "note": "asset not found in inventory"})


def lookup_ip_reputation(ip: str) -> dict:
    """Check an IP against the threat intel feed of known-bad and known-good IPs."""
    for entry in THREAT_INTEL["known_bad_ips"]:
        if entry["ip"] == ip:
            return {"verdict": "known_bad", **entry}
    for entry in THREAT_INTEL["known_good_ips"]:
        if entry["ip"] == ip:
            return {"verdict": "known_good", **entry}
    return {"verdict": "unknown", "ip": ip}


def lookup_pattern(raw_log: str) -> list:
    """Match the raw log text against known malicious command/pattern signatures."""
    hits = []
    for entry in THREAT_INTEL["known_bad_domains_or_patterns"]:
        if entry["pattern"].lower() in raw_log.lower():
            hits.append(entry)
    return hits


def lookup_change_ticket(raw_log: str) -> dict:
    """Check if a referenced change ticket (e.g. CHG-XXXX) exists and is approved."""
    for ticket in THREAT_INTEL["change_tickets"]:
        if ticket["ref"] in raw_log:
            return ticket
    return {}


def search_incident_history(keyword: str) -> list:
    """Search prior incident memory for a user/asset/tag to find related history."""
    keyword = keyword.lower()
    matches = []
    for record in INCIDENT_HISTORY:
        haystack = json.dumps(record).lower()
        if keyword in haystack:
            matches.append(record)
    return matches


def gather_context(alert: dict) -> dict:
    """
    Orchestrates all tool calls to build the full context bundle for one alert.
    This is the 'better context/tools' design choice: instead of asking the model
    to judge an alert in isolation, we hand it everything a real analyst would pull up.
    """
    context = {
        "asset": lookup_asset(alert.get("dest_asset", "")),
        "src_ip_reputation": lookup_ip_reputation(alert.get("src_ip", "")),
        "dest_ip_reputation": lookup_ip_reputation(alert.get("dest_ip", "")),
        "pattern_matches": lookup_pattern(alert.get("raw_log", "")),
        "change_ticket": lookup_change_ticket(alert.get("raw_log", "")),
    }
    # pull any username mentioned in the raw log for a memory search
    user_hint = None
    for token in alert.get("raw_log", "").replace("'", " ").split():
        if token in ("jsmith", "svc_backup", "mrivera"):
            user_hint = token
            break
    if user_hint:
        context["related_incident_history"] = search_incident_history(user_hint)
    else:
        context["related_incident_history"] = []
    return context
