"""IOC watchlist: one Wazuh rule (or a few) that fires when ANY attacker or C2 indicator from the report shows up in ANY log.

This is the layer that works on whatever file is given: it needs no log-source knowledge, only the indicators found by code
and their roles. Only attacker and c2 roles are used; victims, resolvers, gateways, unknown and internal addresses are listed
as excluded so the reader can see why.
"""
import re
from xml.sax.saxutils import escape

WATCH_ROLES = ("attacker", "c2")
CHUNK = 15
KINDS = ("ip", "domain", "url", "md5", "sha1", "sha256", "email")


def _esc(v: str) -> str:
    return re.escape(v)


def build(iocs: list, *, first_id: int = 100900, level: int = 12) -> dict:
    inc, exc = [], []
    for i in iocs:
        if i.kind not in KINDS:
            continue
        if i.internal:
            exc.append({"value": i.value_normalized, "why": "internal address"})
        elif i.role not in WATCH_ROLES:
            exc.append({"value": i.value_normalized, "why": f"role is {i.role}"})
        else:
            inc.append(i)
    seen, vals = set(), []
    for i in inc:
        v = i.value_normalized.strip()
        if v.lower() not in seen:
            seen.add(v.lower())
            vals.append({"value": v, "kind": i.kind, "role": i.role})
    chunks = [vals[n:n + CHUNK] for n in range(0, len(vals), CHUNK)]
    rules = []
    for n, ch in enumerate(chunks):
        pat = "(?i)" + "|".join(_esc(c["value"]) for c in ch)
        rules.append(f'  <rule id="{first_id + n}" level="{level}">\n'
                     f'    <match type="pcre2">{escape(pat)}</match>\n'
                     f'    <description>ThreatBridge IOC watchlist: attacker or C2 indicator seen in a log '
                     f'(set {n + 1} of {len(chunks)})</description>\n'
                     f'    <group>threatbridge,ioc,</group>\n  </rule>')
    xml = '<group name="threatbridge,ioc,">\n' + "\n".join(rules) + "\n</group>\n" if rules else ""
    splunk = " OR ".join(f'"{c["value"]}"' for c in vals)
    return {"wazuh_xml": xml, "splunk_search": (f"index=* ({splunk})" if splunk else ""), "included": vals, "excluded": exc,
            "note": "Matches the indicator text anywhere in a log line. Untested draft: replay a log line that holds one indicator to confirm."}
