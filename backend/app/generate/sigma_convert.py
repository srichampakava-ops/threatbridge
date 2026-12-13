"""Stage B for Splunk, Elastic, Sentinel and QRadar: the confirmed Sigma is converted by CODE (pySigma), with no AI.

What code owns: the query text (pySigma), the rule wrapper (a Splunk saved search stanza or a Kibana detection rule),
severity, ATT&CK names and tactics (from our pinned lookup), the schedule defaults, the rule name and ID. Scope and
"where to look" come only from the Setup page and are validated again here before they touch a query.

Labels: fully (everything applied), partly (something could not be applied: the notes say what), failed (the reason).
Every rule is created DISABLED and labelled untested. Elastic's own pySigma rule format is not used, because it downloads
ATT&CK data from the internet while it runs; our wrapper uses the pinned lookup instead.
"""
import json
import re
from dataclasses import dataclass, field

CONVERTER_VERSION = "sigmaconv-3"
CONVERTS = ("splunk", "elastic", "sentinel", "qradar")

# Fixed tables (code-owned; change here). Verify on the lab: see BACKEND_TASKS.md.
SPLUNK_SEVERITY = {"high": 4, "medium": 3, "low": 2}  # savedsearches alert.severity (1 info ... 5 critical)
ELASTIC_SEVERITY = {"high": (73, "high"), "medium": (47, "medium"), "low": (21, "low")}  # (risk score, severity)
DEFAULT_ELASTIC_INDEX = ["logs-*", "winlogbeat-*", "filebeat-*", "auditbeat-*"]
TACTIC_IDS = {  # stable enterprise tactics. Stealth and Defense Impairment (ATT&CK v19+) are deliberately missing.
    "Reconnaissance": ("TA0043", "reconnaissance"), "Resource Development": ("TA0042", "resource-development"),
    "Initial Access": ("TA0001", "initial-access"), "Execution": ("TA0002", "execution"),
    "Persistence": ("TA0003", "persistence"), "Privilege Escalation": ("TA0004", "privilege-escalation"),
    "Credential Access": ("TA0006", "credential-access"), "Discovery": ("TA0007", "discovery"),
    "Lateral Movement": ("TA0008", "lateral-movement"), "Collection": ("TA0009", "collection"),
    "Command and Control": ("TA0011", "command-and-control"), "Exfiltration": ("TA0010", "exfiltration"),
    "Impact": ("TA0040", "impact"),
}
SPLUNK_INDEX = re.compile(r"^[A-Za-z0-9_*-]{1,60}$")
ELASTIC_INDEX = re.compile(r"^[A-Za-z0-9_.*:-]{1,100}$")
MAPPED_PREFIXES = ("windows/", "identity/")  # sources the pySigma Windows pipelines know


@dataclass
class Converted:
    status: str = "ready"  # ready | failed
    status_note: str = ""
    label: str = "fully"  # fully | partly | failed
    notes: list = field(default_factory=list)
    name: str = ""
    kind: str = ""  # splunk_conf | kibana_rule | kql_query | aql_query
    artifact: str = ""  # what the page shows
    download: str = ""  # what goes into the downloaded file


def _fail(msg: str) -> Converted:
    return Converted(status="failed", label="failed", status_note=msg[:300])


def _split(s: str) -> list[str]:
    return [t for t in re.split(r"[,\s;]+", (s or "").strip()) if t]


def split_scope(scope: str) -> tuple[list[str], list[str]]:
    """Machine names (kept) and addresses or subnets (not applied)."""
    import ipaddress
    names, other = [], []
    for t in _split(scope):
        try:
            ipaddress.ip_network(t, strict=False)
            other.append(t)
        except ValueError:
            names.append(t)
    return names, other


def _safe_name(title: str, sigma_id: str) -> str:
    base = re.sub(r"[^A-Za-z0-9 ._()-]", "", title or "rule").strip()[:70] or "rule"
    return f"ThreatBridge - {base} - {sigma_id.replace('-', '')[:8]}"


def _lucene_escape(s: str) -> str:
    return re.sub(r'([+\-&|!(){}\[\]^"~:\\/])', r"\\\1", s)


def _one_line(s: str) -> str:
    return " ".join(str(s).split())


def _applied_scope_notes(names: list[str], other: list[str], what: str) -> list[str]:
    notes = []
    if other:
        notes.append("Scope addresses and subnets are not applied (" + what + "). Set them manually: "
                     + ", ".join(other[:6]) + ("..." if len(other) > 6 else "") + ".")
    return notes


def convert(siem: str, *, sigma: str, spec: dict, title: str, sigma_id: str, technique_id: str, technique_name: str,
            tactics: list[str], severity: str, logsource_key: str | None, scope: str, where: str) -> Converted:
    """One confirmed Sigma draft -> the artifact for the chosen SIEM. Never raises."""
    if siem not in CONVERTS:
        return _fail("This SIEM is not built yet.")
    try:
        from sigma.collection import SigmaCollection
        coll = SigmaCollection.from_yaml(sigma)
    except Exception as e:  # noqa: BLE001  (any parse problem is a failed item, with the reason)
        return _fail(f"The Sigma rule could not be read: {_one_line(e)}")
    try:
        if siem == "splunk":
            return _splunk(coll, sigma, spec, title, sigma_id, technique_id, technique_name, tactics, severity, logsource_key, scope, where)
        if siem == "qradar":
            return _qradar(spec, title, sigma_id, technique_id, technique_name, tactics, severity, scope, where)
        if siem == "sentinel":
            return _sentinel(sigma, spec, title, sigma_id, technique_id, technique_name, tactics, severity, logsource_key, scope, where)
        return _elastic(coll, sigma, spec, title, sigma_id, technique_id, technique_name, tactics, severity, logsource_key, scope, where)
    except Exception as e:  # noqa: BLE001
        return _fail(f"{type(e).__name__}: {_one_line(e)}")


def _mapped(key: str | None) -> bool:
    return bool(key) and key.startswith(MAPPED_PREFIXES)


# ---------------------------------------------------------------- Splunk

MIN_TEXT = 3  # a search term shorter than this (like "sh") would match almost every event


def _linux_text_sigma(sigma: str) -> tuple[str, list[str]]:
    """Linux logs have no standard field names, so Splunk rules for them search the raw text instead of fields.
    Each field of a selection becomes one keyword block (its values OR'd); the blocks are AND'd, so 'User contains X and
    SourceIp is Y' keeps both conditions. Terms shorter than 3 characters are dropped. A group-by field is removed."""
    import yaml

    notes: list[str] = []
    docs = list(yaml.safe_load_all(sigma))
    for d in docs:
        if not isinstance(d, dict):
            continue
        det = d.get("detection")
        if isinstance(det, dict):
            blocks: list[list[str]] = []
            for k, v in det.items():
                if k == "condition":
                    continue
                vals: list = []
                if isinstance(v, dict):
                    for fv in v.values():
                        blocks.append([str(x) for x in (fv if isinstance(fv, list) else [fv])])
                    continue
                vals = v if isinstance(v, list) else [v]
                blocks.append([str(x) for x in vals])
            kept: list[list[str]] = []
            for b in blocks:
                good = [x for x in b if len(x.strip()) >= MIN_TEXT]
                if len(good) != len(b):
                    notes.append("Dropped a search term shorter than 3 characters: it would match almost every event.")
                if good:
                    kept.append(good)
            if kept:
                new = {f"kw{n + 1}": b for n, b in enumerate(kept)}
                new["condition"] = " and ".join(new)
                d["detection"] = new
        corr = d.get("correlation")
        if isinstance(corr, dict) and corr.pop("group-by", None):
            notes.append("Counting per field is not applied: Linux logs are searched as text. Add the field by hand if your data has it.")
    return yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True), list(dict.fromkeys(notes))


def _splunk(coll, coll_text, spec, title, sigma_id, tid, tname, tactics, severity, key, scope, where) -> Converted:
    from sigma.backends.splunk import SplunkBackend
    from sigma.pipelines.splunk import splunk_windows_pipeline

    text_notes: list[str] = []
    if (key or "").startswith("linux/"):
        from sigma.collection import SigmaCollection
        new_sigma, text_notes = _linux_text_sigma(coll_text)
        coll = SigmaCollection.from_yaml(new_sigma)
    out = SplunkBackend(processing_pipeline=splunk_windows_pipeline()).convert(coll)
    if len(out) != 1:
        return _fail("The rule did not convert to exactly one search.")
    spl = str(out[0]).strip()
    notes: list[str] = []
    label = "fully"
    if (key or "").startswith("linux/"):
        label = "partly"
        notes.append("Linux logs have no standard field names, so this searches the raw log text (no field extraction needed). "
                     "It is broader than a field search: check the results.")
        notes += text_notes
    elif not _mapped(key) and spec.get("items"):
        label = "partly"
        notes.append("Field names are the Sigma names (for example src_ip), not your data's names. Rename them to match your data.")
    # where to look -> index
    prefix: list[str] = []
    idx = [t for t in _split(where)]
    good = [t for t in idx if SPLUNK_INDEX.match(t)]
    if idx and len(good) != len(idx):
        notes.append("Where to look was not applied (an index name has characters Splunk indexes do not use). Set the index manually.")
    elif good:
        prefix.append(f"index={good[0]}" if len(good) == 1 else "(" + " OR ".join(f"index={g}" for g in good) + ")")
    else:
        notes.append("Set the index before using this search: no index was given on the Setup page.")
    names, other = split_scope(scope)
    if names:
        prefix.append("host IN (" + ", ".join('"' + n.replace('"', "") + '"' for n in names) + ")")
    if other:
        label = "partly"
        notes += _applied_scope_notes(names, other, "a search cannot tell which machine sent an event from an address")
    if prefix:
        head, sep, tail = spl.partition("\n\n|")
        if not sep:
            head, sep, tail = spl.partition("\n|")
        spl = " ".join(prefix) + " (" + head.strip() + ")" + (sep + tail if sep else "")
    window = max(int(spec.get("window_minutes", 5)), 5)
    repeat = max(int(spec.get("repeat_limit_per_hour", 1)), 1)
    suppress = max(3600 // repeat, 60)
    name = _safe_name(title, sigma_id)
    desc = _one_line(f"{title}. AI-written draft, untested. ATT&CK {tid} {tname}.")
    cont = spl.replace("\n", " \\\n")
    sev = SPLUNK_SEVERITY.get(severity, 3)
    stanza = "\n".join([
        f"# ATT&CK: {tid} {tname} ({', '.join(tactics) or 'tactic unknown'})",
        "# AI-written, untested draft. Created DISABLED: review it, then enable the schedule.",
        f"# Repeat limit: after an alert fires, further alerts are suppressed for {suppress} s (about {repeat} per hour).",
        f"[{name}]", f"description = {desc}", f"search = {cont}",
        f"dispatch.earliest_time = -{window}m", "dispatch.latest_time = now",
        "cron_schedule = */5 * * * *", "enableSched = 0",
        "alert.track = 1", f"alert.severity = {sev}", "alert.suppress = 1", f"alert.suppress.period = {suppress}s",
        "counttype = number of events", "relation = greater than", "quantity = 0",
    ]) + "\n"
    return Converted(label=label, notes=notes, name=name, kind="splunk_conf", artifact=stanza, download=stanza)


# ---------------------------------------------------------------- Elastic

def _group_field(backend, logsource: dict, group: str | None) -> str | None:
    """The data-field name the pipeline gives a Sigma field, found by converting a one-field rule."""
    if not group:
        return None
    from sigma.collection import SigmaCollection
    ls = "\n".join(f"  {k}: {json.dumps(str(v))}" for k, v in logsource.items())
    y = f"title: probe\nlogsource:\n{ls}\ndetection:\n  s:\n    {group}: tbprobe123\n  condition: s\n"
    q = str(backend.convert(SigmaCollection.from_yaml(y))[0]).replace("\\", "")
    m = re.search(r"([A-Za-z0-9_.@-]+):\(?tbprobe123", q)  # the pipeline may add other conditions (like the channel) first
    return m.group(1) if m else None


def _threat(tid: str, tname: str, tactics: list[str]) -> tuple[list[dict], list[str]]:
    from app.extract import attack
    notes: list[str] = []
    parent_id = tid.split(".")[0]
    parent, _ = attack.lookup(parent_id)
    tech = {"id": parent_id, "name": (parent or {}).get("name", tname), "reference": f"https://attack.mitre.org/techniques/{parent_id}/"}
    if "." in tid:
        sub = tid.replace(".", "/")
        tech["subtechnique"] = [{"id": tid, "name": tname, "reference": f"https://attack.mitre.org/techniques/{sub}/"}]
    out = []
    for t in tactics:
        if t in TACTIC_IDS:
            tid_, slug = TACTIC_IDS[t]
            out.append({"framework": "MITRE ATT&CK", "tactic": {"id": tid_, "name": t, "reference": f"https://attack.mitre.org/tactics/{tid_}/"},
                        "technique": [tech]})
        else:
            notes.append(f"The ATT&CK tactic \"{t}\" has no ID in this tool's table, so it is not in the rule's threat mapping. Add it in Kibana.")
    return out, notes


def _elastic(coll, sigma, spec, title, sigma_id, tid, tname, tactics, severity, key, scope, where) -> Converted:
    from sigma.backends.elasticsearch import LuceneBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.elasticsearch.windows import ecs_windows

    backend = LuceneBackend(processing_pipeline=ecs_windows())
    counted = int(spec.get("threshold", 1)) > 1
    # Lucene cannot express a count rule: convert the first document (the event rule) and let Kibana's threshold type count it.
    first = SigmaCollection.from_yaml(sigma.split("\n---\n")[0]) if counted else coll
    out = backend.convert(first)
    if len(out) != 1:
        return _fail("The rule did not convert to exactly one query.")
    query = str(out[0]).strip()
    notes: list[str] = []
    label = "fully"
    if not _mapped(key) and spec.get("items"):
        label = "partly"
        notes.append("Field names are the Sigma names (for example src_ip), not ECS field names. Rename them to match your data.")
    names, other = split_scope(scope)
    if names:
        query = "host.name:(" + " OR ".join(_lucene_escape(n).replace("\\*", "*").replace("\\?", "?") for n in names) + ") AND (" + query + ")"
    if other:
        label = "partly"
        notes += _applied_scope_notes(names, other, "a query cannot tell which machine sent an event from an address")
    idx = _split(where.replace(",", " "))
    if idx and all(ELASTIC_INDEX.match(t) for t in idx):
        index = idx
    else:
        index = list(DEFAULT_ELASTIC_INDEX)
        notes.append(("Where to look was not applied (an index pattern has characters Elastic does not use). " if idx else
                      "No data view was given on the Setup page. ") + "The index patterns are a default: set yours in Kibana.")
    risk, sev = ELASTIC_SEVERITY.get(severity, (47, "medium"))
    window = max(int(spec.get("window_minutes", 5)), 1)
    interval = min(window, 5)
    threat, tnotes = _threat(tid, tname, tactics)
    notes += tnotes
    name = f"ThreatBridge: {title}"
    rule = {
        "rule_id": sigma_id, "name": name[:200], "description": _one_line(f"{title}. AI-written draft, untested."),
        "type": "threshold" if counted else "query", "language": "lucene", "query": query, "index": index,
        "risk_score": risk, "severity": sev, "enabled": False, "interval": f"{interval}m", "from": f"now-{window}m", "to": "now",
        "max_signals": 100, "version": 1, "author": ["ThreatBridge (AI draft, untested)"],
        "tags": ["ThreatBridge", "AI-written, untested", tid], "false_positives": ["Legitimate administrative activity"],
        "references": [], "threat": threat, "filters": [], "actions": [], "exceptions_list": [],
        "related_integrations": [], "required_fields": [], "setup": "",
    }
    if counted:
        group = spec.get("group_by")
        field_name = None
        try:
            field_name = _group_field(backend, _logsource(sigma), group)
        except Exception:  # noqa: BLE001
            field_name = None
        rule["threshold"] = {"field": [field_name] if field_name else [], "value": int(spec["threshold"])}
        if group and not field_name:
            notes.append("The count could not be grouped by the same field as the Sigma rule, so it counts all matches together. Set the group-by field in Kibana.")
    notes.append("Repeat limit is not applied: set it as an action throttle in Kibana if you add actions.")
    pretty = json.dumps(rule, indent=2, ensure_ascii=False)
    return Converted(label=label, notes=notes, name=name, kind="kibana_rule", artifact=pretty,
                     download=json.dumps(rule, ensure_ascii=False, separators=(",", ":")) + "\n")


# ---------------------------------------------------------------- Sentinel

SENTINEL_SEVERITY = {"high": "High", "medium": "Medium", "low": "Low"}
SENTINEL_TACTICS = {  # names the analytics-rule API accepts (spaces removed). Stealth and Defense Impairment are not in it.
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact",
}
SENTINEL_TABLE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
DEFAULT_SENTINEL_TABLE = "SecurityEvent"
SENTINEL_API = "2022-11-01-preview"


def _kql_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _kql_scope(names: list[str]) -> str:
    exact = [n for n in names if "*" not in n and "?" not in n]
    wild = [n for n in names if n not in exact]
    parts = []
    if exact:
        parts.append("Computer in~ (" + ", ".join(_kql_str(n) for n in exact) + ")")
    for n in wild:
        rx = "^" + "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in n) + "$"
        parts.append("Computer matches regex " + _kql_str("(?i)" + rx))
    return " or ".join(parts)


def _kusto(table: str | None, windows: bool, text: str):
    """(where-expression, notes). The Windows pipeline maps field names to SecurityEvent columns; if it cannot, fall back to plain names."""
    from sigma.backends.kusto import KustoBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.azuremonitor import azure_monitor_pipeline

    coll = SigmaCollection.from_yaml(text)
    if windows and table == DEFAULT_SENTINEL_TABLE:
        try:
            out = KustoBackend(processing_pipeline=azure_monitor_pipeline(query_table=DEFAULT_SENTINEL_TABLE)).convert(coll)
            q = str(out[0]).strip()
            return q.split("| where ", 1)[1] if "| where " in q else q, True
        except Exception:  # noqa: BLE001
            pass
    out = KustoBackend().convert(coll)
    return str(out[0]).strip(), False


def _sentinel(sigma, spec, title, sigma_id, tid, tname, tactics, severity, key, scope, where) -> Converted:
    from sigma.backends.kusto import KustoBackend
    from sigma.collection import SigmaCollection

    counted = int(spec.get("threshold", 1)) > 1
    first = sigma.split("\n---\n")[0]  # the event rule; the count step is written below
    notes: list[str] = []
    label = "fully"
    tokens = _split(where)
    table = tokens[0] if tokens and SENTINEL_TABLE.match(tokens[0]) else None
    windows = _mapped(key)
    bad_where = bool(tokens) and table is None
    if bad_where:
        notes.append("Where to look was not applied (a table name has only letters, numbers and underscores).")
    elif len(tokens) > 1:
        notes.append("Only the first word was used as the table name. The workspace is chosen when the template is imported.")
    if table is None and windows:
        table = DEFAULT_SENTINEL_TABLE
        notes.append(f"No table was given on the Setup page, so {DEFAULT_SENTINEL_TABLE} is used. Change it if your logs are in another table.")
    elif table is None:
        notes.append("Set the table before using this query: no table was given on the Setup page, so the first line is a placeholder.")
        label = "partly"
    cond, mapped = _kusto(table, windows, first)
    if not mapped:
        label = "partly"
        notes.append("Field names are the Sigma names (for example src_ip), not your table's column names. Rename them to match your data.")
    names, other = split_scope(scope)
    lines = [table or "TABLE_NAME_HERE", "| where " + cond]
    if names:
        lines.append("| where " + _kql_scope(names))
        if table != DEFAULT_SENTINEL_TABLE:
            notes.append("Machine names are matched on the Computer column. Rename it if your table uses another column.")
    if other:
        label = "partly"
        notes += _applied_scope_notes(names, other, "a query cannot tell which machine sent an event from an address")
    window = max(int(spec.get("window_minutes", 5)), 5)
    if counted:
        group = spec.get("group_by")
        gf = None
        if group:
            ls = "\n".join(f"  {k}: {json.dumps(str(v))}" for k, v in _logsource(sigma).items())
            probe = f"title: probe\nlogsource:\n{ls}\ndetection:\n  s:\n    {group}: tbprobe123\n  condition: s\n"
            try:
                pc, _ = _kusto(table, windows, probe)
                m = re.search(r"([A-Za-z0-9_]+) =~ \"tbprobe123\"", pc)
                gf = m.group(1) if m else None
            except Exception:  # noqa: BLE001
                gf = None
        by = f" by {gf}" if gf else ""
        lines.append(f"| summarize event_count = count(){by}")
        lines.append(f"| where event_count >= {int(spec['threshold'])}")
        if group and not gf:
            notes.append("The count could not be grouped by the same field as the Sigma rule, so it counts all matches together. Set the group-by field in the query.")
    kql = "\n".join(lines)
    repeat = max(int(spec.get("repeat_limit_per_hour", 1)), 1)
    suppress = max(60 // repeat, 5)
    tac = [t.replace(" ", "") for t in tactics if t in SENTINEL_TACTICS]
    for t in tactics:
        if t not in SENTINEL_TACTICS:
            notes.append(f"The ATT&CK tactic \"{t}\" is not one Sentinel's rule format accepts, so it is left out. Add it in Sentinel.")
    props = {
        "displayName": _safe_name(title, sigma_id)[:256], "description": _one_line(f"{title}. AI-written draft, untested. ATT&CK {tid} {tname}.")[:1000],
        "severity": SENTINEL_SEVERITY.get(severity, "Medium"), "enabled": False, "query": kql,
        "queryFrequency": "PT5M", "queryPeriod": f"PT{window}M", "triggerOperator": "GreaterThan", "triggerThreshold": 0,
        "suppressionDuration": f"PT{suppress}M", "suppressionEnabled": True,
        "tactics": tac, "techniques": [tid.split(".")[0]],
        "eventGroupingSettings": {"aggregationKind": "SingleAlert"}, "alertDetailsOverride": None, "entityMappings": None,
    }
    props = {k: v for k, v in props.items() if v is not None}
    resource = {
        "id": f"[concat(resourceId('Microsoft.OperationalInsights/workspaces/providers', parameters('workspace'), 'Microsoft.SecurityInsights'), '/alertRules/{sigma_id}')]",
        "name": f"[concat(parameters('workspace'), '/Microsoft.SecurityInsights/{sigma_id}')]",
        "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules", "kind": "Scheduled", "apiVersion": SENTINEL_API,
        "properties": props,
    }
    if "." in tid:
        notes.append("The rule's technique field holds the parent technique only (Sentinel's rule format). The sub-technique is in the description.")
    shown = "// ATT&CK: " + f"{tid} {tname} ({', '.join(tactics) or 'tactic unknown'})\n// AI-written, untested draft. Created DISABLED.\n"
    shown += f"// Runs every 5 minutes over the last {window} minutes. Repeat limit: further alerts suppressed for {suppress} min.\n" + kql
    return Converted(label=label, notes=notes, name=props["displayName"], kind="kql_query", artifact=shown, download=_arm([resource]))


def _arm(resources: list[dict]) -> str:
    tpl = {"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#", "contentVersion": "1.0.0.0",
           "parameters": {"workspace": {"type": "String", "metadata": {"description": "Name of your Microsoft Sentinel workspace"}}},
           "resources": resources}
    return json.dumps(tpl, indent=2, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------- QRadar (our own converter: the package needs an old pySigma)
# QRadar is export-only: the output is an AQL search for Log Activity > Advanced Search. QRadar rules cannot be created from AQL.

QRADAR_SEVERITY = {"high": 8, "medium": 5, "low": 3}  # shown as the suggested rule severity (0 to 10)
QRADAR_WHERE = re.compile(r"^[\w .:/\-]{1,100}$")
QRADAR_FIELDS = {  # Sigma field name (lower case) -> (QRadar standard property, kind). Everything else is a custom property.
    "src_ip": ("sourceip", "ip"), "sourceip": ("sourceip", "ip"), "ipaddress": ("sourceip", "ip"), "id.orig_h": ("sourceip", "ip"),
    "dst_ip": ("destinationip", "ip"), "destinationip": ("destinationip", "ip"), "id.resp_h": ("destinationip", "ip"),
    "src_port": ("sourceport", "num"), "dst_port": ("destinationport", "num"), "id.resp_p": ("destinationport", "num"),
    "user": ("username", "text"), "username": ("username", "text"),
}
_IP = re.compile(r"^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$")


def _aql_str(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _aql_prop(field: str) -> tuple[str, str, bool]:
    std = QRADAR_FIELDS.get(field.lower())
    if std:
        return std[0], std[1], True
    return '"' + re.sub(r'[^A-Za-z0-9_.\- ]', "", field) + '"', "text", False


def _aql_match(prop: str, op: str, v: dict) -> str:
    """One value against one property. Case-insensitive, like Sigma. A report's own * or ? is text; a user's is a wildcard."""
    t = v["text"]
    literal = v["origin"] in ("report", "ioc")
    special = bool(re.search(r"[%_]", t)) or (not literal and bool(re.search(r"[*?]", t)))
    if special or "\\" in t:
        parts = []
        for ch in t:
            parts.append(".*" if (ch == "*" and not literal) else "." if (ch == "?" and not literal) else re.escape(ch))
        body = "".join(parts)
        rx = {"contains": f".*{body}.*", "startswith": f"{body}.*", "endswith": f".*{body}", "equals": body}[op]
        return f"{prop} MATCHES {_aql_str('(?i)^' + rx + '$')}"
    if not literal:
        t = t.replace("*", "%").replace("?", "_")
    pat = {"contains": f"%{t}%", "startswith": f"{t}%", "endswith": f"%{t}", "equals": t}[op]
    return f"{prop} ILIKE {_aql_str(pat)}"


def _aql_item(item: dict, notes: list[str]) -> tuple[str, bool]:
    prop, kind, standard = _aql_prop(item["field"])
    out = []
    for v in item["values"]:
        t = v["text"]
        if kind == "ip":
            if _IP.match(t):
                out.append(f"INCIDR({_aql_str(t)}, {prop})" if "/" in t else f"{prop} = {_aql_str(t)}")
            else:
                out.append(_aql_match("UTF8(payload)", "contains", v))
                notes.append(f"\"{t[:40]}\" is not an IP address, so it is searched for in the raw event text instead of {prop}.")
        elif kind == "num" and t.isdigit():
            out.append(f"{prop} = {int(t)}")
        else:
            out.append(_aql_match(prop, item["op"], v))
    uniq = list(dict.fromkeys(out))
    return (uniq[0] if len(uniq) == 1 else "(" + " OR ".join(uniq) + ")"), standard


def _qradar(spec, title, sigma_id, tid, tname, tactics, severity, scope, where) -> Converted:
    notes: list[str] = []
    label = "fully"
    conds: list[str] = []
    custom: list[str] = []
    for it in spec.get("items", []):
        c, std = _aql_item(it, notes)
        conds.append(c)
        if not std and it["field"] not in custom:
            custom.append(it["field"])
    kw = [v for v in spec.get("keywords", [])]
    if kw:
        parts = list(dict.fromkeys(_aql_match("UTF8(payload)", "contains", v) for v in kw))
        conds.append(parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")")
    if not conds:
        return _fail("The rule has no detection values.")
    if custom:
        label = "partly"
        notes.append("These fields are written as QRadar custom properties and must exist with exactly these names (create them from your log source's DSM if needed): "
                     + ", ".join(custom[:8]) + ("..." if len(custom) > 8 else "") + ".")
    w = (where or "").strip()
    if w and QRADAR_WHERE.match(w):
        conds.insert(0, f"LOGSOURCENAME(logsourceid) = {_aql_str(w)}")
    else:
        notes.append(("Where to look was not applied (a log source name has letters, numbers, spaces and . : / - _). " if w else
                      "No log source name was given on the Setup page, so the search covers all log sources. ") + "Set the log source before using it.")
        if w:
            label = "partly"
    names, other = split_scope(scope)
    if names or other:
        label = "partly"
        notes.append("Scope is not applied: QRadar events have no standard machine-name field. Add a filter on the property your log source uses. Scope: "
                     + ", ".join((names + other)[:6]) + ("..." if len(names + other) > 6 else "") + ".")
    window = max(int(spec.get("window_minutes", 5)), 1)
    counted = int(spec.get("threshold", 1)) > 1
    where_sql = " AND ".join(conds)
    if counted:
        group = spec.get("group_by")
        if group:
            gprop = _aql_prop(group)[0]
            sel, grp = f"{gprop}, COUNT(*) AS event_count", f" GROUP BY {gprop}"
        else:
            sel, grp = "COUNT(*) AS event_count", ""
            notes.append("The Sigma rule has no group-by field, so all matches are counted together.")
        aql = f"SELECT {sel} FROM events WHERE {where_sql}{grp} HAVING COUNT(*) >= {int(spec['threshold'])} LAST {window} MINUTES"
    else:
        aql = ("SELECT DATEFORMAT(starttime, 'YYYY-MM-dd HH:mm:ss') AS event_time, LOGSOURCENAME(logsourceid) AS log_source, "
               "QIDNAME(qid) AS event_name, sourceip, destinationip, username "
               f"FROM events WHERE {where_sql} ORDER BY starttime DESC LAST {window} MINUTES")
    repeat = max(int(spec.get("repeat_limit_per_hour", 1)), 1)
    name = _safe_name(title, sigma_id)
    head = "\n".join([
        f"# {name}", f"# ATT&CK: {tid} {tname} ({', '.join(tactics) or 'tactic unknown'})",
        "# AI-written, untested draft. Export only: run it in Log Activity > Advanced Search, then build a custom rule from the result if it is right.",
        f"# Suggested rule severity {QRADAR_SEVERITY.get(severity, 5)} of 10. Repeat limit: about {repeat} per hour (set it as the rule's response limiter).",
        "# Copy only the SELECT line below into the search box."])
    return Converted(label=label, notes=notes, name=name, kind="aql_query", artifact=head + "\n" + aql, download=head + "\n" + aql + "\n")


def _logsource(sigma: str) -> dict:
    import yaml
    doc = yaml.safe_load(sigma.split("\n---\n")[0]) or {}
    return {str(k): v for k, v in (doc.get("logsource") or {}).items()}


# ---------------------------------------------------------------- files

def combine(siem: str, parts: list[Converted]) -> str:
    if siem == "splunk":
        head = ("# ThreatBridge Splunk saved searches (AI-written, UNTESTED). All are created disabled.\n"
                "# Put this in $SPLUNK_HOME/etc/apps/<app>/local/savedsearches.conf, or create each search in the UI.\n\n")
        return head + "\n".join(p.download for p in parts)
    if siem == "qradar":
        return ("# ThreatBridge QRadar searches (AI-written, UNTESTED). Export only.\n# Copy one SELECT line at a time into Log Activity > Advanced Search.\n\n"
                + "\n".join(p.download for p in parts))
    if siem == "sentinel":
        return _arm([r for p in parts for r in json.loads(p.download)["resources"]])  # one template with every rule
    return "".join(p.download for p in parts)  # Kibana import: one rule per line (ndjson)


FILES = {"splunk": ("threatbridge_splunk_savedsearches.conf", "text/plain", "conf"),
         "elastic": ("threatbridge_elastic_rules.ndjson", "application/x-ndjson", "ndjson"),
         "sentinel": ("threatbridge_sentinel_rules.json", "application/json", "json"),
         "qradar": ("threatbridge_qradar_searches.txt", "text/plain", "txt")}

README = {
    "splunk": ("ThreatBridge Splunk searches (AI-written, UNTESTED drafts)\n\n"
               "threatbridge_splunk_savedsearches.conf  all searches in one file\n"
               "by_finding/                             the same searches, one file per finding, for reading\n\n"
               "To use: copy the stanzas into a savedsearches.conf of an app (or create each search in Splunk Web), review each one, "
               "set the index, then enable the schedule. Every search is created disabled.\n"),
    "elastic": ("ThreatBridge Elastic rules (AI-written, UNTESTED drafts)\n\n"
                "threatbridge_elastic_rules.ndjson  all rules in one file (Kibana import file)\n"
                "by_finding/                        the same rules, one file per finding\n\n"
                "To use: in Kibana open Security > Rules > Import rules and choose the .ndjson file. Every rule is created disabled. "
                "Review each one, set the data view or index patterns, then enable it.\n"),
    "sentinel": ("ThreatBridge Microsoft Sentinel rules (AI-written, UNTESTED drafts)\n\n"
                 "threatbridge_sentinel_rules.json  all rules in one ARM template\n"
                 "by_finding/                       the same rules, one template per finding\n\n"
                 "To use: in Sentinel open Analytics > Create > Import (or deploy the template as a custom deployment), choose the .json file "
                 "and type your workspace name. Every rule is created disabled. Review each query and the table name, then enable it.\n"),
    "qradar": ("ThreatBridge QRadar searches (AI-written, UNTESTED drafts, export only)\n\n"
               "threatbridge_qradar_searches.txt  all searches in one file\n"
               "by_finding/                       the same searches, one file per finding\n\n"
               "QRadar cannot create a rule from a file like this. To use one: open Log Activity > Advanced Search, paste the SELECT line, "
               "run it, and check the results. If it is right, build a custom rule from it with the rule wizard. Custom properties named in the notes must exist.\n"),
}
