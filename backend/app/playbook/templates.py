"""Fixed templates: one HIGH finding plus the Setup values become an ordered step list. The AI writes no step.

Skeleton (plan section 7): trigger, safety checks, enrichment, decision, action, verify, expiry and undo, record, notify, fallback.
Steps that do not apply are left out: an investigation-only playbook has no safety, decision, action, verify or undo step.
Actions: IP block, domain block (low impact) and email quarantine, file quarantine, process kill, account disable, host isolation
(playbook/actions.py). Every defaults value is tagged "default, tune for your environment".
"""
import re

from app.playbook import actions as act
from app.playbook import lookup
from app.playbook.steps import CASE_WORD, CHANNEL_WORD, FILL, RULE_ID, Step

DEFAULT_TAG = "default, tune for your environment"
DEFAULT_EXPIRY_HOURS = 24
DEFAULT_TIMEOUT_MINUTES = 30
DEFAULT_BLOCKS_PER_HOUR = 10
LOOPBACK_AND_LINK_LOCAL = ["127.0.0.0/8", "::1", "169.254.0.0/16"]
BUTTON_CHANNELS = {"slack", "teams", "telegram"}  # can carry approve and reject buttons
NOTIFY_BLANK = {"slack": "SLACK_WEBHOOK_URL", "teams": "TEAMS_WEBHOOK_URL", "telegram": "TELEGRAM_BOT_TOKEN",
                "email": "EMAIL_CONNECTION", "webhook": "NOTIFY_WEBHOOK_URL"}
BLOCKERS = {"firewall": "your firewall", "proxy_dns": "your proxy or DNS filter", "cloud_waf": "your cloud web firewall",
            "linux_firewall": "the Linux host firewall", "not_sure": "your blocking tool", "none": "your blocking tool"}
ACTION_WORD = {"ip_block": ("Block the IP address", "ip address"), "domain_block": ("Block the domain", "domain")}
NAME_OK = re.compile(r"^[\w .:/\-]{1,60}$")
FIELD_OK = re.compile(r"^[A-Za-z0-9_.@:-]{1,80}$")


def blocker_label(action_tool: str | None) -> str:
    """The product named on the Setup page, in plain words. A typed name (FortiGate, pfSense) is used as typed."""
    v = (action_tool or "").strip()
    if not v:
        return BLOCKERS["not_sure"]
    if v.lower() in BLOCKERS:
        return BLOCKERS[v.lower()]
    return f"your {v}" if NAME_OK.match(v) else BLOCKERS["not_sure"]


def case_label(value: str | None) -> str | None:
    """The case tool as written on Setup: known names get their proper spelling (thehive -> TheHive), a typed name is kept as typed."""
    v = (value or "").strip()
    if not v:
        return None
    if v.lower() in CASE_WORD:
        return CASE_WORD[v.lower()]
    return v if NAME_OK.match(v) else "your case tool"


def _overrides(v: dict) -> dict[str, str]:
    """Alert fields the chosen tool already names (for example Wazuh's agent.id), used only while the analyst has not edited the field."""
    out: dict[str, str] = {}
    key = (v["siem"], act.known(v["action"], v.get("performer")) or "")
    if v["action"] in ("host_isolation", "file_quarantine", "process_kill") and key in act.DEVICE_ID_FIELD:
        out["device_id"] = act.DEVICE_ID_FIELD[key]
    if v["action"] == "process_kill" and key in act.PROCESS_ID_FIELD:
        out["process_id"] = act.PROCESS_ID_FIELD[key]
    return out


def apply_action(v: dict, action: str) -> dict:
    """Make `action` the playbook's action (it must be one of v['candidates'], or 'none'). Only what depends on the action changes;
    an alert field the analyst edited stays as edited."""
    base = lookup.default_fields(v["siem"], v.get("logsource_key"))
    old = _overrides(v)
    cand = next((c for c in v["candidates"] if c["action"] == action), None)
    v["action"] = action
    if cand is None:  # investigate only
        v["target_field"], v["target_fields"], v["action_why"] = None, [], ""
        v["action_reason"] = v.get("none_reason") or "You chose investigate and notify only."
    else:
        v["target_field"], v["target_fields"], v["action_why"], v["action_reason"] = cand["fields"][0], list(cand["fields"]), cand["why"], ""
    v["performer"] = _performer(v, action)
    if action in act.ACTIONS:
        v["blocks_per_hour"] = act.ACTIONS[action].per_hour
    v["tool"] = act.tool_label(action, v["performer"]) if action != "none" else ""
    new = _overrides(v)
    for k in set(old) | set(new):
        if v["fields"].get(k) in (None, base.get(k), old.get(k)):
            v["fields"][k] = new.get(k, base[k])
    return v


def _performer(v: dict, action: str) -> str:
    """The tool the analyst named for this action on the Setup page ('' when none). IP and domain blocks use the older blocker answer."""
    if action in act.NETWORK:
        return v.get("blocker_raw") or ""
    return (v.get("action_tools") or {}).get(action, "")


def new_values(*, finding, siem: str, soar: str, logsource_key: str | None, iocs: list, setup, internal_ranges: str,
               protected_hosts: str, action_tools: dict | None = None) -> dict:
    """Everything the steps are built from. Edits change this and the steps are rebuilt, so the two never disagree."""
    cands, none_reason, context = lookup.plan(finding.technique_id, iocs)
    never = [x.strip() for x in internal_ranges.split(",") if x.strip()] + LOOPBACK_AND_LINK_LOCAL
    hosts = [x.strip() for x in re.split(r"[,\s;]+", protected_hosts or "") if x.strip()]
    never += hosts
    v = {
        "name": f"ThreatBridge {finding.technique_id} {finding.technique_name} - response"[:80],
        "siem": siem, "soar": soar, "technique_id": finding.technique_id, "technique_name": finding.technique_name,
        "severity": finding.severity, "logsource_key": logsource_key,
        "candidates": cands, "none_reason": none_reason, "context": context,
        "action": "none", "target_field": None, "target_fields": [], "action_reason": none_reason, "action_why": "",
        "blocker": blocker_label(setup.action_tool), "blocker_raw": (setup.action_tool or "").strip(),
        "action_tools": dict(action_tools or {}), "performer": "", "tool": "",
        "channel": setup.channel, "channel_target": setup.channel_target,
        "case_tool": case_label(setup.case_tool),
        "fields": lookup.default_fields(siem, logsource_key),
        "expiry_hours": DEFAULT_EXPIRY_HOURS, "approval_timeout_minutes": DEFAULT_TIMEOUT_MINUTES,
        "blocks_per_hour": DEFAULT_BLOCKS_PER_HOUR, "never_block": list(dict.fromkeys(never)),
        "protected_hosts": list(dict.fromkeys(hosts)),
        "defaults_tag": DEFAULT_TAG,
    }
    return apply_action(v, cands[0]["action"] if cands else "none")


def used_keys(v: dict) -> set[str]:
    """The alert fields this playbook actually reads (the Results page only lets the analyst edit these)."""
    keys = {"rule_id", *v["target_fields"]}
    if v["action"] != "none":
        keys.add(SEARCH_KEY.get(v["action"], v["target_field"]))
        if v["action"] == "process_kill":
            keys.add("process_name")
    else:
        keys.add("host")
    return keys


def alert_ref(values: dict, key: str) -> str:
    return f"<ALERT_FIELD:{values['fields'][key]}>"


def _refs(v: dict) -> dict:
    """Alert references by field key (and the URL-safe form with _path), for the calls in actions.py."""
    base = lookup.default_fields(v["siem"], v.get("logsource_key"))
    r: dict = {}
    for k in lookup.FIELD_KEYS:
        name = v["fields"].get(k) or base[k]
        r[k], r[k + "_path"] = f"<ALERT_FIELD:{name}>", f"<ALERT_PATH:{name}>"
    tf = v["target_fields"] or ["host"]
    r["primary"], r["extra"] = r[tf[0]], [r[k] for k in tf[1:]]
    return r


SEARCH_KEY = {"host_isolation": "host", "file_quarantine": "host", "process_kill": "host", "account_disable": "user",
              "email_quarantine": "email_recipient"}  # what to search the SIEM for, per action (network blocks search their own target)
RATE_TEXT = "{n} {noun} in the last hour"


def _safety_new(v: dict, action: str) -> dict:
    """The safety step of the five newer actions: the alert must carry every field the action needs, a protected list is checked
    (hosts, accounts or processes that must never be touched), and a per-hour cap is kept. Tagged default, tune for your environment."""
    info = act.ACTIONS[action]
    names = [v["fields"][k] for k in v["target_fields"]]
    checks = [f"The alert has {'the field' if len(names) == 1 else 'every field'} named below ({', '.join(names)}). If not, fall back to notify only."]
    s: dict = {"required_alert_field": names[0], "required_alert_fields": names}
    if action == "host_isolation":
        s["protected"] = {"field": v["fields"]["host"], "names": list(v["protected_hosts"]), "match": "equals", "what": "hosts"}
        checks.append("The host is not on the never-isolate list (domain controllers, DNS and DHCP servers, the gateway, your SIEM and SOAR servers). "
                      "Add them to a profile as protected hosts." + ("" if v["protected_hosts"] else " None are set yet, so nothing is protected by name."))
    elif action == "account_disable":
        s["protected"] = {"field": v["fields"]["user"], "names": list(act.PROTECTED_ACCOUNTS), "match": "equals", "what": "accounts"}
        checks.append("The account is not on the protected list (administrators, service and break-glass accounts). Add your own to this list before use.")
    elif action == "process_kill":
        s["protected"] = {"field": v["fields"]["process_name"], "names": list(act.PROTECTED_PROCESSES), "match": "ends_with", "what": "processes"}
        checks.append("The process is not on the protected list (core operating system processes). Add your own to this list before use.")
    elif action == "file_quarantine":
        s["allow_list_hashes"] = []
        checks.append("The file hash is not on your known-good list. Add the hashes that must never be quarantined.")
    else:
        checks.append("The message and the recipient come from the alert, never from the report.")
    s.update(checks=checks, max_blocks_per_hour=v["blocks_per_hour"], rate_noun=info.rate_noun, tag=v["defaults_tag"])
    return s


APPROVE_LINK, REJECT_LINK = "<APPROVE_LINK>", "<REJECT_LINK>"  # each exporter swaps these for its own resume link


def _chat_call(channel: str, target: str, text: str) -> dict:
    """One chat message to the notification channel (Slack, Teams, Telegram only: the channels that can carry the approval links)."""
    blank = FILL.format(NOTIFY_BLANK.get(channel or "", "NOTIFY_WEBHOOK_URL"))
    if channel == "telegram":
        return {"method": "POST", "url": f"https://api.telegram.org/bot{blank}/sendMessage", "body": {"chat_id": target, "text": text}}
    return {"method": "POST", "url": blank, "body": {"text": text}}


def _ask(v: dict, what: str) -> dict:
    """The approval request and the 'nothing was done' message, for exporters that can pause and wait. Fixed template text only."""
    channel, minutes = v["channel"], v["approval_timeout_minutes"]
    sev = (v["severity"] or "").upper()
    head = f"{v['technique_id']} {v['technique_name']} ({sev})."
    ask = (f"APPROVAL NEEDED. {head} Proposed: {what}. Approve: {APPROVE_LINK} Reject: {REJECT_LINK} "
           f"No answer in {minutes} minutes means nothing is changed.")
    no = f"NOT DONE. {head} Proposed: {what}. It was rejected or nobody answered in {minutes} minutes, so nothing was changed."
    return {"call": _chat_call(channel, v["channel_target"], ask), "declined_call": _chat_call(channel, v["channel_target"], no),
            "approve_value": "approve", "limit_minutes": minutes}


def build(v: dict) -> list[Step]:
    """The ordered step list for one playbook. Deterministic: the same values always give the same steps."""
    out: list[Step] = []

    def add(name: str, type_: str, settings: dict | None = None, **kw) -> None:
        out.append(Step(id=f"s{len(out) + 1}", name=name, type=type_, settings=settings or {}, **kw))

    action, channel = v["action"], v["channel"]
    net = action in act.NETWORK
    target_key = v["target_field"] or "host"
    search_key = SEARCH_KEY.get(action, target_key)
    info = act.ACTIONS.get(action)
    tool = v.get("tool") or ""
    add("Receive the alert", "trigger", {
        "source": "webhook", "webhook": FILL.format("ALERT_WEBHOOK_URL"),
        "match_field": v["fields"]["rule_id"], "equals": RULE_ID,
        "tag": "The rule ID field name is an editable default; the ID itself comes from Stage B."})
    if net:
        word = "domain" if action == "domain_block" else "ip"
        safety = {"checks": ["The alert has the field named below. If not, fall back to notify only."],
                  "required_alert_field": v["fields"][target_key],
                  "max_blocks_per_hour": v["blocks_per_hour"], "tag": v["defaults_tag"]}
        if word == "ip":
            safety["never_block"] = v["never_block"]
            safety["checks"].append("The address is not in the never-block list (private ranges, loopback, link-local, your DNS servers and gateway).")
        else:
            safety["domain_allow_list"] = []
            safety["checks"].append("The domain is not in the allow-list. Add the domains that must never be blocked.")
        add("Safety checks", "safety", safety)
    elif action != "none":
        add("Safety checks", "safety", _safety_new(v, action))
    add("Look up the indicators", "enrich", {
        "context_only": v["context"], "tag": "Report indicators are used for context only, never as the target of an action."},
        manual=True, note="Add your reputation lookup here (for example VirusTotal in your SOAR tool).")
    add("Search the SIEM for related activity", "search", {
        "siem": v["siem"], "match_field": v["fields"][search_key], "lookback_hours": 24,
        "what": f"Other alerts and events from the same {lookup.FIELD_LABELS[search_key].lower()} as the triggering alert."},
        manual=True, note="The search call differs per SIEM app; set it up in your SOAR tool.")
    if action != "none":
        buttons = channel in BUTTON_CHANNELS
        locked = info.impact in act.LOCKED_IMPACT
        approval = {"via": channel, "buttons": buttons, "timeout_minutes": v["approval_timeout_minutes"], "default_if_no_answer": "reject",
                    "on_timeout": "The step expires, nothing is changed, and the team is notified.",
                    "who": "Whoever the tool asks (a person in the channel, or the approver you set in the tool). The first answer wins. The exported draft does not record who answered; add that in your tool if you need it.", "tag": v["defaults_tag"]}
        if not net:
            approval.update(impact=info.impact, locked=locked)
        if buttons:
            what = (f"{ACTION_WORD[action][0]} {alert_ref(v, target_key)}" if net
                    else f"{info.label}: {alert_ref(v, target_key)}")
            approval["ask"] = _ask(v, what)
        add("Ask for approval", "approval", approval, manual=not buttons,
            note="" if buttons else "This channel cannot carry approve and reject buttons, so the action below is marked manual.")
    if net:
        buttons = channel in BUTTON_CHANNELS
        verb, _ = ACTION_WORD[action]
        add(f"{verb} in {v['blocker']}", "action", {
            "template": action, "target_from_alert_field": v["fields"][target_key], "target": alert_ref(v, target_key),
            "applies_for_hours": v["expiry_hours"], "starts": "immediately after approval",
            "call": {"method": "POST", "url": FILL.format("FIREWALL_URL"), "auth_header": f"Bearer {FILL.format('FIREWALL_API_KEY')}",
                     "body": {"action": "block", "target": alert_ref(v, target_key), "duration_hours": v["expiry_hours"],
                              "comment": f"ThreatBridge {v['technique_id']}"}},
            "tag": "The call is a generic draft. Adjust the address and body once to match your tool's API."},
            manual=not buttons, note="" if buttons else "Do this by hand after reading the alert: approval cannot travel through this channel.")
        add("Check that the block took effect", "verify", {"how": f"Look the target up in {v['blocker']} and confirm it is blocked."},
            manual=True, note="Documented step: how to verify depends on your tool.")
        add(f"Remove the block after {v['expiry_hours']} hours", "undo", {
            "after_hours": v["expiry_hours"], "call": {"method": "DELETE", "url": FILL.format("FIREWALL_URL"),
                                                       "auth_header": f"Bearer {FILL.format('FIREWALL_API_KEY')}",
                                                       "target": alert_ref(v, target_key)}, "tag": v["defaults_tag"]},
            manual=True, note="Documented step: set up a delayed removal in your SOAR tool, or use your blocking tool's own expiry.")
    elif action != "none":
        buttons = channel in BUTTON_CHANNELS
        spec = act.calls(action, v["performer"], {"refs": _refs(v), "technique_id": v["technique_id"]})
        targets = {k: alert_ref(v, k) for k in v["target_fields"]}
        for n, part in enumerate(spec["steps"]):
            name = part["name"] or f"{info.verb} in {tool}"
            settings = {"template": action, "impact": info.impact, "performer": v["performer"] or "not_sure",
                        "target_from_alert_field": v["fields"][target_key], "target": alert_ref(v, target_key), "targets": targets,
                        "starts": "immediately after approval", "tag": spec["tag"]}
            if part["call"]:
                settings["call"] = part["call"]
            by_hand = (not buttons) or part["call"] is None
            note = spec["tag"] if buttons and part["call"] else ("Do this by hand after reading the alert: approval cannot travel through this channel."
                                                                  if not buttons else "No API call can be written for this tool: a person does this step, or your SOAR tool's own app does.")
            add(name, "action", settings, manual=by_hand, note=note)
        add(f"Check that the {info.noun} was {_DONE[action]}", "verify", {"how": f"{info.verify} ({tool})"}, manual=True,
            note="Documented step: how to verify depends on your tool.")
        if info.reversible:
            undo = {"after_hours": None, "mode": "a person decides", "hint": info.undo_hint, "tag": v["defaults_tag"]}
            if spec["undo"]:
                undo["call"] = spec["undo"]
            add(info.undo_name, "undo", undo, manual=True,
                note="Documented step: this never runs by itself. " + info.undo_hint)
    record_body = {"title": f"{v['technique_id']} {v['technique_name']}", "technique": v["technique_id"],
                   "severity": (v["severity"] or "").lower(), "rule": alert_ref(v, "rule_id")}
    if action != "none":
        record_body["target"] = alert_ref(v, target_key)
    if v["case_tool"]:
        add(f"Record the details in {v['case_tool']}", "record", {
            "mode": "case", "call": {"method": "POST", "url": FILL.format("CASE_URL"),
                                     "auth_header": f"Bearer {FILL.format('CASE_API_KEY')}", "body": record_body},
            "fields": ["rule", "technique", "target", "approval result"],
            "tag": "The body is a generic draft. Adjust it once to match your case tool's API."}, optional=True,
            note="Optional. Leave it out if you do not use a case tool.")
    else:
        add("Record the details", "record", {"mode": "in_notification", "fields": ["rule", "technique", "target", "result"]})
    sev = (v["severity"] or "").upper()
    msg = f"{v['technique_id']} {v['technique_name']} ({sev}). " + (
        f"{lookup.FIELD_LABELS[target_key]}: {alert_ref(v, target_key)}. Check the approval result and the case record." if action != "none"
        else "Check the related activity found above.")
    blank = FILL.format(NOTIFY_BLANK.get(channel or "", "NOTIFY_WEBHOOK_URL"))
    notify = {"channel": channel, "to": v["channel_target"], "message": msg}
    manual, note = False, ""
    if channel in ("slack", "teams"):
        notify["call"] = {"method": "POST", "url": blank, "body": {"text": msg}}
    elif channel == "webhook":
        notify["call"] = {"method": "POST", "url": blank, "body": {"message": msg, "technique": v["technique_id"], "severity": sev}}
    elif channel == "telegram":
        notify["call"] = {"method": "POST", "url": f"https://api.telegram.org/bot{blank}/sendMessage",
                          "body": {"chat_id": v["channel_target"], "text": msg}}
    else:  # email (or no known channel): the send is set up inside the SOAR tool
        notify["secret"] = blank
        manual, note = True, "Set up the email send inside your SOAR tool and send this message."
    add("Notify the team", "notify", notify, manual=manual, note=note)
    add("If anything fails, notify only", "fallback", {
        "when": "A step fails, the alert lacks the expected field, or nobody answers in time.", "does": "Nothing is blocked or changed. The team is notified."})
    return out


_DONE = {"email_quarantine": "quarantined", "file_quarantine": "quarantined", "process_kill": "ended", "account_disable": "disabled",
         "host_isolation": "isolated"}
