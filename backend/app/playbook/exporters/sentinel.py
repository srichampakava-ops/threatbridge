"""Microsoft Sentinel playbook (an Azure Logic App) as an ARM template. UNTESTED, written from memory of the Logic Apps
workflow definition language (lab check at the end of the build).

One template, one Logic App, saved DISABLED. A Request (HTTP) trigger starts it, a Condition keeps only the alerts with the rule ID,
a second Condition keeps only alerts that carry every field the action needs and whose value is not on the protected list (otherwise the team is notified and nothing is changed),
calls the tool can make by itself become HTTP actions, and every other step (lookup, search, approval, verify, delayed undo) is a
Compose action whose text says what to set up by hand, so nothing is silently dropped.

Not done on purpose: the Sentinel incident trigger and its managed connection need your tenant, so the trigger here is a plain HTTP
request. To run it from a Sentinel automation rule, swap the trigger for the "Microsoft Sentinel incident" trigger (MANUAL).

APPROVAL (channels that can show links: Slack, Teams, Telegram; email and webhook keep a note): the approval step becomes the Office 365
Outlook "Send approval email" action (type ApiConnectionWebhook, path /approvalmail/$subscriptions, Options "Approve, Reject", limit.timeout
from the approval time limit). The run stops there. Every step after it, the block call included, sits inside a Condition that is true only
when SelectedOption is Approve; Reject, a timeout or a failed email run the Else branch, which tells the team "nothing was done".
From the Logic Apps docs: ApiConnectionWebhook and limit.timeout (ISO 8601) exist. From memory: the exact approval email body shape,
the /approvalmail/$subscriptions path and the SelectedOption output. So the approval goes by email to <FILL_IN:APPROVER_EMAIL>, not by a chat
button: Logic Apps has no built-in chat approval that I could confirm. The team message still goes to the channel. The file also creates an
empty Office 365 connection: authorize it in the Azure portal after deploying. The email does not say who answered in this file.

Safety in the draft (without a wired approval): a Logic App can only be disabled as a whole, so the block call sits inside a Condition that is FALSE until the
workflow parameter ApprovalWired is set to true. The approval step is only a note here: set that parameter only after you have wired
a real approval in front of the block and checked the call. No secret is written: private values stay as empty <FILL_IN:...>
markers; use a Key Vault or secure parameter for real keys.
"""
import json
import re

from app.playbook.exporters import common
from app.playbook.steps import FILL

SCHEMA = "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#"
WF_SCHEMA = "https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#"


def _lit(text: str) -> str:
    """Typed text must stay text: in the workflow language '@' starts an expression, and '@@' is a literal '@'."""
    return text.replace("@", "@@")


def _ref(field: str) -> str:
    """The alert field as a Logic Apps expression. Each part is quoted, so a field name can never run code."""
    return "triggerBody()" + "".join(f"?['{s}']" for s in common.segments(field))


def _text(text: str) -> str:
    """Text with alert fields inside, as one Logic Apps string: @{...} inserts a value. An alert value inside an address (<ALERT_PATH:x>)
    is URL-encoded, so it cannot add a slash or a query."""
    return common.render(text, literal=_lit, field=lambda f: "@{" + _ref(f) + "}", path=lambda f: "@{encodeUriComponent(" + _ref(f) + ")}")


def _safety_expression(settings: dict) -> dict:
    """True when every needed field is there and the value is not on the protected list (case does not matter)."""
    rules = common.safety_rules(settings)
    conds: list[dict] = [{"greater": [f"@length(string(coalesce({_ref(f)}, '')))", 0]} for f in rules["required"]]
    prot = rules["protected"]
    if prot:
        value = f"@toLower(string(coalesce({_ref(prot['field'])}, '')))"
        op = "endsWith" if prot["match"] == "ends_with" else "equals"
        conds += [{"not": {op: [value, _lit(n.lower())]}} for n in prot["names"]]
    return conds[0] if len(conds) == 1 else {"and": conds}


def _name(step: dict) -> str:
    """Action names allow letters, digits and underscores: s6_Block_the_IP_address_in_your_firewall."""
    return (step["id"] + "_" + re.sub(r"[^A-Za-z0-9]+", "_", step["name"]).strip("_"))[:80]


def _arm_safe(value):
    """ARM evaluates any string that starts with '[' as a template expression (it could even read keys). A leading '[' is doubled,
    which ARM reads as a plain '['. Applied to everything inside the workflow definition and the description, never to our own
    expressions (resource name, location), which are added after."""
    if isinstance(value, str):
        return "[" + value if value.startswith("[") else value
    if isinstance(value, list):
        return [_arm_safe(v) for v in value]
    if isinstance(value, dict):
        return {k: _arm_safe(v) for k, v in value.items()}
    return value


def _walk(value):
    if isinstance(value, str):
        return _text(value)
    if isinstance(value, list):
        return [_walk(v) for v in value]
    if isinstance(value, dict):
        return {k: _walk(v) for k, v in value.items()}
    return value


def _make(st: dict) -> dict:
    if common.is_http(st):
        call = st["settings"]["call"]
        inputs: dict = {"method": call["method"], "uri": _text(call["url"])}
        if common.call_headers(call):
            inputs["headers"] = common.call_headers(call)
        if call.get("body"):
            inputs["body"] = _walk(call["body"])
        return {"type": "Http", "inputs": inputs}
    return {"type": "Compose", "inputs": _lit(f"{common.note_text(st)} {common.step_summary(st)}".strip())}


def _iso_minutes(minutes: int) -> str:
    """Minutes as an ISO 8601 duration for limit.timeout (PT30M, PT2H, P1D)."""
    days, rest = divmod(max(1, int(minutes)), 1440)
    hours, mins = divmod(rest, 60)
    return "P" + (f"{days}D" if days else "") + ("T" + (f"{hours}H" if hours else "") + (f"{mins}M" if mins else "") if hours or mins else "")


def _approval_email(st: dict) -> dict:
    """Logic Apps' own approve/reject wait: the Office 365 Outlook 'Send approval email' action (ApiConnectionWebhook). The run stops here
    until the approver answers or limit.timeout passes."""
    ask = st["settings"]["ask"]
    text = _text(common.one_line(ask["call"]["body"]["text"].split(" Approve: ")[0]))  # alert fields inside become @{...}; typed text stays text
    return {"type": "ApiConnectionWebhook", "inputs": {
        "body": {"Message": {"Body": text, "HideHTMLMessage": False, "Importance": "High", "Options": "Approve, Reject",
                             "ShowHTMLConfirmationDialog": False, "Subject": "ThreatBridge approval needed", "To": FILL.format("APPROVER_EMAIL")},
                 "NotificationUrl": "@{listCallbackUrl()}"},
        "host": {"connection": {"name": "@parameters('$connections')['office365']['connectionId']"}},
        "path": "/approvalmail/$subscriptions"},
        "limit": {"timeout": _iso_minutes(ask["limit_minutes"])},
        "description": "Waits for Approve or Reject. No answer before the time limit counts as not approved."}


def _chain(steps: list[dict], suffix: str = "", wired: bool = False) -> dict:
    """Steps in order; each runs after the one before. With a real approval, every step after it sits inside the Condition that is true only
    when the answer is Approve. Without one, a block call is wrapped in a Condition that is false until ApprovalWired is true."""
    out: dict = {}
    prev: str | None = None
    prev_type = ""
    for i, st in enumerate(steps):
        nm = _name(st) + suffix
        if wired and common.has_real_approval(st):
            act = _approval_email(st)
            act["runAfter"] = {prev: ["Succeeded"]} if prev else {}
            out[nm] = act
            cname = f"{st['id']}_Only_if_approved{suffix}"
            decision = {"equals": [f"@body('{nm}')?['SelectedOption']", "Approve"]}
            declined = {"type": "Http", "inputs": {"method": st["settings"]["ask"]["declined_call"]["method"],
                                                   "uri": _text(st["settings"]["ask"]["declined_call"]["url"]),
                                                   "body": _walk(st["settings"]["ask"]["declined_call"]["body"])},
                        "runAfter": {}}
            out[cname] = {"type": "If", "expression": decision, "actions": _chain(steps[i + 1:], suffix, wired),
                          "else": {"actions": {f"{st['id']}_Nothing_was_done{suffix}": declined}},
                          # a timeout or a failed email must also end in the 'nothing was done' branch, never skip it
                          "runAfter": {nm: ["Succeeded", "TimedOut", "Failed"]}}
            return out
        act = _make(st)
        if st["type"] == "action" and act["type"] == "Http" and not wired:
            nm = f"{st['id']}_Only_if_approval_is_wired_in{suffix}"
            act = {"type": "If", "expression": {"equals": ["@parameters('ApprovalWired')", True]},
                   "actions": {_name(st) + suffix: {**act, "runAfter": {}}}, "else": {"actions": {}}}
        # A failed case record must not stop the notify step after it: the next action runs after it whatever happened.
        act["runAfter"] = {prev: ["Succeeded", "Failed", "TimedOut"] if prev_type == "record" else ["Succeeded"]} if prev else {}
        out[nm] = act
        prev, prev_type = nm, st["type"]
    return out


def build(*, name: str, steps: list[dict], explanation: list[str], rule_ids: list[str], fields: dict | None = None) -> str:
    trig = steps[0]
    field = trig["settings"]["match_field"]
    rules = common.rule_values(rule_ids)
    chain = steps[1:]
    wired = any(common.has_real_approval(st) for st in chain)
    idx = next((i for i, st in enumerate(chain) if st["type"] == "safety" and common.safety_rules(st["settings"])["required"]), None)
    if idx is None:
        inner = _chain(chain, wired=wired)
    else:
        head = _chain(chain[:idx], wired=wired)
        safety = chain[idx]
        notify = next((st for st in chain if st["type"] == "notify"), None)
        sname = f"{safety['id']}_Only_if_the_alert_has_the_target"
        # The safety step stays as the first note inside, so the never-block list is still written down for the person wiring it in.
        cond = {"type": "If", "expression": _safety_expression(safety["settings"]),
                "actions": _chain([safety] + chain[idx + 1:], wired=wired),
                "else": {"actions": _chain([notify], "_when_the_check_fails", wired) if notify else {}},
                "runAfter": {list(head)[-1]: ["Succeeded"]} if head else {}}
        inner = {**head, sname: cond}
    expressions = [{"equals": [f"@{_ref(field)}", _lit(r)]} for r in rules]
    cond = {"type": "If", "expression": {"or": expressions} if len(expressions) > 1 else expressions[0],
            "actions": inner, "else": {"actions": {}}, "runAfter": {}}
    definition_raw = {
        "$schema": WF_SCHEMA, "contentVersion": "1.0.0.0",
        "parameters": ({"$connections": {"defaultValue": {}, "type": "Object"}} if wired else
                       {"ApprovalWired": {"type": "Bool", "defaultValue": False, "metadata": {
                           "description": "Leave false. Set true only after a real approval step is wired in front of the block call."}}}),
        "triggers": {"When_an_alert_arrives": {"type": "Request", "kind": "Http", "inputs": {"schema": {}},
                                               "description": f"Your SIEM or automation sends the alert here. Put the address Azure shows for this trigger where {FILL.format('ALERT_WEBHOOK_URL')} says (MANUAL: or swap for the Sentinel incident trigger)."}},
        "actions": {"Only_this_rule": cond}, "outputs": {}}
    definition = _arm_safe(definition_raw)
    tpl = {
        "$schema": SCHEMA, "contentVersion": "1.0.0.0",
        "metadata": {"description": _arm_safe(_lit(common.NOTE + " " + " ".join(explanation)))},
        "parameters": {"PlaybookName": {"type": "string", "defaultValue": re.sub(r"[^A-Za-z0-9_-]+", "-", name).strip("-")[:60] or "threatbridge-playbook"}},
        "resources": [{
            "type": "Microsoft.Logic/workflows", "apiVersion": "2017-07-01", "name": "[parameters('PlaybookName')]",
            "location": "[resourceGroup().location]", "tags": {"source": "threatbridge", "status": "untested-draft"},
            "properties": {"state": "Disabled", "definition": definition, "parameters": {}}}],
    }
    if wired:
        # The approval email needs an Office 365 Outlook connection. It is created here empty: after deploying, open it in the Azure
        # portal (API connections > office365 > Edit API connection > Authorize) and sign in as the sender. No credential is written.
        api = "[concat(subscription().id, '/providers/Microsoft.Web/locations/', resourceGroup().location, '/managedApis/office365')]"
        wf = tpl["resources"][0]
        wf["dependsOn"] = ["[resourceId('Microsoft.Web/connections', 'office365')]"]
        wf["properties"]["parameters"] = {"$connections": {"value": {"office365": {
            "connectionId": "[resourceId('Microsoft.Web/connections', 'office365')]", "connectionName": "office365", "id": api}}}}
        tpl["resources"].append({"type": "Microsoft.Web/connections", "apiVersion": "2016-06-01", "name": "office365",
                                    "location": "[resourceGroup().location]",
                                    "properties": {"displayName": "ThreatBridge approval email (authorize after deploying)", "api": {"id": api}}})
    return json.dumps(tpl, indent=2)
