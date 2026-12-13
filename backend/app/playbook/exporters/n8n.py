"""n8n workflow file. UNTESTED, written from memory of the n8n workflow JSON (lab check at the end of the build).

Every step becomes one node. A Webhook node starts it, an IF node keeps only the alerts with the rule ID, calls the tool can make
by itself become HTTP Request nodes, and every other step (lookup, search, verify, delayed undo) is a No Operation node whose note
says what to set up by hand, so nothing is silently dropped.

APPROVAL (channels that can show links: Slack, Teams, Telegram): the approval step becomes four nodes. An HTTP Request sends the chat
message with an Approve and a Reject link (each is this run's own address, `$execution.resumeUrl`, plus ?decision=approve or
?decision=reject). A Wait node (Resume: On Webhook Call, GET, Limit Wait Time on, Ignore Bots on) holds the run. An IF node lets only
decision=approve through to the action; Reject, no answer after the time limit, or anything else goes to a 'Nothing was done' message.
From the n8n docs and node definition: Wait parameters resume, httpMethod, limitWaitTime, limitType, resumeAmount, resumeUnit, options.ignoreBots.
From memory: that `$execution.resumeUrl` is readable in the node before the Wait, and that a timed-out Wait passes its input on without a query.
Known limit: the link does not say who clicked, so the record cannot name the approver. Anyone who holds the link can answer, once.
Email and Webhook channels cannot show links in a chat, so there the approval stays a note and the action stays manual.

Safety in the draft: the workflow is saved INACTIVE, and the block call is saved DISABLED either way. With the approval wired, a person
only has to check the call and switch the node on; the call still cannot run without an Approve.
No secret is written: private values stay as empty <FILL_IN:...> markers, and no credential is created.
"""
import json
import uuid

from app.playbook.exporters import common
from app.playbook.steps import FILL

NS = uuid.UUID("5b7e0c3e-2c1f-4f9a-8a64-1d7a9c3b5e21")  # fixed, so the same playbook always exports the same IDs
TRIGGER = "Alert from the SIEM"


def _uid(playbook: str, what: str) -> str:
    return str(uuid.uuid5(NS, f"{playbook}:{what}"))


def _inner(field: str) -> str:
    return "$('" + TRIGGER + "').item.json.body" + "".join(f"['{s}']" for s in common.segments(field))


def _expr(field: str) -> str:
    """The alert field as an n8n expression. Each part is quoted, so a field name can never run code."""
    return "{{ " + _inner(field) + " }}"


def _url(text: str) -> str:
    """A call's address. Alert values inside it are URL-encoded, so a value from an alert can never add a slash or a query."""
    if "<ALERT_" not in text:
        return text
    safe = lambda s: s.replace("{{", "{ {").replace("}}", "} }")  # noqa: E731
    return "=" + common.render(text, literal=safe, field=_expr, path=lambda f: "{{ encodeURIComponent(" + _inner(f) + ") }}")


RESUME = "{{ $execution.resumeUrl }}"  # n8n gives every waiting run its own one-time address (docs: Wait node, On Webhook Call)


def _body(text: str, links: bool = False) -> str:
    """A JSON body that reads the alert. `{{` and `}}` in typed text are broken apart so they cannot start an expression.
    With links=True the two approval tokens become this run's resume address with ?decision=approve or ?decision=reject."""
    def safe(s: str) -> str:
        s = s.replace("{{", "{ {").replace("}}", "} }")
        return s.replace("<APPROVE_LINK>", RESUME + "?decision=approve").replace("<REJECT_LINK>", RESUME + "?decision=reject") if links else s
    return "=" + common.render(text, literal=safe, field=_expr)


def _http(pid: str, step_id: str, name: str, call: dict, pos: int, notes: str, links: bool = False, **extra) -> dict:
    params: dict = {"method": call["method"], "url": _url(call["url"]), "authentication": "none", "options": {}}
    hdrs = common.call_headers(call)
    if hdrs:
        params.update(sendHeaders=True, headerParameters={"parameters": [{"name": k, "value": v} for k, v in hdrs.items()]})
    if call.get("body"):
        params.update(sendBody=True, specifyBody="json", jsonBody=_body(json.dumps(call["body"], indent=2), links))
    return _node(pid, step_id, name, "n8n-nodes-base.httpRequest", 4.2, params, pos, notes, **extra)


def _node(pid: str, step_id: str, name: str, type_: str, version, params: dict, pos: int, notes: str = "", **extra) -> dict:
    n = {"parameters": params, "id": _uid(pid, step_id), "name": name, "type": type_, "typeVersion": version, "position": [pos, 300]}
    if notes:
        n["notes"], n["notesInFlow"] = notes, True
    n.update(extra)
    return n


def _cond(cid: str, left: str, op_type: str, op: str, right: str = "", single: bool = False) -> dict:
    operator = {"type": op_type, "operation": op}
    if single:
        operator["singleValue"] = True
    return {"id": cid, "leftValue": "=" + left, "rightValue": right, "operator": operator}  # "=" makes the left side an expression


def _if(pid: str, step_id: str, name: str, conds: list[dict], combinator: str, pos: int, notes: str = "", case: bool = True) -> dict:
    return _node(pid, step_id, name, "n8n-nodes-base.if", 2.2, {
        "conditions": {"options": {"caseSensitive": case, "leftValue": "", "typeValidation": "loose", "version": 2},
                       "conditions": conds, "combinator": combinator}, "looseTypeValidation": True, "options": {}}, pos, notes)


def build(*, name: str, steps: list[dict], explanation: list[str], rule_ids: list[str], fields: dict | None = None) -> str:
    pid = name
    trig = steps[0]
    taken: set[str] = {TRIGGER, "Only this rule"}
    nodes: list[dict] = []
    conn: dict[str, dict] = {}
    x = 40

    def link(a: str, b: str, out: int = 0) -> None:
        slots = conn.setdefault(a, {"main": []})["main"]
        while len(slots) <= out:
            slots.append([])
        slots[out].append({"node": b, "type": "main", "index": 0})

    field = trig["settings"]["match_field"]
    nodes.append(_node(pid, trig["id"], TRIGGER, "n8n-nodes-base.webhook", 2, {
        "httpMethod": "POST", "path": "threatbridge-" + _uid(pid, "path")[:8], "options": {}}, x,
        f"Your SIEM sends its alerts here. Put this node's production URL where {FILL.format('ALERT_WEBHOOK_URL')} says, in your SIEM's integration.",
        webhookId=_uid(pid, "webhook")))
    x += 260
    rules = common.rule_values(rule_ids)
    conds = [_cond(_uid(pid, f"rule{i}"), _expr(field), "string", "equals", r) for i, r in enumerate(rules)]
    nodes.append(_if(pid, "rule", "Only this rule", conds, "or", x,
                     "Keeps only alerts with the rule ID from Stage B." + ("" if rule_ids else f" Fill in {FILL.format('RULE_ID')}.")))
    link(TRIGGER, "Only this rule")
    prev, prev_out = "Only this rule", 0
    x += 260

    wired = any(common.has_real_approval(st) for st in steps)
    notify_name: str | None = None
    pending_false: list[str] = []  # safety IF nodes whose "false" branch goes to notify only
    for st in steps[1:]:
        nm = common.unique(st["name"], taken)
        if st["type"] == "notify":
            notify_name = nm
        rules = common.safety_rules(st["settings"]) if st["type"] == "safety" else {"required": [], "protected": None}
        if st["type"] == "safety" and rules["required"]:
            # every needed field must be there, and the value must not be on the protected list (case does not matter)
            conds = [_cond(_uid(pid, f"{st['id']}c{i}" if i else st["id"] + "c"), _expr(f), "string", "notEmpty", single=True)
                     for i, f in enumerate(rules["required"])]
            prot = rules["protected"]
            if prot:
                op = "notEndsWith" if prot["match"] == "ends_with" else "notEquals"
                conds += [_cond(_uid(pid, f"{st['id']}p{i}"), _expr(prot["field"]), "string", op, n) for i, n in enumerate(prot["names"])]
            nodes.append(_if(pid, st["id"], nm, conds, "and", x, common.step_summary(st), case=not prot))
            pending_false.append(nm)
        elif common.has_real_approval(st):
            ask = st["settings"]["ask"]
            minutes = int(ask["limit_minutes"])
            nodes.append(_http(pid, st["id"], nm, ask["call"], x,
                               "Sends the approval request with two links. Put your chat address where the marker says. " + common.NOTE, links=True))
            link(prev, nm, prev_out)
            x += 260
            wname = common.unique("Wait for the answer", taken)
            nodes.append(_node(pid, st["id"] + "w", wname, "n8n-nodes-base.wait", 1, {
                "resume": "webhook", "httpMethod": "GET", "limitWaitTime": True, "limitType": "afterTimeInterval",
                "resumeAmount": minutes, "resumeUnit": "minutes", "options": {"ignoreBots": True}}, x,
                f"Waits for a click on Approve or Reject. After {minutes} minutes it carries on with no answer, which counts as not approved. "
                "Link previews are ignored, so a chat app opening the link cannot approve.", webhookId=_uid(pid, st["id"] + "hook")))
            link(nm, wname)
            x += 260
            iname = common.unique("Approved?", taken)
            nodes.append(_if(pid, st["id"] + "i", iname, [_cond(_uid(pid, st["id"] + "ic"), "{{ $json.query?.decision }}", "string", "equals", ask["approve_value"])],
                             "and", x, "Only the Approve link continues. Reject, no answer and any other value go to the 'Nothing was done' message."))
            link(wname, iname)
            dname = common.unique("Nothing was done", taken)
            nodes.append(_http(pid, st["id"] + "d", dname, ask["declined_call"], x, "Tells the team the action was not approved. " + common.NOTE))
            link(iname, dname, 1)
            prev, prev_out = iname, 0
            x += 260
            continue
        elif common.is_http(st):
            call = st["settings"]["call"]
            params: dict = {"method": call["method"], "url": _url(call["url"]), "authentication": "none", "options": {}}
            hdrs = common.call_headers(call)
            if hdrs:
                params.update(sendHeaders=True, headerParameters={"parameters": [{"name": k, "value": v} for k, v in hdrs.items()]})
            if call.get("body"):
                params.update(sendBody=True, specifyBody="json", jsonBody=_body(json.dumps(call["body"], indent=2)))
            blocks = st["type"] == "action"
            nodes.append(_node(pid, st["id"], nm, "n8n-nodes-base.httpRequest", 4.2, params, x,
                               ("DISABLED on purpose: check this call against your tool's API and set your key, then switch this node on. "
                                "It only runs after someone presses Approve. " if wired else
                                "DISABLED on purpose: the approval step before it is only a note in this draft. Wire the approval in, "
                                "check this call against your tool's API, then switch this node on. ") + common.NOTE if blocks else common.NOTE,
                               disabled=blocks, **({} if blocks or st["type"] == "notify" else {"onError": "continueRegularOutput"})))
        else:
            nodes.append(_node(pid, st["id"], nm, "n8n-nodes-base.noOp", 1, {}, x,
                               f"{common.note_text(st)} {common.step_summary(st)}".strip()))
        link(prev, nm, prev_out)
        prev, prev_out = nm, 0
        x += 260
    # A failed safety check must never block: it skips straight to the notify step (or simply ends).
    if notify_name:
        for sn in pending_false:
            link(sn, notify_name, 1)

    # The explanation goes into a sticky note on the canvas (plain text, never evaluated), not into an extra top-level key.
    taken.add("About this draft")
    nodes.append(_node(pid, "about", "About this draft", "n8n-nodes-base.stickyNote", 1, {
        "content": common.one_line(common.NOTE + " " + " ".join(explanation) + " IN THIS FILE: the grey No Operation nodes (" + "; ".join(common.by_hand_names(steps, wired)) +
                                   ") are notes only and do nothing until you build them; the block node is switched off; the case record keeps going if it fails, so the team is still notified."
                                   + (" APPROVAL: a message with Approve and Reject links goes to the channel and the workflow waits; only Approve continues to the action, and Reject or no answer sends a 'not done' message and changes nothing." if wired else "")),
        "height": 300, "width": 760}, 40))
    nodes[-1]["position"] = [40, 20]
    wf = {"name": name, "nodes": nodes, "connections": conn, "active": False, "settings": {"executionOrder": "v1"},
          "meta": {"templateCredsSetupCompleted": False}, "pinData": {}, "staticData": None, "tags": []}
    return json.dumps(wf, indent=2)
