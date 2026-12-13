"""Tines story export. UNTESTED in a real Tines. Shape checked against the Tines docs export example (schema 18, agent keys, option keys, links as agent indexes).

The top-level keys follow the sample in the current Tines export docs (page last updated 2026-11-02), except origin_story_identifier and exported_at, which belong to the exporting tenant.

Every step becomes one action. A Webhook action starts it, a Trigger action keeps only the alerts with the rule ID, calls the tool can
make by itself become HTTP Request actions, and every other step (lookup, search, approval, verify, delayed undo, notify) is an Event
Transformation action whose message says what to set up by hand, so nothing is silently dropped.

Safety in the draft: every action call is saved DISABLED. The approval step is only a note here, so nothing can block anything until a
person wires an approval in, checks the call and switches the action on.

APPROVAL (checked against the Tines docs on 2026-11-21): Tines waits for a person with a Page (a small web form with buttons) whose submit sends
an event to the next action. The note says how to build it. A Page is NOT written into this file: the export sample in the docs shows an
empty `pages` list and no page example, and the Page's event path is only given as a sample (page_action.body.button), so the shape cannot
be confirmed. Tines also has no built-in time limit for a Page, so the "nobody answered" message is left to the person. If the required alert field is missing, the chain stops
there and nothing is blocked (notify the team by hand in that case).
No secret is written: private values stay as empty <FILL_IN:...> markers, and no credential or resource is created.
"""
import json
import re
import uuid

from app.playbook.exporters import common
from app.playbook.steps import FILL

NS = uuid.UUID("9d2a4f61-7c3e-4d58-b0a9-6e1f3c8d2b47")  # fixed, so the same playbook always exports the same IDs
WEBHOOK = "alert_from_the_siem"
WEB_PATH = FILL.format("ALERT_WEBHOOK_URL")  # only in text: Tines builds the real address itself
SECRET_PLACEHOLDER = "REPLACE_WITH_A_LONG_RANDOM_SECRET"  # valid characters, but NOT a secret: replace it before the story is used
# From a real Tines export (docs): schema 18, standard library 41, action runtime 6, events kept 86400 seconds.
SCHEMA, STD_LIB, RUNTIME, KEEP = 18, 41, 6, 86400


def _uid(playbook: str, what: str) -> str:
    return str(uuid.uuid5(NS, f"{playbook}:{what}"))


def _snake(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def _lit(text: str) -> str:
    """Typed text must stay text: `<<` starts an expression in Tines, so it is broken apart."""
    return text.replace("<<", "< <")


def _ref(field: str) -> str:
    return f"<<{WEBHOOK}.body.{field}>>"


def _ref_path(field: str) -> str:
    return f"<<{WEBHOOK}.body.{field} | url_encode>>"  # an alert value inside an address is URL-encoded, so it cannot add a slash or a query


def _text(text: str) -> str:
    return common.render(text, literal=_lit, field=_ref, path=_ref_path)


def _gates(settings: dict) -> list[dict]:
    """One Trigger rule per safety check. Each rule gets its own action, so every check must pass in turn (no reliance on how a
    single Trigger combines several rules). Required fields must be non-empty; a protected value must NOT match the list."""
    rules = common.safety_rules(settings)
    out = [{"type": "regex", "value": ".+", "path": _ref(f)} for f in rules["required"]]
    if rules["protected"]:
        p = rules["protected"]
        body = "|".join(re.escape(n) for n in p["names"])
        out.append({"type": "!regex", "value": f"(?i)^({body})$" if p["match"] == "equals" else f"(?i)({body})$", "path": _ref(p["field"])})
    return out


def _walk(value):
    if isinstance(value, str):
        return _text(value)
    if isinstance(value, list):
        return [_walk(v) for v in value]
    if isinstance(value, dict):
        return {k: _walk(v) for k, v in value.items()}
    return value


def _agent(pid: str, key: str, type_: str, name: str, options: dict, i: int, disabled: bool = False, description: str = "") -> dict:
    """An action in the shape of a real Tines export (keys and sub-objects as in Tines' own docs example)."""
    return {"type": type_, "name": name, "disabled": disabled, "description": description, "guid": _uid(pid, key),
            "options": options,
            "reporting": {"time_saved_value": 0, "time_saved_unit": "minutes"},
            "monitoring": {"monitor_all_events": False, "monitor_failures": False, "monitor_no_events_emitted": None},
            "template": {"created_from_template_guid": None, "created_from_template_version": None},
            "width": None}  # as in the docs sample; where an action sits on the canvas goes in the story's diagram_layout


def build(*, name: str, steps: list[dict], explanation: list[str], rule_ids: list[str], fields: dict | None = None) -> str:
    pid = name
    trig = steps[0]
    field = trig["settings"]["match_field"]
    rules = common.rule_values(rule_ids)
    agents = [
        _agent(pid, "webhook", "Agents::WebhookAgent", WEBHOOK, {"path": _uid(pid, "path").replace("-", ""), "secret": SECRET_PLACEHOLDER, "verbs": "post", "include_headers": "false"}, 0,
               description=f"Your SIEM sends its alerts here. Replace the secret {SECRET_PLACEHOLDER} with a long random one, then put the address Tines shows for this action where {WEB_PATH} says."),
        _agent(pid, "rule", "Agents::TriggerAgent", "only_this_rule", {
            "rules": [{"type": "field==value", "value": _lit(r), "path": _ref(field)} for r in rules]}, 1,
            description="Keeps only alerts with the rule ID from Stage B." + ("" if rule_ids else f" Fill in {FILL.format('RULE_ID')}.")),
    ]
    taken = {WEBHOOK, "only_this_rule"}
    where: dict[str, int] = {}  # step type -> position of its agent
    gate_idx: list[int] = []  # the safety gates in chain order, and the rule each one holds
    gate_rule: list[dict] = []
    for st in steps[1:]:
        nm = common.unique(f"{st['id']}_{_snake(st['name'])}"[:70], taken)
        i = len(agents)
        where.setdefault(st["type"], i)
        gates = _gates(st["settings"]) if st["type"] == "safety" else []
        if gates:
            for j, rule in enumerate(gates):
                gname = nm if j == 0 else common.unique(f"{nm}_{j + 1}", taken)
                gate_idx.append(len(agents))
                gate_rule.append(rule)
                agents.append(_agent(pid, st["id"] if j == 0 else f"{st['id']}_{j + 1}", "Agents::TriggerAgent", gname, {"rules": [rule]}, len(agents),
                                     description=common.step_summary(st) if j == 0 else "Another safety check; every check must pass."))
        elif common.is_http(st):
            call = st["settings"]["call"]
            opts: dict = {"url": _text(call["url"]), "method": call["method"].lower(), "content_type": "json", "log_error_on_status": []}
            if common.call_headers(call):
                opts["headers"] = common.call_headers(call)
            if call.get("body"):
                opts["payload"] = _walk(call["body"])
            blocks = st["type"] == "action"
            agents.append(_agent(pid, st["id"], "Agents::HTTPRequestAgent", nm, opts, i, disabled=blocks,
                                 description=("DISABLED on purpose: the approval step before it is only a note in this draft. It hangs on its own "
                                              "branch (own branch), because a switched-off action passes nothing on. To use it: wire the approval in, check this call "
                                              "against your tool's API, switch this action on, link it to the next step and remove the link that goes round it. " if blocks else "") + common.NOTE))
        else:
            note = (common.approval_howto("tines", st) if common.has_real_approval(st)  # a Page cannot be written into the file: say how to build it
                    else f"{common.note_text(st)} {common.step_summary(st)}".strip())
            agents.append(_agent(pid, st["id"], "Agents::EventTransformationAgent", nm, {
                "mode": "message_only", "payload": {"message": _lit(note)}}, i))
    # A switched-off action emits nothing, so everything after it would never run (not even the notify step). Each action therefore
    # hangs on its OWN branch off the last step that is switched on, and the chain goes round it. To use one: switch it on, then link it
    # to the next step and remove the link that goes round it.
    links, last = [], 0
    for k in range(1, len(agents)):
        links.append({"source": last, "receiver": k})
        if not agents[k]["disabled"]:
            last = k
    safety_i, notify_i = where.get("safety"), where.get("notify")
    if gate_idx and notify_i is not None:
        # A failed safety check (a missing field, or a protected value) goes straight to the notify step, and nothing is changed.
        for n, (gi, rule) in enumerate(zip(gate_idx, gate_rule)):
            flip = "!regex" if rule["type"] == "regex" else "regex"
            what = "has no target field" if rule["type"] == "regex" else "is on the protected list"
            failed = _agent(pid, f"safety_failed{n or ''}", "Agents::TriggerAgent", common.unique(agents[gi]["name"] + "_failed", taken),
                            {"rules": [{"type": flip, "value": rule["value"], "path": rule["path"]}]}, len(agents),
                            description=f"Runs only when the alert {what}: nothing is changed, the team is notified.")
            agents.append(failed)
            links += [{"source": gi - 1, "receiver": len(agents) - 1}, {"source": len(agents) - 1, "receiver": notify_i}]
    story = {
        "schema_version": SCHEMA, "standard_lib_version": STD_LIB, "action_runtime_version": RUNTIME,
        "name": _lit(name), "description": _lit(common.NOTE + " " + " ".join(explanation)),
        "guid": _uid(pid, "story"), "slug": _snake(name)[:60] or "threatbridge_playbook",
        "agents": agents, "diagram_notes": [], "links": links,
        # where each action sits: {guid: [x, y]} as a JSON string, the way the docs sample does it
        "diagram_layout": json.dumps({a["guid"]: [300 * (k % 4), 200 * (k // 4)] for k, a in enumerate(agents)}),
        "send_to_story_enabled": False, "send_to_story_skill_use_requires_confirmation": True,
        "entry_agent_guid": None, "exit_agent_guids": [], "exit_agent_guid": None, "api_entry_action_guids": [], "api_exit_action_guids": [],
        "keep_events_for": KEEP, "reporting_status": True, "send_to_story_access": None, "story_library_metadata": {},
        "monitor_failures": False, "send_to_stories": [], "form": None, "synchronous_webhooks_enabled": False,
        "forms": [], "pages": [],  # no Page is written: its format is not in the docs (see the note on the approval step)
        "tags": ["threatbridge", "untested-draft"], "time_saved_unit": "minutes", "time_saved_value": 0,
        "integration_product": None, "integration_vendor": None, "integrations": [],
    }
    return json.dumps(story, indent=2)
