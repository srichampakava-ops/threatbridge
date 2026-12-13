"""Shuffle workflow file. UNTESTED, written from memory of the workflow format (lab check at the end of the build).

Every step becomes one node. HTTP calls use the HTTP app; steps a person must set up (approval, lookup, search, verify, delayed
undo) become a pass-through node whose text says what to do, so the chain stays complete and nothing is silently dropped.
Safety in the draft: the approval step is only a note here, so the BLOCK node is saved but NOT connected to the chain. A node with no
incoming branch never runs, so nothing is blocked until a person wires the approval in and connects the block node after it.
No secret is written: private values stay as empty <FILL_IN:...> markers, and Shuffle app IDs are left blank.

APPROVAL (checked against the Shuffle docs on 2026-11-21): Shuffle pauses for a person with the User Input trigger, best used with a second
"trigger workflow" (input option Subflow) that receives the links frontend_continue, frontend_abort, API_continue and API_abort. It is NOT
written into this file: the docs do not give the trigger's JSON (parameter names, subflow ID), and the trigger workflow is a separate workflow
that cannot be inside one workflow file. The docs also describe no time limit, so the "nobody answered" message is left to the person.
"""
import json
import uuid

from app.playbook.exporters import common
from app.playbook.steps import ALERT_RE, FILL, RULE_ID

NS = uuid.UUID("3f1c2a52-8d3b-4b8e-9c55-2f6d1f0b7a10")  # fixed, so the same playbook always exports the same IDs
NOTE = "ThreatBridge draft, UNTESTED. Fill in every <FILL_IN:...> marker. Steps marked MANUAL need setting up by hand."


def _uid(playbook: str, what: str) -> str:
    return str(uuid.uuid5(NS, f"{playbook}:{what}"))


def _exec(text: str) -> str:
    """<ALERT_FIELD:data.srcip> -> $exec.data.srcip (how Shuffle reads the webhook body)."""
    return ALERT_RE.sub(lambda m: f"$exec.{m.group(1)}", text)


def _param(name: str, value: str) -> dict:
    return {"name": name, "value": value, "multiline": False, "example": "", "required": False}


def _http(step: dict, pid: str, x: int) -> dict:
    call = step["settings"]["call"]
    body = json.dumps(call.get("body", {}), indent=2) if call.get("body") else ""
    headers = "\n".join(f"{k}: {v}" for k, v in common.call_headers(call).items())  # one header per line, as the Shuffle HTTP app reads them
    params = [_param("url", _exec(call["url"])), _param("headers", headers), _param("body", _exec(body))]
    return {"id": _uid(pid, step["id"]), "name": call["method"], "app_name": "http", "app_version": "1.4.0", "app_id": "",
            "label": step["name"], "parameters": params, "position": {"x": x, "y": 200}, "is_valid": True, "environment": "Shuffle",
            "errors": [], "description": NOTE}


def _note(step: dict, pid: str, x: int) -> dict:
    if common.has_real_approval(step):
        text = common.approval_howto("shuffle", step)  # the User Input trigger cannot be written into the file: say how to build it
    else:
        text = common.note_text(step)
        text = f"{text} {common.step_summary(step)}".strip()  # same text as the other tools, so every fill-in marker is in the file
    return {"id": _uid(pid, step["id"]), "name": "repeat_back_to_me", "app_name": "Shuffle Tools", "app_version": "1.2.0", "app_id": "",
            "label": step["name"], "parameters": [_param("call", _exec(text))], "position": {"x": x, "y": 200}, "is_valid": True,
            "environment": "Shuffle", "errors": [], "description": NOTE}


def build(*, name: str, steps: list[dict], explanation: list[str], rule_ids: list[str], fields: dict | None = None) -> str:
    pid = name
    trigger_step = steps[0]
    nodes, chain, blocks, x = [], [], [], 300
    for st in steps[1:]:
        # Only a real HTTP call that is not marked manual becomes an HTTP node. The delayed undo and anything manual is a note node.
        if common.is_http(st):
            node = _http(st, pid, x)
        else:
            node = _note(st, pid, x)
        nodes.append(node)
        if st["type"] == "action" and common.is_http(st):
            node["position"]["y"] = 480  # parked below the chain, not connected
            node["description"] = "NOT CONNECTED on purpose: the approval step is only a note in this draft. Wire the approval in, check this call, then connect this node after it. " + NOTE
            blocks.append(node)
        else:
            chain.append(node)
        x += 260
    trig_id = _uid(pid, trigger_step["id"])
    field = trigger_step["settings"]["match_field"]
    equals = ", ".join(rule_ids) if rule_ids else FILL.format("RULE_ID")
    cond = [{"condition": {"id": _uid(pid, "cond-c"), "value": "equals"}, "source": {"id": _uid(pid, "cond-s"), "value": f"$exec.{field}"},
             "destination": {"id": _uid(pid, "cond-d"), "value": equals}}]
    branches = [{"id": _uid(pid, "b0"), "source_id": trig_id, "destination_id": chain[0]["id"], "label": "", "conditions": cond}]
    branches += [{"id": _uid(pid, f"b{i + 1}"), "source_id": a["id"], "destination_id": b["id"], "label": "", "conditions": []}
                 for i, (a, b) in enumerate(zip(chain, chain[1:]))]
    trigger = {"id": trig_id, "name": "Webhook", "app_name": "Webhook", "app_version": "1.0.0", "trigger_type": "WEBHOOK",
               "label": "Alert from the SIEM", "status": "uninitialized", "environment": "Shuffle", "position": {"x": 40, "y": 200},
               "parameters": [_param("url", trigger_step["settings"]["webhook"]), _param("tmp", ""), _param("auth_headers", "")]}
    wf = {"name": name, "description": NOTE + " " + " ".join(explanation), "start": chain[0]["id"], "actions": nodes, "triggers": [trigger],
          "branches": branches, "workflow_variables": [], "execution_variables": [], "tags": ["threatbridge", "untested-draft"],
          "is_valid": True, "public": False}
    if blocks:
        wf["description"] += " The block node is NOT connected on purpose: connect it after a real approval step."
    if len(rule_ids) > 1:
        wf["description"] += f" Several rule IDs match ({equals}); add one condition per ID on the first branch."
    out = json.dumps(wf, indent=2)
    assert RULE_ID not in out
    return out
