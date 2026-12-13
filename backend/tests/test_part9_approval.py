"""Part 9: the real approval step (n8n Wait node, Sentinel approval email); Tines, Shuffle and Splunk SOAR keep their earlier behaviour."""
import json

import pytest

from tests.test_part2 import ai
from tests.test_part3 import fq  # noqa: F401
from tests.test_part4 import fs, questions, ready_report  # noqa: F401
from tests.test_part4b import confirmed, fw  # noqa: F401
from tests.test_part6 import LATERAL, PS_QUOTE, make
from tests.test_part6b import download, generate, set_soar
from tests.test_part8_actions import CASES, build

CHAT = {"slack": "#soc", "teams": "SOC channel", "telegram": "-100123"}
NEW_ACTIONS = list(CASES)


def _reach(wf: dict, start: str, skip_edge: tuple[str, int] | None = None) -> set[str]:
    """Nodes reachable from `start`, never crossing one given (node, output) edge."""
    seen, todo = set(), [start]
    while todo:
        n = todo.pop()
        if n in seen:
            continue
        seen.add(n)
        for out, branch in enumerate(wf["connections"].get(n, {}).get("main", [])):
            if skip_edge == (n, out):
                continue
            todo += [link["node"] for link in branch]
    return seen


def _n8n_checks(text: str, minutes: int | None = None) -> dict:
    wf = json.loads(text)
    by = {n["name"]: n for n in wf["nodes"]}
    ask, wait, appr, dec = by["Ask for approval"], by["Wait for the answer"], by["Approved?"], by["Nothing was done"]
    body = ask["parameters"]["jsonBody"]
    assert "$execution.resumeUrl" in body and "?decision=approve" in body and "?decision=reject" in body
    assert "<APPROVE_LINK>" not in text and "<REJECT_LINK>" not in text
    p = wait["parameters"]
    assert p["resume"] == "webhook" and p["httpMethod"] == "GET" and p["limitWaitTime"] is True
    assert p["limitType"] == "afterTimeInterval" and p["resumeUnit"] == "minutes" and p["options"]["ignoreBots"] is True
    if minutes is not None:
        assert p["resumeAmount"] == minutes
    assert wf["connections"]["Ask for approval"]["main"][0][0]["node"] == "Wait for the answer"
    assert wf["connections"]["Wait for the answer"]["main"][0][0]["node"] == "Approved?"
    out = wf["connections"]["Approved?"]["main"]
    assert out[1][0]["node"] == "Nothing was done" and out[0][0]["node"] not in ("Nothing was done",)
    cond = appr["parameters"]["conditions"]["conditions"][0]
    assert cond["operator"]["operation"] == "equals" and cond["rightValue"] == "approve"
    assert "query" in cond["leftValue"] and "decision" in cond["leftValue"]
    assert "NOT DONE" in dec["parameters"]["jsonBody"] and "nothing was changed" in dec["parameters"]["jsonBody"]
    assert dec["type"] == "n8n-nodes-base.httpRequest" and not dec.get("disabled")
    return wf


@pytest.mark.parametrize("channel", list(CHAT))
def test_n8n_ip_block_waits_for_an_answer_on_every_link_channel(client, fake_ai, fq, channel):
    rid, data, item = generate(client, fake_ai, "n8n", channel=channel, target=CHAT[channel])
    wf = _n8n_checks(download(client, item).text, item["values"]["approval_timeout_minutes"])
    by = {n["name"]: n for n in wf["nodes"]}
    block = next(n for n in wf["nodes"] if n["type"] == "n8n-nodes-base.httpRequest" and "Block" in n["name"])
    assert block["disabled"] is True  # still switched off: the person checks the call once
    # without crossing the Approve branch the action can never be reached
    assert block["name"] not in _reach(wf, "Alert from the SIEM", skip_edge=("Approved?", 0))
    assert block["name"] in _reach(wf, "Alert from the SIEM")
    assert wf["active"] is False


@pytest.mark.parametrize("action", NEW_ACTIONS)
def test_n8n_new_actions_are_only_reachable_through_approve(client, fake_ai, fq, action):
    _, item = build(client, fake_ai, action, soar="n8n")
    wf = _n8n_checks(download(client, item).text)
    act = next(s for s in item["steps"] if s["type"] == "action")
    names = [n["name"] for n in wf["nodes"] if n["type"] == "n8n-nodes-base.httpRequest" and n.get("disabled")]
    assert names, "the action node ships switched off"
    for nm in names:
        assert nm not in _reach(wf, "Alert from the SIEM", skip_edge=("Approved?", 0)), nm
    appr = next(s for s in item["steps"] if s["type"] == "approval")
    assert appr["settings"]["default_if_no_answer"] == "reject"
    assert act["settings"]["call"]


@pytest.mark.parametrize("channel,target", [("email", "soc@example.com"), ("webhook", "https://example.com/hook")])
def test_n8n_channels_without_links_keep_the_action_manual(client, fake_ai, fq, channel, target):
    rid, data, item = generate(client, fake_ai, "n8n", channel=channel, target=target)
    text = download(client, item).text
    wf = json.loads(text)
    assert not any(n["type"] == "n8n-nodes-base.wait" for n in wf["nodes"])
    assert "MANUAL: Ask for approval." in text
    assert not any(n["name"] in ("Approved?", "Nothing was done") for n in wf["nodes"])


def _find(d, pred, path=()):
    """Every (path, node) in a Logic Apps actions tree whose node satisfies pred."""
    out = []
    for k, a in d.items():
        if pred(k, a):
            out.append((path + (k,), a))
        for sub in (a.get("actions") or {}, (a.get("else") or {}).get("actions") or {}):
            out += _find(sub, pred, path + (k,))
    return out


def _sentinel_checks(text: str, minutes: int | None = None) -> tuple[dict, dict]:
    tpl = json.loads(text)
    wf = next(r for r in tpl["resources"] if r["type"] == "Microsoft.Logic/workflows")
    d = wf["properties"]["definition"]
    assert wf["properties"]["state"] == "Disabled"
    assert "ApprovalWired" not in d["parameters"] and "$connections" in d["parameters"]
    conn = next(r for r in tpl["resources"] if r["type"] == "Microsoft.Web/connections")
    assert conn["name"] == "office365" and "authorize" in conn["properties"]["displayName"]
    assert wf["properties"]["parameters"]["$connections"]["value"]["office365"]["connectionName"] == "office365"
    assert "<FILL_IN:APPROVER_EMAIL>" in text
    mail = _find(d["actions"], lambda k, a: a.get("type") == "ApiConnectionWebhook")
    assert len(mail) == 1
    path, m = mail[0]
    assert m["inputs"]["path"] == "/approvalmail/$subscriptions"
    assert m["inputs"]["body"]["Message"]["Options"] == "Approve, Reject"
    assert m["inputs"]["body"]["NotificationUrl"] == "@{listCallbackUrl()}"
    assert m["limit"]["timeout"].startswith("PT") or m["limit"]["timeout"].startswith("P")
    if minutes is not None:
        assert m["limit"]["timeout"] == (f"PT{minutes}M" if minutes < 60 and minutes else m["limit"]["timeout"])
    gate = _find(d["actions"], lambda k, a: k.endswith("Only_if_approved"))
    assert len(gate) == 1
    gpath, g = gate[0]
    assert g["expression"] == {"equals": [f"@body('{path[-1]}')?['SelectedOption']", "Approve"]}
    assert set(g["runAfter"][path[-1]]) == {"Succeeded", "TimedOut", "Failed"}  # a timeout or failure must reach the else branch too
    assert list(g["else"]["actions"]) and all(a["type"] == "Http" for a in g["else"]["actions"].values())
    assert "NOT DONE" in json.dumps(g["else"]) and "nothing was changed" in json.dumps(g["else"])
    return d, g


@pytest.mark.parametrize("channel", list(CHAT))
def test_sentinel_ip_block_sits_inside_the_approved_branch(client, fake_ai, fq, channel):
    rid, data, item = generate(client, fake_ai, "sentinel_playbooks", channel=channel, target=CHAT[channel])
    text = download(client, item).text
    d, g = _sentinel_checks(text, item["values"]["approval_timeout_minutes"])
    blocks = _find(d["actions"], lambda k, a: a.get("type") == "Http" and "FIREWALL" in json.dumps(a))
    assert blocks
    for path, _ in blocks:
        assert any(p.endswith("Only_if_approved") for p in path), path  # never outside the approved branch
    assert any(b["name"] == "APPROVER_EMAIL" for b in item["fill_in"]) is True


@pytest.mark.parametrize("action", NEW_ACTIONS)
def test_sentinel_new_actions_only_run_after_approve(client, fake_ai, fq, action):
    _, item = build(client, fake_ai, action, soar="sentinel_playbooks")
    d, g = _sentinel_checks(download(client, item).text)
    calls = _find(d["actions"], lambda k, a: a.get("type") == "Http" and "FILL_IN" in json.dumps(a.get("inputs", {}).get("uri", ""))
                  and "NOT DONE" not in json.dumps(a))
    assert calls
    for path, _ in calls:
        if any("Notify" in p for p in path) or "when_the_check_fails" in path[-1]:
            continue  # the team message about a failed safety check may run without approval; it changes nothing
        assert any(p.endswith("Only_if_approved") for p in path), path


def test_sentinel_webhook_channel_keeps_the_switch(client, fake_ai, fq):
    rid, data, item = generate(client, fake_ai, "sentinel_playbooks", channel="webhook", target="https://example.com/hook")
    text = download(client, item).text
    tpl = json.loads(text)
    assert "ApprovalWired" in tpl["resources"][0]["properties"]["definition"]["parameters"]
    assert "APPROVER_EMAIL" not in text and "approvalmail" not in text
    assert not any(b["name"] == "APPROVER_EMAIL" for b in item["fill_in"])


@pytest.mark.parametrize("soar", ["n8n", "sentinel_playbooks", "shuffle", "tines", "splunk_soar"])
def test_approval_never_defaults_to_yes_and_no_secret_or_leftover_token(client, fake_ai, fq, soar):
    rid, data, item = generate(client, fake_ai, soar)
    text = download(client, item).text
    appr = next(s for s in item["steps"] if s["type"] == "approval")
    assert appr["settings"]["default_if_no_answer"] == "reject" and "nothing is changed" in appr["settings"]["on_timeout"]
    assert "<APPROVE_LINK>" not in text and "<REJECT_LINK>" not in text
    assert "<ALERT_FIELD" not in text and "<ALERT_PATH" not in text
    if soar not in ("n8n", "sentinel_playbooks"):
        assert "MANUAL: Ask for approval." in text or soar == "splunk_soar"  # these still keep the approval as a note (Splunk: a real prompt)


def test_tines_shuffle_actions_still_cannot_run_by_themselves(client, fake_ai, fq):
    rid, data, item = generate(client, fake_ai, "tines")
    story = json.loads(download(client, item).text)
    assert all(a["disabled"] for a in story["agents"] if "block" in a["name"].lower() and a["type"] == "Agents::HTTPRequestAgent")
    rid, data, item = generate(client, fake_ai, "shuffle")
    wf = json.loads(download(client, item).text)
    assert "NOT CONNECTED" in json.dumps(wf)
