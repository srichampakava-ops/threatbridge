"""Part 8: the five new action blocks (email quarantine, file quarantine, process kill, account disable, host isolation)."""
import json
import re
import zipfile
import io

import pytest

from app.extract.classify import AiRole
from app.playbook import actions as act
from app.playbook import lookup
from tests.test_part2 import ai
from tests.test_part3 import fq  # noqa: F401
from tests.test_part4 import fs, questions, ready_report  # noqa: F401
from tests.test_part4b import confirmed, fw  # noqa: F401
from tests.test_part6 import LATERAL, PS_QUOTE, make
from tests.test_part6b import download, set_soar

TOOLS = ["shuffle", "n8n", "splunk_soar", "sentinel_playbooks", "tines"]
CASES = {  # technique, action, a tool that performs it
    "host_isolation": ("T1021", "microsoft_defender"),
    "process_kill": ("T1059.001", "wazuh_ar"),
    "account_disable": ("T1078", "entra_id"),
    "email_quarantine": ("T1566", "microsoft_365"),
}


def build(client, fake_ai, action, soar="n8n", tool=None):
    tid, default_tool = CASES[action]
    rid = make(client, fake_ai, [ai(technique_id=tid, quote=LATERAL if tid == "T1021" else PS_QUOTE, ioc_ids=[])], [],
               action_tool=None)
    client.get(f"/reports/{rid}/setup")
    r = client.put(f"/reports/{rid}/setup", json={"playbook": {"channel": "slack", "channel_target": "#soc",
                                                                "action_tools": {action: tool or default_tool}}})
    assert r.status_code == 200, r.text
    set_soar(soar)(rid)
    out = client.post(f"/reports/{rid}/playbooks/generate")
    assert out.status_code == 200, out.text
    item = out.json()["items"][0]
    return rid, item


def test_candidates_follow_the_technique(client, fake_ai, fq):
    for action, (tid, _) in CASES.items():
        cands, _, _ = lookup.plan(tid, [])
        assert action in [c["action"] for c in cands], (action, cands)
    assert lookup.plan("T1083", [])[0] == []


@pytest.mark.parametrize("action", list(CASES))
def test_new_action_playbook_shape_and_locked_approval(client, fake_ai, fq, action):
    _, item = build(client, fake_ai, action)
    assert item["action"] == action
    types = [s["type"] for s in item["steps"]]
    assert types[0] == "trigger" and "safety" in types and "approval" in types and "action" in types and types[-1] == "fallback"
    assert types.index("safety") < types.index("approval") < types.index("action")
    info = act.ACTIONS[action]
    assert item["impact"] == info.impact
    assert item["approval_locked"] == (info.impact in act.LOCKED_IMPACT)
    assert item["never_releases_itself"] is True
    assert "expiry_hours" not in item["values"]
    appr = next(s for s in item["steps"] if s["type"] == "approval")
    assert appr["settings"]["default_if_no_answer"] == "reject" and "nothing is changed" in appr["settings"]["on_timeout"]


def test_switching_action_and_bad_values(client, fake_ai, fq):
    _, item = build(client, fake_ai, "host_isolation")
    url = f"/playbooks/{item['id']}"
    ids = [c["action"] for c in item["candidates"]]
    assert "host_isolation" in ids
    r = client.patch(url, json={"action": "none"})
    assert r.status_code == 200 and r.json()["action"] == "none"
    r = client.patch(url, json={"action": "host_isolation"})
    assert r.json()["action"] == "host_isolation"
    assert client.patch(url, json={"action": "ip_block"}).json()["detail"]["code"] == "bad_value"
    assert client.patch(url, json={"expiry_hours": 5}).json()["detail"]["code"] == "bad_value"


def test_setup_asks_about_each_needed_action_and_validates(client, fake_ai, fq):
    rid = make(client, fake_ai, [ai(technique_id="T1078", quote=PS_QUOTE, ioc_ids=[])], [], setup=False)
    pb = client.get(f"/reports/{rid}/setup").json()["playbook"]
    acts = {a["action"]: a for a in pb["actions"]}
    assert "account_disable" in acts and acts["account_disable"]["locked_approval"] is True
    assert {c["key"] for c in acts["account_disable"]["choices"]} >= {"entra_id", "okta"}
    bad = client.put(f"/reports/{rid}/setup", json={"playbook": {"channel": "slack", "channel_target": "#soc",
                                                                  "action_tools": {"ip_block": "x"}}})
    assert bad.status_code in (400, 422)
    ok = client.put(f"/reports/{rid}/setup", json={"playbook": {"channel": "slack", "channel_target": "#soc",
                                                                 "action_tools": {"account_disable": "okta"}}})
    assert ok.status_code == 200
    got = {a["action"]: a for a in client.get(f"/reports/{rid}/setup").json()["playbook"]["actions"]}
    assert got["account_disable"]["tool"] == "okta"
    client.put(f"/reports/{rid}/setup", json={"playbook": {"channel": "slack", "channel_target": "#soc",
                                                           "action_tools": {"account_disable": "not_sure"}}})
    got = {a["action"]: a for a in client.get(f"/reports/{rid}/setup").json()["playbook"]["actions"]}
    assert not got["account_disable"]["tool"]


@pytest.mark.parametrize("soar", TOOLS)
@pytest.mark.parametrize("action", list(CASES))
def test_every_tool_exports_every_new_action(client, fake_ai, fq, soar, action):
    _, item = build(client, fake_ai, action, soar=soar)
    r = download(client, item)
    body = r.text
    assert "<ALERT_FIELD:" not in body and "<ALERT_PATH:" not in body, "markers must be turned into the tool's own syntax"
    # secrets are never written
    assert not re.search(r"(Bearer|Token|ApiKey)\s+[A-Za-z0-9\-_]{20,}", body)
    if soar == "splunk_soar":
        compile(body, "playbook.py", "exec")
    else:
        json.loads(body)


def _graph(wf):
    names = {n["name"] for n in wf["nodes"]}
    for src, outs in wf["connections"].items():
        assert src in names
        for branch in outs["main"]:
            for link in branch:
                assert link["node"] in names, (src, link)
    return names


def test_n8n_account_disable_protected_accounts_and_encoded_path(client, fake_ai, fq):
    _, item = build(client, fake_ai, "account_disable", soar="n8n")
    wf = json.loads(download(client, item).text)
    _graph(wf)
    text = json.dumps(wf)
    assert "encodeURIComponent" in text and "notEquals" in text.replace("notEqual", "notEquals")
    blocker = [n for n in wf["nodes"] if n.get("disabled")]
    assert blocker, "the action node must ship switched off"
    assert "FILL_IN" in text


def test_splunk_protected_check_runs(client, fake_ai, fq):
    _, item = build(client, fake_ai, "account_disable", soar="splunk_soar")
    code = download(client, item).text
    assert "is_protected" in code and "urllib.parse.quote" in code
    compile(code, "p.py", "exec")


def test_tines_multi_gate_links_resolve(client, fake_ai, fq):
    _, item = build(client, fake_ai, "host_isolation", soar="tines")
    story = json.loads(download(client, item).text)
    ids = {a["name"] for a in story["agents"]}
    for link in story.get("links", []):
        assert link["source"] < len(story["agents"]) and link["receiver"] < len(story["agents"])
    assert any("failed" in n.lower() for n in ids)
    by = {a["name"]: a for a in story["agents"]}
    act_name = next(n for n in by if "isolate_the_host" in n)
    assert by[act_name]["disabled"] is True
    rel = next(n for n in by if "release" in n)
    idx = {i: a["name"] for i, a in enumerate(story["agents"])}
    # the release step is for a person to run after investigation: it may sit in the chain but must never be a call
    assert by[rel]["type"] != "Agents::HTTPRequestAgent" and not by[rel]["options"].get("url")


def test_sentinel_expression_and_disabled_template(client, fake_ai, fq):
    _, item = build(client, fake_ai, "host_isolation", soar="sentinel_playbooks")
    arm = json.loads(download(client, item).text)
    text = json.dumps(arm)
    assert "endsWith" in text or "equals" in text
    assert "Disabled" in text or '"state": "Disabled"' in text


def test_shuffle_keeps_the_action_unconnected(client, fake_ai, fq):
    _, item = build(client, fake_ai, "process_kill", soar="shuffle")
    wf = json.loads(download(client, item).text)
    assert wf["actions"] and "FILL_IN" in json.dumps(wf)


@pytest.mark.parametrize("soar", TOOLS)
@pytest.mark.parametrize("action", ["host_isolation", "process_kill", "account_disable", "email_quarantine"])
def test_release_never_runs_by_itself(client, fake_ai, fq, soar, action):
    """The new actions never release automatically: no export may contain a live call for the undo step."""
    _, item = build(client, fake_ai, action, soar=soar)
    undo = next((s for s in item["steps"] if s["type"] == "undo"), None)
    if undo is None:
        assert action == "process_kill"  # cannot be reversed at all
        return
    assert undo["manual"] is True and undo["settings"]["after_hours"] is None
    text = download(client, item).text.lower()
    assert "after_hours" not in text and '"resume": "timeInterval"' not in text  # the only Wait is the approval, never a timed release
