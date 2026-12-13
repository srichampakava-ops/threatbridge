"""Part 6b: the n8n, Sentinel Playbooks, Tines and Splunk SOAR exporters (plus Shuffle's shared rules).

All five files are written from memory and never imported into the real tool, so these tests check what CAN be checked here:
the file parses, nothing secret is written, every private value is an empty marker, the live alert (never the report) is the source
of the target, a block can never run without the approval or switched-off safety, and typed text cannot become code or an expression.
"""
import ast
import copy
import io
import json
import re
import zipfile

import pytest
from sqlmodel import Session

from app.core.db import get_engine
from app.models.db_models import Report
from app.playbook.exporters import BUILT_FOR, READY, export, kind_text
from tests.test_part2 import ai  # noqa: F401
from tests.test_part3 import fq  # noqa: F401
from tests.test_part6 import attacker_report
from tests.test_part6 import SECRETS

TOOLS = ["shuffle", "n8n", "sentinel_playbooks", "tines", "splunk_soar"]
HOSTILE = '{{ $secrets.key }} @{outputs(\'x\')} <<secret.value>> """ \n import os; os.system("x")   \\'


def set_soar(soar):
    def go(rid):
        with Session(get_engine()) as s:
            rep = s.get(Report, rid)
            rep.soar = soar
            s.add(rep)
            s.commit()
    return go


def generate(client, fake_ai, soar, **kw):
    rid = attacker_report(client, fake_ai, **kw)
    set_soar(soar)(rid)
    data = client.post(f"/reports/{rid}/playbooks/generate").json()
    return rid, data, data["items"][0]


def download(client, item):
    r = client.get(f"/playbooks/{item['id']}/download")
    assert r.status_code == 200
    return r


# ---------- every tool ----------

def test_every_tool_has_a_ready_file_and_says_so():
    assert BUILT_FOR == set(TOOLS) == set(READY)
    for t in TOOLS:
        assert "from memory and untested" in kind_text(t)
    assert "step list to build by hand" in kind_text("something_else")


@pytest.mark.parametrize("soar", TOOLS)
def test_file_kind_extension_and_label_per_tool(client, fake_ai, fq, soar):
    rid, data, item = generate(client, fake_ai, soar)
    ext = READY[soar][1]
    assert data["built_for_soar"] is True and item["file_kind"] == "workflow" and item["file_ext"] == ext
    r = download(client, item)
    assert r.headers["content-disposition"].endswith(f'.{ext}"') and "nosniff" in r.headers["x-content-type-options"]


@pytest.mark.parametrize("soar", TOOLS)
def test_no_secret_every_marker_empty_the_alert_is_the_source_and_bytes_repeat(client, fake_ai, fq, soar):
    rid, data, item = generate(client, fake_ai, soar)
    text = download(client, item).text
    assert not any(s in text for s in SECRETS)
    assert "<FILL_IN:FIREWALL_URL>" in text and "<FILL_IN:FIREWALL_API_KEY>" in text
    assert "<FILL_IN:RULE_ID>" in text  # Stage B has no rule yet: an empty marker, never a made-up ID
    assert "{RULE_ID}" not in text and "<ALERT_FIELD" not in text
    assert "203.0.113.50" not in text  # the report's attacker address is context only, never a target
    assert "data.srcip" in text  # the target comes from the live alert field
    assert download(client, item).text == text  # same playbook, same bytes


@pytest.mark.parametrize("soar", TOOLS)
def test_the_zip_names_the_right_file_kind_and_extension(client, fake_ai, fq, soar):
    rid, data, item = generate(client, fake_ai, soar)
    z = zipfile.ZipFile(io.BytesIO(client.get(f"/reports/{rid}/playbooks/download.zip").content))
    assert any(n.startswith("playbooks/T1059.001_") and n.endswith(f".{READY[soar][1]}") for n in z.namelist())
    assert "from memory and untested" in z.read("README.txt").decode() and "step list to build by hand" not in z.read("README.txt").decode()


# ---------- n8n ----------

def n8n_file(client, fake_ai, **kw):
    rid, data, item = generate(client, fake_ai, "n8n", **kw)
    return json.loads(download(client, item).text), item


def test_n8n_workflow_is_inactive_and_the_block_node_is_off(client, fake_ai, fq):
    wf, item = n8n_file(client, fake_ai)
    assert wf["active"] is False
    by_name = {n["name"]: n for n in wf["nodes"]}
    assert len(by_name) == len(wf["nodes"])  # names are unique, connections use names
    block = next(n for n in wf["nodes"] if n["name"].startswith("Block the IP address"))
    assert block["type"] == "n8n-nodes-base.httpRequest" and block["disabled"] is True and "DISABLED" in block["notes"]
    assert block["parameters"]["url"] == "<FILL_IN:FIREWALL_URL>"
    assert "<FILL_IN:FIREWALL_API_KEY>" in json.dumps(block["parameters"]["headerParameters"])
    assert "$('Alert from the SIEM').item.json.body['data']['srcip']" in block["parameters"]["jsonBody"]
    assert wf["nodes"][0]["type"] == "n8n-nodes-base.webhook" and wf["nodes"][0]["parameters"]["httpMethod"] == "POST"


def test_n8n_connections_form_one_chain_and_a_failed_safety_check_skips_to_notify(client, fake_ai, fq):
    wf, item = n8n_file(client, fake_ai)
    names = {n["name"] for n in wf["nodes"]}
    for src, outs in wf["connections"].items():
        assert src in names
        for slot in outs["main"]:
            assert all(t["node"] in names for t in slot)
    assert wf["connections"]["Alert from the SIEM"]["main"][0][0]["node"] == "Only this rule"
    safety = next(n for n in wf["nodes"] if n["name"] == "Safety checks")
    assert safety["type"] == "n8n-nodes-base.if"
    outs = wf["connections"]["Safety checks"]["main"]
    assert outs[1][0]["node"] == "Notify the team"  # false: nothing is blocked, the team is told
    assert outs[0][0]["node"] != "Notify the team"
    rule = next(n for n in wf["nodes"] if n["name"] == "Only this rule")
    assert rule["parameters"]["conditions"]["conditions"][0]["leftValue"] == "={{ $('Alert from the SIEM').item.json.body['rule']['id'] }}"


def test_n8n_investigation_only_playbook_has_no_block_and_no_safety_node(client, fake_ai, fq):
    from app.extract.classify import AiRole
    from tests.test_part6 import make
    rid = make(client, fake_ai, [ai(technique_id="T1083", ioc_ids=[])], [])
    set_soar("n8n")(rid)
    item = client.post(f"/reports/{rid}/playbooks/generate").json()["items"][0]
    assert item["action"] == "none"
    wf = json.loads(download(client, item).text)
    assert not any(n["name"].startswith("Block") or n["name"] == "Safety checks" for n in wf["nodes"])
    assert not any(n.get("disabled") for n in wf["nodes"])


# ---------- Sentinel Playbooks ----------

def test_sentinel_template_is_disabled_and_the_block_is_gated_behind_approval_wired(client, fake_ai, fq):
    # a webhook channel cannot carry approval links, so there the approval stays a note and the ApprovalWired switch stays (chat channels: test_part9_approval.py)
    rid, data, item = generate(client, fake_ai, "sentinel_playbooks", channel="webhook", target="https://example.com/hook")
    tpl = json.loads(download(client, item).text)
    res = tpl["resources"][0]
    assert res["type"] == "Microsoft.Logic/workflows" and res["properties"]["state"] == "Disabled"
    d = res["properties"]["definition"]
    assert d["parameters"]["ApprovalWired"]["defaultValue"] is False  # off until a person wires approval in
    assert d["triggers"]["When_an_alert_arrives"]["type"] == "Request" and "<FILL_IN:ALERT_WEBHOOK_URL>" in d["triggers"]["When_an_alert_arrives"]["description"]
    cond = d["actions"]["Only_this_rule"]
    assert cond["type"] == "If" and cond["expression"] == {"equals": ["@triggerBody()?['rule']?['id']", "<FILL_IN:RULE_ID>"]}
    # the target check is real: a missing field notifies and blocks nothing
    check = cond["actions"]["s2_Only_if_the_alert_has_the_target"]
    assert check["type"] == "If" and check["expression"] == {"greater": ["@length(string(coalesce(triggerBody()?['data']?['srcip'], '')))", 0]}
    other = check["else"]["actions"]
    assert list(other) == ["s10_Notify_the_team_when_the_check_fails"] and other["s10_Notify_the_team_when_the_check_fails"]["type"] == "Http"
    acts = check["actions"]
    assert all(re.fullmatch(r"[A-Za-z0-9_]+", k) for k in acts)
    first = True
    for k, a in acts.items():  # every action runs after the one before it, in order
        assert (a["runAfter"] == {}) if first else (len(a["runAfter"]) == 1 and list(a["runAfter"])[0] in acts)
        first = False
    # without link-capable approval the block call is a note (MANUAL), never an Http action: nothing can block by itself
    assert not any(a["type"] == "Http" and "FIREWALL" in json.dumps(a) for a in acts.values())
    assert "MANUAL" in json.dumps(acts)


# ---------- Tines ----------

def test_tines_story_links_in_order_the_block_is_off_and_a_failed_check_notifies(client, fake_ai, fq):
    rid, data, item = generate(client, fake_ai, "tines")
    story = json.loads(download(client, item).text)
    ag = story["agents"]
    assert len({a["guid"] for a in ag}) == len(ag) and len({a["name"] for a in ag}) == len(ag)
    b = next(i for i, a in enumerate(ag) if a["disabled"])
    L = story["links"]
    # the switched-off block is on its own branch (a disabled action passes nothing on): the chain goes round it
    assert {"source": b - 1, "receiver": b} in L and {"source": b - 1, "receiver": b + 1} in L
    assert not any(lk["source"] == b for lk in L), "nothing hangs after the switched-off block"
    # every action except the block is reachable from the webhook through links, so the notify step always runs
    reach, todo = {0}, [0]
    while todo:
        for lk in L:
            if lk["source"] == todo[-1] and lk["receiver"] not in reach:
                reach.add(lk["receiver"]); todo.append(lk["receiver"])
        todo.pop() if todo and all(lk["receiver"] in reach for lk in L if lk["source"] == todo[-1]) else None
    assert reach == set(range(len(ag))), sorted(set(range(len(ag))) - reach)
    assert ag[0]["type"] == "Agents::WebhookAgent" and ag[0]["options"]["secret"] == "REPLACE_WITH_A_LONG_RANDOM_SECRET" and ag[0]["options"]["verbs"] == "post"
    assert story["schema_version"] == 18 and story["standard_lib_version"] == 41 and story["keep_events_for"] == 86400
    assert all(set(a) >= {"type", "name", "disabled", "description", "guid", "options", "reporting", "monitoring", "template"} for a in ag)
    assert ag[1]["options"]["rules"][0] == {"type": "field==value", "value": "<FILL_IN:RULE_ID>", "path": "<<alert_from_the_siem.body.rule.id>>"}
    block = next(a for a in ag if "block_the_ip_address" in a["name"])
    assert block["type"] == "Agents::HTTPRequestAgent" and block["disabled"] is True and "DISABLED" in block["description"]
    assert "own branch" in block["description"]
    assert block["options"]["payload"]["target"] == "<<alert_from_the_siem.body.data.srcip>>"
    assert sum(1 for a in ag if a["disabled"]) == 1
    failed = ag[-1]
    assert failed["options"]["rules"][0]["type"] == "!regex" and failed["options"]["rules"][0]["path"] == "<<alert_from_the_siem.body.data.srcip>>"
    notify = next(i for i, a in enumerate(ag) if a["name"].endswith("notify_the_team"))
    assert {"source": len(ag) - 1, "receiver": notify} in story["links"]
    assert ag[notify]["type"] == "Agents::HTTPRequestAgent" and ag[notify]["options"]["url"] == "<FILL_IN:SLACK_WEBHOOK_URL>"


# ---------- Splunk SOAR ----------

def soar_code(client, fake_ai, **kw):
    rid, data, item = generate(client, fake_ai, "splunk_soar", **kw)
    return download(client, item).text


def enclosing(tree, target_name):
    """Names of the functions that call `target_name`."""
    out = []
    for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
        for c in [n for n in ast.walk(fn) if isinstance(n, ast.Call)]:
            if isinstance(c.func, ast.Name) and c.func.id == target_name:
                out.append(fn.name)
    return out


def test_splunk_soar_code_parses_and_the_block_is_only_reachable_after_a_yes(client, fake_ai, fq):
    code = soar_code(client, fake_ai)
    tree = ast.parse(code)
    funcs = {f.name for f in tree.body if isinstance(f, ast.FunctionDef)}
    assert {"read_alert", "on_start"} <= funcs
    assert 'HTTP_ASSET = ""' in code and 'APPROVER = ""' in code  # empty on purpose: calls and the prompt fail until set
    block = next(f for f in funcs if re.fullmatch(r"step_s\d+", f) and "post data" in ast.get_source_segment(code, next(n for n in tree.body if getattr(n, "name", "") == f)) and "Authorization" in ast.get_source_segment(code, next(n for n in tree.body if getattr(n, "name", "") == f)))
    callers = enclosing(tree, block)
    assert callers and all(c.endswith("_answer") for c in callers)  # only the approval answer function can reach it
    answer = next(f for f in tree.body if getattr(f, "name", "") == callers[0])
    assert '"Yes"' in ast.get_source_segment(code, answer) and "return" in ast.get_source_segment(code, answer)
    assert "phantom.prompt2" in code and '"default"' not in code.lower().replace("default_if", "")
    assert "<FILL_IN:FIREWALL_URL>" in code and 'alert.get("data.srcip")' in code
    imports = [n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))]
    assert {getattr(a, "name", "") for i in imports for a in i.names} == {"ipaddress", "json", "phantom.rules"}


def test_splunk_soar_with_a_channel_that_has_no_buttons_never_calls_the_block(client, fake_ai, fq):
    code = soar_code(client, fake_ai, channel="email", target="soc@example.com")
    ast.parse(code)
    assert "post data" not in code and "MANUAL: Block the IP address" in code


# ---------- typed text can never become code or an expression ----------

def hostile_steps(client, fake_ai):
    rid, data, item = generate(client, fake_ai, "shuffle")
    steps = copy.deepcopy(item["steps"])
    for st in steps:
        if st["type"] != "trigger":
            st["name"] = st["name"] + " " + HOSTILE
        st["note"] = HOSTILE
        s = st["settings"]
        if st["type"] == "notify":
            s["message"] = HOSTILE
        if st["type"] == "action":
            s["call"]["body"]["comment"] = HOSTILE
    return steps, item


def run(soar, steps, item, rule_ids=None):
    return export(soar, name="Name " + HOSTILE, steps=steps, explanation=[HOSTILE], fields={}, rule_ids=rule_ids if rule_ids is not None else item["rule_ids"])


def test_n8n_typed_text_cannot_start_an_expression(client, fake_ai, fq):
    steps, item = hostile_steps(client, fake_ai)
    wf = json.loads(run("n8n", steps, item)["content"])
    block = next(n for n in wf["nodes"] if n["name"].startswith("Block the IP address"))
    body = block["parameters"]["jsonBody"]
    assert "{{ $secrets" not in body and "{ { $secrets.key } }" in body  # typed text was broken apart
    assert "{{ $('Alert from the SIEM')" in body  # our own alert reference still works
    for n in wf["nodes"]:  # an expression only starts with "=" and only we write those
        for v in json.dumps(n["parameters"]).split('"'):
            assert not (v.startswith("=") and "$secrets" in v and "{ { $secrets" not in v)
    assert "description" not in wf  # no extra top-level key; the text sits in a sticky note
    assert next(n for n in wf["nodes"] if n["name"] == "About this draft")["type"] == "n8n-nodes-base.stickyNote"


def test_sentinel_typed_text_cannot_start_an_expression(client, fake_ai, fq):
    steps, item = hostile_steps(client, fake_ai)
    out = run("sentinel_playbooks", steps, item)["content"]
    json.loads(out)
    assert not re.search(r"(?<!@)@\{outputs", out) and "@@{outputs" in out


def test_tines_typed_text_cannot_start_an_expression(client, fake_ai, fq):
    steps, item = hostile_steps(client, fake_ai)
    out = run("tines", steps, item)["content"]
    json.loads(out)
    assert "<<secret.value>>" not in out and "< <secret.value>>" in out


def test_splunk_typed_text_cannot_become_code(client, fake_ai, fq):
    steps, item = hostile_steps(client, fake_ai)
    code = run("splunk_soar", steps, item)["content"]
    tree = ast.parse(code)  # a line break or a triple quote did not break out
    assert not any(isinstance(n, ast.Name) and n.id == "os" for n in ast.walk(tree))
    assert not any(isinstance(n, ast.Attribute) and n.attr == "system" for n in ast.walk(tree))
    assert all("\n" not in line and " " not in line for line in code.split("\n") if line.lstrip().startswith("#")) and " " not in code


# ---------- several rule IDs ----------

def test_several_rule_ids_are_any_of(client, fake_ai, fq):
    rid, data, item = generate(client, fake_ai, "shuffle")
    steps = item["steps"]
    ids = ["100210", "100211"]
    n8n = json.loads(run("n8n", steps, item, ids)["content"])
    rule = next(n for n in n8n["nodes"] if n["name"] == "Only this rule")["parameters"]["conditions"]
    assert rule["combinator"] == "or" and [c["rightValue"] for c in rule["conditions"]] == ids
    sen = json.loads(run("sentinel_playbooks", steps, item, ids)["content"])
    expr = sen["resources"][0]["properties"]["definition"]["actions"]["Only_this_rule"]["expression"]
    assert [e["equals"][1] for e in expr["or"]] == ids
    tin = json.loads(run("tines", steps, item, ids)["content"])
    assert [r["value"] for r in tin["agents"][1]["options"]["rules"]] == ids
    assert "RULE_IDS = [\"100210\", \"100211\"]" in run("splunk_soar", steps, item, ids)["content"]


def test_splunk_never_block_check_really_runs_and_a_stop_notifies_the_team(client, fake_ai, fq):
    import sys, types
    code = soar_code(client, fake_ai)
    sent = []
    phantom = types.ModuleType("phantom.rules")
    phantom.comment = lambda **kw: sent.append(("comment", kw))
    phantom.act = lambda **kw: sent.append(("act", kw))
    pkg = types.ModuleType("phantom")
    pkg.rules = phantom
    old = {k: sys.modules.get(k) for k in ("phantom", "phantom.rules")}
    sys.modules["phantom"], sys.modules["phantom.rules"] = pkg, phantom
    try:
        ns: dict = {}
        exec(compile(code, "playbook", "exec"), ns)
        check = ns["is_never_block"]
        assert check("10.1.1.2") and check("127.0.0.1") and check("169.254.1.1") and check("not-an-ip") and check(None)
        assert not check("192.0.2.77") and not check("8.8.8.8")
        # the safety step refuses a private address before the approval is ever asked, and tells the team
        ns["step_s3"] = lambda container, alert: sent.append(("NEXT", None))
        ns["step_s2"]("c", {"data.srcip": "10.0.0.5"})
        assert not any(k == "NEXT" for k, _ in sent)
        assert any(k == "comment" and "never-block" in v["comment"] for k, v in sent)
        assert any(k == "act" and v["name"] == "step_s10" and "<FILL_IN:SLACK_WEBHOOK_URL>" in json.dumps(v["parameters"]) for k, v in sent)
        sent.clear()
        ns["step_s2"]("c", {"data.srcip": None})  # no target field: also a stop with a notification
        assert any(k == "act" and v["name"] == "step_s10" for k, v in sent) and not any(k == "NEXT" for k, _ in sent)
        sent.clear()
        ns["step_s2"]("c", {"data.srcip": "192.0.2.77"})
        assert sent == [("NEXT", None)]
    finally:
        for k, v in old.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v

# ---------- fix round: every listed blank is in the file, names, notify, record ----------

@pytest.mark.parametrize("soar", TOOLS)
@pytest.mark.parametrize("channel", ["slack", "email", "telegram", "webhook"])
def test_every_fill_in_the_list_names_is_written_in_the_file(client, fake_ai, fq, soar, channel):
    target = {"slack": "#soc", "email": "soc@example.com", "telegram": "-100123", "webhook": "https://example.com/hook"}[channel]
    rid, data, item = generate(client, fake_ai, soar, channel=channel, target=target, case_tool="TheHive")
    text = download(client, item).text
    assert item["fill_in"], "the list must not be empty"
    for b in item["fill_in"]:
        name = b if isinstance(b, str) else b.get("name")
        assert f"<FILL_IN:{name}>" in text, (soar, name)


@pytest.mark.parametrize("soar", TOOLS)
def test_notify_and_record_steps_are_real_and_names_are_proper(client, fake_ai, fq, soar):
    rid, data, item = generate(client, fake_ai, soar)
    text = download(client, item).text
    kinds = [st["type"] for st in item["steps"]]
    assert "notify" in kinds and "record" in kinds
    rec = next(st for st in item["steps"] if st["type"] == "record")
    assert rec["settings"]["fields"], "the record lists what it holds"
    nt = next(st for st in item["steps"] if st["type"] == "notify")
    assert "Check the approval result" in json.dumps(nt)
    assert "thehive" not in json.dumps(item["explanation"]) and "slack" not in json.dumps(item["explanation"])


def test_shuffle_block_node_is_not_connected_to_the_chain(client, fake_ai, fq):
    rid, data, item = generate(client, fake_ai, "shuffle")
    wf = json.loads(download(client, item).text)
    wf = wf.get("workflow", wf)
    block = next(st for st in item["steps"] if st["type"] == "action")
    ids = {a["id"]: a for a in wf["actions"]}
    blk = [a for a in wf["actions"] if a.get("label") == block["name"]]
    assert blk
    assert all(b["id"] not in {br["destination_id"] for br in wf.get("branches", [])} for b in blk)


# ---------- found in the owner's n8n export ----------

def test_n8n_missing_field_goes_to_the_false_branch_and_a_failed_record_does_not_stop_notify(client, fake_ai, fq):
    rid, data, item = generate(client, fake_ai, "n8n", case_tool="TheHive")
    wf = json.loads(download(client, item).text)
    by = {n["name"]: n for n in wf["nodes"]}
    for n in wf["nodes"]:
        if n["type"] == "n8n-nodes-base.if":
            assert n["parameters"]["conditions"]["options"]["typeValidation"] == "loose"  # strict would error on a missing field
    rec = next(n for n in wf["nodes"] if n["name"].startswith("Record the details"))
    assert rec["onError"] == "continueRegularOutput"
    assert "onError" not in by["Notify the team"] and not any("onError" in n for n in wf["nodes"] if n.get("disabled"))
    sticky = by["About this draft"]["parameters"]["content"]
    assert "IN THIS FILE" in sticky and "APPROVAL" in sticky and "switched off" in sticky  # the approval is now a real wait in n8n


@pytest.mark.parametrize("soar", TOOLS)
def test_every_note_only_step_says_manual_and_starts_with_a_capital(client, fake_ai, fq, soar):
    rid, data, item = generate(client, fake_ai, soar)
    text = download(client, item).text
    names = ["Look up the indicators", "Check that the block took effect"]
    if soar not in ("n8n", "sentinel_playbooks"):  # those two turn the approval into a real wait (see test_part9_approval.py)
        names.insert(0, "Ask for approval")
    for name in names:
        assert f"MANUAL: {name}." in text, (soar, name)
    assert ". approval through" not in text and ". remove the block" not in text and ". report indicators" not in text


def test_sentinel_notify_runs_even_when_the_case_record_fails(client, fake_ai, fq):
    rid, data, item = generate(client, fake_ai, "sentinel_playbooks", case_tool="TheHive")
    tpl = json.loads(download(client, item).text)
    inner = tpl["resources"][0]["properties"]["definition"]["actions"]["Only_this_rule"]["actions"]
    flat = {}
    def walk(d):
        for k, v in d.items():
            flat[k] = v
            for key in ("actions",):
                if isinstance(v.get(key), dict):
                    walk(v[key])
    walk(inner)
    notify = next(v for k, v in flat.items() if "Notify" in k and "when_the_check_fails" not in k)
    assert "Failed" in next(iter(notify["runAfter"].values()))


def test_sentinel_text_starting_with_a_bracket_cannot_become_an_arm_expression(client, fake_ai, fq):
    """ARM evaluates a string that starts with '[' (e.g. "[listKeys(...)]"). Typed text must come out as '[[' (a plain '[')."""
    rid, data, item = generate(client, fake_ai, "sentinel_playbooks")
    steps = copy.deepcopy(item["steps"])
    evil = "[listKeys(resourceId('Microsoft.Storage/storageAccounts','x'),'2021-01-01').keys[0].value]"
    for st in steps:
        if st["type"] == "record":  # no case tool: a Compose note whose text starts with the step name
            st["name"] = evil
    tpl = json.loads(export("sentinel_playbooks", name=evil, steps=steps, explanation=[evil], fields={}, rule_ids=item["rule_ids"])["content"])
    seen = []

    def walk(v, path=""):
        if isinstance(v, str):
            seen.append((path, v))
        elif isinstance(v, list):
            [walk(x, path) for x in v]
        elif isinstance(v, dict):
            [walk(x, path + "/" + k) for k, x in v.items()]
    walk(tpl)
    ours = {"/resources/name", "/resources/location", "/parameters/PlaybookName/defaultValue",
            "/resources/dependsOn", "/resources/properties/api/id", "/resources/properties/parameters/$connections/value/office365/connectionId",
            "/resources/properties/parameters/$connections/value/office365/id"}  # the approval email's connection (Slack default channel)
    for path, v in seen:
        if v.startswith("[") and path not in ours:
            assert v.startswith("[["), (path, v)  # only our own resource name / location are real expressions
    assert any(v.startswith("[[listKeys") for _p, v in seen)
    assert tpl["resources"][0]["name"] == "[parameters('PlaybookName')]"


def test_tines_webhook_path_is_a_plain_hex_id_and_the_secret_is_obviously_a_placeholder(client, fake_ai, fq):
    rid, data, item = generate(client, fake_ai, "tines")
    story = json.loads(download(client, item).text)
    opts = story["agents"][0]["options"]
    assert re.fullmatch(r"[0-9a-f]{32}", opts["path"]) and opts["secret"].startswith("REPLACE_WITH")


# ---------- Splunk SOAR: the whole chain, run with a stub that answers like the engine ----------

def splunk_alert(code, target="198.51.100.23"):
    rule_field = re.search(r'alert\.get\("([^"]+)"\) not in RULE_IDS', code).group(1)
    ns_fields = ast.literal_eval(re.search(r"^ALERT_FIELDS = (\[.*?\])", code, re.M).group(1))
    rules = ast.literal_eval(re.search(r"^RULE_IDS = (\[.*?\])", code, re.M).group(1))
    target_field = next(f for f in ns_fields if f != rule_field)
    return {rule_field: rules[0], target_field: target}


def run_splunk_chain(code, answer, act_ok=lambda name: True, alert=None):
    """Execute the generated playbook against a stub `phantom` that calls every callback the way the engine does."""
    import sys, types
    log = []
    rules = types.ModuleType("phantom.rules")
    pending = []

    def act(**kw):
        log.append(("act", kw["name"], kw["parameters"]))
        pending.append(lambda: kw["callback"](action=kw["name"], success=act_ok(kw["name"]), container="c", results=[]) if kw.get("callback") else None)

    def prompt2(**kw):
        log.append(("prompt2", kw["name"], kw["message"]))
        pending.append(lambda: kw["callback"](action=kw["name"], success=answer is not None, container="c", results=[{"answer": answer}]))

    def collect2(container=None, datapath=None, action_results=None):
        if datapath[0].startswith("artifact:"):
            f = datapath[0].split(".cef.", 1)[1]
            return [[(alert or {}).get(f)]]
        return [[action_results[0]["answer"]]] if action_results and action_results[0]["answer"] is not None else []

    rules.act, rules.prompt2, rules.collect2 = act, prompt2, collect2
    rules.comment = lambda **kw: log.append(("comment", kw["comment"]))
    rules.debug = lambda *a, **k: log.append(("debug",))
    pkg = types.ModuleType("phantom")
    pkg.rules = rules
    old = {k: sys.modules.get(k) for k in ("phantom", "phantom.rules")}
    sys.modules["phantom"], sys.modules["phantom.rules"] = pkg, rules
    try:
        ns: dict = {}
        exec(compile(code, "playbook", "exec"), ns)
        ns["APPROVER"], ns["HTTP_ASSET"] = "analyst", "http"
        rule = ns["RULE_IDS"][0]
        ns["read_alert"] = (lambda c, _orig=ns["read_alert"]: {**{f: (alert or {}).get(f) for f in ns["ALERT_FIELDS"]}})
        ns["on_start"]("c")
        for _ in range(60):
            if not pending:
                break
            pending.pop(0)()
        return log, ns
    finally:
        for k, v in old.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def test_splunk_chain_yes_blocks_then_verifies_records_and_notifies_in_order(client, fake_ai, fq):
    code = soar_code(client, fake_ai, case_tool="TheHive")
    log, ns = run_splunk_chain(code, "Yes", alert=splunk_alert(code))
    prompts = [e for e in log if e[0] == "prompt2"]
    assert len(prompts) == 1 and "blocking" in prompts[0][2]
    acts = [(e[1], json.dumps(e[2])) for e in log if e[0] == "act"]
    names = [n for n, _ in acts]
    block = next(i for i, (_, p) in enumerate(acts) if "duration_hours" in p and "198.51.100.23" in p)
    record = next(i for i, (_, p) in enumerate(acts) if "<FILL_IN:CASE_URL>" in p)
    notify = next(i for i, (_, p) in enumerate(acts) if "Check the approval result" in p)
    assert block < record < notify == len(acts) - 1, names


def test_splunk_chain_no_or_no_answer_never_blocks_and_still_notifies(client, fake_ai, fq):
    code = soar_code(client, fake_ai, case_tool="TheHive")
    for answer in ("No", None, "maybe"):
        log, _ = run_splunk_chain(code, answer, alert=splunk_alert(code))
        acts = [json.dumps(e[2]) for e in log if e[0] == "act"]
        assert not any("duration_hours" in p for p in acts), (answer, acts)  # the block call was never made
        assert any("Check the approval result" in p for p in acts), "the team is notified"
        assert any(e[0] == "comment" and "nothing was blocked" in e[1] for e in log)


def test_splunk_a_missing_target_or_a_private_address_stops_before_the_prompt_and_notifies(client, fake_ai, fq):
    code = soar_code(client, fake_ai, case_tool="TheHive")
    for target in (None, "10.0.0.5", "127.0.0.1"):
        log, _ = run_splunk_chain(code, "Yes", alert=splunk_alert(code, target))
        assert not any(e[0] == "prompt2" for e in log) and any("Check the approval result" in json.dumps(e[2]) for e in log if e[0] == "act")


def test_splunk_failed_case_record_still_notifies(client, fake_ai, fq):
    code = soar_code(client, fake_ai, case_tool="TheHive")
    log, _ = run_splunk_chain(code, "Yes", act_ok=lambda name: False if name.endswith("_s9") or "s9" in name else True, alert=splunk_alert(code))
    acts = [json.dumps(e[2]) for e in log if e[0] == "act"]
    assert any("<FILL_IN:CASE_URL>" in p for p in acts) and any("Check the approval result" in p for p in acts)
    assert any(e[0] == "comment" and "failed" in e[1] for e in log)
