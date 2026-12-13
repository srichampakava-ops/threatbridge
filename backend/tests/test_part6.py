"""Part 6: playbooks. Built by code from fixed templates, so nothing here needs a fake AI except the findings and the Sigma step."""
import io
import json
import zipfile

import pytest
from sqlmodel import Session

from app.core.db import get_engine
from app.extract.classify import AiResult, AiRole
from app.models.db_models import Report
from app.playbook import lookup, templates
from tests.test_part2 import ai
from tests.test_part3 import fq, upload  # noqa: F401
from tests.test_part4 import fs, questions, ready_report  # noqa: F401
from tests.test_part4b import confirmed, fw  # noqa: F401

PS_QUOTE = "The user ran powershell.exe -enc SQBFAFgA"
LATERAL = "moved from 10.0.0.5 to 10.0.0.9 using remote services"
BEACON = "the host beaconed to hxxp://evil-c2[.]ru/a"


def ids_of(client, rid):
    return {i["value_normalized"]: i["label"] for i in client.get(f"/reports/{rid}/findings").json()["iocs"]}


def make(client, fake_ai, findings, roles, channel="slack", target="#soc", action_tool=None, case_tool=None, setup=True):
    """Upload the sample report, confirm Gate 1 and (optionally) fill the playbook part of Setup. findings: callables label-map -> AiFinding."""
    fake_ai.result = AiResult(findings=[f({}) if callable(f) else f for f in findings], roles=roles)
    rid = upload(client)
    assert client.post(f"/reports/{rid}/confirm-findings").status_code == 200
    if setup:
        assert client.get(f"/reports/{rid}/setup").status_code == 200
        body = {"playbook": {"channel": channel, "channel_target": target, "action_tool": action_tool, "case_tool": case_tool}}
        assert client.put(f"/reports/{rid}/setup", json=body).status_code == 200
    return rid


def attacker_report(client, fake_ai, **kw):
    """One HIGH finding that names the outside attacker 203.0.113.50 (label i1)."""
    return make(client, fake_ai, [ai(ioc_ids=["i1"])], [AiRole(id="i1", role="attacker")], **kw)


# ---------- gates ----------

def test_generate_needs_gate_one_a_high_finding_and_a_channel(client, fake_ai, fq):
    fake_ai.result = AiResult(findings=[ai(ioc_ids=["i1"])], roles=[AiRole(id="i1", role="attacker")])
    rid = upload(client)
    assert client.post(f"/reports/{rid}/playbooks/generate").json()["detail"]["code"] == "not_confirmed"
    client.post(f"/reports/{rid}/confirm-findings")
    assert client.post(f"/reports/{rid}/playbooks/generate").json()["detail"]["code"] == "setup_incomplete"
    client.get(f"/reports/{rid}/setup")
    client.put(f"/reports/{rid}/setup", json={"playbook": {"channel": "slack"}})  # slack needs a destination
    assert client.post(f"/reports/{rid}/playbooks/generate").json()["detail"]["code"] == "setup_incomplete"


def test_only_high_findings_get_a_playbook(client, fake_ai, fq):
    med = ai(technique_id="T1021", quote=LATERAL, severity="medium", outcome="confirmed")
    rid = make(client, fake_ai, [med], [], setup=False)
    client.get(f"/reports/{rid}/setup")
    r = client.post(f"/reports/{rid}/playbooks/generate")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "nothing_to_generate"


# ---------- the action and the steps ----------

def test_attacker_ip_gives_an_ip_block_with_approval_first_and_no_secret(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai, action_tool="FortiGate")
    data = client.post(f"/reports/{rid}/playbooks/generate").json()
    assert data["ready_count"] == 1 and data["field_note"] == lookup.FIELD_NOTE
    pb = data["items"][0]
    assert pb["action"] == "ip_block" and pb["blocker"] == "your FortiGate" and pb["status"] == "ready"
    types = [s["type"] for s in pb["steps"]]
    assert types == ["trigger", "safety", "enrich", "search", "approval", "action", "verify", "undo", "record", "notify", "fallback"]
    action = next(s for s in pb["steps"] if s["type"] == "action")
    assert action["name"] == "Block the IP address in your FortiGate"
    assert action["settings"]["target"] == "<ALERT_FIELD:data.srcip>"  # from the live alert, never the report's 203.0.113.50
    assert "203.0.113.50" not in json.dumps(action) and action["settings"]["starts"] == "immediately after approval"
    approval = next(s for s in pb["steps"] if s["type"] == "approval")
    assert approval["settings"]["default_if_no_answer"] == "reject" and approval["settings"]["buttons"] is True and not approval["manual"]
    safety = next(s for s in pb["steps"] if s["type"] == "safety")
    assert "10.0.0.0/8" in safety["settings"]["never_block"] and "127.0.0.0/8" in safety["settings"]["never_block"]
    names = {b["name"] for b in pb["fill_in"]}
    assert {"ALERT_WEBHOOK_URL", "FIREWALL_URL", "FIREWALL_API_KEY", "SLACK_WEBHOOK_URL", "RULE_ID"} <= names
    assert "never approves by itself" in " ".join(pb["explanation"]) and pb["label"].startswith("Untested draft")
    # the report's IOC is context only
    enrich = next(s for s in pb["steps"] if s["type"] == "enrich")
    assert enrich["settings"]["context_only"][0]["value"] == "203.0.113.50" and enrich["manual"]


def test_alert_field_table_is_editable_and_the_note_is_exact(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai)
    pb = client.post(f"/reports/{rid}/playbooks/generate").json()["items"][0]
    f = {x["key"]: x for x in pb["fields"]}
    assert f["rule_id"]["value"] == "rule.id" and f["src_ip"]["value"] == "data.srcip" and f["src_ip"]["used"] and not f["user"]["used"]
    assert pb["field_note"] == "Field names below are the common defaults for this SIEM. If your setup stores them differently, change them here."


def test_domain_c2_gives_a_domain_block_and_ip_is_preferred(client, fake_ai, fq):
    # labels in the sample report: i1 = 203.0.113.50, i2 = the url, i3 = evil-c2.ru, i4 = 10.0.0.5
    rid = make(client, fake_ai, [ai(technique_id="T1071", quote=BEACON, ioc_ids=["i3"])], [AiRole(id="i3", role="c2")])
    assert ids_of(client, rid)["evil-c2.ru"] == "i3"
    pb = client.post(f"/reports/{rid}/playbooks/generate").json()["items"][0]
    assert pb["action"] == "domain_block"
    action = next(s for s in pb["steps"] if s["type"] == "action")
    assert action["name"] == "Block the domain in your blocking tool" and action["settings"]["target"] == "<ALERT_FIELD:data.dns.question.name>"
    assert "domain_allow_list" in next(s for s in pb["steps"] if s["type"] == "safety")["settings"]
    # both an attacker IP and a c2 domain: the IP block wins, one action only
    both = make(client, fake_ai, [ai(ioc_ids=["i1", "i3"])], [AiRole(id="i1", role="attacker"), AiRole(id="i3", role="c2")])
    got = client.post(f"/reports/{both}/playbooks/generate").json()["items"][0]
    assert got["action"] == "ip_block" and sum(1 for s in got["steps"] if s["type"] == "action") == 1


def test_victims_internal_machines_and_no_indicator_get_investigation_only(client, fake_ai, fq):
    victim = make(client, fake_ai, [ai(technique_id="T1083", ioc_ids=["i1"])], [AiRole(id="i1", role="victim")])
    pb = client.post(f"/reports/{victim}/playbooks/generate").json()["items"][0]
    assert pb["action"] == "none" and "never block targets" in pb["action_reason"]
    assert [s["type"] for s in pb["steps"]] == ["trigger", "enrich", "search", "record", "notify", "fallback"]
    none = make(client, fake_ai, [ai(technique_id="T1083")], [])
    pb = client.post(f"/reports/{none}/playbooks/generate").json()["items"][0]
    assert pb["action"] == "none" and "no indicator" in pb["action_reason"] and "No automatic action is built" in " ".join(pb["explanation"])
    # an internal address in an attacker role is not a target either
    internal = make(client, fake_ai, [ai(technique_id="T1083", quote=LATERAL, ioc_ids=["i4"])], [AiRole(id="i4", role="attacker")])
    pb = client.post(f"/reports/{internal}/playbooks/generate").json()["items"][0]
    assert pb["action"] == "none"


def test_documentation_ranges_count_as_outside_addresses():
    class I:
        kind, role, value_normalized = "ip", "attacker", "192.0.2.77"
    assert lookup.pick_action([I()])[0] == "ip_block"
    I.value_normalized = "192.168.1.5"
    assert lookup.pick_action([I()])[0] == "none"


def test_a_channel_without_buttons_makes_the_action_manual(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai, channel="email", target="soc@example.com")
    pb = client.post(f"/reports/{rid}/playbooks/generate").json()["items"][0]
    act = next(s for s in pb["steps"] if s["type"] == "action")
    ap = next(s for s in pb["steps"] if s["type"] == "approval")
    assert act["manual"] and ap["manual"] and ap["settings"]["buttons"] is False and "by hand" in " ".join(pb["explanation"])


def test_case_tool_is_optional_with_blank_url_and_key(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai, case_tool="TheHive")
    pb = client.post(f"/reports/{rid}/playbooks/generate").json()["items"][0]
    rec = next(s for s in pb["steps"] if s["type"] == "record")
    assert rec["optional"] and rec["name"] == "Record the details in TheHive"
    assert {"CASE_URL", "CASE_API_KEY"} <= {b["name"] for b in pb["fill_in"]}


def test_build_is_deterministic_and_typed_tool_names_are_kept_plain():
    assert templates.blocker_label("firewall") == "your firewall" and templates.blocker_label("pfSense") == "your pfSense"
    assert templates.blocker_label(None) == "your blocking tool" and templates.blocker_label("<script>") == "your blocking tool"


# ---------- rule ID from Stage B ----------

def test_rule_id_is_filled_from_stage_b_and_follows_the_start_number(client, fake_ai, fs, questions, fw):
    rid = confirmed(client, fake_ai, fs)
    client.put(f"/reports/{rid}/setup", json={"playbook": {"channel": "slack", "channel_target": "#soc"}})
    first = client.post(f"/reports/{rid}/playbooks/generate").json()
    pb = first["items"][0]
    assert not pb["rule_id_ready"] and "RULE_ID" in {b["name"] for b in pb["fill_in"]}  # Stage B has not converted yet
    client.post(f"/reports/{rid}/convert")
    pb = client.get(f"/reports/{rid}/playbooks").json()["items"][0]
    assert pb["rule_ids"] == ["100100"] and not pb["outdated"] and "RULE_ID" not in {b["name"] for b in pb["fill_in"]}
    assert pb["steps"][0]["settings"]["equals"] == "100100"
    client.put(f"/reports/{rid}/siem-settings", json={"wazuh_rule_id_start": 100900})
    assert client.get(f"/reports/{rid}/playbooks").json()["items"][0]["rule_ids"] == ["100900"]


# ---------- editing, versions, outdated ----------

def test_only_highlighted_values_are_editable_and_each_change_is_a_version(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai)
    pb = client.post(f"/reports/{rid}/playbooks/generate").json()["items"][0]
    url = f"/playbooks/{pb['id']}"
    out = client.patch(url, json={"fields": {"src_ip": "data.win.eventdata.sourceAddress"}, "expiry_hours": 12, "name": "Block the VPN attacker"}).json()
    assert out["version"] == 2 and out["edited_by_user"] and out["name"] == "Block the VPN attacker"
    action = next(s for s in out["steps"] if s["type"] == "action")
    assert action["settings"]["target"] == "<ALERT_FIELD:data.win.eventdata.sourceAddress>" and action["settings"]["applies_for_hours"] == 12
    assert out["history"][0]["note"] == "edited by user"
    assert client.patch(url, json={"expiry_hours": 12}).json()["version"] == 2  # same value: no new version
    assert client.patch(url, json={"steps": []}).status_code == 422
    assert client.patch(url, json={"action": "host_isolation"}).json()["detail"]["code"] == "bad_value"  # not a candidate for this finding
    assert client.patch(url, json={"fields": {"nope": "x"}}).json()["detail"]["code"] == "unknown_field"
    assert client.patch(url, json={"fields": {"src_ip": "http://evil/x"}}).json()["detail"]["code"] == "bad_value"
    assert client.patch(url, json={"expiry_hours": 0}).json()["detail"]["code"] == "bad_value"
    assert client.patch(url, json={"name": "<b>x</b>"}).json()["detail"]["code"] == "bad_value"


def test_a_setup_change_marks_it_outdated_and_generate_again_replaces_it(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai)
    pb = client.post(f"/reports/{rid}/playbooks/generate").json()["items"][0]
    client.patch(f"/playbooks/{pb['id']}", json={"expiry_hours": 6})
    client.put(f"/reports/{rid}/setup", json={"playbook": {"channel": "slack", "channel_target": "#soc", "action_tool": "pfSense"}})
    data = client.get(f"/reports/{rid}/playbooks").json()
    assert data["any_outdated"]
    assert client.patch(f"/playbooks/{pb['id']}", json={"expiry_hours": 5}).json()["detail"]["code"] == "outdated"
    assert client.get(f"/playbooks/{pb['id']}/download").json()["detail"]["code"] == "outdated"
    again = client.post(f"/reports/{rid}/playbooks/generate").json()["items"][0]
    assert again["id"] == pb["id"] and again["version"] == 3 and not again["outdated"] and again["blocker"] == "your pfSense"
    assert again["values"]["expiry_hours"] == 24 and not again["edited_by_user"]  # a rebuild starts from the defaults again
    assert [h["note"] for h in again["history"]][-1].startswith("replaced")
    assert client.post(f"/reports/{rid}/playbooks/generate").json()["items"][0]["version"] == 3  # nothing changed: kept


# ---------- exports ----------

SECRETS = ("Bearer ey", "password", "api_key=", "sk-")


def test_shuffle_file_is_valid_json_with_empty_markers_and_no_secret(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai)
    pb = client.post(f"/reports/{rid}/playbooks/generate").json()["items"][0]
    r = client.get(f"/playbooks/{pb['id']}/download")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"] and r.headers["content-disposition"].endswith('.json"')
    wf = json.loads(r.text)
    assert wf["tags"] == ["threatbridge", "untested-draft"] and len(wf["triggers"]) == 1
    labels = [a["label"] for a in wf["actions"]]
    assert labels[:2] == ["Safety checks", "Look up the indicators"] and any(l.startswith("Block the IP address") for l in labels)
    http = next(a for a in wf["actions"] if a["app_name"] == "http" and a["label"].startswith("Block"))
    params = {p["name"]: p["value"] for p in http["parameters"]}
    assert params["url"] == "<FILL_IN:FIREWALL_URL>" and "<FILL_IN:FIREWALL_API_KEY>" in params["headers"]
    assert "$exec.data.srcip" in params["body"] and "203.0.113.50" not in r.text
    # the block node is saved but NOT connected: nothing can run it until a person wires the approval in
    linked = {b["source_id"] for b in wf["branches"]} | {b["destination_id"] for b in wf["branches"]}
    assert http["id"] not in linked and len(wf["branches"]) == len(wf["actions"]) - 1 and "NOT CONNECTED" in http["description"]
    assert wf["branches"][0]["conditions"][0]["source"]["value"] == "$exec.rule.id" and wf["start"] != http["id"]
    assert "{RULE_ID}" not in r.text and "<ALERT_FIELD" not in r.text and not any(s in r.text for s in SECRETS)
    # an unresolved rule ID stays an empty marker
    assert "<FILL_IN:RULE_ID>" in r.text
    # the same playbook always exports the same bytes
    assert client.get(f"/playbooks/{pb['id']}/download").text == r.text


def test_an_unknown_soar_tool_still_gets_a_manual_build_step_list(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai)
    with Session(get_engine()) as s:
        rep = s.get(Report, rid)
        rep.soar = "some_new_tool"
        s.add(rep)
        s.commit()
    data = client.post(f"/reports/{rid}/playbooks/generate").json()
    assert data["soar_name"] == "some_new_tool" and not data["built_for_soar"] and data["items"][0]["file_kind"] == "manual_build"
    r = client.get(f"/playbooks/{data['items'][0]['id']}/download")
    assert r.headers["content-disposition"].endswith('.md"') and "Manual build for some_new_tool" in r.text and "UNTESTED" in r.text
    assert "## Fill in before use" in r.text and "FIREWALL_API_KEY" in r.text and lookup.FIELD_NOTE in r.text and "data.srcip" in r.text


def test_zip_has_a_readme_listing_every_blank_and_the_field_note(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai)
    assert client.get(f"/reports/{rid}/playbooks/download.zip").json()["detail"]["code"] == "nothing_to_download"
    client.post(f"/reports/{rid}/playbooks/generate")
    r = client.get(f"/reports/{rid}/playbooks/download.zip")
    z = zipfile.ZipFile(io.BytesIO(r.content))
    names = z.namelist()
    assert names[0] == "README.txt" and any(n.startswith("playbooks/T1059.001_") and n.endswith(".json") for n in names)
    readme = z.read("README.txt").decode()
    assert "FIREWALL_API_KEY" in readme and lookup.FIELD_NOTE in readme and "downloads only" in readme and "Shuffle workflow" in readme


def test_dropping_the_finding_hides_the_playbook_and_never_blocks_downloads(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai)
    client.post(f"/reports/{rid}/playbooks/generate")
    fid = client.get(f"/reports/{rid}/findings").json()["findings"][0]["id"]
    client.post(f"/findings/{fid}/drop")
    data = client.get(f"/reports/{rid}/playbooks").json()
    assert data["items"] == [] and not data["any_outdated"]
    assert client.get(f"/reports/{rid}/playbooks/download.zip").json()["detail"]["code"] == "nothing_to_download"
    assert client.post(f"/reports/{rid}/playbooks/generate").json()["detail"]["code"] in ("not_confirmed", "nothing_to_generate")


def test_vpn_and_network_logs_never_get_the_windows_field_names():
    from app.playbook.lookup import default_fields
    assert default_fields("wazuh", "network/vpn")["src_ip"] == "data.srcip"
    assert default_fields("wazuh", "linux/auth")["src_ip"] == "data.srcip"
    assert default_fields("wazuh", "windows/security")["src_ip"] == "data.win.eventdata.ipAddress"


def test_the_download_file_name_is_readable_by_the_browser(client):
    r = client.options("/health", headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"})
    r2 = client.get("/health", headers={"Origin": "http://localhost:3000"})
    assert "content-disposition" in r2.headers.get("access-control-expose-headers", "").lower()


def test_explanation_parts_have_a_headline_labelled_sections_and_the_same_words(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai)
    client.post(f"/reports/{rid}/playbooks/generate")
    pb = client.get(f"/reports/{rid}/playbooks").json()["items"][0]
    parts = pb["explanation_parts"]
    assert parts["summary"].startswith("Blocks the IP address from the alert after a person approves")
    labels = [s["label"] for s in parts["sections"]]
    assert labels[:2] == ["Starts when", "Looks up"] and {"Safety checks", "Approval", "If approved", "If nobody answers", "If something fails", "Notify"} <= set(labels)
    assert "Note" not in labels and "no AI wrote any step" in parts["note"]
    # the plain sentences used by the README and the exports are unchanged: the same text, in the same order
    assert [s["text"] for s in parts["sections"]] + [parts["note"]] == pb["explanation"]
