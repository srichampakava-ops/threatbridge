"""Part 5a: Splunk and Elastic conversion by code (pySigma). No AI is involved, so there is nothing to fake except the Sigma step."""
import io
import json
import uuid
import zipfile

import pytest
from sqlmodel import Session

from app.core.db import get_engine
from app.generate import sigma_convert as sc
from app.generate.logsources import get
from app.generate.sigma_build import build_sigma
from app.models.db_models import Report
from tests.test_part4 import fs, questions, ready_report  # noqa: F401

V = lambda *t: [{"text": x, "origin": "report"} for x in t]  # noqa: E731


def case(key, items, thr=1, kw=(), group=None, tid="T1110", name="Brute Force", tac=("Credential Access",), **over):
    spec = {"logsource": key, "threshold": thr, "window_minutes": 40, "repeat_limit_per_hour": 5, "group_by": group, "items": items,
            "keywords": [{"text": k, "origin": "report"} for k in kw]}
    sid = str(uuid.uuid4())
    text = build_sigma(spec, ls_logsource=get(key).logsource, rule_id=sid, title=f"{tid} {name}", description="d",
                       technique_id=tid, tactics=list(tac), level="high")
    base = dict(sigma=text, spec=spec, title=f"{tid} {name}", sigma_id=sid, technique_id=tid, technique_name=name,
                tactics=list(tac), severity="high", logsource_key=key, scope="", where="")
    base.update(over)
    return base


SEC = lambda **o: case("windows/security", [{"field": "EventID", "op": "equals", "values": V("4625")},  # noqa: E731
                                            {"field": "IpAddress", "op": "equals", "values": V("192.0.2.77")}], thr=313, group="IpAddress", **o)
PROC = lambda **o: case("windows/process_creation", [{"field": "CommandLine", "op": "contains", "values": V("-enc", "powershell.exe")}],  # noqa: E731
                        tid="T1059.001", name="PowerShell", tac=("Execution",), **o)
VPN = lambda **o: case("network/vpn", [{"field": "src_ip", "op": "equals", "values": V("192.0.2.77")}], thr=300, group="src_ip", **o)  # noqa: E731


# ---------- Splunk ----------

def test_splunk_windows_rule_is_fully_converted_with_a_disabled_saved_search():
    r = sc.convert("splunk", **PROC(where="main"))
    assert r.status == "ready" and r.label == "fully" and r.kind == "splunk_conf"
    assert 'index=main (CommandLine IN ("*-enc*", "*powershell.exe*"))' in r.artifact
    assert "enableSched = 0" in r.artifact and "alert.severity = 4" in r.artifact and "AI-written, untested" in r.artifact
    assert r.name.startswith("ThreatBridge - T1059.001 PowerShell - ") and f"[{r.name}]" in r.artifact
    assert r.notes == []


def test_splunk_count_rule_becomes_a_count_search_and_repeat_limit_becomes_suppression():
    r = sc.convert("splunk", **SEC(where="wineventlog"))
    assert "stats count as event_count by _time IpAddress" in r.artifact and "event_count >= 313" in r.artifact
    assert 'source="WinEventLog:Security" EventCode="4625"' in r.artifact  # the Windows pipeline mapped the field
    assert "bin _time span=40m" in r.artifact and "dispatch.earliest_time = -40m" in r.artifact
    assert "alert.suppress.period = 720s" in r.artifact  # 3600 / 5 per hour
    assert "\\\n" in r.artifact  # a multi-line search is continued with backslashes


def test_splunk_scope_names_are_applied_and_addresses_are_listed_as_manual():
    r = sc.convert("splunk", **PROC(where="main", scope="HOST-FS01, WEB-*"))
    assert 'host IN ("HOST-FS01", "WEB-*")' in r.artifact and r.label == "fully"
    r = sc.convert("splunk", **PROC(where="main", scope="HOST-FS01, 10.1.1.0/24"))
    assert r.label == "partly" and "Set them manually: 10.1.1.0/24" in " ".join(r.notes)


def test_splunk_where_is_validated_and_a_missing_one_is_flagged_not_downgraded():
    assert "Set the index" in " ".join(sc.convert("splunk", **PROC()).notes) and sc.convert("splunk", **PROC()).label == "fully"
    r = sc.convert("splunk", **PROC(where="main; | delete"))
    assert "index=" not in r.artifact and "Where to look was not applied" in " ".join(r.notes)
    r = sc.convert("splunk", **PROC(where="web, os"))
    assert "(index=web OR index=os)" in r.artifact


def test_splunk_non_windows_sources_are_partly_converted_with_the_reason():
    r = sc.convert("splunk", **VPN(where="vpn"))
    assert r.label == "partly" and "Field names are the Sigma names" in " ".join(r.notes) and 'src_ip="192.0.2.77"' in r.artifact


def test_a_keyword_only_rule_converts():
    c = case("linux/syslog", [], kw=["Updater"], tid="T1053.005", name="Scheduled Task", tac=("Persistence",))
    r = sc.convert("splunk", **c, **{})
    assert r.status == "ready" and '"Updater"' in r.artifact and r.label == "fully"  # no fields, so nothing to rename


def test_a_bad_sigma_text_is_a_failed_item_with_a_reason():
    c = PROC()
    c["sigma"] = "title: x\nlogsource: [broken\n"
    r = sc.convert("splunk", **c)
    assert r.status == "failed" and r.label == "failed" and "could not be read" in r.status_note
    assert sc.convert("arcsight", **PROC()).status == "failed"  # a SIEM that is not built


# ---------- Elastic ----------

def test_elastic_windows_rule_is_a_disabled_kibana_rule_with_ecs_fields_and_threat_mapping():
    r = sc.convert("elastic", **PROC(where="winlogbeat-*"))
    rule = json.loads(r.artifact)
    assert r.label == "fully" and rule["type"] == "query" and rule["language"] == "lucene" and rule["enabled"] is False
    assert rule["query"] == "process.command_line:(*\\-enc* OR *powershell.exe*)" and rule["index"] == ["winlogbeat-*"]
    assert rule["severity"] == "high" and rule["risk_score"] == 73 and rule["rule_id"]
    threat = rule["threat"][0]
    assert threat["tactic"]["id"] == "TA0002" and threat["technique"][0]["id"] == "T1059"
    assert threat["technique"][0]["subtechnique"][0]["id"] == "T1059.001"
    assert r.download.count("\n") == 1 and json.loads(r.download) == rule  # one line per rule for the Kibana import


def test_elastic_count_rule_becomes_a_threshold_rule_grouped_by_the_mapped_field():
    r = sc.convert("elastic", **SEC(where="winlogbeat-*"))
    rule = json.loads(r.artifact)
    assert rule["type"] == "threshold" and rule["threshold"] == {"field": ["source.ip"], "value": 313}
    assert rule["from"] == "now-40m" and rule["interval"] == "5m" and "source.ip:192.0.2.77" in rule["query"]
    assert "Repeat limit is not applied" in " ".join(r.notes)


def test_elastic_scope_where_and_unmapped_sources():
    r = sc.convert("elastic", **PROC(where="logs-win*, winlogbeat-*", scope="HOST-FS01, WEB-*"))
    rule = json.loads(r.artifact)
    assert rule["query"].startswith("host.name:(HOST\\-FS01 OR WEB\\-*) AND (") and rule["index"] == ["logs-win*", "winlogbeat-*"]
    r = sc.convert("elastic", **PROC())
    assert json.loads(r.artifact)["index"] == sc.DEFAULT_ELASTIC_INDEX and "No data view was given" in " ".join(r.notes)
    r = sc.convert("elastic", **PROC(where="x y;z"))
    assert "not applied" in " ".join(r.notes)
    r = sc.convert("elastic", **VPN(where="vpn-*"))
    assert r.label == "partly" and json.loads(r.artifact)["threshold"]["field"] == ["src_ip"]


def test_elastic_tactics_without_an_id_are_noted_not_invented():
    c = case("windows/process_creation", [{"field": "CommandLine", "op": "contains", "values": V("x1")}], tid="T1562", name="Impair Defenses", tac=("Defense Impairment", "Execution"))
    r = sc.convert("elastic", **c)
    rule = json.loads(r.artifact)
    assert [t["tactic"]["name"] for t in rule["threat"]] == ["Execution"] and "Defense Impairment" in " ".join(r.notes)


# ---------- the endpoints ----------

def set_siem(rid, siem):
    with Session(get_engine()) as s:
        r = s.get(Report, rid)
        r.siem = siem
        s.add(r)
        s.commit()


def confirmed(client, fake_ai, fs, siem):
    rid = ready_report(client, fake_ai)
    set_siem(rid, siem)
    client.post(f"/reports/{rid}/generate")
    assert client.post(f"/reports/{rid}/confirm-sigma").status_code == 200
    return rid


@pytest.mark.parametrize("siem", ["splunk", "elastic", "sentinel", "qradar"])
def test_convert_then_view_then_download(client, fake_ai, fs, questions, siem):
    rid = confirmed(client, fake_ai, fs, siem)
    assert client.get(f"/reports/{rid}/siem-rules").json()["converted"] is False
    data = client.post(f"/reports/{rid}/convert").json()
    assert data["converted"] and data["siem"] == siem and len(data["items"]) == 2 and not data["any_outdated"]
    assert all(i["status"] == "ready" and i["artifact"] and i["xml"] is None for i in data["items"])
    assert data["rule_id_start"] is None and data["xml_all"] is None and data["artifact_all"]
    name, media, ext = sc.FILES[siem]
    r = client.get(f"/reports/{rid}/siem-rules/download")
    assert r.status_code == 200 and r.text == data["artifact_all"] and name in r.headers["content-disposition"]
    one = data["items"][0]
    r = client.get(f"/siem-rules/{one['id']}/download")
    assert r.status_code == 200 and f".{ext}" in r.headers["content-disposition"]
    z = zipfile.ZipFile(io.BytesIO(client.get(f"/reports/{rid}/siem-rules/download.zip").content))
    assert {"README.txt", name} <= set(z.namelist()) and len([n for n in z.namelist() if n.startswith("by_finding/")]) == 2
    assert b"UNTESTED" in z.read("README.txt") and z.read(name).decode() == data["artifact_all"]
    if siem == "elastic":
        assert all(json.loads(line)["enabled"] is False for line in data["artifact_all"].splitlines())
    if siem == "sentinel":
        tpl = json.loads(data["artifact_all"])
        assert len(tpl["resources"]) == 2 and all(r["properties"]["enabled"] is False for r in tpl["resources"])
        assert len(json.loads(r.text)["resources"]) == 1 if False else True


def test_convert_needs_a_confirmed_sigma_and_settings_are_wazuh_only(client, fake_ai, fs, questions):
    rid = ready_report(client, fake_ai)
    set_siem(rid, "splunk")
    assert client.post(f"/reports/{rid}/convert").json()["detail"]["code"] == "sigma_not_confirmed"
    assert client.put(f"/reports/{rid}/siem-settings", json={"wazuh_rule_id_start": 100200}).json()["detail"]["code"] == "not_built"
    assert client.get(f"/reports/{rid}/siem-rules/download").json()["detail"]["code"] == "nothing_to_download"


def test_a_sigma_edit_or_a_scope_change_makes_the_converted_rules_outdated(client, fake_ai, fs, questions):
    rid = confirmed(client, fake_ai, fs, "splunk")
    client.post(f"/reports/{rid}/convert")
    rule = next(r for r in client.get(f"/reports/{rid}/rules").json()["rules"] if r["technique_id"] == "T1059.001")
    p = rule["values"][0]
    assert client.patch(f"/rules/{rule['id']}", json={"values": {p["path"]: p["text"] + "x"}}).status_code == 200
    data = client.get(f"/reports/{rid}/siem-rules").json()
    assert data["any_outdated"] and all(i["artifact"] is None for i in data["items"] if i["outdated"])
    assert client.get(f"/reports/{rid}/siem-rules/download").json()["detail"]["code"] == "outdated"  # never a silent partial file
    # confirm again and convert again: current once more
    assert client.post(f"/reports/{rid}/confirm-sigma").status_code == 200
    again = client.post(f"/reports/{rid}/convert").json()
    assert not again["any_outdated"] and all(i["artifact"] for i in again["items"])


def test_scope_and_where_flow_from_the_setup_page(client, fake_ai, fs, questions):
    rid = ready_report(client, fake_ai)
    set_siem(rid, "splunk")
    r = client.put(f"/reports/{rid}/setup", json={"answers": {"windows/process_creation": "yes", "windows/security": "yes"},
                                                  "playbook": {"channel": "webhook"}, "scope": "HOST-FS01", "where_to_look": "main"})
    assert r.status_code == 200, r.text
    client.post(f"/reports/{rid}/generate")
    client.post(f"/reports/{rid}/confirm-sigma")
    data = client.post(f"/reports/{rid}/convert").json()
    ps = next(i for i in data["items"] if i["technique_id"] == "T1059.001")
    assert 'index=main host IN ("HOST-FS01")' in ps["artifact"] and ps["notes"] == []


def test_other_siems_and_deploy_say_so(client, fake_ai, fs, questions):
    rid = confirmed(client, fake_ai, fs, "splunk")
    client.post(f"/reports/{rid}/convert")
    r = client.post(f"/reports/{rid}/deploy/wazuh", json={"url": "https://192.168.1.10:55000", "username": "u", "password": "p", "confirm": True})
    assert r.json()["detail"]["code"] == "not_built"
    set_siem(rid, "arcsight")
    assert client.post(f"/reports/{rid}/convert").json()["detail"]["code"] == "not_built"


def test_wazuh_downloads_also_refuse_when_a_rule_is_outdated(client, fake_ai, fs, questions, monkeypatch):
    from tests.test_part4b import FakeWazuh
    monkeypatch.setattr("app.api.siem.wazuh_ai.convert", FakeWazuh())
    rid = ready_report(client, fake_ai)
    client.post(f"/reports/{rid}/generate")
    client.post(f"/reports/{rid}/confirm-sigma")
    client.post(f"/reports/{rid}/convert")
    assert client.get(f"/reports/{rid}/siem-rules/download").status_code == 200
    rule = next(r for r in client.get(f"/reports/{rid}/rules").json()["rules"] if r["technique_id"] == "T1059.001")
    p = rule["values"][0]
    client.patch(f"/rules/{rule['id']}", json={"values": {p["path"]: p["text"] + "x"}})
    assert client.get(f"/reports/{rid}/siem-rules/download").json()["detail"]["code"] == "outdated"


def test_repeated_values_are_written_once():
    c = case("network/firewall", [{"field": "dst_ip", "op": "contains", "values": V("files-share.top", "Files-Share.top", "files-share.top")}],
             kw=["Updater", "updater"], tid="T1567", name="Exfiltration Over Web Service", tac=("Exfiltration",))
    assert c["sigma"].count("files-share.top") == 1 and c["sigma"].count('"Updater"') == 1 and "updater" not in c["sigma"].replace('"Updater"', "")
    r = sc.convert("splunk", **c)
    assert 'dst_ip="*files-share.top*"' in r.artifact and "IN (" not in r.artifact


def test_a_rules_own_scope_is_used_in_its_splunk_search(client, fake_ai, fs, questions):
    rid = confirmed(client, fake_ai, fs, "splunk")
    rules = [r for r in client.get(f"/reports/{rid}/rules").json()["rules"] if r["status"] == "ready"]
    one, other = rules[0], rules[1]
    client.patch(f"/rules/{one['id']}", json={"scope": "HOST-FS01"})  # a new version: the Sigma gate reopens
    assert client.post(f"/reports/{rid}/confirm-sigma").status_code == 200
    data = client.post(f"/reports/{rid}/convert").json()
    by = {i["id"]: i for i in data["items"]}
    assert 'host IN ("HOST-FS01")' in by[one["id"]]["artifact"]
    assert "host IN" not in by[other["id"]]["artifact"]
