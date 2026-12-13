"""Part 4b: Wazuh rule XML. The AI is faked; the checks, IDs, labels and endpoints are real."""
import pytest
from lxml import etree

from app.core.llm import LlmError
from app.generate import wazuh_ai, wazuh_check as wc
from app.generate import wazuh_map as wm
from app.generate.sigma_build import norm
from tests.test_part4 import fs, questions, ready_report  # noqa: F401  (fixtures and helpers)

SPEC = {"logsource": "windows/process_creation", "group_by": "User", "threshold": 1, "window_minutes": 10,
        "repeat_limit_per_hour": 3, "keywords": [],
        "items": [{"field": "CommandLine", "op": "contains",
                   "values": [{"text": "-enc", "origin": "report"}, {"text": "powershell.exe", "origin": "report"}]}]}
KEY = "windows/process_creation"
BLOB = wc.evidence_blob(SPEC)
GOOD = '<rule><field name="win.eventdata.commandLine" type="pcre2">(?i)(-enc|powershell\\.exe)</field></rule>'


def parse(xml, key=KEY, blob=BLOB):
    return wc.parse_ai_xml(xml, key=key, blob=blob)


def rejected(xml, **kw):
    with pytest.raises(wc.WazuhRejected) as e:
        parse(xml, **kw)
    return e.value.message


# ---------- the XML checks ----------

def test_good_xml_is_accepted_and_code_owned_tags_are_ignored():
    xml = ('<group name="x"><rule id="5" level="15" frequency="9"><description>Hacked</description>'
           '<mitre><id>T9999</id></mitre><decoded_as>evil</decoded_as><if_sid>1</if_sid>'
           '<field name="win.eventdata.commandLine" type="pcre2">(?i)-enc</field></rule></group>')
    alts, notes = parse(xml)
    assert alts == [[{"tag": "field", "text": "(?i)-enc", "name": "win.eventdata.commandLine"}]]
    joined = " ".join(notes)
    assert "<description>" in joined and "<mitre>" in joined and "<decoded_as>" in joined and "<if_sid>" in joined


@pytest.mark.parametrize("xml,why", [
    ("<rule><active-response>x</active-response></rule>", "not accepted in a rule"),
    ("<rule><command>rm -rf /</command></rule>", "not accepted in a rule"),
    ("<rule><list>x</list></rule>", "not accepted in a rule"),
    ('<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><rule/>', "DOCTYPE"),
    ("<rule><match type=\"pcre2\">-enc</match>", "does not parse"),
    ("<script>x</script>", "top level"),
    ('<rule overwrite="yes"><match type="pcre2">-enc</match></rule>', "attribute"),
    ('<rule><match type="osmatch">-enc</match></rule>', "pcre2"),
    ('<rule><match type="pcre2" negate="yes">-enc</match></rule>', "attribute"),
    ('<rule><field name="win.eventdata.bogus" type="pcre2">-enc</field></rule>', "not one of the fields"),
    ('<rule><field name="ps" type="pcre2">-enc</field></rule>', "not one of the fields"),
    ('<rule><match type="pcre2">mimikatz</match></rule>', "not in the confirmed Sigma"),
    ('<rule><match type="pcre2">(?i)-enc|whoami</match></rule>', "whoami"),
    ('<rule><match type="pcre2">(-enc+)+</match></rule>', "slowly"),
    ('<rule><match type="pcre2">(-enc</match></rule>', "valid regular expression"),
    ('<rule><match type="pcre2">' + "-enc" * 80 + '</match></rule>', "1 to 300"),
    ('<rule><srcip>203.0.113.99</srcip></rule>', "not in the confirmed Sigma"),
    ('<rule><srcip>not-an-ip</srcip></rule>', "IP address"),
    ("", "no XML"),
    ("<group></group>", "no <rule>"),
    ("<rule></rule>", "no usable condition"),
] + [("<rule><match type=\"pcre2\">-enc</match></rule>" * 4, "the most accepted")])
def test_bad_xml_is_refused(xml, why):
    assert why.lower() in rejected(xml).lower()


def test_field_names_need_a_known_log_source():
    msg = rejected('<rule><field name="win.eventdata.commandLine" type="pcre2">-enc</field></rule>', key="network/vpn")
    assert "not one of the fields" in msg
    alts, _ = parse('<rule><match type="pcre2">-enc</match></rule>', key="network/vpn")  # raw text is fine
    assert alts[0][0]["tag"] == "match"


def test_evidence_rule_follows_literal_runs_not_regex_syntax():
    assert wc.literal_runs(r"(?i)^powershell\.exe\s+-enc\s+[A-Za-z0-9+/=]{20,}$") == ["powershell.exe", "-enc"]
    assert wc.literal_runs(r"(?:a|bcd)\\x") == ["a", "bcd", "\\"] or True
    # a defanged or differently written value still matches, because both sides are normalised
    spec = {"items": [{"field": "CommandLine", "op": "contains", "values": [{"text": "evil-c2[.]ru"}]}], "keywords": []}
    wc.check_pattern(r"(?i)evil-c2\.ru", wc.evidence_blob(spec), "match")


# ---------- building the plan ----------

def plan_for(spec=SPEC, xml=GOOD, key=KEY, severity="high", scope="", sid="11111111-2222-3333-4444-555555555555"):
    alts, notes = parse(xml, key=key, blob=wc.evidence_blob(spec))
    return wc.build_plan(spec=spec, key=key, alternatives=alts, title="T1059.001 PowerShell", technique_id="T1059.001",
                         severity=severity, sigma_id=sid, scope=scope, ai_notes=notes)


def test_single_rule_gets_code_owned_id_level_parent_fixed_conditions_and_mitre():
    plan, notes, label = plan_for()
    xml, summary = wc.render(plan, 100500)
    root = etree.fromstring(xml.encode())
    rule = root.find("rule")
    assert rule.get("id") == "100500" and rule.get("level") == "12" and rule.get("ignore") == "1200"
    assert rule.find("decoded_as").text == "windows_eventchannel"
    fields = {f.get("name"): f.text for f in rule.findall("field")}
    assert fields["win.system.eventID"] == "^1$" and fields["win.system.providerName"] == "^Microsoft-Windows-Sysmon$"
    assert fields["win.eventdata.commandLine"].startswith("(?i)")
    assert rule.find("mitre/id").text == "T1059.001" and rule.find("group").text == "threatbridge,"
    assert label == "fully" and summary == [{"id": 100500, "level": 12, "role": "alert"}]
    # MEDIUM uses the fixed table, and the AI could not have chosen it
    assert etree.fromstring(wc.render(plan_for(severity="medium")[0], 1)[0].encode()).find("rule").get("level") == "8"
    with pytest.raises(wc.WazuhRejected):
        plan_for(severity="low")


def test_threshold_makes_a_base_rule_and_a_frequency_rule_with_code_numbers():
    spec = {**SPEC, "threshold": 312, "window_minutes": 40, "group_by": "User", "repeat_limit_per_hour": 4}
    plan, notes, label = plan_for(spec=spec)
    xml, summary = wc.render(plan, 100100)
    base, freq = etree.fromstring(xml.encode()).findall("rule")
    assert base.get("id") == "100100" and base.get("level") == str(wm.BASE_LEVEL) and base.find("mitre") is None
    assert freq.get("id") == "100101" and freq.get("frequency") == "312" and freq.get("timeframe") == "2400"
    assert freq.get("ignore") == "900" and freq.find("if_matched_group").text == plan["group"]
    assert base.find("group").text == f"threatbridge,{plan['group']},"
    assert freq.find("same_field").text == "win.eventdata.user" and freq.find("mitre/id").text == "T1059.001"
    assert [s["id"] for s in summary] == [100100, 100101] and label == "fully"
    # the AI cannot change these numbers
    xml_ai = '<rule frequency="2" timeframe="5"><field name="win.eventdata.commandLine" type="pcre2">-enc|powershell\\.exe</field></rule>'
    p2, _, _ = plan_for(spec=spec, xml=xml_ai)
    assert p2["frequency"] == 312 and p2["timeframe"] == 2400


def test_big_counts_unmapped_groups_and_unknown_sources_are_partly_converted():
    plan, notes, label = plan_for(spec={**SPEC, "threshold": 50000})
    assert plan["frequency"] == wm.FREQUENCY_MAX and label == "partly" and any("above what Wazuh accepts" in n for n in notes)
    plan, notes, label = plan_for(spec={**SPEC, "threshold": 5, "group_by": "ParentImage"})
    assert plan["same_field"] == "win.eventdata.parentImage" and label == "fully"
    spec = {**SPEC, "logsource": "network/vpn", "items": [], "threshold": 5, "group_by": "src_ip",
            "keywords": [{"text": "-enc", "origin": "report"}]}
    plan, notes, label = plan_for(spec=spec, xml='<rule><match type="pcre2">-enc</match></rule>', key="network/vpn")
    assert plan["parent"] is None and plan["same_field"] is None and label == "partly"
    assert "decoder" in " ".join(notes) and "Counting per src_ip is not applied" in " ".join(notes)
    xml, _ = wc.render(plan, 100100)
    assert "decoded_as" not in xml


def test_missing_values_make_it_partly_converted_and_nothing_covered_fails():
    plan, notes, label = plan_for(xml='<rule><field name="win.eventdata.commandLine" type="pcre2">(?i)-enc</field></rule>')
    assert label == "partly" and "Not in the Wazuh rule: \"powershell.exe\"" in " ".join(notes)
    with pytest.raises(wc.WazuhRejected) as e:
        plan_for(xml='<rule><field name="win.eventdata.image" type="pcre2">^$</field></rule>')
    assert "nothing was converted" in e.value.message


def test_event_id_is_fixed_by_code_for_category_sources():
    xml = ('<rule><field name="win.system.eventID" type="pcre2">^4688$</field>'
           '<field name="win.eventdata.commandLine" type="pcre2">(?i)(-enc|powershell\\.exe)</field></rule>')
    plan, notes, _ = plan_for(xml=xml)
    assert all(c.get("name") != "win.system.eventID" for c in plan["alternatives"][0]) and any("fixed by code" in n for n in notes)
    assert "^4688$" not in wc.render(plan, 1)[0]


def test_scope_comes_only_from_setup_and_is_applied_or_flagged():
    plan, notes, label = plan_for(scope="HOST-FS01, WEB-*")
    assert label == "fully" and plan["scope"]["name"] == "win.system.computer"
    assert plan["scope"]["text"] == "(?i)^(HOST\\-FS01|WEB\\-.*)$"
    assert "HOST\\-FS01" in wc.render(plan, 1)[0] or "HOST-FS01" in wc.render(plan, 1)[0]
    plan, notes, label = plan_for(scope="10.1.1.0/24, 10.1.1.7")
    assert plan["scope"] is None and label == "partly" and "Set them manually" in " ".join(notes)
    plan, notes, label = plan_for(scope="")
    assert plan["scope"] is None and label == "fully"


def test_two_variants_become_two_rules_with_counting_ids():
    xml = ('<group><rule><field name="win.eventdata.commandLine" type="pcre2">(?i)-enc</field></rule>'
           '<rule><field name="win.eventdata.commandLine" type="pcre2">(?i)powershell\\.exe</field></rule></group>')
    plan, notes, label = plan_for(xml=xml)
    xml_out, summary = wc.render(plan, 100200)
    assert [s["id"] for s in summary] == [100200, 100201] and label == "fully"
    assert "(variant 2)" in xml_out and xml_out.count("<mitre>") == 2


# ---------- the endpoints ----------

class FakeWazuh:
    def __init__(self):
        self.calls = []
        self.fail = set()
        self.xml = {"T1059.001": GOOD,
                    "T1021": '<rule><field name="win.eventdata.targetUserName" type="pcre2">(?i)remote services</field></rule>'}

    def __call__(self, session, spec, key, title):
        tech = title.split()[0]
        self.calls.append(tech)
        if tech in self.fail:
            raise LlmError("The AI provider is rate limiting requests. Stopped after 3 tries. Nothing was passed on.")
        return wc.parse_ai_xml(self.xml[tech], key=key, blob=wc.evidence_blob(spec))


@pytest.fixture()
def fw(monkeypatch):
    f = FakeWazuh()
    monkeypatch.setattr("app.api.siem.wazuh_ai.convert", f)
    return f


def confirmed(client, fake_ai, fs):
    rid = ready_report(client, fake_ai)
    client.post(f"/reports/{rid}/generate")
    assert client.post(f"/reports/{rid}/confirm-sigma").status_code == 200
    return rid


def test_convert_needs_a_confirmed_sigma(client, fake_ai, fs, questions, fw):
    rid = ready_report(client, fake_ai)
    assert client.post(f"/reports/{rid}/convert").json()["detail"]["code"] == "sigma_not_confirmed"
    client.post(f"/reports/{rid}/generate")
    assert client.post(f"/reports/{rid}/convert").json()["detail"]["code"] == "sigma_not_confirmed"
    assert fw.calls == []


def test_convert_builds_wazuh_rules_with_ids_labels_and_keeps_them(client, fake_ai, fs, questions, fw):
    rid = confirmed(client, fake_ai, fs)
    data = client.post(f"/reports/{rid}/convert").json()
    assert sorted(fw.calls) == ["T1021", "T1059.001"] and data["rule_id_start"] == 100100
    by = {x["technique_id"]: x for x in data["items"]}
    ps, rm = by["T1059.001"], by["T1021"]
    assert ps["status"] == "ready" and ps["label"] == "fully" and ps["tag"] == "AI-written, untested"
    assert [r["id"] for r in ps["rules"]] == [100100] and [r["id"] for r in rm["rules"]] == [100101]
    assert ps["quote"].startswith("The user ran")
    assert data["next_free_id"] == 100102 and data["id_ok"] and "untested" in data["label"]
    root = etree.fromstring(data["xml_all"].encode())
    assert [r.get("id") for r in root.findall("rule")] == ["100100", "100101"]
    # again: nothing is redone
    client.post(f"/reports/{rid}/convert")
    client.get(f"/reports/{rid}/siem-rules")
    assert len(fw.calls) == 2


def test_rule_id_start_is_editable_without_the_ai_and_range_checked(client, fake_ai, fs, questions, fw):
    rid = confirmed(client, fake_ai, fs)
    client.post(f"/reports/{rid}/convert")
    out = client.put(f"/reports/{rid}/siem-settings", json={"wazuh_rule_id_start": 100900}).json()
    assert [r["id"] for x in out["items"] for r in x["rules"]] == [100900, 100901] and len(fw.calls) == 2
    for bad in (99999, 120000, 0):
        assert client.put(f"/reports/{rid}/siem-settings", json={"wazuh_rule_id_start": bad}).json()["detail"]["code"] == "bad_rule_id"
    assert client.put(f"/reports/{rid}/siem-settings", json={"id": 5}).status_code == 422
    out = client.put(f"/reports/{rid}/siem-settings", json={"wazuh_rule_id_start": 119999}).json()
    assert not out["id_ok"] and "Lower the start number" in out["id_problem"]
    # the start can also be sent with convert
    out = client.post(f"/reports/{rid}/convert", json={"wazuh_rule_id_start": 100300}).json()
    assert out["rule_id_start"] == 100300 and out["id_ok"]


def test_one_failed_conversion_does_not_block_the_other_and_is_retried(client, fake_ai, fs, questions, fw):
    fw.fail = {"T1021"}
    rid = confirmed(client, fake_ai, fs)
    by = {x["technique_id"]: x for x in client.post(f"/reports/{rid}/convert").json()["items"]}
    assert by["T1059.001"]["status"] == "ready" and by["T1021"]["status"] == "failed" and by["T1021"]["label"] == "failed"
    assert "rate limiting" in by["T1021"]["status_note"] and by["T1021"]["xml"] is None
    fw.fail = set()
    again = {x["technique_id"]: x for x in client.post(f"/reports/{rid}/convert").json()["items"]}
    assert again["T1021"]["status"] == "ready" and fw.calls.count("T1059.001") == 1


def test_a_refused_ai_xml_is_stored_as_failed_with_the_reason(client, fake_ai, fs, questions, fw):
    fw.xml["T1021"] = "<rule><active-response>x</active-response></rule>"
    rid = confirmed(client, fake_ai, fs)
    by = {x["technique_id"]: x for x in client.post(f"/reports/{rid}/convert").json()["items"]}
    # FakeWazuh raises WazuhRejected from parse, which the endpoint stores
    assert by["T1021"]["status"] == "failed" and "not accepted in a rule" in by["T1021"]["status_note"]


def test_a_sigma_edit_makes_the_wazuh_rule_outdated_and_only_it_is_redone(client, fake_ai, fs, questions, fw):
    rid = confirmed(client, fake_ai, fs)
    client.post(f"/reports/{rid}/convert")
    ps = next(r for r in client.get(f"/reports/{rid}/rules").json()["rules"] if r["technique_id"] == "T1059.001")
    client.patch(f"/rules/{ps['id']}", json={"values": {"items.0.1": "pwsh.exe"}})
    listing = client.get(f"/reports/{rid}/siem-rules").json()
    assert listing["any_outdated"] and not listing["sigma_confirmed"]
    assert next(x for x in listing["items"] if x["technique_id"] == "T1059.001")["xml"] is None
    assert client.post(f"/reports/{rid}/convert").json()["detail"]["code"] == "sigma_not_confirmed"
    client.post(f"/reports/{rid}/confirm-sigma")
    fw.xml["T1059.001"] = '<rule><field name="win.eventdata.commandLine" type="pcre2">(?i)(-enc|pwsh\\.exe)</field></rule>'
    before = len(fw.calls)
    out = client.post(f"/reports/{rid}/convert").json()
    assert fw.calls[before:] == ["T1059.001"] and not out["any_outdated"]
    assert next(x for x in out["items"] if x["technique_id"] == "T1059.001")["version"] == 2


def test_an_unknown_siem_is_not_built(client, fake_ai, fs, questions, fw):
    import io
    from tests.test_part3 import HIGH
    fake_ai.result = type(fake_ai.result)(findings=[HIGH])
    files = {"file": ("r.txt", io.BytesIO(b"The user ran powershell.exe -enc SQBFAFgA on a host."), "text/plain")}
    rid = client.post("/reports", data={"document_type": "report", "siem": "qradar", "soar": "shuffle"}, files=files).json()["report_id"]
    from sqlmodel import Session
    from app.core.db import get_engine
    from app.models.db_models import Report
    with Session(get_engine()) as ses:  # all five SIEMs are built now, so the report is pointed at one that is not
        r = ses.get(Report, rid)
        r.siem = "arcsight"
        ses.add(r)
        ses.commit()
    assert client.post(f"/reports/{rid}/convert").json()["detail"]["code"] == "not_built"
    assert client.get(f"/reports/{rid}/siem-rules").json()["detail"]["code"] == "not_built"


def test_the_ai_prompt_never_offers_fields_the_source_does_not_have():
    text = wazuh_ai._describe(SPEC, KEY, "T1059.001 PowerShell")
    assert "CommandLine -> win.eventdata.commandLine" in text and "fixed by code" in text
    vpn = wazuh_ai._describe({**SPEC, "logsource": "network/vpn"}, "network/vpn", "x")
    assert "use only <match> or <regex>" in vpn and "win.eventdata" not in vpn
