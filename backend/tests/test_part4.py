import json

import pytest
import yaml

from app.core.llm import LlmError
from app.extract.classify import AiResult
from app.generate import logsources
from app.generate import sigma_draft as sd
from app.generate.sigma_build import SpecError, build_sigma, clean_value
from app.models.db_models import Finding, Ioc
from app.setup import questions as qs
from tests.test_part2 import ai
from tests.test_part3 import HIGH, LOW, MEDIUM, upload

PS = logsources.get("windows/process_creation")
SEC = logsources.get("windows/security")


def fnd(**kw):
    base = dict(id="f1", report_id="r", technique_id="T1059.001", technique_name="PowerShell", tactics=["Execution"],
                behavior="Ran an encoded PowerShell command.", quote="The user ran powershell.exe -enc SQBFAFgA and beaconed to hxxp://evil-c2[.]ru/a",
                severity="high", ioc_labels=["i1", "i2", "i3"])
    base.update(kw)
    return Finding(**base)


def ioc(label, value, role, kind="ip"):
    return Ioc(report_id="r", label=label, kind=kind, value_original=value, value_normalized=value, start=0, end=1, role=role)


IOCS = [ioc("i1", "203.0.113.50", "attacker"), ioc("i2", "10.0.0.9", "victim"), ioc("i3", "10.0.0.1", "gateway")]


def rule(**kw):
    base = dict(logsource="windows/process_creation",
                items=[sd.AiItem(field="CommandLine", op="contains", values=[sd.AiValue(text="-enc", source="quote")])])
    base.update(kw)
    return sd.AiRule(**base)


# ---------- code checks on the AI draft ----------

def test_evidence_rule_drops_values_not_in_the_quote_and_victim_indicators():
    r = rule(items=[
        sd.AiItem(field="CommandLine", values=[sd.AiValue(text="-enc"), sd.AiValue(text="mimikatz"),
                                               sd.AiValue(text="evil-c2.ru")]),  # defanged in the quote, still found
        sd.AiItem(field="Image", op="endswith", values=[sd.AiValue(ioc="i1"), sd.AiValue(ioc="i2"), sd.AiValue(ioc="i3"),
                                                       sd.AiValue(ioc="i99")]),
    ])
    spec, key, notes = sd.assemble_spec(r, fnd(), IOCS, [(PS, "yes")])
    cmd = next(i for i in spec["items"] if i["field"] == "CommandLine")["values"]
    assert [v["text"] for v in cmd] == ["-enc", "evil-c2.ru"] and all(v["origin"] == "report" for v in cmd)
    img = next(i for i in spec["items"] if i["field"] == "Image")["values"]
    assert [v["text"] for v in img] == ["203.0.113.50"] and img[0]["origin"] == "ioc"  # victim, gateway, unknown id never used
    joined = " ".join(notes)
    assert "not in the evidence quote" in joined and "victim" in joined and "gateway" in joined and "i99" in joined


def test_fields_log_source_numbers_and_groups_are_controlled_by_code():
    r = rule(logsource="Windows Security", items=[
        sd.AiItem(field="NotAField", values=[sd.AiValue(text="-enc")]),
        sd.AiItem(field="TargetUserName", values=[sd.AiValue(text="-enc")])], threshold=5, group_by="Bogus", numbers_basis="report")
    spec, key, notes = sd.assemble_spec(r, fnd(), IOCS, [(PS, "yes"), (SEC, "not_sure")])
    assert key == "windows/security" and [i["field"] for i in spec["items"]] == ["TargetUserName"]
    assert spec["group_by"] is None and spec["numbers_basis"] == "default"  # 5 is not in the quote
    # a log source the user did not allow is replaced
    spec, key, notes = sd.assemble_spec(rule(logsource="linux/auditd"), fnd(), IOCS, [(PS, "yes")])
    assert key == "windows/process_creation" and any("not allowed" in n for n in notes)
    # a stated number is accepted
    spec, _, _ = sd.assemble_spec(rule(threshold=312, numbers_basis="report"), fnd(quote="alert after more than 312 failed logins -enc"), IOCS, [(PS, "yes")])
    assert spec["threshold"] == 312 and spec["numbers_basis"] == "report"


def test_nothing_usable_fails_and_generic_is_flagged():
    with pytest.raises(sd.RuleFailed):
        sd.assemble_spec(rule(items=[sd.AiItem(field="CommandLine", values=[sd.AiValue(text="invented")])]), fnd(), IOCS, [(PS, "yes")])
    spec, _, _ = sd.assemble_spec(rule(items=[sd.AiItem(field="Image", values=[sd.AiValue(text="powershell.exe", source="generic")])]),
                                  fnd(), IOCS, [(PS, "yes")])
    from app.api.rules import _flags
    assert _flags(spec, False, PS) == ["generic", "low_fidelity"]


def test_custom_log_source_uses_keywords_and_is_flagged():
    custom = logsources.get("other/my_app")
    spec, key, _ = sd.assemble_spec(rule(logsource="other/my_app", items=[sd.AiItem(field=None, values=[sd.AiValue(text="-enc")])]),
                                    fnd(), IOCS, [(custom, "yes")])
    assert spec["items"] == [] and spec["keywords"][0]["text"] == "-enc"
    from app.api.rules import _flags
    assert "custom_logsource" in _flags(spec, False, custom)


# ---------- the Sigma text ----------

def test_sigma_text_is_valid_yaml_with_a_count_rule_and_safe_values():
    spec = {"logsource": "windows/process_creation", "keywords": [], "group_by": "User", "threshold": 5, "window_minutes": 120,
            "repeat_limit_per_hour": 2, "numbers_basis": "default", "sentence": "",
            "items": [{"field": "CommandLine", "op": "contains", "values": [{"text": 'say "hi" *?', "origin": "report", "ref": None}]}]}
    text = build_sigma(spec, ls_logsource=PS.logsource, rule_id="11111111-2222-3333-4444-555555555555", title="T1059 PowerShell",
                       description="d", technique_id="T1059.001", tactics=["Execution"], level="high", day="2026-11-12")
    docs = list(yaml.safe_load_all(text))
    assert len(docs) == 2
    base, corr = docs
    assert base["logsource"] == {"category": "process_creation", "product": "windows"} and base["detection"]["condition"] == "selection"
    assert base["detection"]["selection"]["CommandLine|contains"] == ['say "hi" \\*\\?']  # quotes kept, wildcards made literal
    assert "attack.execution" in base["tags"] and "attack.t1059.001" in base["tags"]
    assert corr["correlation"]["type"] == "event_count" and corr["correlation"]["rules"] == [base["name"]]
    assert corr["correlation"]["timespan"] == "2h" and corr["correlation"]["condition"] == {"gte": 5}
    assert corr["correlation"]["group-by"] == ["User"]
    with pytest.raises(SpecError):
        clean_value("line one\nline two")
    with pytest.raises(SpecError):
        clean_value("x" * 201)


# ---------- the endpoints ----------

class FakeSigma:
    def __init__(self):
        self.calls = []
        self.fail_for = set()

    def __call__(self, session, doc_type, f, iocs, allowed, log_lines=None):
        self.calls.append(f.technique_id)
        if f.technique_id in self.fail_for:
            raise LlmError("The AI provider is rate limiting requests. Stopped after 3 tries. Nothing was passed on.")
        if f.technique_id == "T1059.001":
            return sd.AiRule(logsource=allowed[0][0].key, sentence="Runs an encoded PowerShell command.",
                             items=[sd.AiItem(field="CommandLine", values=[sd.AiValue(text="-enc"), sd.AiValue(text="powershell.exe")])])
        return sd.AiRule(logsource=allowed[0][0].key, threshold=1,
                         items=[sd.AiItem(field="TargetUserName", values=[sd.AiValue(text="remote services")])])


@pytest.fixture()
def fs(monkeypatch):
    f = FakeSigma()
    monkeypatch.setattr("app.api.rules.sd.ask_ai", f)
    return f


@pytest.fixture()
def questions(monkeypatch):
    def gen(session, findings):
        keys = {"T1059.001": "windows/process_creation", "T1021": "windows/security"}
        return [{"key": keys[f.technique_id], "text": f"Do you collect {keys[f.technique_id]} logs?",
                 "enable_hint": f"Turn on {keys[f.technique_id]}.", "finding_ids": [f.id]} for f in findings]
    monkeypatch.setattr("app.api.setup.qs.generate_questions", gen)


def ready_report(client, fake_ai, answers=None):
    fake_ai.result = AiResult(findings=[HIGH, MEDIUM, LOW])
    rid = upload(client)
    assert client.post(f"/reports/{rid}/confirm-findings").status_code == 200
    assert client.get(f"/reports/{rid}/setup").status_code == 200
    body = {"answers": answers or {"windows/process_creation": "yes", "windows/security": "yes"},
            "playbook": {"channel": "webhook"}}
    r = client.put(f"/reports/{rid}/setup", json=body)
    assert r.status_code == 200 and r.json()["ready"], r.text
    return rid


def test_generate_needs_confirmed_findings_and_finished_setup(client, fake_ai, fs, questions):
    fake_ai.result = AiResult(findings=[HIGH, MEDIUM])
    rid = upload(client)
    assert client.post(f"/reports/{rid}/generate").json()["detail"]["code"] == "not_confirmed"
    client.post(f"/reports/{rid}/confirm-findings")
    assert client.post(f"/reports/{rid}/generate").json()["detail"]["code"] == "setup_incomplete"  # setup never opened
    client.get(f"/reports/{rid}/setup")
    assert client.post(f"/reports/{rid}/generate").json()["detail"]["code"] == "setup_incomplete"  # unanswered
    assert fs.calls == []


def _detail(rule_out: dict, label: str) -> str:
    return next(d["text"] for d in rule_out["explanation"]["details"] if d["label"] == label)


def test_generate_builds_drafts_and_keeps_them(client, fake_ai, fs, questions):
    rid = ready_report(client, fake_ai, {"windows/process_creation": "yes", "windows/security": "not_sure"})
    data = client.post(f"/reports/{rid}/generate").json()
    assert sorted(fs.calls) == ["T1021", "T1059.001"]  # LOW got nothing
    ps = next(r for r in data["rules"] if r["technique_id"] == "T1059.001")
    assert ps["status"] == "ready" and ps["label"] == "AI draft, untested" and ps["fidelity"] == "report"
    assert yaml.safe_load(ps["sigma"])["detection"]["selection"]["CommandLine|contains"] == ["-enc", "powershell.exe"]
    assert ps["explanation"]["summary"] == "Runs an encoded PowerShell command." and "AI defaults" in ps["explanation"]["note"]
    assert ps["quote"].startswith("The user ran")  # the evidence quote sits next to the rule
    sec = next(r for r in data["rules"] if r["technique_id"] == "T1021")
    assert "not_sure" in sec["flags"] and "may never fire" in " ".join(sec["explanation"]["do_before_use"])
    # viewing and generating again cost nothing
    client.get(f"/reports/{rid}/rules")
    client.post(f"/reports/{rid}/generate")
    assert len(fs.calls) == 2


def test_a_no_answer_builds_no_rule_and_says_what_to_enable(client, fake_ai, fs, questions):
    rid = ready_report(client, fake_ai, {"windows/process_creation": "no", "windows/security": "yes"})
    data = client.post(f"/reports/{rid}/generate").json()
    ps = next(r for r in data["rules"] if r["technique_id"] == "T1059.001")
    assert ps["status"] == "no_telemetry" and "Turn on windows/process_creation" in ps["status_note"] and ps["sigma"] == ""
    assert fs.calls == ["T1021"]
    assert client.patch(f"/rules/{ps['id']}", json={"threshold": 3}).json()["detail"]["code"] == "not_editable"


def test_one_failing_finding_does_not_block_the_others(client, fake_ai, fs, questions):
    fs.fail_for = {"T1021"}
    rid = ready_report(client, fake_ai)
    data = client.post(f"/reports/{rid}/generate").json()
    by = {r["technique_id"]: r for r in data["rules"]}
    assert by["T1059.001"]["status"] == "ready" and by["T1021"]["status"] == "failed" and "rate limiting" in by["T1021"]["status_note"]
    fs.fail_for = set()
    again = client.post(f"/reports/{rid}/generate").json()  # a failed one is retried, a good one is not
    assert {r["technique_id"]: r["status"] for r in again["rules"]} == {"T1059.001": "ready", "T1021": "ready"}
    assert fs.calls.count("T1059.001") == 1


def test_only_highlighted_values_and_numbers_can_be_edited_each_save_is_a_version(client, fake_ai, fs, questions):
    rid = ready_report(client, fake_ai)
    data = client.post(f"/reports/{rid}/generate").json()
    ps = next(r for r in data["rules"] if r["technique_id"] == "T1059.001")
    paths = [v["path"] for v in ps["values"]]
    assert paths == ["items.0.0", "items.0.1"]
    r = client.patch(f"/rules/{ps['id']}", json={"values": {"items.0.1": "pwsh.exe"}, "threshold": 4, "window_minutes": 30})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["version"] == 2 and out["edited_by_user"] and len(out["history"]) == 1
    assert next(v for v in out["values"] if v["path"] == "items.0.1")["origin"] == "user"
    assert out["numbers"]["threshold"] == 4 and out["numbers"]["basis"] == "user"
    docs = list(yaml.safe_load_all(out["sigma"]))
    assert docs[0]["detection"]["selection"]["CommandLine|contains"] == ["-enc", "pwsh.exe"] and docs[1]["correlation"]["timespan"] == "30m"
    assert "Fires after 4 matching events within 30m for the same User" in _detail(out, "Alerts")
    # nothing structural can be sent or changed
    assert client.patch(f"/rules/{ps['id']}", json={"field": "Image"}).status_code == 422
    assert client.patch(f"/rules/{ps['id']}", json={"logsource": "linux/auth"}).status_code == 422
    assert client.patch(f"/rules/{ps['id']}", json={"values": {"items.5.0": "x"}}).json()["detail"]["code"] == "unknown_value"
    assert client.patch(f"/rules/{ps['id']}", json={"values": {"items.0.0": "a\nb"}}).json()["detail"]["code"] == "bad_value"
    assert client.patch(f"/rules/{ps['id']}", json={"threshold": 0}).json()["detail"]["code"] == "bad_value"
    # an edit that changes nothing is not a new version
    assert client.patch(f"/rules/{ps['id']}", json={"threshold": 4}).json()["version"] == 2


def test_confirm_sigma_and_outdated_drafts(client, fake_ai, fs, questions):
    rid = ready_report(client, fake_ai)
    assert client.post(f"/reports/{rid}/confirm-sigma").json()["detail"]["code"] == "not_generated"
    data = client.post(f"/reports/{rid}/generate").json()
    assert data["can_confirm"] and not data["confirmed"]
    assert client.post(f"/reports/{rid}/confirm-sigma").json() == {"confirmed": True, "rule_count": 2}
    assert client.get(f"/reports/{rid}/rules").json()["confirmed"]
    ps = next(r for r in data["rules"] if r["technique_id"] == "T1059.001")
    client.patch(f"/rules/{ps['id']}", json={"threshold": 2})
    assert not client.get(f"/reports/{rid}/rules").json()["confirmed"]  # an edit reopens the gate
    client.post(f"/reports/{rid}/confirm-sigma")
    # changing a finding after the drafts were made marks its draft outdated and blocks confirming
    fid = next(f for f in client.get(f"/reports/{rid}/findings").json()["findings"] if f["technique_id"] == "T1021")["id"]
    assert client.patch(f"/findings/{fid}", json={"behavior": "Moved sideways with remote services, edited."}).status_code == 200
    listing = client.get(f"/reports/{rid}/rules").json()
    assert listing["any_outdated"] and not listing["confirmed"]
    assert next(r for r in listing["rules"] if r["technique_id"] == "T1021")["outdated"]
    # editing a finding also reopened Gate 1, so confirm the findings again first
    assert client.post(f"/reports/{rid}/confirm-sigma").json()["detail"]["code"] == "not_confirmed"
    client.post(f"/reports/{rid}/confirm-findings")
    assert client.post(f"/reports/{rid}/confirm-sigma").json()["detail"]["code"] == "outdated"
    before = len(fs.calls)
    again = client.post(f"/reports/{rid}/generate").json()  # only the changed finding is redone
    assert fs.calls[before:] == ["T1021"] and not again["any_outdated"]
    redone = next(r for r in again["rules"] if r["technique_id"] == "T1021")
    assert redone["version"] == 2 and redone["history"][0]["note"].startswith("replaced because")
    assert client.post(f"/reports/{rid}/confirm-sigma").json() == {"confirmed": True, "rule_count": 2}


def test_small_fixes_broad_value_plain_text_and_no_fidelity_without_a_rule(client, fake_ai, fs, questions):
    from app.generate.sigma_build import plain
    assert plain("brute\u2011force \u201cx\u201d\u2019s") == 'brute-force "x"\'s'
    rid = ready_report(client, fake_ai, {"windows/process_creation": "no", "windows/security": "yes"})
    data = client.post(f"/reports/{rid}/generate").json()
    assert next(r for r in data["rules"] if r["status"] == "no_telemetry")["fidelity"] is None
    sec = next(r for r in data["rules"] if r["technique_id"] == "T1021")
    out = client.patch(f"/rules/{sec['id']}", json={"values": {"items.0.0": "/u"}}).json()
    assert "broad_value" in out["flags"] and "very short" in " ".join(out["explanation"]["do_before_use"])
    out = client.patch(f"/rules/{sec['id']}", json={"values": {"items.0.0": "/upload/"}}).json()
    assert "broad_value" not in out["flags"]


def test_raising_the_threshold_later_counts_per_source(client, fake_ai, fs, questions):
    rid = ready_report(client, fake_ai)
    data = client.post(f"/reports/{rid}/generate").json()
    sec = next(r for r in data["rules"] if r["technique_id"] == "T1021")  # built with threshold 1, so no group-by
    assert "group-by" not in sec["sigma"]
    out = client.patch(f"/rules/{sec['id']}", json={"threshold": 5}).json()
    corr = list(yaml.safe_load_all(out["sigma"]))[1]
    assert corr["correlation"]["group-by"] == ["IpAddress"]
    assert "for the same IpAddress" in _detail(out, "Alerts")


def test_explanation_has_the_new_shape(client, fake_ai, fs, questions):
    rid = ready_report(client, fake_ai, {"windows/process_creation": "yes", "windows/security": "not_sure"})
    data = client.post(f"/reports/{rid}/generate").json()
    ps = next(r for r in data["rules"] if r["technique_id"] == "T1059.001")
    ex = ps["explanation"]
    assert set(ex) == {"summary", "why", "do_before_use", "details", "note"}
    assert [d["label"] for d in ex["details"]][:4] == ["Looks in", "Matches", "Alerts", "Applies to"]
    assert "can never fire" in _detail(ps, "Looks in") and "will miss it" in _detail(ps, "Matches")
    assert "at most 3 alerts an hour" in _detail(ps, "Alerts")
    assert ex["why"].startswith("Ran an encoded PowerShell command.") and "Execution" in ex["why"]  # from the finding, written without another AI call
    assert any("Set" in t and "before using the rule" in t for t in ex["do_before_use"]) or any(d["label"] != "Applies to" for d in ex["details"])


def test_each_rule_can_have_its_own_scope(client, fake_ai, fs, questions):
    rid = ready_report(client, fake_ai)
    data = client.post(f"/reports/{rid}/generate").json()
    a, b = [r for r in data["rules"] if r["status"] == "ready"][:2]
    assert a["scope"] == b["scope"] and not a["scope_is_own"]
    out = client.patch(f"/rules/{a['id']}", json={"scope": "HOST-FS01, 10.1.1.0/24"}).json()
    assert out["scope"] == "HOST-FS01, 10.1.1.0/24" and out["scope_is_own"] and out["version"] == 2 and out["edited_by_user"]
    assert "HOST-FS01" in _detail(out, "Applies to")
    # the other rule is untouched
    after = {r["id"]: r for r in client.get(f"/reports/{rid}/rules").json()["rules"]}
    assert not after[b["id"]]["scope_is_own"] and after[b["id"]]["version"] == 1
    # sending the same scope again is not a new version
    again = client.patch(f"/rules/{a['id']}", json={"scope": "HOST-FS01, 10.1.1.0/24"}).json()
    assert again["version"] == 2
    # an empty scope is a real choice: all machines for this rule
    cleared = client.patch(f"/rules/{a['id']}", json={"scope": ""}).json()
    assert cleared["scope"] == "" and cleared["scope_is_own"] and cleared["version"] == 3
    assert "All machines" in _detail(cleared, "Applies to")
    # unsafe text is refused
    bad = client.patch(f"/rules/{a['id']}", json={"scope": "https://x.example/?k=1"})
    assert bad.status_code == 400 and bad.json()["detail"]["code"] == "bad_value"
