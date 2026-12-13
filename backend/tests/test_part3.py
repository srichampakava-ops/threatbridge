import io

import pytest

from app.extract.classify import AiResult
from app.setup import questions as qs
from tests.test_part2 import REPORT, ai


def upload(client, text=REPORT):
    files = {"file": ("r.txt", io.BytesIO(text.encode()), "text/plain")}
    r = client.post("/reports", data={"document_type": "report", "siem": "wazuh", "soar": "shuffle"}, files=files)
    assert r.status_code == 202, r.text
    return r.json()["report_id"]


HIGH = ai()  # PowerShell, high
MEDIUM = ai(technique_id="T1021", behavior="Moved to another host over remote services.",
            quote="moved from 10.0.0.5 to 10.0.0.9 using remote services", severity="medium")
LOW = ai(technique_id="T1566", behavior="Sent a phishing email.", quote="sent a phishing email",
         severity="low", outcome="blocked")


class FakeQuestions:
    def __init__(self):
        self.calls = 0
        self.sources = ["windows/powershell", "Windows Security"]

    def __call__(self, session, findings):
        self.calls += 1
        out = []
        for n, s in enumerate(self.sources):
            out.append({"key": qs.normalize_key(s), "text": f"Do you collect log source number {n}?",
                        "enable_hint": "Turn this logging on.", "finding_ids": [findings[0].id]})
        return out


@pytest.fixture()
def fq(monkeypatch):
    f = FakeQuestions()
    monkeypatch.setattr("app.api.setup.qs.generate_questions", f)
    return f


def confirmed_report(client, fake_ai, findings=(HIGH, MEDIUM, LOW)):
    fake_ai.result = AiResult(findings=list(findings))
    rid = upload(client)
    assert client.post(f"/reports/{rid}/confirm-findings").status_code == 200
    return rid


# ---------- profiles ----------

def test_profile_crud_groups_and_checks(client):
    r = client.post("/profiles", json={"name": "Lab", "internal_ranges": "10.0.0.0/8, 192.168.1.0/24",
                                       "protected_hosts": "10.1.1.2 10.1.1.1, siem.lab.local"})
    assert r.status_code == 201, r.text
    p = r.json()
    assert p["protected_hosts"] == "10.1.1.2, 10.1.1.1, siem.lab.local" and p["groups"] == []
    assert client.post("/profiles", json={"name": "lab"}).status_code == 409  # same name, any case
    assert client.post("/profiles", json={"name": "X", "protected_hosts": "admin:secret@host"}).status_code == 400  # no credentials
    assert client.post("/profiles", json={"name": "X", "protected_hosts": "https://x.example/hook"}).status_code == 400
    assert client.post("/profiles", json={"name": "X", "internal_ranges": "not-a-range"}).status_code == 400
    g = client.post(f"/profiles/{p['id']}/groups", json={"name": "Web servers", "scope": "web-*, 10.0.5.0/24"})
    assert g.status_code == 201 and g.json()["scope"] == "web-*, 10.0.5.0/24"
    assert client.post(f"/profiles/{p['id']}/groups", json={"name": "web servers", "scope": "a"}).status_code == 409
    assert client.post(f"/profiles/{p['id']}/groups", json={"name": "Empty", "scope": " "}).status_code == 400
    gid = g.json()["id"]
    assert client.put(f"/profiles/{p['id']}/groups/{gid}", json={"name": "Web", "scope": "web-1"}).json()["name"] == "Web"
    assert client.put(f"/profiles/{p['id']}", json={"name": "Lab 2"}).json()["name"] == "Lab 2"
    assert len(client.get("/profiles").json()) == 1
    assert client.delete(f"/profiles/{p['id']}/groups/{gid}").status_code == 204
    assert client.delete(f"/profiles/{p['id']}").status_code == 204
    assert client.get(f"/profiles/{p['id']}").status_code == 404


# ---------- keys ----------

def test_keys_are_stable_across_wording():
    assert qs.normalize_key("windows/powershell") == "windows/powershell"
    assert qs.normalize_key("Windows PowerShell") == "windows/powershell"  # spaces instead of a slash
    assert qs.normalize_key("windows/powershell_script") == "windows/powershell"
    assert qs.normalize_key("WINDOWS/Security") == "windows/security"
    assert qs.normalize_key("Network Firewall Logs") == "network/firewall"
    assert qs.normalize_key("Some Odd Appliance") == "other/some_odd_appliance"  # unknown sources get other/, never random
    assert qs.normalize_key("") == "other/unknown"
    assert qs.normalize_key("../../etc/passwd") == "other/passwd"


def test_question_text_rejects_links_and_addresses():
    with pytest.raises(ValueError):
        qs.AiQuestions.model_validate({"questions": [{"log_source": "network/dns", "question": "Do you log DNS to http://evil.example/x ?"}]})
    with pytest.raises(ValueError):
        qs.AiQuestions.model_validate({"questions": [{"log_source": "network/dns", "question": "Does 10.0.0.9 send DNS logs to you?"}]})


# ---------- setup ----------

def test_setup_needs_gate_one(client, fake_ai, fq):
    fake_ai.result = AiResult(findings=[HIGH])
    rid = upload(client)
    r = client.get(f"/reports/{rid}/setup")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "not_confirmed"
    assert fq.calls == 0


def test_questions_written_once_and_low_findings_ignored(client, fake_ai, fq):
    rid = confirmed_report(client, fake_ai)
    s = client.get(f"/reports/{rid}/setup").json()
    assert [q["key"] for q in s["questions"]] == ["windows/powershell", "windows/security"]
    assert s["needs_playbook"] is True and s["ready"] is False and s["where_to_look_label"] == "Wazuh agent group"
    assert s["internal_ranges"] == "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16" and s["internal_ranges_is_default"]
    client.get(f"/reports/{rid}/setup")
    assert fq.calls == 1  # cached, no second AI call


def test_only_low_findings_means_nothing_to_ask(client, fake_ai, fq):
    rid = confirmed_report(client, fake_ai, findings=[LOW])
    s = client.get(f"/reports/{rid}/setup").json()
    assert s["questions"] == [] and s["nothing_to_generate"] and not s["ready"] and fq.calls == 0


def test_answers_saved_to_profile_and_reused(client, fake_ai, fq):
    prof = client.post("/profiles", json={"name": "Lab", "internal_ranges": "172.20.0.0/16"}).json()
    rid = confirmed_report(client, fake_ai)
    client.get(f"/reports/{rid}/setup")
    body = {"profile_id": prof["id"], "answers": {"windows/powershell": "yes", "windows/security": "not_sure"},
            "scope": "web-*, 10.0.5.0/24", "where_to_look": "linux-servers",
            "playbook": {"channel": "slack", "channel_target": "#soc-alerts", "action_tool": "pfSense", "case_tool": "TheHive"}}
    s = client.put(f"/reports/{rid}/setup", json=body).json()
    assert s["ready"] and s["internal_ranges"] == "172.20.0.0/16" and not s["internal_ranges_is_default"]
    assert any("Not sure" in w for w in s["warnings"])
    remembered = {a["key"]: a["answer"] for a in client.get(f"/profiles/{prof['id']}").json()["answers"]}
    assert remembered == {"windows/powershell": "yes", "windows/security": "not_sure"}

    rid2 = confirmed_report(client, fake_ai)  # a new report, then pick the same profile
    s2 = client.get(f"/reports/{rid2}/setup").json()
    assert all(q["answer"] is None for q in s2["questions"])
    s2 = client.put(f"/reports/{rid2}/setup", json={"profile_id": prof["id"]}).json()
    assert [(q["answer"], q["answer_source"]) for q in s2["questions"]] == [("yes", "profile"), ("not_sure", "profile")]
    s2 = client.put(f"/reports/{rid2}/setup", json={"profile_id": None}).json()  # continue without a profile
    assert all(q["answer"] is None for q in s2["questions"])


def test_no_profile_keeps_answers_with_the_report_only(client, fake_ai, fq):
    rid = confirmed_report(client, fake_ai)
    client.get(f"/reports/{rid}/setup")
    s = client.put(f"/reports/{rid}/setup", json={"answers": {"windows/powershell": "no"}}).json()
    assert s["questions"][0]["answer"] == "no" and s["questions"][0]["answer_source"] == "report"
    assert client.get("/profiles").json() == []


def test_bad_values_change_nothing(client, fake_ai, fq):
    rid = confirmed_report(client, fake_ai)
    client.get(f"/reports/{rid}/setup")
    def put(**kw):
        return client.put(f"/reports/{rid}/setup", json=kw)
    assert put(answers={"windows/powershell": "maybe"}).status_code == 400
    assert put(answers={"nope/nope": "yes"}).status_code == 400
    assert put(scope="host1; rm -rf /").status_code == 400
    assert put(scope="user:pw@host").status_code == 400
    assert put(internal_ranges="999.1.1.1").status_code == 400
    assert put(where_to_look="<script>").status_code == 400
    assert put(profile_id="missing").status_code == 404
    assert put(playbook={"channel": "carrier-pigeon"}).status_code == 400
    assert put(playbook={"channel": "slack", "channel_target": "https://hooks.slack.com/services/T0/B0/xyz"}).status_code == 400
    s = client.get(f"/reports/{rid}/setup").json()
    assert s["scope"] == "" and all(q["answer"] is None for q in s["questions"])


def test_playbook_questions_only_with_a_high_finding_and_webhook_url_never_stored(client, fake_ai, fq):
    rid = confirmed_report(client, fake_ai, findings=[MEDIUM])
    s = client.get(f"/reports/{rid}/setup").json()
    assert s["needs_playbook"] is False and s["playbook"] is None
    rid = confirmed_report(client, fake_ai, findings=[HIGH])
    s = client.get(f"/reports/{rid}/setup").json()
    assert s["needs_playbook"] and any("notification channel" in m for m in s["missing"])
    s = client.put(f"/reports/{rid}/setup", json={"answers": {"windows/powershell": "yes", "windows/security": "yes"},
                                                  "playbook": {"channel": "webhook", "channel_target": "https://x.example/h?key=1"}}).json()
    assert s["ready"] and s["playbook"]["channel"] == "webhook" and s["playbook"]["channel_target"] is None
    s = client.put(f"/reports/{rid}/setup", json={"playbook": {"channel": "email"}}).json()
    assert not s["ready"] and any("where the notifications" in m for m in s["missing"])


def test_questions_rewritten_after_findings_change_and_answers_kept(client, fake_ai, fq):
    rid = confirmed_report(client, fake_ai)
    client.get(f"/reports/{rid}/setup")
    client.put(f"/reports/{rid}/setup", json={"answers": {"windows/powershell": "yes", "windows/security": "yes"}})
    findings = client.get(f"/reports/{rid}/findings").json()["findings"]
    medium = next(f for f in findings if f["technique_id"] == "T1021")
    client.post(f"/findings/{medium['id']}/drop")  # going back to Review reopens Gate 1
    assert client.get(f"/reports/{rid}/setup").status_code == 409
    client.post(f"/reports/{rid}/confirm-findings")
    fq.sources = ["windows/powershell"]  # the AI now asks about one source only
    s = client.get(f"/reports/{rid}/setup").json()
    assert fq.calls == 2
    assert [(q["key"], q["answer"]) for q in s["questions"]] == [("windows/powershell", "yes")]  # kept; the other is gone


def test_ai_failure_gives_a_clear_error(client, fake_ai, monkeypatch):
    from app.core.llm import LlmError

    def boom(session, findings):
        raise LlmError("The daily AI token cap was reached.")
    monkeypatch.setattr("app.api.setup.qs.generate_questions", boom)
    rid = confirmed_report(client, fake_ai)
    r = client.get(f"/reports/{rid}/setup")
    assert r.status_code == 502 and "token cap" in r.json()["detail"]["message"]
