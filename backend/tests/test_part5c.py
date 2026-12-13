"""Part 5c: YARA drafts. The AI is faked; the code checks, the rule text and yara-x are real."""
import io
import zipfile

import pytest

from app.core.llm import LlmError
from app.extract.classify import AiResult
from app.generate import yara_draft as yd
from app.models.db_models import Finding, Ioc
from tests.test_part3 import HIGH, LOW, MEDIUM, upload

SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
QUOTE = 'The attacker dropped Updater.exe in C:\\Users\\Public\\ and compressed the share into archive.7z, hash ' + SHA


def fnd(**kw):
    base = dict(id="f1", report_id="r", technique_id="T1560.001", technique_name="Archive via Utility", tactics=["Collection"],
                behavior="Compressed the finance share into an archive.", quote=QUOTE, severity="high", ioc_labels=["i1", "i2"])
    base.update(kw)
    return Finding(**base)


def ioc(label, value, role="attacker", kind="sha256"):
    return Ioc(report_id="r", label=label, kind=kind, value_original=value, value_normalized=value, start=0, end=1, role=role)


IOCS = [ioc("i1", SHA), ioc("i2", "10.0.0.9", "victim", "ip")]


def ai(**kw):
    base = dict(applicable=True, strings=[yd.AiString(text="archive.7z"), yd.AiString(text="Updater.exe")], match="any", sentence="Looks for the archive.")
    base.update(kw)
    return yd.AiYara(**base)


# ---------- the evidence checks ----------

def test_strings_must_be_in_the_quote_be_plain_ascii_and_long_enough():
    spec, notes = yd.assemble(ai(strings=[yd.AiString(text=t) for t in ["archive.7z", "mimikatz", "abc", "Updater.exe", "archive.7Z", "caf\u00e9", "x" * 130]]),
                              fnd(), IOCS)
    assert [s["text"] for s in spec["strings"]] == ["archive.7z", "Updater.exe"]  # repeats ignoring case dropped
    joined = " ".join(notes)
    assert "not in the evidence quote" in joined and "at least 4" in joined and "non-ASCII" in joined and "too long" in joined


def test_hashes_must_be_attached_usable_and_valid():
    spec, notes = yd.assemble(ai(strings=[], hashes=["i1", "i2", "i9"]), fnd(), IOCS)
    assert spec["hashes"] == [{"kind": "sha256", "value": SHA, "ref": "i1"}] and spec["strings"] == []
    assert "not a hash indicator" in " ".join(notes)
    victim = [ioc("i1", SHA, "victim")]
    spec, notes = yd.assemble(ai(strings=[], hashes=["i1"]), fnd(), victim)
    assert spec is None and "No usable string or hash" in notes[0]


def test_not_applicable_answer_and_match_fallbacks():
    spec, notes = yd.assemble(yd.AiYara(applicable=False, reason="Only network traffic."), fnd(), IOCS)
    assert spec is None and notes == ["Only network traffic."]
    spec, notes = yd.assemble(ai(strings=[yd.AiString(text="archive.7z")], match="two"), fnd(), IOCS)
    assert spec["match"] == "any" and any("Fewer than two" in n for n in notes)


def test_file_clue_precheck_saves_the_ai_call():
    assert yd.has_file_clue(fnd(), IOCS) and yd.has_file_clue(fnd(quote="it ran evil.dll"), [])
    assert not yd.has_file_clue(fnd(quote="moved from 10.0.0.5 to 10.0.0.9 using remote services"), IOCS[1:])
    assert yd.has_file_clue(fnd(quote="nothing here"), IOCS[:1])  # a hash alone is enough


# ---------- the rule text ----------

def build(spec, **kw):
    return yd.build(spec, name="TB_T1560_001_abcd1234", technique_id="T1560.001", severity="high", behavior='Compressed the "finance" share', day="2026-11-14", **kw)


def test_rule_text_is_code_written_escaped_and_checked_by_yara_x():
    spec = {"strings": [{"text": 'a "q" C:\\Temp\\x.exe', "origin": "report"}, {"text": "archive.7z", "origin": "report"}],
            "hashes": [{"kind": "sha256", "value": SHA, "ref": "i1"}], "match": "two", "sentence": ""}
    text, imports = build(spec)
    assert imports == ["hash"] and '$s1 = "a \\"q\\" C:\\\\Temp\\\\x.exe" ascii wide nocase' in text
    assert f'filesize < 20MB and (hash.sha256(0, filesize) == "{SHA}" or 2 of ($s*))' in text
    assert 'description = "Compressed the \\"finance\\" share (AI-written draft, untested)"' in text
    full = yd.compose([(text, imports)])
    assert full.startswith('import "hash"\n\nrule TB_T1560_001_abcd1234')
    assert yd.check(full, spec, "TB_T1560_001_abcd1234") == (True, None)


def test_self_test_catches_a_rule_that_cannot_match_and_a_rule_that_does_not_compile():
    spec = {"strings": [{"text": "archive.7z", "origin": "report"}], "hashes": [], "match": "any"}
    text, imports = build(spec)
    assert yd.check(text, spec, "TB_T1560_001_abcd1234") == (True, None)
    assert yd.check("rule x { condition: bogus }", spec, "x")[1].startswith("YARA could not compile")
    assert "did not match" in yd.check(text, spec, "OtherName")[1]  # the named rule is not found among the matches


def test_flags_and_explanation():
    short = {"strings": [{"text": "a.exe", "origin": "report"}], "hashes": [], "match": "any", "sentence": ""}
    assert yd.flags(short) == ["broad_value", "low_fidelity"]
    good = {"strings": [{"text": "Updater-service.exe", "origin": "report"}], "hashes": [], "match": "any", "sentence": "Looks for the dropper."}
    assert yd.flags(good) == [] and "Looks for the dropper." in yd.explain(good, [], True) and "not compiled here" in yd.explain(good, [], False)
    assert "UTF-16" in yd.explain(good, [], True) and "smaller than 20MB" in yd.explain(good, [], True)


# ---------- the endpoints ----------

@pytest.fixture()
def fake_yara(monkeypatch):
    class F:
        def __init__(self):
            self.calls, self.answer, self.error = [], ai(), None

        def __call__(self, session, doc_type, f, iocs):
            self.calls.append(f.technique_id)
            if self.error:
                raise self.error
            return self.answer
    f = F()
    monkeypatch.setattr("app.api.yara.yd.ask_ai", f)
    return f


def report(client, fake_ai, findings):
    fake_ai.result = AiResult(findings=findings)
    rid = upload(client)
    assert client.post(f"/reports/{rid}/confirm-findings").status_code == 200
    return rid


def test_generate_needs_gate_1_and_a_kept_finding(client, fake_ai, fake_yara):
    fake_ai.result = AiResult(findings=[HIGH])
    rid = upload(client)
    assert client.post(f"/reports/{rid}/yara/generate").json()["detail"]["code"] == "not_confirmed"
    fake_ai.result = AiResult(findings=[LOW])
    rid = upload(client)
    client.post(f"/reports/{rid}/confirm-findings")
    assert client.post(f"/reports/{rid}/yara/generate").json()["detail"]["code"] == "nothing_to_generate"
    assert fake_yara.calls == []


def test_one_rule_for_a_finding_with_a_file_clue_and_not_applicable_without_an_ai_call(client, fake_ai, fake_yara):
    fake_yara.answer = ai(strings=[yd.AiString(text="powershell.exe")])
    rid = report(client, fake_ai, [HIGH, MEDIUM, LOW])
    data = client.post(f"/reports/{rid}/yara/generate").json()
    assert fake_yara.calls == ["T1059.001"]  # MEDIUM has no file clue, LOW is never generated
    by = {i["technique_id"]: i for i in data["items"]}
    assert set(by) == {"T1059.001", "T1021"}
    ps, mv = by["T1059.001"], by["T1021"]
    assert ps["status"] == "ready" and ps["checked"] and ps["strings"] == ["powershell.exe"] and "rule TB_T1059_001_" in ps["yara"]
    assert mv["status"] == "not_applicable" and mv["status_note"].startswith("No YARA rule applicable.") and mv["yara"] is None
    assert data["ready_count"] == 1 and data["yara_all"] == ps["yara"] and not data["any_outdated"]
    assert client.get(f"/reports/{rid}/yara").json()["items"] == data["items"]


def test_generate_again_keeps_current_drafts_and_a_changed_finding_makes_a_new_version(client, fake_ai, fake_yara):
    fake_yara.answer = ai(strings=[yd.AiString(text="powershell.exe")])
    rid = report(client, fake_ai, [HIGH])
    first = client.post(f"/reports/{rid}/yara/generate").json()["items"][0]
    client.post(f"/reports/{rid}/yara/generate")
    assert fake_yara.calls == ["T1059.001"]  # no second AI call
    fid = first["finding_id"]
    assert client.patch(f"/findings/{fid}", json={"behavior": "Ran an encoded PowerShell command, changed."}).status_code == 200
    assert client.get(f"/reports/{rid}/yara").json()["any_outdated"] is True
    assert client.get(f"/reports/{rid}/yara/download").json()["detail"]["code"] == "outdated"  # never a silent partial file
    assert client.post(f"/reports/{rid}/yara/generate").json()["detail"]["code"] == "not_confirmed"  # an edit reopens Gate 1
    client.post(f"/reports/{rid}/confirm-findings")
    again = client.post(f"/reports/{rid}/yara/generate").json()["items"][0]
    assert fake_yara.calls == ["T1059.001"] * 2 and again["version"] == 2 and not again["outdated"]
    assert again["rule_name"] == first["rule_name"]  # the rule name is stable across versions


def test_an_ai_error_is_a_failed_item_and_is_retried_next_time(client, fake_ai, fake_yara):
    fake_yara.error = LlmError("The AI service is busy.")
    rid = report(client, fake_ai, [HIGH])
    item = client.post(f"/reports/{rid}/yara/generate").json()["items"][0]
    assert item["status"] == "failed" and item["status_note"] == "The AI service is busy."
    fake_yara.error = None
    fake_yara.answer = ai(strings=[yd.AiString(text="powershell.exe")])
    assert client.post(f"/reports/{rid}/yara/generate").json()["items"][0]["status"] == "ready"


def test_nothing_usable_after_the_checks_is_not_applicable(client, fake_ai, fake_yara):
    fake_yara.answer = ai(strings=[yd.AiString(text="mimikatz")])  # not in the quote
    rid = report(client, fake_ai, [HIGH])
    item = client.post(f"/reports/{rid}/yara/generate").json()["items"][0]
    assert item["status"] == "not_applicable" and "No usable string or hash" in item["status_note"]


def test_downloads_single_all_and_zip(client, fake_ai, fake_yara):
    fake_yara.answer = ai(strings=[yd.AiString(text="powershell.exe")])
    rid = report(client, fake_ai, [HIGH, MEDIUM])
    assert client.get(f"/reports/{rid}/yara/download").json()["detail"]["code"] == "nothing_to_download"  # not generated yet
    data = client.post(f"/reports/{rid}/yara/generate").json()
    r = client.get(f"/reports/{rid}/yara/download")
    assert r.status_code == 200 and r.text == data["yara_all"] and "threatbridge_yara_rules.yar" in r.headers["content-disposition"]
    one = next(i for i in data["items"] if i["status"] == "ready")
    r = client.get(f"/yara/{one['id']}/download")
    assert r.status_code == 200 and ".yar" in r.headers["content-disposition"] and r.text == one["yara"]
    na = next(i for i in data["items"] if i["status"] == "not_applicable")
    assert client.get(f"/yara/{na['id']}/download").json()["detail"]["code"] == "nothing_to_download"
    z = zipfile.ZipFile(io.BytesIO(client.get(f"/reports/{rid}/yara/download.zip").content))
    assert {"README.txt", "threatbridge_yara_rules.yar"} <= set(z.namelist()) and len([n for n in z.namelist() if n.startswith("by_finding/")]) == 1
    assert b"UNTESTED" in z.read("README.txt")


# ---------- plain report wording is not a file string (noise fix, 2026-11-14) ----------

def test_plain_words_from_the_report_are_dropped_but_file_names_stay():
    q = "The attacker then compressed the finance share into archive.7z and tried to upload it."
    spec, notes = yd.assemble(ai(strings=[yd.AiString(text=t) for t in ["archive.7z", "finance share", "compressed"]]), fnd(quote=q), IOCS)
    assert [s["text"] for s in spec["strings"]] == ["archive.7z"]
    assert sum("ordinary report wording" in n for n in notes) == 2


def test_only_plain_words_means_no_rule():
    q = "The attacker compressed the finance share."
    spec, notes = yd.assemble(ai(strings=[yd.AiString(text="compressed"), yd.AiString(text="finance share")]), fnd(quote=q, ioc_labels=[]), [])
    assert spec is None and "No usable string" in notes[0]


@pytest.mark.parametrize("text,expected", [
    ("archive.7z", True), ("Updater.exe", True), ("C:\\Users\\Public\\x", True), ("powershell.exe -enc SQBF", True),
    ("Global\\MyMutex", True), ("svc_update", True), ("compressed", False), ("finance share", False),
    ("the attacker compressed the finance share into", False),
])
def test_looks_like_artifact(text, expected):
    assert yd.looks_like_artifact(text) is expected
