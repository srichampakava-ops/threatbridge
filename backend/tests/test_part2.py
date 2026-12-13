import io

from app.extract.classify import AiFinding, AiResult, AiRole, parse_ai
from app.extract.iocs import find_iocs

REPORT = (
    "On 3 March the attacker at 203.0.113.50 sent a phishing email.\n"
    "The user ran powershell.exe -enc SQBFAFgA and the host beaconed to hxxp://evil-c2[.]ru/a.\n"
    "Later the attacker moved from 10.0.0.5 to 10.0.0.9 using remote services.\n"
)


def upload(client, text=REPORT, doc="report"):
    files = {"file": ("r.txt", io.BytesIO(text.encode()), "text/plain")}
    r = client.post("/reports", data={"document_type": doc, "siem": "wazuh", "soar": "shuffle"}, files=files)
    assert r.status_code == 202, r.text
    return r.json()


def ai(**kw):
    base = dict(technique_id="T1059.001", behavior="Ran an encoded PowerShell command.",
                quote="The user ran powershell.exe -enc SQBFAFgA", severity="high", severity_reason="Code ran.",
                confidence=0.9, evidence_state="stated", outcome="confirmed", ioc_ids=[])
    base.update(kw)
    return AiFinding(**base)


def test_ioc_finder_uses_iocsearcher_and_keeps_private_ips():
    text = (REPORT + "Then 185[.]220[.]101[.]7 and again 185.220.101.7, run.py and cmd.exe, mail bad@phish.com, "
            "hash d41d8cd98f00b204e9800998ecf8427e, CVE-2021-44228, update.badsite.xyz.\n")
    found = {(f.kind, f.normalized): f for f in find_iocs(text)}
    assert found[("ip", "10.0.0.5")].internal is True  # iocsearcher drops this, our own pass keeps it
    assert found[("ip", "203.0.113.50")].internal is False
    assert ("url", "http://evil-c2.ru/a") in found and ("domain", "evil-c2.ru") in found  # defanged, re-armed
    ip = found[("ip", "185.220.101.7")]
    assert ip.count == 2 and text[ip.start:ip.end] == ip.original  # deduplicated, offset exact
    assert ("domain", "phish.com") not in found and ("email", "bad@phish.com") in found
    assert not any(k[1] in ("run.py", "cmd.exe") for k in found)
    assert ("cve", "CVE-2021-44228") in found and ("domain", "update.badsite.xyz") in found
    assert any(k[0] == "md5" for k in found)


def test_findings_checked_and_stored(client, fake_ai):
    fake_ai.result = AiResult(
        roles=[AiRole(id="i1", role="attacker"), AiRole(id="i999", role="victim")],
        findings=[
            ai(ioc_ids=["i1", "i999"]),
            ai(technique_id="T9999", quote="The user ran powershell.exe -enc SQBFAFgA"),  # unknown technique
            ai(technique_id="T1021", quote="this sentence is not in the report at all"),  # invented quote
        ])
    ids = upload(client)
    job = client.get(f"/jobs/{ids['job_id']}").json()
    assert job["status"] == "done" and [s["status"] for s in job["stages"]] == ["done"] * 5
    data = client.get(f"/reports/{ids['report_id']}/findings").json()
    assert len(data["findings"]) == 1
    f = data["findings"][0]
    assert f["technique_name"] == "PowerShell" and f["tactics"] == ["Execution"]  # from ATT&CK data
    assert f["severity"] == "high" and f["quote"].startswith("The user ran")
    assert f["ioc_labels"] == ["i1"]  # the made-up i999 was discarded
    reasons = " ".join(x["reason"] for x in data["rejected"])
    assert "does not exist" in reasons and "does not appear" in reasons
    assert next(i for i in data["iocs"] if i["label"] == "i1")["role"] == "attacker"


def test_inferred_high_is_capped_for_reports_but_not_descriptions(client, fake_ai):
    fake_ai.result = AiResult(findings=[ai(evidence_state="inferred")])
    rep = upload(client)
    assert client.get(f"/reports/{rep['report_id']}/findings").json()["findings"][0]["severity"] == "medium"
    desc = upload(client, doc="attack_description")
    f = client.get(f"/reports/{desc['report_id']}/findings").json()["findings"][0]
    assert f["severity"] == "high" and f["severity_is_estimate"] is True


def test_review_edits_versions_and_gate(client, fake_ai):
    fake_ai.result = AiResult(findings=[ai(severity="low", severity_reason="Only a scan.")])
    rid = upload(client)["report_id"]
    f = client.get(f"/reports/{rid}/findings").json()["findings"][0]
    assert "Only a scan." in f["why_nothing_generated"]
    assert client.post(f"/reports/{rid}/confirm-findings").status_code == 200
    assert client.get(f"/reports/{rid}/findings").json()["confirmed"] is True
    r = client.patch(f"/findings/{f['id']}", json={"severity": "high"})
    assert r.json()["severity"] == "high" and r.json()["version"] == 2 and r.json()["edited_by_user"] is True
    assert r.json()["why_nothing_generated"] is None
    assert client.get(f"/reports/{rid}/findings").json()["confirmed"] is False  # an edit reopens Gate 1
    assert client.patch(f"/findings/{f['id']}", json={"severity": "urgent"}).status_code == 400
    assert client.patch(f"/findings/{f['id']}", json={"technique_id": "T0000"}).status_code == 400
    assert client.post(f"/findings/{f['id']}/drop").json()["dropped"] is True
    assert client.post(f"/reports/{rid}/confirm-findings").status_code == 400  # nothing kept
    assert client.post(f"/findings/{f['id']}/restore").json()["dropped"] is False


def test_add_finding_and_ioc_from_highlight(client, fake_ai):
    rid = upload(client)["report_id"]
    text = client.get(f"/reports/{rid}/text").json()["text"]
    a = text.index("the attacker moved")
    b = a + len("the attacker moved from 10.0.0.5 to 10.0.0.9")
    r = client.post(f"/reports/{rid}/findings", json={"start": a, "end": b, "technique_id": "T1021"})
    assert r.status_code == 201 and r.json()["origin"] == "user" and r.json()["quote"].startswith("the attacker")
    assert client.post(f"/reports/{rid}/findings", json={"start": a, "end": a + 3, "technique_id": "T1021"}).status_code == 400
    assert client.post(f"/reports/{rid}/findings", json={"start": a, "end": b, "technique_id": "nope"}).status_code == 400
    s = text.index("evil-c2")
    r = client.post(f"/reports/{rid}/iocs", params={"start": s, "end": s + 7, "kind": "domain", "role": "c2"})
    assert r.status_code == 201 and r.json()["role_source"] == "user"


def test_correlation(client, fake_ai):
    fake_ai.result = AiResult(
        roles=[AiRole(id="i2", role="c2")],  # i2 is the evil-c2 URL, which sits near both quotes
        findings=[ai(ioc_ids=["i2"]),
                  ai(technique_id="T1021", quote="the attacker moved from 10.0.0.5 to 10.0.0.9", severity="medium",
                     confidence=0.8, ioc_ids=["i2"])])
    rid = upload(client)["report_id"]
    c = client.get(f"/reports/{rid}/correlation").json()
    assert len(c["attack_chain"]["links"]) == 1 and c["attack_chain"]["links"][0]["confirmed"] is True
    import math
    assert c["risk_score"] == round(10 * (1 - math.exp(-(3 * 0.9 + 1.5 * 0.8 + 1) / 12)), 1)
    assert 0 < c["risk_score"] < 10
    assert "T1059.001" in c["priority_action"] and c["timeline"]["items"][0]["technique_id"] == "T1059.001"


def test_parse_ai_rejects_bad_shape_and_counts_bad_items():
    import pytest
    with pytest.raises(ValueError):
        parse_ai({"nothing": 1})
    out = parse_ai({"findings": [{"technique_id": "T1059"}, {"technique_id": "T1059", "behavior": "abc",
                                  "quote": "abcdef", "severity": "HIGH"}]})
    assert out.malformed == 1 and out.findings[0].severity == "high"


def test_missing_ai_key_fails_clearly(client, monkeypatch):
    # No fake: use the real call path with no key.
    monkeypatch.setattr("app.extract.pipeline.classify_chunk",
                        __import__("app.extract.classify", fromlist=["x"]).classify_chunk)
    monkeypatch.setenv("GROQ_API_KEY", "")
    from app.config import get_settings
    get_settings.cache_clear()
    ids = upload(client)
    job = client.get(f"/jobs/{ids['job_id']}").json()
    assert job["status"] == "failed" and "GROQ_API_KEY" in job["error"]
    assert [s["status"] for s in job["stages"]][:3] == ["done", "done", "done"] and job["stages"][3]["status"] == "failed"


def test_merge_repairs_lost_url_scheme_and_adds_what_iocsearcher_missed():
    found = {(f.kind, f.normalized): f for f in find_iocs("Seen hxxps[:]//evil[.]com/a and c2.evil.onion.")}
    assert ("url", "https://evil.com/a") in found  # iocsearcher alone returns evil.com/a
    assert not any(k[0] == "url" and not k[1].startswith("https://") for k in found)
    assert ("domain", "c2.evil.onion") in found  # iocsearcher misses .onion, our own regexes add it


def test_builtin_finder_works_alone_when_iocsearcher_is_missing(client, fake_ai, monkeypatch):
    from app.extract import iocs
    monkeypatch.setattr(iocs, "_searcher", lambda: None)
    found = {(f.kind, f.normalized) for f in find_iocs(REPORT)}
    assert ("ip", "10.0.0.5") in found and ("url", "http://evil-c2.ru/a") in found
    rid = upload(client)["report_id"]
    assert client.get(f"/reports/{rid}/findings").json()["extractor"] == "built-in only"


def test_indicator_far_from_quote_is_dropped_from_the_finding(client, fake_ai):
    filler = "Nothing else of note happened in this part of the report. " * 8
    text = ("The attacker at 203.0.113.50 sent a phishing email.\n" + filler +
            "The user ran powershell.exe -enc SQBFAFgA on the laptop.\n")
    fake_ai.result = AiResult(roles=[], findings=[ai(ioc_ids=["i1"])])
    rid = upload(client, text)["report_id"]
    f = client.get(f"/reports/{rid}/findings").json()["findings"][0]
    assert f["ioc_labels"] == []  # i1 is the first IP, hundreds of characters away from the quote


def test_chain_follows_report_order_and_score_stays_below_ten(client, fake_ai):
    fake_ai.result = AiResult(roles=[], findings=[
        ai(technique_id="T1021", quote="the attacker moved from 10.0.0.5 to 10.0.0.9"),  # Lateral Movement, later in text
        ai()])  # PowerShell, Execution, earlier in text
    rid = upload(client)["report_id"]
    c = client.get(f"/reports/{rid}/correlation").json()
    ids = c["attack_chain"]["order"]
    items = {i["finding_id"]: i["technique_id"] for i in c["timeline"]["items"]}
    assert [items[i] for i in ids] == ["T1059.001", "T1021"]
    assert c["risk_score"] < 10


def test_severity_never_exceeds_what_the_evidence_shows():
    from app.extract.severity import final_severity as fs
    assert fs("report", "high", "stated", "confirmed") == ("high", False, "")
    assert fs("report", "high", "inferred", "confirmed")[0] == "medium"
    assert fs("report", "high", "stated", "attempted")[0] == "medium"
    assert fs("report", "high", "stated", "unclear")[0] == "medium"
    sev, est, note = fs("report", "high", "stated", "blocked")
    assert sev == "low" and not est and "blocked" in note
    assert fs("report", "low", "stated", "confirmed") == ("low", False, "")  # never raised, only lowered
    assert fs("attack_description", "high", "inferred", "unclear") == ("high", True, "")


def test_unknown_outcome_from_the_ai_becomes_unclear():
    out = parse_ai({"findings": [{"technique_id": "T1059", "behavior": "abc", "quote": "abcdef",
                                  "severity": "high", "outcome": "totally worked"}]})
    assert out.findings[0].outcome == "unclear"


def test_lowered_severity_explains_itself(client, fake_ai):
    fake_ai.result = AiResult(findings=[ai(outcome="blocked")])
    rid = upload(client)["report_id"]
    f = client.get(f"/reports/{rid}/findings").json()["findings"][0]
    assert f["severity"] == "low" and "Lowered to LOW" in f["severity_reason"]
