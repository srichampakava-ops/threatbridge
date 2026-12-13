"""Part 10: the Setup page asks 'what performs it?' only for an action that a KEPT, HIGH finding can use.
Nothing else may produce a question: not a LOW or MEDIUM finding, not a dropped finding, not a technique that fits no action,
and not an answer left over for an action no finding needs any more."""
from tests.test_part2 import ai
from tests.test_part3 import fq  # noqa: F401
from tests.test_part4 import fs, questions, ready_report  # noqa: F401
from tests.test_part4b import confirmed, fw  # noqa: F401
from tests.test_part6 import LATERAL, PS_QUOTE, make

ACCOUNT = ai(technique_id="T1078", quote=PS_QUOTE, ioc_ids=[])        # fits account_disable
ISOLATE = ai(technique_id="T1021", quote=LATERAL, ioc_ids=[])         # fits host_isolation
NO_FIT = ai(technique_id="T1083", quote=LATERAL, ioc_ids=[])          # fits no new action


def asked(client, rid):
    """The action ids the Setup page would ask about right now, or None when it has no playbook part at all."""
    r = client.get(f"/reports/{rid}/setup")
    assert r.status_code == 200, r.text
    pb = r.json()["playbook"]
    return None if pb is None else [a["action"] for a in pb["actions"]]


def finding_id(client, rid, technique):
    return next(f["id"] for f in client.get(f"/reports/{rid}/findings").json()["findings"] if f["technique_id"] == technique)


def reconfirm(client, rid):
    assert client.post(f"/reports/{rid}/confirm-findings").status_code == 200  # an edit reopens Gate 1


def test_a_high_finding_that_fits_no_action_asks_nothing(client, fake_ai, fq):
    rid = make(client, fake_ai, [NO_FIT], [], setup=False)
    assert asked(client, rid) == []  # there is a playbook part (a HIGH exists: channel is asked) but no action question


def test_a_medium_finding_asks_no_playbook_questions_at_all(client, fake_ai, fq):
    rid = make(client, fake_ai, [ai(technique_id="T1078", quote=PS_QUOTE, severity="medium", outcome="confirmed", ioc_ids=[])], [], setup=False)
    assert asked(client, rid) is None


def test_every_fitting_high_finding_is_asked_about_once(client, fake_ai, fq):
    rid = make(client, fake_ai, [ACCOUNT, ISOLATE], [], setup=False)
    got = asked(client, rid)
    assert sorted(got) == ["account_disable", "host_isolation"] and len(got) == 2


def test_dropping_the_only_finding_that_fits_removes_its_question(client, fake_ai, fq):
    rid = make(client, fake_ai, [ACCOUNT, ISOLATE], [], setup=False)
    assert "account_disable" in asked(client, rid)
    assert client.post(f"/findings/{finding_id(client, rid, 'T1078')}/drop").json()["dropped"] is True
    reconfirm(client, rid)
    assert asked(client, rid) == ["host_isolation"]
    client.post(f"/findings/{finding_id(client, rid, 'T1078')}/restore")
    reconfirm(client, rid)
    assert "account_disable" in asked(client, rid)  # restoring it brings the question back


def test_lowering_a_finding_to_medium_removes_its_question(client, fake_ai, fq):
    rid = make(client, fake_ai, [ACCOUNT, ISOLATE], [], setup=False)
    assert client.patch(f"/findings/{finding_id(client, rid, 'T1021')}", json={"severity": "medium"}).status_code == 200
    reconfirm(client, rid)
    assert asked(client, rid) == ["account_disable"]
    assert client.patch(f"/findings/{finding_id(client, rid, 'T1078')}", json={"severity": "low"}).status_code == 200
    reconfirm(client, rid)
    assert asked(client, rid) is None  # nothing HIGH is left, so the whole playbook part goes


def test_an_old_answer_for_a_skipped_action_is_not_shown_and_not_used(client, fake_ai, fq):
    rid = make(client, fake_ai, [ACCOUNT, ISOLATE], [], setup=False)
    asked(client, rid)
    r = client.put(f"/reports/{rid}/setup", json={"playbook": {"channel": "slack", "channel_target": "#soc",
                                                                "action_tools": {"account_disable": "okta", "host_isolation": "microsoft_defender"}}})
    assert r.status_code == 200, r.text
    client.post(f"/findings/{finding_id(client, rid, 'T1078')}/drop")
    reconfirm(client, rid)
    pb = client.get(f"/reports/{rid}/setup").json()["playbook"]
    assert [a["action"] for a in pb["actions"]] == ["host_isolation"]
    assert pb["actions"][0]["tool"] == "microsoft_defender"
    out = client.post(f"/reports/{rid}/playbooks/generate").json()
    assert [i["action"] for i in out["items"]] == ["host_isolation"]  # the dropped finding gets no playbook, so its tool is never used
    assert out["items"][0]["tool"] == "Microsoft Defender for Endpoint"  # the playbook shows the tool's display name
