"""Part 10: Tines and Shuffle keep the approval as a precise hand-build note (their approval JSON cannot be confirmed from the docs),
and the approval text in the explanation says what each tool really does."""
import json

import pytest

from tests.test_part3 import fq  # noqa: F401
from tests.test_part4 import fs, questions, ready_report  # noqa: F401
from tests.test_part4b import confirmed, fw  # noqa: F401
from tests.test_part6b import download, generate
from tests.test_part8_actions import CASES, TOOLS, build

CHAT_URL = {"channel": "slack", "target": "#soc"}


def _section(item, label):
    return next((s["text"] for s in item["explanation_parts"]["sections"] if s["label"] == label), None)


def _tines_note(text):
    story = json.loads(text)
    return next(a["options"]["payload"]["message"] for a in story["agents"] if "ask_for_approval" in a["name"])


def _shuffle_note(text):
    wf = json.loads(text)
    node = next(a for a in wf["actions"] if a["label"] == "Ask for approval")
    return next(p["value"] for p in node["parameters"] if p["name"] == "call")


# ---------- Tines and Shuffle: a precise note, never an invented format ----------

def test_tines_approval_note_says_how_and_what_is_missing(client, fake_ai, fq):
    rid, data, item = generate(client, fake_ai, "tines")
    text = download(client, item).text
    note = _tines_note(text)
    assert note.startswith("MANUAL: Ask for approval.")
    assert "Page" in note and "Approve and Reject" in note and "page_action.body.button" in note
    assert "NOT IN THIS FILE" in note and "empty pages list" in note
    assert "[APPROVE LINK]" in note and "[REJECT LINK]" in note
    assert "<APPROVE_LINK>" not in text and "<ALERT_FIELD" not in text
    assert "the alert's data.srcip" in note  # the message reads the live alert, not the report
    story = json.loads(text)
    assert not any("Page" in a["type"] or "Form" in a["type"] for a in story["agents"]), "no page format may be invented"
    assert story["pages"] == [] and story["forms"] == []


def test_shuffle_approval_note_says_how_and_what_is_missing(client, fake_ai, fq):
    rid, data, item = generate(client, fake_ai, "shuffle")
    text = download(client, item).text
    note = _shuffle_note(text)
    assert note.startswith("MANUAL: Ask for approval.")
    for word in ("User Input", "Subflow", "frontend_continue", "frontend_abort", "NOT IN THIS FILE", "second workflow"):
        assert word in note, word
    assert "[APPROVE LINK]" in note and "<APPROVE_LINK>" not in text
    wf = json.loads(text)
    assert len(wf["triggers"]) == 1 and wf["triggers"][0]["trigger_type"] == "WEBHOOK", "no User Input trigger may be invented"
    assert "USERINPUT" not in text.upper()


@pytest.mark.parametrize("soar", ["tines", "shuffle"])
def test_hand_built_note_names_the_time_limit_gap_and_every_blank_is_in_the_file(client, fake_ai, fq, soar):
    rid, data, item = generate(client, fake_ai, soar)
    text = download(client, item).text
    note = _tines_note(text) if soar == "tines" else _shuffle_note(text)
    assert "30-minute" in note and "time limit" in note
    for blank in item["fill_in"]:
        assert f"<FILL_IN:{blank['name']}>" in text, blank


@pytest.mark.parametrize("soar", ["tines", "shuffle"])
def test_channel_without_links_gets_the_plain_note(client, fake_ai, fq, soar):
    rid, data, item = generate(client, fake_ai, soar, channel="webhook", target="https://example.com/hook")
    text = download(client, item).text
    assert "NOT IN THIS FILE" not in text
    assert "MANUAL: Ask for approval." in text


@pytest.mark.parametrize("soar", ["tines", "shuffle"])
@pytest.mark.parametrize("action", list(CASES))
def test_new_actions_get_the_note_too_and_stay_off(client, fake_ai, fq, soar, action):
    rid, item = build(client, fake_ai, action, soar=soar)
    text = download(client, item).text
    note = _tines_note(text) if soar == "tines" else _shuffle_note(text)
    assert "NOT IN THIS FILE" in note
    assert "<APPROVE_LINK>" not in text


# ---------- the explanation says what each tool really does ----------

EXPECT = {
    "n8n": ("Approve link", "once", "clicks"),
    "sentinel_playbooks": ("APPROVER_EMAIL", "approval email", "email within"),
    "splunk_soar": ("inside Splunk SOAR", "APPROVER", "prompt within"),
    "tines": ("Tines Page", "not built into this Tines file", "no built-in time limit"),
    "shuffle": ("User Input trigger", "not built into this Shuffle file", "no built-in time limit"),
}


@pytest.mark.parametrize("soar", TOOLS)
def test_network_block_approval_text_is_per_tool(client, fake_ai, fq, soar):
    rid, data, item = generate(client, fake_ai, soar)
    ask, nobody = _section(item, "Approval"), _section(item, "If nobody answers")
    a, b, c = EXPECT[soar]
    assert a in ask and b in ask, ask
    assert c in nobody, nobody
    for text in (ask, nobody, " ".join(item["explanation"])):
        assert "Any one person in the channel" not in text
        assert "and when" not in text and "records who" not in text
    assert "It never approves by itself." in nobody


@pytest.mark.parametrize("soar", TOOLS)
@pytest.mark.parametrize("action", ["host_isolation", "account_disable"])
def test_new_action_approval_text_is_per_tool(client, fake_ai, fq, soar, action):
    rid, item = build(client, fake_ai, action, soar=soar)
    ask, nobody = _section(item, "Approval"), _section(item, "If nobody answers")
    a, b, c = EXPECT[soar]
    assert a in ask and b in ask and c in nobody
    assert "changed" in nobody
    assert "Approval cannot be switched off" in ask


def test_headline_names_how_approval_works(client, fake_ai, fq):
    heads = {}
    for soar in TOOLS:
        rid, data, item = generate(client, fake_ai, soar)
        heads[soar] = item["explanation_parts"]["summary"]
    assert "by email" in heads["sentinel_playbooks"]
    assert "inside Splunk SOAR" in heads["splunk_soar"]
    assert "by hand" in heads["tines"] and "by hand" in heads["shuffle"]
    assert not any(w in heads["n8n"] for w in ("by email", "by hand"))


def test_a_tool_with_no_ready_file_keeps_the_general_wording(client, fake_ai, fq):
    from tests.test_part6b import set_soar
    from tests.test_part6 import attacker_report
    rid = attacker_report(client, fake_ai)
    set_soar("something_else")(rid)
    item = client.post(f"/reports/{rid}/playbooks/generate").json()["items"][0]
    assert "Any one person in the channel can approve or reject" in _section(item, "Approval")
    assert "Whoever the tool asks" in next(s for s in item["steps"] if s["type"] == "approval")["settings"]["who"]


def test_email_channel_is_still_a_manual_block_in_every_tool(client, fake_ai, fq):
    for soar in TOOLS:
        rid, data, item = generate(client, fake_ai, soar, channel="email", target="soc@example.com")
        assert _section(item, "Manual block") and _section(item, "Approval") is None


def test_tines_story_keys_follow_the_docs_sample(client, fake_ai, fq):
    rid, data, item = generate(client, fake_ai, "tines")
    story = json.loads(download(client, item).text)
    docs_sample_keys = {"schema_version", "standard_lib_version", "action_runtime_version", "name", "description", "guid", "slug", "agents",
                        "diagram_notes", "links", "diagram_layout", "send_to_story_enabled", "send_to_story_skill_use_requires_confirmation",
                        "entry_agent_guid", "exit_agent_guids", "exit_agent_guid", "api_entry_action_guids", "api_exit_action_guids",
                        "keep_events_for", "reporting_status", "send_to_story_access", "story_library_metadata", "monitor_failures",
                        "send_to_stories", "form", "synchronous_webhooks_enabled", "forms", "pages", "tags", "time_saved_unit",
                        "time_saved_value", "integration_product", "integration_vendor", "integrations"}
    assert docs_sample_keys <= set(story)
    assert "origin_story_identifier" not in story and "exported_at" not in story  # these belong to the exporting tenant
    layout = json.loads(story["diagram_layout"])
    assert set(layout) == {a["guid"] for a in story["agents"]}
    assert all(isinstance(v, list) and len(v) == 2 for v in layout.values())
    assert all("position" not in a and a["width"] is None for a in story["agents"])
