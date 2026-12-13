"""Wazuh rule structure: repeated <match>/<regex> tags and the optional backslash in task names.

Wazuh (source v4.14.0, src/analysisd/rules.c) joins repeated <match> tags, and repeated <regex> tags, into ONE pattern,
so two tags never mean "A and B". One <match> plus one <regex> does mean both, and <field> elements are ANDed.
These tests check that code rewrites whatever the AI wrote into a shape that means what it says.
"""
import re

import pytest
from lxml import etree

from app.generate import wazuh_check as wc

RAW = {"logsource": "network/vpn", "group_by": None, "threshold": 1, "window_minutes": 10, "repeat_limit_per_hour": 3,
       "items": [], "keywords": [{"text": "alpha one", "origin": "report"}, {"text": "beta two", "origin": "report"},
                                 {"text": "gamma three", "origin": "report"}]}


def parse(xml, key=None, spec=RAW):
    return wc.parse_ai_xml(xml, key=key, blob=wc.evidence_blob(spec))


def plan(alts, notes, spec=RAW, key=None):
    return wc.build_plan(spec=spec, key=key, alternatives=alts, title="T1 test", technique_id="T1000", severity="high",
                         sigma_id="11111111-2222-3333-4444-555555555555", scope="", ai_notes=notes)


def test_two_match_tags_become_one_match_and_one_regex():
    xml = '<rule><match type="pcre2">(?i)alpha one</match><match type="pcre2">(?i)beta two</match></rule>'
    alts, notes = parse(xml)
    assert [c["tag"] for c in alts[0]] == ["match", "regex"]
    assert [c["text"] for c in alts[0]] == ["(?i)alpha one", "(?i)beta two"]
    assert any("Rewrote two text conditions" in n for n in notes)


def test_two_regex_tags_are_rewritten_too():
    xml = '<rule><regex type="pcre2">(?i)alpha one</regex><regex type="pcre2">(?i)beta two</regex></rule>'
    alts, _ = parse(xml)
    assert [c["tag"] for c in alts[0]] == ["match", "regex"]


def test_one_match_and_one_regex_are_left_alone():
    xml = '<rule><match type="pcre2">(?i)alpha one</match><regex type="pcre2">(?i)beta two</regex></rule>'
    alts, notes = parse(xml)
    assert [c["tag"] for c in alts[0]] == ["match", "regex"] and notes == []


def test_a_single_text_condition_is_left_alone():
    alts, notes = parse('<rule><match type="pcre2">(?i)alpha one</match></rule>')
    assert [c["tag"] for c in alts[0]] == ["match"] and notes == []


def test_three_text_conditions_use_lookaheads_and_label_the_rule_partly():
    xml = ('<rule><match type="pcre2">(?i)alpha one</match><match type="pcre2">(?i)beta two</match>'
           '<match type="pcre2">(?i)gamma three</match></rule>')
    alts, notes = parse(xml)
    assert [c["tag"] for c in alts[0]] == ["match", "regex"]
    regex = alts[0][1]["text"]
    assert regex.startswith("(?=.*") and regex.count("(?=") == 2
    # the combined pattern means "both" on a one-line log (checked with Python's engine, which agrees on lookaheads)
    assert re.search(regex, "x BETA TWO y gamma THREE z", re.S | re.I)
    assert not re.search(regex, "x beta two y", re.I)
    p, pnotes, label = plan(alts, notes)
    assert label == "partly" and any("lookaheads" in n for n in pnotes)


def test_lookaheads_keep_anchors_meaningful():
    xml = ('<rule><match type="pcre2">middle</match><match type="pcre2">^start</match>'
           '<match type="pcre2">end$</match></rule>')
    spec = {**RAW, "keywords": [{"text": "start"}, {"text": "middle"}, {"text": "end"}]}
    alts, _ = parse(xml, spec=spec)
    regex = alts[0][1]["text"]
    assert re.search(regex, "start middle end")
    assert not re.search(regex, "xstart middle end")  # the start anchor still means the start of the line
    assert not re.search(regex, "start middle end x")  # and the end anchor the end of it


def test_a_leading_flag_covers_only_its_own_pattern():
    xml = ('<rule><match type="pcre2">(?i)alpha one</match><match type="pcre2">BETA TWO</match>'
           '<match type="pcre2">(?i)gamma three</match></rule>')
    alts, _ = parse(xml)
    regex = alts[0][1]["text"]
    assert re.search(regex, "BETA TWO GAMMA THREE")
    assert not re.search(regex, "beta two GAMMA THREE")  # BETA TWO stays case-sensitive


def test_non_text_conditions_are_kept_and_order_of_the_rest_is_stable():
    xml = ('<rule><srcip>10.0.0.0/8</srcip><match type="pcre2">(?i)alpha one</match>'
           '<match type="pcre2">(?i)beta two</match></rule>')
    spec = {**RAW, "keywords": [{"text": "alpha one"}, {"text": "beta two"}, {"text": "10.0.0.0/8"}]}
    alts, _ = parse(xml, spec=spec)
    assert [c["tag"] for c in alts[0]] == ["srcip", "match", "regex"]


def test_rendered_xml_never_has_repeated_text_tags():
    xml = ('<rule><match type="pcre2">(?i)alpha one</match><match type="pcre2">(?i)beta two</match>'
           '<match type="pcre2">(?i)gamma three</match></rule>')
    alts, notes = parse(xml)
    p, _, _ = plan(alts, notes)
    text, _ = wc.render(p, 100100)
    for rule in etree.fromstring(text.encode()).iter("rule"):
        assert len(rule.findall("match")) <= 1 and len(rule.findall("regex")) <= 1


def test_the_final_lint_refuses_repeated_tags():
    bad = '<group><rule id="1"><match>a</match><match>b</match></rule></group>'
    with pytest.raises(wc.WazuhRejected):
        wc.lint_rendered(bad)
    with pytest.raises(wc.WazuhRejected):
        wc.lint_rendered('<group><rule id="2"><regex>a</regex><regex>b</regex></rule></group>')
    wc.lint_rendered('<group><rule id="3"><match>a</match><regex>b</regex></rule></group>')


def test_too_long_combined_patterns_are_refused():
    long_kw = [{"text": c * 250} for c in "abcde"]
    spec = {**RAW, "keywords": long_kw}
    xml = "<rule>" + "".join(f'<match type="pcre2">{k["text"]}</match>' for k in long_kw) + "</rule>"
    with pytest.raises(wc.WazuhRejected):
        parse(xml, spec=spec)


# ---------- optional backslash in task names ----------

TASK = {"logsource": "windows/task_scheduler", "group_by": None, "threshold": 1, "window_minutes": 10,
        "repeat_limit_per_hour": 3, "keywords": [],
        "items": [{"field": "TaskName", "op": "equals", "values": [{"text": "Updater", "origin": "report"}]}]}
TKEY = "windows/task_scheduler"


@pytest.mark.parametrize("pattern", ["^Updater$", "(?i)^Updater$"])
def test_anchored_task_names_accept_the_leading_backslash(pattern):
    xml = f'<rule><field name="win.eventdata.taskName" type="pcre2">{pattern}</field></rule>'
    alts, notes = parse(xml, key=TKEY, spec=TASK)
    text = alts[0][0]["text"]
    assert "\\\\?" in text and any("leading backslash" in n for n in notes)
    assert re.search(text, "\\Updater") and re.search(text, "Updater")
    assert not re.search(text, "\\NotUpdater") and not re.search(text, "\\Updater2")


def test_unanchored_and_other_fields_are_not_touched():
    spec = {**TASK, "items": [{"field": "TaskName", "op": "contains", "values": [{"text": "Updater"}]}]}
    alts, notes = parse('<rule><field name="win.eventdata.taskName" type="pcre2">Updater</field></rule>', key=TKEY, spec=spec)
    assert alts[0][0]["text"] == "Updater" and notes == []
    alts, notes = parse('<rule><field name="win.eventdata.taskContent" type="pcre2">^Updater$</field></rule>', key=TKEY, spec=TASK)
    assert alts[0][0]["text"] == "^Updater$"
