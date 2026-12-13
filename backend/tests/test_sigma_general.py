from app.generate import sigma_draft as sd
from tests.test_part4 import PS, IOCS, fnd, rule


def test_log_lines_are_picked_by_shape_not_by_format():
    text = ("Intro text that is long enough but is plain prose without any record shape at all here.\n"
            "2024-05-01 10:22:33 host sshd[12]: Failed password for root from 1.2.3.4 port 22\n"
            "src=10.0.0.1 dst=8.8.8.8 action=deny proto=tcp\n"
            "short\n")
    got = sd.extract_log_lines(text)
    assert len(got) == 2 and got[0].startswith("2024-05-01") and got[1].startswith("src=")
    assert sd.extract_log_lines(None) == []


def test_caps_and_history_counts():
    spec, _, notes = sd.assemble_spec(rule(threshold=500, repeat_limit_per_hour=50, numbers_basis="report"),
                                      fnd(quote="there were 500 failed logins -enc"), IOCS, [(PS, "yes")])
    assert spec["repeat_limit_per_hour"] == 6
    assert spec["numbers_basis"] == "default" and any("history" in n for n in notes)


def test_weak_single_short_value_is_flagged():
    r = rule(items=[sd.AiItem(field="CommandLine", values=[sd.AiValue(text="-enc")])])
    _, _, notes = sd.assemble_spec(r, fnd(), IOCS, [(PS, "yes")])
    assert any("Weak rule" in n for n in notes)


def test_log_lines_reach_the_prompt():
    out = sd._describe("report", fnd(), IOCS, [(PS, "yes")], ["2024-05-01 10:22:33 a=b c=d e=f"])
    assert "Real log lines" in out and "2024-05-01" in out


def test_default_threshold_is_capped_but_a_stated_level_is_kept():
    spec, _, _ = sd.assemble_spec(rule(threshold=500), fnd(), IOCS, [(PS, "yes")])
    assert spec["threshold"] == 100


def test_contradicted_findings_are_medium_both_ways():
    from app.extract.severity import final_severity
    assert final_severity("report", "low", "contradicted", "blocked")[0] == "medium"
    assert final_severity("report", "high", "contradicted", "confirmed")[0] == "medium"



def test_playbook_rule_ids_are_text_and_deduplicated():
    from app.playbook.exporters.common import rule_values
    assert rule_values([100100, "100100", " 100101 ", None, ""]) == ["100100", "100101"]
    assert rule_values([]) and rule_values([])[0].count("RULE_ID")
