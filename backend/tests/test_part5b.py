"""Part 5b: Microsoft Sentinel conversion by code (pySigma Kusto backend plus our own count step and rule wrapper)."""
import json

from app.generate import sigma_convert as sc
from tests.test_part5a import PROC, SEC, VPN, case, V


def tpl(r):
    return json.loads(r.download)


def test_windows_rule_becomes_a_disabled_scheduled_rule_in_an_arm_template():
    r = sc.convert("sentinel", **PROC(where="SecurityEvent"))
    assert r.status == "ready" and r.label == "fully" and r.kind == "kql_query" and r.notes == [
        "The rule's technique field holds the parent technique only (Sentinel's rule format). The sub-technique is in the description."]
    assert 'SecurityEvent\n| where CommandLine contains "-enc" or CommandLine contains "powershell.exe"' in r.artifact
    t = tpl(r)
    assert "workspace" in t["parameters"] and len(t["resources"]) == 1
    res = t["resources"][0]
    p = res["properties"]
    assert res["kind"] == "Scheduled" and res["type"].endswith("/alertRules") and p["enabled"] is False
    assert p["severity"] == "High" and p["tactics"] == ["Execution"] and p["techniques"] == ["T1059"]
    assert p["queryFrequency"] == "PT5M" and p["queryPeriod"] == "PT40M" and p["suppressionDuration"] == "PT12M"
    assert "AI-written draft, untested" in p["description"] and p["displayName"].startswith("ThreatBridge - T1059.001 PowerShell - ")


def test_missing_table_uses_securityevent_for_windows_and_a_flagged_placeholder_for_other_sources():
    w = sc.convert("sentinel", **PROC())
    assert w.label == "fully" and w.artifact.splitlines()[3] == "SecurityEvent" and any("SecurityEvent is used" in n for n in w.notes)
    o = sc.convert("sentinel", **VPN())
    assert o.label == "partly" and "TABLE_NAME_HERE" in o.artifact and any("Set the table" in n for n in o.notes)
    assert any("Field names are the Sigma names" in n for n in o.notes)


def test_count_rule_becomes_summarize_grouped_by_the_mapped_column():
    r = sc.convert("sentinel", **SEC())
    assert r.status == "ready"
    assert r.artifact.endswith('| where EventID =~ "4625" and IpAddress =~ "192.0.2.77"\n| summarize event_count = count() by IpAddress\n| where event_count >= 313')
    assert tpl(r)["resources"][0]["properties"]["tactics"] == ["CredentialAccess"]
    v = sc.convert("sentinel", **VPN(where="CommonSecurityLog"))
    assert "| summarize event_count = count() by src_ip\n| where event_count >= 300" in v.artifact


def test_scope_names_are_applied_with_wildcards_and_addresses_are_listed_as_manual():
    r = sc.convert("sentinel", **PROC(scope='HOST-FS01, WEB-*, 10.0.0.0/8, evil"x'))
    assert 'Computer in~ ("HOST-FS01", "evil\\"x")' in r.artifact and 'Computer matches regex "(?i)^WEB\\\\-.*$"' in r.artifact
    assert r.label == "partly" and any("10.0.0.0/8" in n for n in r.notes)


def test_a_table_word_with_bad_characters_is_not_used_and_a_bad_sigma_is_a_failed_item():
    r = sc.convert("sentinel", **PROC(where="Sec|urity; drop"))
    assert "Sec|urity" not in r.artifact and "drop" not in r.artifact and r.artifact.splitlines()[3] == "SecurityEvent" and any("not applied" in n for n in r.notes)
    bad = sc.convert("sentinel", **PROC(sigma="not: [valid"))
    assert bad.status == "failed" and bad.label == "failed" and bad.status_note


def test_tactics_sentinel_does_not_accept_are_left_out_with_a_note():
    r = sc.convert("sentinel", **PROC(tactics=["Execution", "Defense Impairment"]))
    assert tpl(r)["resources"][0]["properties"]["tactics"] == ["Execution"] and any("Defense Impairment" in n for n in r.notes)


def test_combine_makes_one_template_with_every_rule():
    parts = [sc.convert("sentinel", **PROC()), sc.convert("sentinel", **SEC())]
    t = json.loads(sc.combine("sentinel", parts))
    assert len(t["resources"]) == 2 and t["parameters"]["workspace"]["type"] == "String"
    assert sc.FILES["sentinel"][0].endswith(".json") and "UNTESTED" in sc.README["sentinel"]


# ---------- QRadar (our own converter, export only) ----------

def test_qradar_event_rule_is_an_aql_search_with_standard_and_custom_properties():
    r = sc.convert("qradar", **PROC(where="WinAuth"))
    assert r.status == "ready" and r.kind == "aql_query" and r.label == "partly"
    assert ("FROM events WHERE LOGSOURCENAME(logsourceid) = 'WinAuth' AND (\"CommandLine\" ILIKE '%-enc%' OR \"CommandLine\" ILIKE '%powershell.exe%') "
            "ORDER BY starttime DESC LAST 40 MINUTES") in r.artifact
    assert any("custom properties" in n and "CommandLine" in n for n in r.notes) and "Export only" in r.artifact


def test_qradar_count_rule_uses_group_by_having_and_standard_ip_property():
    r = sc.convert("qradar", **VPN(where="Vpn1"))
    assert r.label == "fully" and r.notes == []
    assert r.artifact.splitlines()[-1] == ("SELECT sourceip, COUNT(*) AS event_count FROM events WHERE LOGSOURCENAME(logsourceid) = 'Vpn1' "
                                           "AND sourceip = '192.0.2.77' GROUP BY sourceip HAVING COUNT(*) >= 300 LAST 40 MINUTES")


def test_qradar_values_are_escaped_and_report_wildcards_stay_text():
    r = sc.convert("qradar", **case("windows/process_creation", [{"field": "CommandLine", "op": "contains",
              "values": [{"text": "it's 100%_x", "origin": "report"}, {"text": "a*b", "origin": "user"}, {"text": "c*d", "origin": "report"}]}]))
    a = r.artifact.splitlines()[-1]
    assert "it''s" in a and "(?i)^.*a.*b.*$" in a and "'%c*d%'" in a
    assert "MATCHES '(?i)^.*it''s\\ 100%_x.*$'" in a  # a percent sign or underscore forces the regex form instead of LIKE


def test_qradar_scope_is_listed_as_manual_and_a_bad_location_is_not_used():
    r = sc.convert("qradar", **PROC(scope="HOST1, 10.0.0.0/8", where="x'; DROP"))
    assert "DROP" not in r.artifact and "LOGSOURCENAME(logsourceid) =" not in r.artifact
    assert r.label == "partly" and any("Scope is not applied" in n and "HOST1" in n for n in r.notes) and any("not applied" in n for n in r.notes)


def test_qradar_non_ip_value_in_an_ip_field_is_searched_in_the_raw_text_with_a_note():
    r = sc.convert("qradar", **case("network/firewall", [{"field": "dst_ip", "op": "equals", "values": V("files-share.top")}]))
    assert "UTF8(payload) ILIKE '%files-share.top%'" in r.artifact and any("not an IP address" in n for n in r.notes)


def test_qradar_files_and_combine():
    parts = [sc.convert("qradar", **PROC()), sc.convert("qradar", **VPN())]
    text = sc.combine("qradar", parts)
    assert text.count("\nSELECT ") == 2 and "Export only" in text
    assert sc.FILES["qradar"][0].endswith(".txt") and "cannot create a rule" in sc.README["qradar"]
