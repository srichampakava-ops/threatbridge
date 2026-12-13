import re
from types import SimpleNamespace as NS

from app.generate import ioc_rule
from app.generate.sigma_build import refang
from app.generate.wazuh_check import strip_anchors
from app.api.rules import narrow_scope


def test_refang():
    assert refang("hxxp://cdn-sync[.]top/r[.]sh") == "http://cdn-sync.top/r.sh"
    assert refang("a[at]b[.]com") == "a@b.com"


def test_strip_anchors():
    assert strip_anchors("(?i)^crontab$") == "(?i)crontab"
    assert strip_anchors("^abc") == "abc"
    assert strip_anchors("a\\$") == "a\\$"
    assert strip_anchors("curl") == "curl"


def _ioc(v, kind, role, internal=False):
    return NS(value_normalized=v, kind=kind, role=role, internal=internal)


def test_ioc_rule():
    out = ioc_rule.build([_ioc("198.51.100.23", "ip", "attacker"), _ioc("cdn-sync.top", "domain", "c2"),
                          _ioc("10.50.1.20", "ip", "victim", True), _ioc("8.8.8.8", "ip", "dns_resolver"),
                          _ioc("x.example", "domain", "unknown")])
    assert len(out["included"]) == 2 and len(out["excluded"]) == 3
    assert "198\\.51\\.100\\.23|cdn\\-sync\\.top" in out["wazuh_xml"]
    assert 'type="pcre2"' in out["wazuh_xml"] and "cdn-sync.top" in out["splunk_search"]
    assert ioc_rule.build([])["wazuh_xml"] == ""


def test_narrow_scope():
    f = NS(quote="logins on web01 from 198.51.100.23", behavior="password guessing")
    assert narrow_scope("web01, FIN-WS-07", f) == "web01"
    assert narrow_scope("web01", f) == ""
    assert narrow_scope("web01, web010", f) == "web01"
    assert narrow_scope("a1, b2", f) == ""


def test_missing_type_is_accepted_and_linux_anchor_removed():
    from app.generate import wazuh_check as wc
    blob = "crontab"

    def parse(xml, key=None):
        return wc.parse_ai_xml(xml, key=key, blob=blob)
    alts, notes = parse('<rule><match>(?i)^crontab$</match></rule>', key="linux/auth")
    assert alts[0][0]["text"] == "(?i)crontab" and any("Removed" in n for n in notes)
    alts, _ = parse('<rule><match type="pcre2">(?i)^crontab$</match></rule>')  # other sources keep their anchors
    assert alts[0][0]["text"] == "(?i)^crontab$"


def test_drop_short_branches():
    from app.generate.wazuh_check import drop_short_branches
    t, n = drop_short_branches(r"(?i)(CRON|cron|curl -s http://cdn-sync\.top/r\.sh|sh)")
    assert t == r"(?i)(CRON|cron|curl -s http://cdn-sync\.top/r\.sh)" and n
    assert drop_short_branches("admin|root|test")[1] == []
    assert drop_short_branches(r"a\|b")[1] == []
    assert drop_short_branches("(?i)-enc|whoami")[1] == []
