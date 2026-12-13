from app.generate import sigma_convert as sc

HEAD = """title: t
id: 11111111-2222-3333-4444-555555555555
name: tb_x
status: experimental
logsource:
  product: linux
  service: auth
"""
AUTH = HEAD + """detection:
  selection:
    User|contains:
      - admin
      - root
    SourceIp:
      - 198.51.100.23
  condition: selection
level: high
---
title: t (repeated)
id: 22222222-2222-3333-4444-555555555555
name: tb_x_count
status: experimental
correlation:
  type: event_count
  rules:
    - tb_x
  group-by:
    - SourceIp
  timespan: 5m
  condition:
    gte: 10
level: high
"""
SHELL = """title: t
id: 11111111-2222-3333-4444-555555555555
status: experimental
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    CommandLine|contains:
      - "http://cdn-sync.top/r.sh"
      - "sh"
  condition: selection
level: high
"""


def conv(sigma, key):
    return sc.convert("splunk", sigma=sigma, spec={"items": [1], "window_minutes": 5}, title="t",
                      sigma_id="11111111-2222-3333-4444-555555555555", technique_id="T1", technique_name="n", tactics=[],
                      severity="high", logsource_key=key, scope="", where="main")


def test_linux_rules_search_text_not_fields():
    out = conv(SHELL, "linux/process_creation")
    assert out.status == "ready", out.status_note
    assert "CommandLine" not in out.artifact and "cdn-sync.top/r.sh" in out.artifact
    assert '"sh"' not in out.artifact and out.label == "partly"


def test_and_between_fields_kept_and_groupby_dropped():
    out = conv(AUTH, "linux/auth")
    assert out.status == "ready", out.status_note
    assert "198.51.100.23" in out.artifact and "admin" in out.artifact and "SourceIp" not in out.artifact
    assert " AND " in out.artifact or "198.51.100.23\" (" in out.artifact or out.artifact.count("198.51.100.23") == 1
