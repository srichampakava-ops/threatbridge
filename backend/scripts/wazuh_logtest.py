"""Test a deployed ThreatBridge Wazuh rule against sample log lines, using the manager's own logtest API.

Run on your PC (lab only) AFTER the rule file is deployed on the manager:
    python scripts/wazuh_logtest.py --url https://192.168.1.50:55000 --user wazuh --rule-id 100100 \
        --line "a log line that SHOULD fire" --miss "a log line that should NOT fire" --insecure
The password is asked for at the prompt and never stored. Use --line / --miss as many times as you like.

What it shows: for each line, which rule ids fired. PASS = the rule fired on every --line and on no --miss line.
Limits (verified from the Wazuh source and forum reports, never run by this tool's author against a live manager):
 * logtest cannot run the Windows eventchannel decoder. For Windows rules, send the event as JSON (--format json)
   and, for the test only, make the rule's parent match decoded_as json. Check data.output.rule.id in the answer.
 * a rule that logtest passes is still only a lab result, not proof it works in production.
"""
import argparse
import getpass
import json
import sys

import httpx


def fired_rule_ids(answer: dict) -> list[str]:
    """Rule ids in a logtest answer. Wazuh 4.x puts them under data.output.rule.id (not under 'alert')."""
    out = (answer.get("data") or {}).get("output") or {}
    rid = (out.get("rule") or {}).get("id")
    return [str(rid)] if rid is not None else []


def run_line(client: httpx.Client, token: str, line: str, log_format: str) -> list[str]:
    body = {"event": line, "log_format": log_format, "location": "threatbridge-test"}
    r = client.put("/logtest", json=body, headers={"Authorization": f"Bearer {token}"})
    r.raise_for_status()
    return fired_rule_ids(r.json())


def check(client: httpx.Client, token: str, rule_id: str, hits: list[str], misses: list[str], log_format: str = "syslog") -> dict:
    rid = str(rule_id)
    rows, ok = [], True
    for kind, lines in (("should fire", hits), ("should NOT fire", misses)):
        for line in lines:
            got = run_line(client, token, line, log_format)
            passed = (rid in got) == (kind == "should fire")
            ok = ok and passed
            rows.append({"expect": kind, "line": line, "fired": got, "pass": passed})
    return {"rule_id": rid, "pass": ok and bool(rows), "rows": rows}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True)
    ap.add_argument("--user", required=True)
    ap.add_argument("--rule-id", required=True)
    ap.add_argument("--line", action="append", default=[])
    ap.add_argument("--miss", action="append", default=[])
    ap.add_argument("--format", default="syslog", choices=["syslog", "json", "eventchannel"])
    ap.add_argument("--insecure", action="store_true", help="lab only: skip certificate checks")
    a = ap.parse_args(argv)
    if not a.line:
        print("Give at least one --line that should fire the rule.")
        return 2
    with httpx.Client(base_url=a.url, verify=not a.insecure, timeout=30) as c:
        r = c.post("/security/user/authenticate", params={"raw": "true"}, auth=(a.user, getpass.getpass("Wazuh password: ")))
        if r.status_code != 200:
            print(f"Login failed ({r.status_code}).")
            return 2
        res = check(c, r.text.strip().strip('"'), a.rule_id, a.line, a.miss, a.format)
    for row in res["rows"]:
        print(("PASS " if row["pass"] else "FAIL ") + f"[{row['expect']}] fired={row['fired']}  {row['line'][:100]}")
    print("RESULT:", "PASS" if res["pass"] else "FAIL")
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
