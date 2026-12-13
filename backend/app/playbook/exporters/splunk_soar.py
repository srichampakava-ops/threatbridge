"""Splunk SOAR playbook as Python code. UNTESTED in a real SOAR. Calls follow the Splunk SOAR Python playbook API reference
(phantom.act, phantom.prompt2, phantom.collect2, phantom.comment; callbacks take the keyword arguments the engine passes).

Splunk SOAR playbooks are Python. This file is the code only: it is NOT an import package (SOAR imports playbooks as .tgz from its
own editor), so create a new playbook there, open its code view, and use this as the starting point, or follow it by hand.
Nothing here is known to run as it stands: app action names, asset names and the shape of results differ per SOAR version.

One function per step, each calling the next. The approval step is a real SOAR prompt, so the block call can only be reached after a
person answers "Yes"; the prompt fails (and nothing is blocked) until the approver is filled in. If the required alert field is
missing, the playbook comments and stops. No secret is written: private values stay as empty <FILL_IN:...> markers.
All typed text is written as quoted strings (json.dumps), never as code.
"""
import json
import re

from app.playbook import actions as act
from app.playbook.exporters import common
from app.playbook.steps import ALERT_RE, CHANNEL_WORD

CB_ARGS = "action=None, success=None, container=None, results=None, handle=None, filtered_artifacts=None, filtered_results=None, custom_function=None, **kwargs"
ACTIONS = {"POST": "post data", "GET": "get data", "PUT": "put data", "DELETE": "delete data"}
HEADER = '''"""{note}
This file is Python code for Splunk SOAR. Read the notes next to each step. Set the values marked MANUAL, then test on a harmless container first."""
import ipaddress
import json

import phantom.rules as phantom

# MANUAL: the name of your HTTP app asset (Settings, Asset Configuration). Left empty, every call fails and nothing is changed.
HTTP_ASSET = ""
# MANUAL: the SOAR user or role that approves a block. Left empty, the approval prompt fails and nothing is blocked.
APPROVER = ""
# ALERT_WEBHOOK_URL (<FILL_IN:ALERT_WEBHOOK_URL>) is where your SIEM sends its alerts. Splunk SOAR gets them through your SIEM app's
# ingestion instead of a webhook, so set that up in the app and make the container hold the fields named in ALERT_FIELDS.
'''


def _s(value) -> str:
    """A Python string literal. Quotes, backslashes and line breaks in typed text cannot leave the string."""
    return json.dumps(str(value))


def _expr(text: str) -> str:
    """A Python expression for a string that may hold alert fields: 'literal' + str(alert.get('field')) + ..."""
    # an alert value inside an address (<ALERT_PATH:x>) is URL-encoded, so it cannot add a slash or a query
    parts = common.render(text, literal=lambda s: _s(s) + "\u0000" if s else "", field=lambda f: f"str(alert.get({_s(f)}))\u0000",
                          path=lambda f: f'urllib.parse.quote(str(alert.get({_s(f)})), safe="")\u0000')
    pieces = [p for p in parts.split("\u0000") if p]
    return " + ".join(pieces) if pieces else '""'


def _val(value) -> str:
    if isinstance(value, dict):
        return "{" + ", ".join(f"{_s(k)}: {_val(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(_val(v) for v in value) + "]"
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return repr(value)
    return _expr(str(value))


def _fn(step: dict) -> str:
    return "step_" + re.sub(r"[^a-z0-9]+", "_", step["id"].lower())


def _used_fields(steps: list[dict]) -> list[str]:
    seen: list[str] = []
    for m in ALERT_RE.finditer(json.dumps(steps)):
        if m.group(1) not in seen:
            seen.append(m.group(1))
    return seen


def _never_block_code(chain: list[dict]) -> list[str]:
    """The never-block check as real code, so a private, loopback or protected address is refused even if someone approves."""
    safety = next((st for st in chain if st["type"] == "safety" and st["settings"].get("never_block")), None)
    if not safety:
        return []
    return [
        f"NEVER_BLOCK = {_val(safety['settings']['never_block'])}  # ranges, addresses or names that must never be blocked (from Setup, editable)",
        "",
        "",
        "def is_never_block(value):",
        '    """True when the value is not an IP address, or is in the never-block list. Then nothing is blocked."""',
        "    try:",
        "        ip = ipaddress.ip_address(str(value))",
        "    except ValueError:",
        "        return True",
        "    for entry in NEVER_BLOCK:",
        "        if str(value) == entry:",
        "            return True",
        "        try:",
        "            if ip in ipaddress.ip_network(entry, strict=False):",
        "                return True",
        "        except ValueError:",
        "            continue",
        "    return False",
        "",
        "",
    ]


def _protected_code(chain: list[dict]) -> list[str]:
    """The protected-list check as real code: a protected host, account or process is refused even if someone approves."""
    safety = next((st for st in chain if st["type"] == "safety" and common.safety_rules(st["settings"])["protected"]), None)
    if not safety:
        return []
    prot = common.safety_rules(safety["settings"])["protected"]
    return [
        f"PROTECTED = {_val([n.lower() for n in prot['names']])}  # {prot.get('what', 'values')} that must never be touched (lower case; add your own)",
        f"PROTECTED_MATCH = {_s(prot['match'])}  # equals, or ends_with for process paths",
        "",
        "",
        "def is_protected(value):",
        '    """True when the value is on the protected list (case does not matter). Then nothing is changed."""',
        "    v = str(value or \"\").strip().lower()",
        "    return any(v == p or (PROTECTED_MATCH == \"ends_with\" and v.endswith(p)) for p in PROTECTED)",
        "",
        "",
    ]


def build(*, name: str, steps: list[dict], explanation: list[str], rule_ids: list[str], fields: dict | None = None) -> str:
    trig = steps[0]
    field = trig["settings"]["match_field"]
    rules = common.rule_values(rule_ids)
    chain = steps[1:]
    notify = next((st for st in chain if st["type"] == "notify"), None)
    nfn = _fn(notify) if notify else None  # a stop (missing field, never-block, no approval) tells the team through this step
    blk0 = next((x for x in chain if x["type"] == "action"), None)
    done = "blocked" if blk0 is None or blk0["settings"].get("template") in act.NETWORK else "changed"  # what the stop comments say was NOT done
    used = _used_fields([trig] + chain)
    if field not in used:
        used.append(field)
    out = [HEADER.format(note=common.one_line(common.NOTE)), "# " + common.one_line(name), *["# " + common.one_line(e) for e in explanation], ""]
    out += [
        f"RULE_IDS = {_val(rules)}  # the rule ID from Stage B, or an empty marker to fill in",
        f"ALERT_FIELDS = {_val(used)}  # MANUAL: set these to the artifact (CEF) field names your SIEM app creates. SOAR reads a dot in a name as nesting, so a flat name such as sourceAddress is the safe form",
        "",
        "",
        *_never_block_code(chain),
        *_protected_code(chain),
        "def read_alert(container):",
        '    """Read the live alert fields from the container\'s artifacts. The report is never a source of a target."""',
        "    alert = {}",
        "    for f in ALERT_FIELDS:",
        '        rows = phantom.collect2(container=container, datapath=["artifact:*.cef." + f])',
        "        alert[f] = rows[0][0] if rows and rows[0] else None",
        "    return alert",
        "",
        "",
        "def on_start(container):",
        "    alert = read_alert(container)",
        f"    if alert.get({_s(field)}) not in RULE_IDS:",
        '        return  # another rule: do nothing',
    ]
    out.append(f"    {_fn(chain[0])}(container, alert)" if chain else "    return")
    out += ["", ""]
    for i, st in enumerate(chain):
        nxt = f"    {_fn(chain[i + 1])}(container, alert)" if i + 1 < len(chain) else "    return"
        fn = _fn(st)
        summary = common.one_line(f"{common.note_text(st)} {common.step_summary(st)}")
        out += [f"def {fn}(container, alert):", f"    # {summary}"]
        s = st["settings"]
        rules_ = common.safety_rules(s) if st["type"] == "safety" else {"required": [], "protected": None}
        if st["type"] == "safety" and rules_["required"]:
            stop = ([f"        {nfn}(container, alert)"] if nfn else []) + ["        return"]
            for f in rules_["required"]:
                out += [f"    if not alert.get({_s(f)}):",
                        f'        phantom.comment(container=container, comment="Nothing {done}: the alert has no {common.one_line(f)} field.")',
                        *stop]
            if s.get("never_block"):
                out += [f"    if is_never_block(alert.get({_s(rules_['required'][0])})):",
                        '        phantom.comment(container=container, comment="Nothing blocked: the address is not a public IP or is in the never-block list.")',
                        *stop]
            if rules_["protected"]:
                out += [f"    if is_protected(alert.get({_s(rules_['protected']['field'])})):",
                        f'        phantom.comment(container=container, comment="Nothing {done}: the value is on the protected list.")',
                        *stop]
            out.append(nxt)
        elif st["type"] == "approval":
            cb = fn + "_answer"
            minutes = int(s.get("timeout_minutes") or 30)
            blk = next((x for x in chain if x["type"] == "action"), None)
            tpl = blk["settings"].get("template") if blk else None
            if tpl in act.NEW_ACTIONS:
                who = f"Approve: {act.ACTIONS[tpl].verb.lower()} ({blk['settings']['target']})?"
            else:
                who = f"Approve blocking {blk['settings']['target']}?" if blk else "Approve this block?"
            message = _expr(f"{who} No answer in {minutes} minutes means nothing is {done}.")
            chan = CHANNEL_WORD.get(s.get("via") or "", "the chosen channel")
            stop = ([f"        {nfn}(container, alert)"] if nfn else []) + ["        return"]
            out += [f"    # MANUAL: this prompt appears in Splunk SOAR, not in {chan}. To approve from {chan}, use that app's own approval action instead.",
                    f"    phantom.prompt2(container=container, user=APPROVER, message={message}, respond_in_mins={minutes}, name={_s(fn)},",
                    '                    parameters=[], response_types=[{"prompt": "Approve this block?", "options": {"type": "list", "choices": ["Yes", "No"]}}],',
                    f"                    callback={cb})",
                    "",
                    "",
                    f"def {cb}({CB_ARGS}):",
                    "    # MANUAL: how the answer is stored differs per SOAR version. Only an explicit Yes goes on; No, no answer in time or an",
                    "    # unreadable answer stops here and nothing is blocked. The engine reports success=False when the time runs out.",
                    "    alert = read_alert(container)",
                    f'    rows = phantom.collect2(container=container, datapath=[{_s(fn + ":action_result.summary.responses.0")}], action_results=results)',
                    '    answer = rows[0][0] if rows and rows[0] else None',
                    '    if isinstance(answer, (list, tuple)):',
                    '        answer = answer[0] if answer else None',
                    '    if not success or answer != "Yes":',
                    f'        phantom.comment(container=container, comment="Not approved or no answer in time: nothing was {done}.")',
                    *stop,
                    nxt]
        elif common.is_http(st) and st["settings"]["call"]["method"].upper() not in ACTIONS:
            # The SOAR HTTP app has no PATCH action, so this call cannot be written for it. Say so, and keep the chain going.
            c = st["settings"]["call"]
            hint = f"MANUAL: the Splunk SOAR HTTP app has no {c['method']} action. Do this call by hand, or use your tool's own app: {c['method']} {common.plain(c['url'])}"
            out += [f"    phantom.comment(container=container, comment={_s(common.one_line(hint))})", nxt]
        elif common.is_http(st):
            call = st["settings"]["call"]
            hdr = common.call_headers(call)
            body = _val(call["body"]) if call.get("body") else None
            cb = fn + "_done"
            lines = [f"    parameters = [{{{_s('location')}: {_expr(call['url'])}"]
            if hdr:
                lines[0] += f", {_s('headers')}: json.dumps({_val(hdr)})"
            if body:
                lines[0] += f", {_s('body')}: json.dumps({body})"
            lines[0] += "}]"
            out += lines
            out += [f"    phantom.act(action={_s(ACTIONS.get(call['method'].upper(), 'post data'))}, parameters=parameters, assets=[HTTP_ASSET], callback={cb}, name={_s(fn)})",
                    "    # MANUAL: the HTTP app's parameter names may differ in your version; check them once.",
                    "",
                    "",
                    f"def {cb}({CB_ARGS}):",
                    "    # The next step runs only after this action has finished, so the order is kept (check, record, notify).",
                    "    alert = read_alert(container)"]
            if st["type"] == "notify":
                out += ["    if not success:", '        phantom.comment(container=container, comment="The notification failed: tell the team by hand.")', nxt]
            else:
                # a failed step never goes on blindly: the team is told (the notify step) and nothing else changes
                fail = ([f"        {nfn}(container, alert)"] if nfn else []) + ["        return"]
                out += ["    if not success:", f'        phantom.comment(container=container, comment={_s("This step failed: " + common.one_line(st["name"]))})', *fail, nxt]
        else:
            out += [f"    phantom.comment(container=container, comment={_s(summary)})", nxt]
        out += ["", ""]
    out += ["def on_finish(container, summary):", '    phantom.debug("playbook finished")', "    return", "", ""]
    text = "\n".join(out).rstrip() + "\n"
    if "urllib.parse.quote(" in text:  # only when an alert value sits inside an address
        text = text.replace("import json\n", "import json\nimport urllib.parse\n", 1)
    return text
