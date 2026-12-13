"""Shared helpers for the SOAR exporters (n8n, Sentinel Playbooks, Tines, Splunk SOAR).

Rules every exporter follows (plan sections 4 and 7):
- It reads only the ordered step list. It never adds a target, a host or a command of its own.
- Alert fields become that tool's own way of reading the live alert. The report is never a source of an action target.
- Private values stay as empty <FILL_IN:...> markers. Nothing secret is written.
- Text that a person typed on the Setup page (a channel name, a product name) is data, never code. Each exporter makes
  it harmless in its own tool: it cannot start an expression, a template or a line of code.
"""
import json
import re
from typing import Callable

from app.playbook.steps import ALERT_RE, CHANNEL_WORD, FILL

NOTE = "ThreatBridge draft, UNTESTED. Fill in every <FILL_IN:...> marker. Steps marked MANUAL need setting up by hand."


def one_line(text: str) -> str:
    """No line breaks or control characters: safe inside a comment, a name or a one-line description."""
    return re.sub(r"[\x00-\x1f\x7f\x85\u2028\u2029]+", " ", str(text)).strip()


def segments(field: str) -> list[str]:
    """data.win.eventdata.ipAddress -> ['data', 'win', 'eventdata', 'ipAddress']. The field name is already checked by the backend."""
    return [s for s in field.split(".") if s]


def render(text: str, *, literal: Callable[[str], str], field: Callable[[str], str], path: Callable[[str], str] | None = None) -> str:
    """Turn <ALERT_FIELD:x> into the tool's own alert reference, and make everything else harmless with `literal`.
    <ALERT_PATH:x> (an alert value inside a URL) goes through `path`, which URL-encodes it; without one it reads like a normal field."""
    out, pos = [], 0
    for m in ALERT_RE.finditer(text):
        out.append(literal(text[pos:m.start()]))
        out.append((path or field)(m.group(1)) if m.group(0).startswith("<ALERT_PATH:") else field(m.group(1)))
        pos = m.end()
    out.append(literal(text[pos:]))
    return "".join(out)


def call_headers(call: dict) -> dict:
    """Every header of a call: Authorization (when there is one) and any fixed extra header such as Kibana's kbn-xsrf."""
    out = {"Authorization": call["auth_header"]} if call.get("auth_header") else {}
    out.update(call.get("headers") or {})
    return out


def safety_rules(settings: dict) -> dict:
    """What a safety step must check at run time: the alert fields that must exist, and the protected list (or None).
    Older step lists only had one required field, so that is the fallback."""
    req = settings.get("required_alert_fields") or ([settings["required_alert_field"]] if settings.get("required_alert_field") else [])
    prot = settings.get("protected")
    return {"required": list(req), "protected": prot if prot and prot.get("names") else None}


def is_http(step: dict) -> bool:
    """Only a real call that is not marked manual becomes a call node. Everything else stays a visible note."""
    return step["type"] in ("action", "record", "notify") and bool(step["settings"].get("call")) and not step.get("manual")


def plain(text: str) -> str:
    """Readable text for notes and comments: <ALERT_FIELD:data.srcip> becomes 'the alert's data.srcip'."""
    return ALERT_RE.sub(lambda m: f"the alert's {m.group(1)}", text)


def _cap(text: str) -> str:
    """Capital letter at the start (fixed template text begins in lower case once joined)."""
    return text[:1].upper() + text[1:]


# Steps no exporter can do by itself: in every file they are notes for a person, so every one starts with MANUAL.
BY_HAND = {"enrich", "search", "approval", "verify", "undo", "fallback"}


def note_text(step: dict) -> str:
    """What a person must do for a step the tool cannot do by itself in the draft."""
    manual = step.get("manual") or step["type"] in BY_HAND
    head = f"{'MANUAL: ' if manual else ''}{step['name']}."
    return one_line(plain(f"{head} {_cap(step.get('note', '') or '')}"))


def has_real_approval(step: dict) -> bool:
    """True when the step list carries the approval request (a chat message with Approve and Reject links) and the channel can show it.
    Only the exporters whose tool can pause and wait (n8n, Sentinel Playbooks) turn this into a real wait; the others keep a note."""
    return step["type"] == "approval" and bool(step["settings"].get("ask")) and not step.get("manual")


def _message_text(step: dict) -> str:
    """The approval message a person must send, as plain text. The two link spots are written as [APPROVE LINK] and [REJECT LINK]: the person swaps them for their tool's links."""
    body = (step["settings"].get("ask", {}).get("call") or {}).get("body") or {}
    text = str(body.get("text", "")).replace("<APPROVE_LINK>", "[APPROVE LINK]").replace("<REJECT_LINK>", "[REJECT LINK]")
    return one_line(plain(text))


# What each tool needs for a real approval, and what could NOT be confirmed. Tines and Shuffle stay notes in the file (checked 2026-11-21):
# their approval is a Page / a User Input trigger, and the JSON for either is not in their published docs.
HAND_WIRED = {"tines", "shuffle"}


def approval_howto(tool: str, step: dict) -> str:
    """The note for an approval step the file cannot wire by itself (Tines, Shuffle): how to build it by hand from the vendor's documented
    pieces, and exactly what is missing from the file. Starts with MANUAL, like every other note-only step. Fixed template text only."""
    mins = step["settings"].get("timeout_minutes") or step["settings"].get("ask", {}).get("limit_minutes") or 30
    msg = _message_text(step)
    if not step["settings"].get("ask"):
        return note_text(step)  # a channel with no links: the note the other tools use
    if tool == "tines":
        return one_line(
            f"MANUAL: {step['name']}. Build this with a Tines Page, which is Tines' own way to wait for a person. "
            "(1) Add a Page from the Tools menu with two buttons, Approve and Reject, that shows the proposed action. "
            f"(2) Send this chat message, putting the Page's address in both link spots (the person chooses Approve or Reject on the Page): {msg} "
            "(3) Connect the Page to a Condition action that passes only when the pressed button is Approve (the Page event carries the button; "
            "in Tines' docs sample it is page_action.body.button), link that Condition to the block action, and send the other outcome to a message saying nothing was done. "
            "(4) Check the block call, then switch the block action on. "
            f"If nobody opens the Page, the story stops there and nothing is blocked, but Tines has no built-in time limit, so the {mins}-minute 'not done' message is yours to add. "
            "NOT IN THIS FILE: the export format of a Page (the Tines export sample shows an empty pages list) is not in Tines' published docs, so no Page is written here.")
    if tool == "shuffle":
        return one_line(
            f"MANUAL: {step['name']}. Build this with Shuffle's User Input trigger, which pauses the run until a person clicks. "
            "(1) Drag a User Input trigger in after the step before this one and choose Subflow as the input option, which the Shuffle docs prefer. "
            "(2) Create a second workflow (the trigger workflow), pick it there, and set the trigger's JSON path to the alert data you want to send (for example $exec). "
            "That workflow receives the links frontend_continue, frontend_abort, API_continue and API_abort. "
            f"(3) In that workflow send this chat message, with frontend_continue in the [APPROVE LINK] spot and frontend_abort in the [REJECT LINK] spot: {msg} "
            "(4) Connect the trigger to the block node, which is parked and not connected, after checking its call. Approve carries on; Abort stops the run. "
            f"The docs describe no time limit for User Input, so a run nobody answers stays paused and the {mins}-minute 'not done' message is yours to add. "
            "NOT IN THIS FILE: the User Input trigger's JSON (its parameter names and the subflow ID) is not in Shuffle's published docs, "
            "and the trigger workflow is a second workflow, which cannot live inside this one workflow file.")
    return note_text(step)


def by_hand_names(steps: list[dict], wired: bool = False) -> list[str]:
    """The names of the steps that are only notes in the file. `wired` means the tool turned the approval into a real wait."""
    return [st["name"] for st in steps if (st.get("manual") or st["type"] in BY_HAND) and not is_http(st)
            and not (wired and has_real_approval(st))]


def step_summary(step: dict) -> str:
    """One readable line about what the step is for, used in notes. Only fixed template text, never report text."""
    s = step["settings"]
    bits = []
    if step["type"] == "approval":
        bits.append(f"approval through {CHANNEL_WORD.get(s.get('via') or '', 'the channel')}; no answer in {s.get('timeout_minutes')} minutes means nothing is changed")
    elif step["type"] == "safety":
        bits += [str(c) for c in s.get("checks", [])]
        if s.get("never_block"):
            bits.append("never block: " + ", ".join(s["never_block"]))
        if s.get("protected", {}).get("names"):
            bits.append(f"never touch these {s['protected'].get('what', 'values')}: " + ", ".join(s["protected"]["names"]))
        if s.get("max_blocks_per_hour"):
            bits.append(f"at most {s['max_blocks_per_hour']} {s.get('rate_noun', 'blocks')} per hour")
    elif step["type"] == "undo":
        if s.get("hint"):
            bits.append(str(s["hint"]))  # the step name already says it; the call, if any, is added below
    elif step["type"] == "notify":
        bits.append(str(s.get("message", "")))
        if s.get("secret"):
            bits.append(f"Connection: {s['secret']}")
    elif step["type"] == "search":
        bits.append(str(s.get("what", "")))
    elif step["type"] == "verify":
        bits.append(str(s.get("how", "")))
    elif step["type"] == "fallback":
        bits.append(f"{s.get('when', '')} {s.get('does', '')}")
    elif step["type"] == "enrich":
        bits.append("report indicators are context only, never the target")
    if step["type"] in ("action", "record", "notify", "undo") and s.get("call") and step.get("manual"):
        # The step cannot be an automatic call in this file (for example the channel has no approval buttons), so the call it
        # would have made is written out, markers included, so that nothing the fill-in list names is missing from the file.
        c = s["call"]
        hdrs = call_headers(c)
        auth = "".join(f" Header {k}: {val}." for k, val in hdrs.items())
        body = f" Body: {json.dumps(c['body'])}." if c.get("body") else ""
        bits.append(f"call to set up by hand: {c.get('method', 'POST')} {c.get('url', '')}.{auth}{body}")
    return one_line(plain(" ".join(_cap(b.strip().rstrip(".")) + "." for b in bits if b and b.strip())))


def rule_values(rule_ids: list[str]) -> list[str]:
    """The rule IDs to match, or one empty marker when Stage B has none yet."""
    # Wazuh sends rule.id as a string, so every ID is compared as text; blanks and repeats are dropped.
    ids = list(dict.fromkeys(str(r).strip() for r in (rule_ids or []) if r is not None and str(r).strip()))
    return ids or [FILL.format("RULE_ID")]


def unique(name: str, taken: set[str]) -> str:
    base, n = name, 2
    while name in taken:
        name, n = f"{base} ({n})", n + 1
    taken.add(name)
    return name
