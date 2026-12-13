"""Plain-language explanation of a playbook. Written entirely by code from the values, so it stays correct after edits."""
from app.playbook import actions as act
from app.playbook import lookup
from app.playbook.steps import CHANNEL_WORD

# What happens to the target once approved, per action (the field names come from the playbook's own values).
DOES = {
    "email_quarantine": "the message ({msg}) is taken out of the mailbox ({rcpt}) and kept for review",
    "file_quarantine": "the file with the hash in {hash} is stopped and quarantined on the host in {dev}",
    "process_kill": "the process in {pid} is ended on the host in {dev}",
    "account_disable": "the account in {user} is disabled and its open sessions are ended",
    "host_isolation": "the host in {dev} is cut off from the network, apart from the link your tool needs to manage it",
}
PROTECT = {
    "host_isolation": "the host is not on the never-isolate list",
    "account_disable": "the account is not on the protected list (administrators, service and break-glass accounts)",
    "process_kill": "the process is not on the protected list (core operating system processes)",
    "file_quarantine": "the file is not on your known-good list",
    "email_quarantine": "the message and the recipient both come from the alert",
}


# Tools whose file only holds a note for the approval (a person builds it by hand). The others wire a real wait.
HAND_BUILT = {"tines": "a Tines Page (a small web form with Approve and Reject buttons)",
              "shuffle": "Shuffle's User Input trigger (a pause that waits for a click)"}


def _approval(soar: str | None, chan: str, minutes: int, done: str, lock: str = "") -> tuple[str, str]:
    """(the Approval sentence, the 'if nobody answers' sentence) for the tool the playbook is built for. Written per tool because the
    approval really works differently in each: n8n waits for a click on a link, Logic Apps waits for an approval email, Splunk SOAR shows
    a prompt inside SOAR, and in Tines and Shuffle it is a note for a person to build. No version claims who answered."""
    never = " It never approves by itself."
    if soar == "n8n":
        return (f"It then posts a message in {chan} with an Approve link and a Reject link, and the run waits. Only the Approve link goes on to the "
                f"action. Anyone who holds the link can answer, once; the draft does not record who.{lock}",
                f"If nobody clicks within {minutes} minutes, the wait ends with no answer, which counts as not approved: nothing is {done} and "
                f"the team gets a 'not done' message.{never}")
    if soar == "sentinel_playbooks":
        return (f"It then sends an approval email (Office 365 Outlook) to the address you set in APPROVER_EMAIL, with Approve and Reject, and the run "
                f"waits. Approval goes by email, not by a button in {chan}; {chan} only gets the 'not done' message. The draft does not record who "
                f"answered.{lock}",
                f"If nobody answers the email within {minutes} minutes, or the email cannot be sent, the other branch runs: nothing is {done} and "
                f"{chan} gets a 'not done' message.{never}")
    if soar == "splunk_soar":
        return (f"It then shows an approval prompt inside Splunk SOAR to the approver you set in APPROVER. The prompt does not appear in {chan}. "
                f"Only an explicit Yes goes on. The draft adds no record of who answered.{lock}",
                f"If nobody answers the prompt within {minutes} minutes, or the answer is No or cannot be read, nothing is {done}; the playbook "
                f"adds a comment and notifies the team.{never}")
    if soar in HAND_BUILT:
        tool = {"tines": "Tines", "shuffle": "Shuffle"}[soar]
        off = "switched off" if soar == "tines" else "not connected"
        return (f"The approval is not built into this {tool} file. {tool} waits for a person with {HAND_BUILT[soar]}, which you add by hand "
                f"(the note in the file says how). Until you do, the action is {off}, so nothing can be {done} whoever answers.{lock}",
                f"Because the approval is not built yet, nothing is {done} and the team is notified. Once you build it, a request nobody answers "
                f"stays paused and changes nothing, but {tool} gives no built-in time limit, so the {minutes}-minute 'not done' message is yours to add.{never}")
    return (f"It then asks for approval in {chan}. Any one person in the channel can approve or reject; the first answer wins, "
            f"and the draft files do not record who answered.{lock}",
            f"If nobody answers within {minutes} minutes, nothing is {done}, the request expires and the team is notified.{never}")


def _new_action(v: dict, chan: str, buttons: bool) -> list[tuple[str, str]]:
    a, f = v["action"], v["fields"]
    info = act.ACTIONS[a]
    tool = v.get("tool") or "your response tool"
    names = ", ".join(f[k] for k in v["target_fields"])
    out = [("Why this action", v["action_why"]),
           ("Safety checks", f"Before anything happens it checks that the alert has {names}, that {PROTECT[a]}, and that no more than "
                             f"{v['blocks_per_hour']} {info.rate_noun} ran in the last hour.")]
    if not buttons:
        out.append(("Manual action", f"{chan[:1].upper() + chan[1:]} cannot carry approve and reject buttons, so the action is marked manual: "
                    f"the team is notified and a person does it by hand in {tool}."))
        return out
    lock = " Approval cannot be switched off for this action." if info.impact in act.LOCKED_IMPACT else ""
    ask, nobody = _approval(v.get("soar"), chan, v["approval_timeout_minutes"], "changed", lock)
    out.append(("Approval", ask))
    does = DOES[a].format(dev=f["device_id"], user=f["user"], hash=f["file_hash"], pid=f["process_id"], msg=f["email_message_id"],
                          rcpt=f["email_recipient"])
    lead = "Once you have built the approval step, if approved," if v.get("soar") in HAND_BUILT else "If approved,"
    out.append(("If approved", f"{lead} {does}, using {tool}. The target is never taken from the report."))
    if info.reversible:
        out.append(("Release", f"It never releases by itself. {info.undo_hint} The playbook ends with a step that says so."))
    else:
        out.append(("Cannot be undone", "Ending a process cannot be undone by the playbook. That is why approval is always required."))
    out.append(("If nobody answers", nobody))
    return out


SEARCH = {"host_isolation": "host", "file_quarantine": "host", "process_kill": "host", "account_disable": "user",
          "email_quarantine": "email_recipient"}


def _pairs(v: dict, rule_ids: list[str]) -> list[tuple[str, str]]:
    f = v["fields"]
    ids = ", ".join(rule_ids) if rule_ids else "the rule ID (not known yet: convert the rules in Stage B)"
    out: list[tuple[str, str]] = [("Starts when", f"An alert arrives with {f['rule_id']} equal to {ids}.")]
    key = v["target_field"] or "host"
    chan = CHANNEL_WORD.get(v["channel"] or "", "the chosen channel")
    skey = SEARCH.get(v["action"], key)
    out.append(("Looks up", f"It looks up the report's indicators for context and searches your SIEM for other activity with the same "
                f"{lookup.FIELD_LABELS[skey].lower()} ({f[skey]}). These steps only read; they change nothing."))
    if v["action"] == "none":
        out.append(("No block", "No automatic action is built. " + v["action_reason"] + " The playbook investigates and notifies the team."))
    elif v["action"] not in act.NETWORK:
        out += _new_action(v, chan, v["channel"] in ("slack", "teams", "telegram"))
    else:
        what = "domain" if v["action"] == "domain_block" else "IP address"
        checks = ("the address is not in the never-block list (private ranges, loopback, link-local and any protected hosts)"
                  if what == "IP address" else "the domain is not on the allow-list")
        out.append(("Safety checks", f"Before anything is blocked it checks that the alert has {f[key]}, that {checks}, and that no more than "
                    f"{v['blocks_per_hour']} blocks were made in the last hour."))
        buttons = v["channel"] in ("slack", "teams", "telegram")
        if buttons:
            ask, nobody = _approval(v.get("soar"), chan, v["approval_timeout_minutes"], "blocked")
            lead = "Once you have built the approval step, if approved," if v.get("soar") in HAND_BUILT else "If approved,"
            out.append(("Approval", ask))
            out.append(("If approved", f"{lead} the {what} in {f[key]} of the triggering alert is blocked in {v['blocker']} straight away, for "
                        f"{v['expiry_hours']} hours. The address is never taken from the report. The block is then checked and removed after "
                        f"{v['expiry_hours']} hours."))
            out.append(("If nobody answers", nobody))
        else:
            out.append(("Manual block", f"{chan[:1].upper() + chan[1:]} cannot carry approve and reject buttons, so the "
                        f"block is marked manual: the team is notified and a person blocks the {what} by hand."))
    out.append(("If something fails", "If a step fails or the alert lacks the expected field, nothing is blocked and the team is notified."))
    out.append(("Notify", f"The notify step sends its message to {chan}." if v["channel"] in ("slack", "teams", "telegram", "webhook")
                else f"The notify step is set up by hand: {chan} is sent from inside your SOAR tool."))
    out.append(("Note", "Built from a fixed template by code; no AI wrote any step. Untested draft."))
    return out


def explain(v: dict, rule_ids: list[str]) -> list[str]:
    """The plain sentences, in order (the README and the exported files use these)."""
    return [t for _, t in _pairs(v, rule_ids)]


def explain_parts(v: dict, rule_ids: list[str]) -> dict:
    """The same text for the Results page: a headline, labelled sections (folded under More detail) and a small note."""
    pairs = _pairs(v, rule_ids)
    if v["action"] == "none":
        summary = "Investigates and notifies your team when the rule fires. It blocks nothing."
    elif v["action"] not in act.NETWORK:
        info = act.ACTIONS[v["action"]]
        buttons = v["channel"] in ("slack", "teams", "telegram")
        tail = "It never releases by itself." if info.reversible else "It cannot be undone."
        summary = (f"{info.verb} named in the alert after a person approves. {tail}" if buttons
                   else f"Investigates and notifies your team. The {info.noun} step is left for a person to do by hand.")
    else:
        what = "domain" if v["action"] == "domain_block" else "IP address"
        buttons = v["channel"] in ("slack", "teams", "telegram")
        summary = (f"Blocks the {what} from the alert after a person approves, then removes the block after {v['expiry_hours']} hours." if buttons
                   else f"Investigates and notifies your team. The {what} block is left for a person to do by hand.")
    soar = v.get("soar")
    if v["action"] != "none" and v["channel"] in ("slack", "teams", "telegram"):
        summary += {"sentinel_playbooks": " Approval goes by email.", "splunk_soar": " Approval is a prompt inside Splunk SOAR.",
                    "tines": " You build the approval step by hand (a Tines Page).", "shuffle": " You build the approval step by hand (Shuffle's User Input trigger)."}.get(soar, "")
    return {"summary": summary, "sections": [{"label": a, "text": b} for a, b in pairs[:-1]], "note": pairs[-1][1]}
