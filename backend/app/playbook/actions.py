"""The action catalog: every block a playbook can contain, and what can perform it.

Plan section 7 lists the action templates by impact (low, medium, high). This module holds the data for all of them in one place, so
templates.py, the Setup page, the explanation and the five exporters read the same facts:

- ACTIONS: what each action is called, how heavy it is, which alert fields it needs, and its safety defaults.
- PERFORMERS: the tools the analyst can say take the action (asked on the Setup page only when a HIGH finding can use the action).
- calls(): the HTTP calls a known tool needs, written once as a tool-neutral call (method, url, headers, body). Each exporter turns them
  into its own node. Private values stay as empty <FILL_IN:...> markers. Anything read from the live alert is <ALERT_FIELD:x> (in a body)
  or <ALERT_PATH:x> (inside a URL, where each exporter URL-encodes it so an alert value can never change the path).

Request shapes marked "docs" below were checked against the vendor documentation (2026-11-19). Shapes marked "memory" were not and are
labelled in the step note. Every file is an untested draft either way.

Impact decides approval: low impact is approval on by default, medium and high are always on and locked (plan section 7).
"""
from dataclasses import dataclass

from app.playbook.steps import FILL

NETWORK = ("ip_block", "domain_block")


@dataclass(frozen=True)
class ActionDef:
    id: str
    label: str  # what the Setup and Results pages call it
    verb: str  # the step name: "Isolate the host"
    noun: str  # the thing acted on: "host"
    impact: str  # low | medium | high
    per_hour: int  # default cap on how many times it may run in one hour (tagged "default, tune for your environment")
    rate_noun: str  # "isolations", used in the safety text
    reversible: bool  # a release step exists
    undo_name: str  # the step after the action ("" when the action cannot be undone)
    undo_hint: str  # what the person does to release it
    verify: str  # how to check it worked
    performer_question: str  # the Setup page question


ACTIONS: dict[str, ActionDef] = {
    "ip_block": ActionDef("ip_block", "Block an IP address", "Block the IP address", "ip address", "low", 10, "blocks", True,
                          "Remove the block", "", "", "What blocks bad IP addresses in your network?"),
    "domain_block": ActionDef("domain_block", "Block a domain", "Block the domain", "domain", "low", 10, "blocks", True,
                              "Remove the block", "", "", "What blocks bad domains in your network?"),
    "email_quarantine": ActionDef(
        "email_quarantine", "Quarantine an email", "Quarantine the email", "email", "low", 20, "emails", True,
        "Release the email after review", "Move it back to the inbox only after a person has reviewed it.",
        "Look the message up in your mail security tool and confirm it is no longer in the recipient's inbox.",
        "What removes bad emails from mailboxes?"),
    "file_quarantine": ActionDef(
        "file_quarantine", "Quarantine a file", "Quarantine the file", "file", "medium", 10, "quarantines", True,
        "Restore the file after review", "Restore it from quarantine only after a person has confirmed it is safe.",
        "Look the file up on the host and confirm it was stopped and moved to quarantine.",
        "What quarantines files on your computers?"),
    "process_kill": ActionDef(
        "process_kill", "End a process", "End the process", "process", "medium", 10, "process kills", False,
        "", "", "Check on the host that the process is no longer running.",
        "What can end a running process on your computers?"),
    "account_disable": ActionDef(
        "account_disable", "Disable an account", "Disable the account", "account", "medium", 5, "disabled accounts", True,
        "Re-enable the account after review", "Re-enable it only after the owner is verified and the password is reset.",
        "Look the account up in your identity tool and confirm it is disabled and has no active sessions.",
        "Where are your user accounts managed?"),
    "host_isolation": ActionDef(
        "host_isolation", "Isolate a host", "Isolate the host", "host", "high", 3, "isolations", True,
        "Release the host after investigation", "Release it only after the host has been investigated and cleaned.",
        "Look the host up in your isolation tool and confirm its status is isolated.",
        "What can isolate a computer from the network?"),
}
NEW_ACTIONS = [a for a in ACTIONS if a not in NETWORK]
LOCKED_IMPACT = {"medium", "high"}  # approval is always on and locked

# ---------- who performs it (the choices on the Setup page) ----------

PERFORMERS: dict[str, list[tuple[str, str]]] = {
    "host_isolation": [("microsoft_defender", "Microsoft Defender for Endpoint"), ("crowdstrike", "CrowdStrike Falcon"),
                       ("elastic_defend", "Elastic Defend"), ("wazuh_ar", "Wazuh active response")],
    "file_quarantine": [("microsoft_defender", "Microsoft Defender for Endpoint"), ("wazuh_ar", "Wazuh active response")],
    "process_kill": [("elastic_defend", "Elastic Defend"), ("wazuh_ar", "Wazuh active response")],
    "account_disable": [("entra_id", "Microsoft Entra ID"), ("okta", "Okta"), ("active_directory", "Active Directory")],
    "email_quarantine": [("microsoft_365", "Microsoft 365 (Defender for Office 365)")],
}
PERFORMER_LABEL = {k: lbl for rows in PERFORMERS.values() for k, lbl in rows}

# The alert field that already holds the tool's own device ID when the SIEM and the tool belong together (all editable, all untested).
DEVICE_ID_FIELD = {("wazuh", "wazuh_ar"): "agent.id", ("elastic", "elastic_defend"): "agent.id", ("sentinel", "microsoft_defender"): "DeviceId"}
# What the tool calls a process. Elastic Defend ends a process by its entity ID (the number form needs a numeric pid).
PROCESS_ID_FIELD = {("elastic", "elastic_defend"): "process.entity_id"}

DEVICE_NOTE = {
    "microsoft_defender": "the Defender machine ID",
    "crowdstrike": "the Falcon device ID (aid)",
    "elastic_defend": "the Elastic Agent ID of the endpoint",
    "wazuh_ar": "the Wazuh agent ID",
}

# Default lists the safety step checks (plan section 7: tagged "default, tune for your environment"). The analyst adds their own.
PROTECTED_ACCOUNTS = ["administrator", "admin", "root", "krbtgt", "guest", "system", "localsystem", "breakglass", "break-glass"]
PROTECTED_PROCESSES = ["system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
                       "explorer.exe", "init", "systemd", "sshd", "kthreadd"]


def tool_label(action: str, tool: str | None) -> str:
    """The tool as the step names it: a known tool by its name, a typed product as 'your X', nothing as 'your response tool'."""
    v = (tool or "").strip()
    if not v or v.lower() in ("not_sure", "none"):
        return "your response tool"
    if v in PERFORMER_LABEL:
        return PERFORMER_LABEL[v]
    return f"your {v}"


def known(action: str, tool: str | None) -> str | None:
    """The performer key when it is one of the known tools for this action."""
    v = (tool or "").strip()
    return v if any(k == v for k, _ in PERFORMERS.get(action, [])) else None


# ---------- calls ----------

def _c(method: str, url: str, auth: str | None = None, body=None, headers: dict | None = None) -> dict:
    out: dict = {"method": method, "url": url}
    if auth:
        out["auth_header"] = auth
    if headers:
        out["headers"] = dict(headers)
    if body is not None:
        out["body"] = body
    return out


def _generic(action: str, v: dict, code: str, undo_code: str | None) -> dict:
    ref = v["refs"]
    body = {"action": code, "target": ref["primary"], "comment": f"ThreatBridge {v['technique_id']}"}
    if len(ref["extra"]) == 1:
        body["detail"] = ref["extra"][0]
    do = _c("POST", FILL.format("ACTION_URL"), f"Bearer {FILL.format('ACTION_API_KEY')}", body)
    undo = _c("POST", FILL.format("ACTION_URL"), f"Bearer {FILL.format('ACTION_API_KEY')}",
              {"action": undo_code, "target": ref["primary"], "comment": f"ThreatBridge {v['technique_id']}"}) if undo_code else None
    return {"steps": [{"name": None, "call": do}], "undo": undo, "tag": "The call is a generic draft. Adjust the address and body once to match your tool's API.",
            "needs": "", "source": "generic"}


def calls(action: str, performer: str | None, v: dict) -> dict:
    """What the action step(s) and the release step call.

    Returns {steps: [{name|None, call|None}], undo: call|None, tag, needs, source}. A step with call None has no API call to automate
    (a person does it); name None means "the action's own name". `v` carries technique_id and refs (alert references by role)."""
    ref, tid = v["refs"], v["technique_id"]
    comment = f"ThreatBridge {tid}"
    tool = known(action, performer)

    # ----- host isolation -----
    if action == "host_isolation":
        dev = ref["device_id"]
        if tool == "microsoft_defender":  # docs: POST /api/machines/{id}/isolate, Comment + IsolationType (Full | Selective | UnManagedDevice)
            auth, base = f"Bearer {FILL.format('DEFENDER_API_TOKEN')}", "https://api.security.microsoft.com/api/machines/" + ref["device_id_path"]
            return {"steps": [{"name": None, "call": _c("POST", base + "/isolate", auth, {"Comment": comment, "IsolationType": "Full"})}],
                    "undo": _c("POST", base + "/unisolate", auth, {"Comment": comment + " release"}),
                    "tag": "Needs the Machine.Isolate permission. The isolate request is from the Defender docs; the release request is from memory.",
                    "needs": "", "source": "docs"}
        if tool == "crowdstrike":  # action names contain / lift_containment checked; the path is from memory
            auth, url = f"Bearer {FILL.format('CROWDSTRIKE_API_TOKEN')}", FILL.format("CROWDSTRIKE_URL") + "/devices/entities/devices-actions/v2"
            return {"steps": [{"name": None, "call": _c("POST", url + "?action_name=contain", auth, {"ids": [dev]})}],
                    "undo": _c("POST", url + "?action_name=lift_containment", auth, {"ids": [dev]}),
                    "tag": "Needs the Hosts: Write permission. The action names are from the CrowdStrike docs; the path is from memory.",
                    "needs": "", "source": "memory"}
        if tool == "elastic_defend":  # docs: POST /api/endpoint/action/isolate {endpoint_ids, comment}; needs the Host Isolation privilege, Platinum or better
            auth, url = f"ApiKey {FILL.format('ELASTIC_API_KEY')}", FILL.format("KIBANA_URL") + "/api/endpoint/action"
            hdr = {"kbn-xsrf": "true"}
            return {"steps": [{"name": None, "call": _c("POST", url + "/isolate", auth, {"endpoint_ids": [dev], "comment": comment}, hdr)}],
                    "undo": _c("POST", url + "/unisolate", auth, {"endpoint_ids": [dev], "comment": comment + " release"}, hdr),
                    "tag": "Needs the Host Isolation privilege and a Platinum or higher licence. The isolate request is from the Elastic docs; the release request is from memory.",
                    "needs": "", "source": "docs"}
        if tool == "wazuh_ar":  # docs: PUT /active-response?agents_list=ID, {"command": "!script", "custom": true}
            auth, url = f"Bearer {FILL.format('WAZUH_API_TOKEN')}", FILL.format("WAZUH_API_URL") + "/active-response?agents_list=" + ref["device_id_path"]
            return {"steps": [{"name": None, "call": _c("PUT", url, auth, {"command": "!host-isolate", "custom": True, "arguments": []})}],
                    "undo": _c("PUT", url, auth, {"command": "!host-release", "custom": True, "arguments": []}),
                    "tag": "Wazuh has no built-in isolate script. Install your own host-isolate and host-release scripts on the agent and define them on the manager first (see the Wazuh custom active response docs).",
                    "needs": "", "source": "docs"}
        return _generic(action, v, "isolate_host", "release_host")

    # ----- account disable -----
    if action == "account_disable":
        usr = ref["user_path"]
        if tool == "entra_id":  # docs: PATCH /users/{id|upn} {"accountEnabled": false}; revokeSignInSessions is a separate POST (from memory)
            auth, base = f"Bearer {FILL.format('GRAPH_API_TOKEN')}", "https://graph.microsoft.com/v1.0/users/" + usr
            return {"steps": [{"name": None, "call": _c("PATCH", base, auth, {"accountEnabled": False})},
                              {"name": "Revoke the sign-in sessions in Microsoft Entra ID", "call": _c("POST", base + "/revokeSignInSessions", auth)}],
                    "undo": _c("PATCH", base, auth, {"accountEnabled": True}),
                    "tag": "Disabling does not end sessions that are already open, so the second step revokes them. Needs the User.EnableDisableAccount.All permission (docs) and a permission that allows revoking sessions.",
                    "needs": "", "source": "docs"}
        if tool == "okta":  # suspend path checked; sessions path and SSWS header from memory
            auth, base = f"SSWS {FILL.format('OKTA_API_TOKEN')}", FILL.format("OKTA_URL") + "/api/v1/users/" + usr
            return {"steps": [{"name": None, "call": _c("POST", base + "/lifecycle/suspend", auth)},
                              {"name": "Clear the sessions in Okta", "call": _c("DELETE", base + "/sessions", auth)}],
                    "undo": _c("POST", base + "/lifecycle/unsuspend", auth),
                    "tag": "Suspending works only on an ACTIVE user. The suspend path is from the Okta docs; the sessions and release paths are from memory.",
                    "needs": "", "source": "docs"}
        if tool == "active_directory":
            return {"steps": [{"name": None, "call": None}], "undo": None,
                    "tag": "Active Directory has no web API. Use your SOAR tool's Active Directory app, or run Disable-ADAccount, as a manual step.",
                    "needs": "", "source": "manual"}
        return _generic(action, v, "disable_account", "enable_account")

    # ----- email quarantine -----
    if action == "email_quarantine":
        if tool == "microsoft_365":  # docs: POST /v1.0/security/collaboration/analyzedEmails/remediate (application permission only)
            auth, url = f"Bearer {FILL.format('GRAPH_API_TOKEN')}", "https://graph.microsoft.com/v1.0/security/collaboration/analyzedEmails/remediate"

            def body(act: str, desc: str) -> dict:
                return {"displayName": comment, "description": desc, "severity": "high", "action": act, "remediateSendersCopy": False,
                        "analyzedEmails": [{"networkMessageId": ref["email_message_id"], "recipientEmailAddress": ref["email_recipient"]}]}
            return {"steps": [{"name": None, "call": _c("POST", url, auth, body("moveToJunk", "Moved to Junk by a ThreatBridge playbook after approval"))}],
                    "undo": _c("POST", url, auth, body("moveToInbox", "Released after review")),
                    "tag": ("Microsoft's remediation API cannot move mail to Defender quarantine yet (that is a portal action), so this moves it to Junk, which a "
                            "person can reverse. Needs the SecurityAnalyzedMessage.ReadWrite.All application permission."),
                    "needs": "", "source": "docs"}
        return _generic(action, v, "quarantine_email", "release_email")

    # ----- file quarantine -----
    if action == "file_quarantine":
        dev = ref["device_id_path"]
        if tool == "microsoft_defender":  # docs: POST /api/machines/{id}/StopAndQuarantineFile {Comment, Sha1}
            auth = f"Bearer {FILL.format('DEFENDER_API_TOKEN')}"
            url = "https://api.security.microsoft.com/api/machines/" + dev + "/StopAndQuarantineFile"
            return {"steps": [{"name": None, "call": _c("POST", url, auth, {"Comment": comment, "Sha1": ref["file_hash"]})}], "undo": None,
                    "tag": ("Needs the Machine.StopAndQuarantine permission. The hash must be a SHA-1. It does not work on files signed by Microsoft or a trusted "
                            "publisher, and Defender Antivirus must be running. Restoring a file is done in the Defender portal."),
                    "needs": "", "source": "docs"}
        if tool == "wazuh_ar":
            auth, url = f"Bearer {FILL.format('WAZUH_API_TOKEN')}", FILL.format("WAZUH_API_URL") + "/active-response?agents_list=" + dev
            return {"steps": [{"name": None, "call": _c("PUT", url, auth, {"command": "!quarantine-file", "custom": True, "arguments": [ref["file_path"]]})}],
                    "undo": None,
                    "tag": ("Wazuh has no built-in quarantine script. Install your own on the agent first. It must treat the path as data and never run it in a shell, "
                            "because the value comes from an alert."),
                    "needs": "", "source": "docs"}
        return _generic(action, v, "quarantine_file", "restore_file")

    # ----- process kill -----
    if action == "process_kill":
        dev = ref["device_id"]
        if tool == "elastic_defend":  # docs: POST /api/endpoint/action/kill_process, parameters: pid (number) or entity_id (string)
            auth, url = f"ApiKey {FILL.format('ELASTIC_API_KEY')}", FILL.format("KIBANA_URL") + "/api/endpoint/action/kill_process"
            return {"steps": [{"name": None, "call": _c("POST", url, auth, {"endpoint_ids": [dev], "parameters": {"entity_id": ref["process_id"]}, "comment": comment},
                                                        {"kbn-xsrf": "true"})}], "undo": None,
                    "tag": "Needs the Process Operations privilege and an Enterprise licence. The Process ID field must hold the process entity ID (process.entity_id in Elastic).",
                    "needs": "", "source": "docs"}
        if tool == "wazuh_ar":
            auth, url = f"Bearer {FILL.format('WAZUH_API_TOKEN')}", FILL.format("WAZUH_API_URL") + "/active-response?agents_list=" + ref["device_id_path"]
            return {"steps": [{"name": None, "call": _c("PUT", url, auth, {"command": "!kill-process", "custom": True, "arguments": [ref["process_id"]]})}],
                    "undo": None,
                    "tag": ("Wazuh has no built-in script to end a process. Install your own on the agent first. It must treat the argument as data and check it is a "
                            "number, because the value comes from an alert."),
                    "needs": "", "source": "docs"}
        return _generic(action, v, "kill_process", None)

    raise KeyError(action)
