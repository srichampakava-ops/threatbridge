"""The tool-neutral playbook: a plain ordered list of steps (plan section 7).

Each step has a name, a type and a few settings. Anything private (a firewall address, a key, a webhook) is written as an
EMPTY marker like <FILL_IN:FIREWALL_API_KEY>. The analyst fills it in after the download; the tool never stores or writes a secret.
Alert fields are written as <ALERT_FIELD:data.srcip>; each exporter turns that into its own tool's way of reading the alert.
"""
import re
from dataclasses import asdict, dataclass, field

FILL = "<FILL_IN:{}>"
FILL_RE = re.compile(r"<FILL_IN:([A-Z0-9_]+)>")
# <ALERT_FIELD:x> is an alert value used in a body or a message. <ALERT_PATH:x> is the same value placed inside a URL: each exporter
# URL-encodes it, so a value from an alert (a user name, a host) can never add a slash or a query to the address.
ALERT_RE = re.compile(r"<ALERT_(?:FIELD|PATH):([A-Za-z0-9_.@:-]+)>")
RULE_ID = "{RULE_ID}"  # filled from the Stage B rule ID when the playbook is read or exported

# Step types. Read-only steps never change anything outside the playbook.
READ_ONLY = {"trigger", "enrich", "search", "record", "notify", "verify", "fallback"}
TYPES = {"trigger", "safety", "enrich", "search", "approval", "action", "verify", "undo", "record", "notify", "fallback"}

CHANNEL_WORD = {"slack": "Slack", "teams": "Teams", "telegram": "Telegram", "email": "Email", "webhook": "Webhook"}
CASE_WORD = {"thehive": "TheHive", "misp": "MISP", "jira": "Jira", "servicenow": "ServiceNow", "dfir_iris": "DFIR-IRIS", "dfir-iris": "DFIR-IRIS", "cortex": "Cortex", "opencti": "OpenCTI"}

BLANKS = {  # what each empty marker is, shown in "Fill in before use" and in the README
    "APPROVER_EMAIL": "Who may approve or reject (an email address). Only the Microsoft Sentinel (Logic Apps) file asks for it: it sends the approval email there.",
    "ALERT_WEBHOOK_URL": "The web address of this playbook's alert receiver. Your SIEM sends its alerts there.",
    "FIREWALL_URL": "The web address of the API of the tool that blocks (firewall, proxy, DNS filter, cloud web firewall).",
    "FIREWALL_API_KEY": "The key or token for that blocking tool. Keep it in your SOAR tool's secret store.",
    "CASE_URL": "The web address of your case management tool (for example TheHive).",
    "CASE_API_KEY": "The key for your case management tool.",
    "SLACK_WEBHOOK_URL": "The Slack address (or app connection) that posts to the channel and carries the approve and reject buttons.",
    "TEAMS_WEBHOOK_URL": "The Teams address (or app connection) that posts to the channel and carries the approve and reject buttons.",
    "TELEGRAM_BOT_TOKEN": "The Telegram bot token that posts to the chat and carries the approve and reject buttons.",
    "EMAIL_CONNECTION": "The email connection set up inside your SOAR tool.",
    "NOTIFY_WEBHOOK_URL": "The web address that receives the notifications.",
    "RULE_ID": "The rule ID your SIEM shows on the alert. Convert the rules in Stage B and it is filled in for you.",
    "ACTION_URL": "The web address of the API of the tool that performs this action (isolation, account, email, file or process).",
    "ACTION_API_KEY": "The key or token for that tool. Keep it in your SOAR tool's secret store.",
    "DEFENDER_API_TOKEN": "A Microsoft Defender for Endpoint API token (from an Entra app registration with the permission the step names). Keep it in your SOAR tool's secret store.",
    "GRAPH_API_TOKEN": "A Microsoft Graph token (from an Entra app registration with the permission the step names). Keep it in your SOAR tool's secret store.",
    "CROWDSTRIKE_URL": "The base address of your CrowdStrike Falcon API cloud (for example https://api.crowdstrike.com).",
    "CROWDSTRIKE_API_TOKEN": "A CrowdStrike Falcon API token with the permission the step names. Keep it in your SOAR tool's secret store.",
    "KIBANA_URL": "The base address of your Kibana (the Elastic Security API lives there).",
    "ELASTIC_API_KEY": "An Elastic API key with the privilege the step names. Keep it in your SOAR tool's secret store.",
    "WAZUH_API_URL": "The base address of your Wazuh server API (usually https://<server>:55000).",
    "WAZUH_API_TOKEN": "A Wazuh API token (JWT) for a user that may run active response. Keep it in your SOAR tool's secret store.",
    "OKTA_URL": "The base address of your Okta organisation (for example https://yourcompany.okta.com).",
    "OKTA_API_TOKEN": "An Okta API token with the rights the step needs. Keep it in your SOAR tool's secret store.",
}


@dataclass
class Step:
    id: str
    name: str
    type: str
    settings: dict = field(default_factory=dict)
    manual: bool = False  # the tool cannot do this by itself in the draft: a person sets it up
    optional: bool = False
    note: str = ""

    @property
    def read_only(self) -> bool:
        return self.type in READ_ONLY

    def to_dict(self) -> dict:
        d = asdict(self)
        d["read_only"] = self.read_only
        return d


def from_dicts(rows: list[dict]) -> list[Step]:
    return [Step(id=r["id"], name=r["name"], type=r["type"], settings=r.get("settings", {}), manual=r.get("manual", False),
                 optional=r.get("optional", False), note=r.get("note", "")) for r in rows]


def _walk(value, fn):
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, list):
        return [_walk(v, fn) for v in value]
    if isinstance(value, dict):
        return {k: _walk(v, fn) for k, v in value.items()}
    return value


def resolve_rule_id(steps: list[dict], ids: list[str]) -> list[dict]:
    """Put the real rule ID (or all of them) where {RULE_ID} stands; if Stage B has none, an empty marker."""
    text = ", ".join(ids) if ids else FILL.format("RULE_ID")
    return _walk(steps, lambda s: s.replace(RULE_ID, text))


def blanks(steps: list[dict], soar: str | None = None) -> list[dict]:
    """Every empty marker, in step order, with the step it belongs to. The Sentinel file also asks who approves (it sends an approval email)."""
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []
    for st in steps:
        found: list[str] = []
        _walk(st.get("settings", {}), lambda s: found.extend(FILL_RE.findall(s)) or s)
        for name in found:
            if (st["id"], name) in seen:
                continue
            seen.add((st["id"], name))
            out.append({"name": name, "step_id": st["id"], "step": st["name"], "what": BLANKS.get(name, "A value only you know.")})
        if soar == "sentinel_playbooks" and st["type"] == "approval" and st.get("settings", {}).get("ask") and not st.get("manual"):
            out.append({"name": "APPROVER_EMAIL", "step_id": st["id"], "step": st["name"], "what": BLANKS["APPROVER_EMAIL"]})
    return out
