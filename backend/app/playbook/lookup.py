"""Where a SIEM puts the things a playbook needs from the live alert, and which indicators may be acted on.

The field names are the common defaults from memory of each product: UNTESTED (they are on the end-of-build lab checks).
They are shown to the analyst as editable values. The target of an action always comes from a named field of the live alert,
never from report text (plan section 7). If the alert lacks the field, the playbook falls back to notify-only.
"""
import ipaddress

# Real internal ranges only. Python's is_private also covers the documentation ranges (192.0.2.0/24 and friends), which reports
# use for outside attackers, so it must not be used here.
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                                              "0.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10")]

FIELD_NOTE = "Field names below are the common defaults for this SIEM. If your setup stores them differently, change them here."

FIELD_LABELS = {
    "rule_id": "Rule ID on the alert",
    "src_ip": "Source IP address",
    "dest_ip": "Destination IP address",
    "domain": "Domain name",
    "user": "User account",
    "host": "Host or agent name",
    "device_id": "Device ID (the one your isolation or quarantine tool uses)",
    "file_hash": "File hash (SHA-1)",
    "file_path": "File path",
    "process_id": "Process ID",
    "process_name": "Process name",
    "email_message_id": "Email message ID",
    "email_recipient": "Email recipient",
}
FIELD_KEYS = list(FIELD_LABELS)

DEFAULTS: dict[str, dict[str, str]] = {
    "wazuh": {"rule_id": "rule.id", "src_ip": "data.srcip", "dest_ip": "data.dstip", "domain": "data.dns.question.name",
              "user": "data.dstuser", "host": "agent.name", "device_id": "agent.id", "file_hash": "syscheck.sha1_after",
              "file_path": "syscheck.path", "process_id": "data.audit.pid", "process_name": "data.audit.exe",
              "email_message_id": "data.email.message_id", "email_recipient": "data.email.recipient"},
    "splunk": {"rule_id": "search_name", "src_ip": "src_ip", "dest_ip": "dest_ip", "domain": "query", "user": "user", "host": "host",
               "device_id": "dest", "file_hash": "file_hash", "file_path": "file_path", "process_id": "process_id",
               "process_name": "process_name", "email_message_id": "message_id", "email_recipient": "recipient"},
    "elastic": {"rule_id": "kibana.alert.rule.name", "src_ip": "source.ip", "dest_ip": "destination.ip", "domain": "dns.question.name",
                "user": "user.name", "host": "host.name", "device_id": "agent.id", "file_hash": "file.hash.sha1",
                "file_path": "file.path", "process_id": "process.pid", "process_name": "process.executable",
                "email_message_id": "email.message_id", "email_recipient": "email.to.address"},
    "sentinel": {"rule_id": "AlertName", "src_ip": "IpAddress", "dest_ip": "DestinationIP", "domain": "DnsQuery", "user": "Account",
                 "host": "Computer", "device_id": "DeviceId", "file_hash": "SHA1", "file_path": "FolderPath", "process_id": "ProcessId",
                 "process_name": "FileName", "email_message_id": "NetworkMessageId", "email_recipient": "RecipientEmailAddress"},
    "qradar": {"rule_id": "rule_name", "src_ip": "sourceip", "dest_ip": "destinationip", "domain": "URL", "user": "username",
               "host": "logsourcename", "device_id": "deviceid", "file_hash": "sha1hash", "file_path": "filepath",
               "process_id": "processid", "process_name": "processname", "email_message_id": "messageid", "email_recipient": "recipient"},
}
# Per log source family: Wazuh Windows events keep their fields under data.win.eventdata (from memory, untested).
OVERRIDES: dict[tuple[str, str], dict[str, str]] = {
    ("wazuh", "windows/"): {"src_ip": "data.win.eventdata.ipAddress", "dest_ip": "data.win.eventdata.destinationIp",
                            "user": "data.win.eventdata.targetUserName", "host": "agent.name",
                            "domain": "data.win.eventdata.queryName", "file_hash": "data.win.eventdata.hashes",
                            "file_path": "data.win.eventdata.targetFilename", "process_id": "data.win.eventdata.processId",
                            "process_name": "data.win.eventdata.image"},
    # VPN and other network logs are decoded with the generic Wazuh fields (from memory, untested), never the Windows ones.
    ("wazuh", "network/"): {"src_ip": "data.srcip", "dest_ip": "data.dstip", "user": "data.dstuser", "host": "agent.name",
                            "domain": "data.dns.question.name"},
    ("wazuh", "linux/"): {"src_ip": "data.srcip", "dest_ip": "data.dstip", "user": "data.dstuser", "host": "agent.name"},
}


def default_fields(siem: str, logsource_key: str | None) -> dict[str, str]:
    out = dict(DEFAULTS.get(siem, DEFAULTS["wazuh"]))
    for (s, prefix), over in OVERRIDES.items():
        if s == siem and logsource_key and logsource_key.startswith(prefix):
            out.update(over)
    return out


# (indicator kind, role) -> (action template, which alert field holds the target).
# An attacker address is the SOURCE of the alert; a command-and-control address is the DESTINATION.
ACTIONS = {
    ("ip", "attacker"): ("ip_block", "src_ip"),
    ("ip", "c2"): ("ip_block", "dest_ip"),
    ("domain", "c2"): ("domain_block", "domain"),
    ("domain", "attacker"): ("domain_block", "domain"),
}
# Roles that are never a block target: victims and internal machines are context only (plan section 4).
NEVER_TARGET = {"victim", "lateral_movement", "dns_resolver", "gateway", "unknown"}
PREFERENCE = ["ip_block", "domain_block"]  # one action per playbook; an IP block is the lighter touch


def pick_action(iocs: list) -> tuple[str, str | None, str, list[dict]]:
    """iocs: objects with kind, role, value_normalized. Returns (action, field key, reason when none, context list).
    The context list holds the report indicators for enrichment only; they never become targets."""
    context = [{"kind": i.kind, "value": i.value_normalized, "role": i.role} for i in iocs]
    if not iocs:
        return "none", None, "The finding has no indicator in the report, so there is nothing to act on.", context
    options: list[tuple[str, str]] = []
    for i in iocs:
        hit = ACTIONS.get((i.kind, i.role))
        if not hit:
            continue
        if i.kind == "ip":
            try:
                addr = ipaddress.ip_address(i.value_normalized)
                if any(addr in n for n in INTERNAL if n.version == addr.version):
                    continue  # an internal address is never a block target
            except ValueError:
                continue
        options.append(hit)
    if not options:
        return "none", None, ("No indicator in this finding is an outside attacker or command-and-control address or domain. "
                              "Victims, internal machines and infrastructure are never block targets."), context
    options.sort(key=lambda o: PREFERENCE.index(o[0]))
    return options[0][0], options[0][1], "", context


# ---------- which actions a finding can use (plan section 7: IOC type + role + ATT&CK pattern gives the block and the alert field) ----------
# The report decides WHICH action fits; it never decides the target. The target always comes from a named field of the live alert.
HASH_KINDS = {"md5", "sha1", "sha256"}
ACTOR_ROLES = {"attacker", "c2", "lateral_movement"}  # a file hash with one of these roles is a malicious file; victims and unknowns never are
# ATT&CK technique families, matched on the part before the dot (T1566.001 -> T1566).
DESTRUCTIVE = {"T1486", "T1485", "T1490", "T1561"}  # data encrypted, destroyed or made unrecoverable: contain the host first
PHISHING = {"T1566", "T1534", "T1598"}
# Brute force (T1110) is left out on purpose: its target account is usually the victim, and an attacker could lock a real user out
# by triggering the disable. Only techniques where the account itself is in the attacker's hands are listed.
IDENTITY = {"T1078", "T1098", "T1136", "T1550", "T1528", "T1539", "T1621", "T1556"}
PROCESS = {"T1059", "T1055", "T1218", "T1204", "T1106", "T1620", "T1127"}
SPREAD = {"T1021", "T1570", "T1210", "T1219"}  # lateral movement and remote access tools

WHY = {
    "host_isolation_destructive": "The report describes data being encrypted or destroyed ({tid}). Isolating the host stops it spreading while people investigate.",
    "host_isolation_spread": "The report describes movement between machines or remote control ({tid}). Isolating the host cuts the attacker off.",
    "file_quarantine": "The report names a malicious file by its hash. The file is stopped and quarantined on the host that raised the alert.",
    "email_quarantine": "The report describes a phishing email ({tid}). The message is removed from the mailbox that received it.",
    "account_disable": "The report describes an account in the attacker's hands ({tid}). The account named in the alert is disabled and its sessions ended.",
    "process_kill": "The report describes the attacker running code ({tid}). The process named in the alert is ended.",
}
# Which alert fields each new action needs (the first is the main one). Network blocks keep their own pick (pick_action).
NEEDS = {
    "host_isolation": ["device_id", "host"],
    "file_quarantine": ["device_id", "file_hash"],
    "email_quarantine": ["email_message_id", "email_recipient"],
    "account_disable": ["user"],
    "process_kill": ["device_id", "process_id", "process_name"],
}


def family(technique_id: str) -> str:
    return (technique_id or "").split(".")[0].upper()


def plan(technique_id: str, iocs: list) -> tuple[list[dict], str, list[dict]]:
    """Every action this finding can use, best first, as [{action, fields, why}], plus why there is none, plus the context list.

    Order (first is the default, the analyst can switch to any other): contain the host first for destructive attacks, then a malicious file,
    a phishing email, a taken-over account, the lighter network blocks (IP before domain), then ending a process, then isolating a host
    for lateral movement. Network blocks come before ending a process so a finding with a clear outside address keeps its IP block."""
    net, net_field, net_reason, context = pick_action(iocs)
    fam, out = family(technique_id), []

    def add(action: str, fields: list[str], why: str) -> None:
        if not any(c["action"] == action for c in out):
            out.append({"action": action, "fields": fields, "why": why})

    if fam in DESTRUCTIVE:
        add("host_isolation", NEEDS["host_isolation"], WHY["host_isolation_destructive"].format(tid=technique_id))
    if any(i.kind in HASH_KINDS and i.role in ACTOR_ROLES for i in iocs):
        add("file_quarantine", NEEDS["file_quarantine"], WHY["file_quarantine"])
    if fam in PHISHING or any(i.kind == "email" and i.role == "attacker" for i in iocs):
        add("email_quarantine", NEEDS["email_quarantine"], WHY["email_quarantine"].format(tid=technique_id))
    if fam in IDENTITY:
        add("account_disable", NEEDS["account_disable"], WHY["account_disable"].format(tid=technique_id))
    if net != "none":
        add(net, [net_field], "")
    if fam in PROCESS:
        add("process_kill", NEEDS["process_kill"], WHY["process_kill"].format(tid=technique_id))
    if fam in SPREAD:
        add("host_isolation", NEEDS["host_isolation"], WHY["host_isolation_spread"].format(tid=technique_id))
    return out, net_reason, context
