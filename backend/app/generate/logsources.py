"""Sigma log sources for the stable setup keys, and the fields a rule may use on each.

Code owns this table. The AI can only pick a field from the list for the log source it was given,
so the structure of a rule (log source, field names) cannot be invented or broken by the AI or by hand edits.
standard=False means Sigma has no agreed category for it: the log source and field names are our own
and must be mapped to the user's real index or table when the rule is converted (Stage B).
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class LogSource:
    key: str
    label: str
    logsource: dict
    fields: tuple = ()
    groupable: tuple = ()
    standard: bool = True


def _ls(key, label, logsource, fields=(), groupable=(), standard=True):
    return key, LogSource(key, label, logsource, tuple(fields), tuple(groupable), standard)


_WIN = {"product": "windows"}
LOGSOURCES: dict[str, LogSource] = dict([
    _ls("windows/process_creation", "Windows process creation", {"category": "process_creation", **_WIN},
        ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "OriginalFileName"], ["User", "ParentImage"]),
    _ls("windows/powershell", "Windows PowerShell script logs", {"category": "ps_script", **_WIN}, ["ScriptBlockText"]),
    _ls("windows/security", "Windows Security log", {"service": "security", **_WIN},
        ["EventID", "TargetUserName", "SubjectUserName", "IpAddress", "WorkstationName", "LogonType", "ServiceName"],
        ["IpAddress", "TargetUserName", "WorkstationName"]),
    _ls("windows/sysmon", "Windows Sysmon", {"service": "sysmon", **_WIN},
        ["EventID", "Image", "CommandLine", "TargetFilename", "DestinationIp", "DestinationHostname", "QueryName", "TargetObject"],
        ["Image", "DestinationIp"]),
    _ls("windows/system", "Windows System log", {"service": "system", **_WIN}, ["EventID", "ServiceName", "ImagePath"]),
    _ls("windows/registry", "Windows registry changes", {"category": "registry_set", **_WIN},
        ["TargetObject", "Details", "Image"], ["Image"]),
    _ls("windows/network_connection", "Windows network connections", {"category": "network_connection", **_WIN},
        ["Image", "DestinationIp", "DestinationHostname", "DestinationPort"], ["Image", "DestinationIp"]),
    _ls("windows/file_event", "Windows file creation events", {"category": "file_event", **_WIN},
        ["TargetFilename", "Image"], ["Image"]),
    _ls("windows/dns_query", "Windows DNS queries", {"category": "dns_query", **_WIN}, ["QueryName", "Image"], ["Image"]),
    _ls("windows/task_scheduler", "Windows Task Scheduler log", {"service": "taskscheduler", **_WIN},
        ["EventID", "TaskName", "TaskContent"]),
    _ls("windows/wmi", "Windows WMI activity", {"service": "wmi", **_WIN}, ["EventID", "Query"]),
    _ls("linux/process_creation", "Linux process creation", {"category": "process_creation", "product": "linux"},
        ["Image", "CommandLine", "User"], ["User"]),
    _ls("linux/auth", "Linux authentication log", {"product": "linux", "service": "auth"}, ["User", "SourceIp"], ["SourceIp", "User"]),
    _ls("linux/auditd", "Linux auditd", {"product": "linux", "service": "auditd"}, ["type", "exe", "comm", "a0"]),
    _ls("linux/syslog", "Linux syslog", {"product": "linux", "service": "syslog"}),
    _ls("network/firewall", "Firewall logs", {"category": "firewall"}, ["src_ip", "dst_ip", "dst_port", "action"], ["src_ip", "dst_ip"]),
    _ls("network/proxy", "Web proxy logs", {"category": "proxy"},
        ["c-uri", "c-uri-domain", "cs-host", "cs-method", "c-useragent", "src_ip", "dst_ip"], ["src_ip"]),
    _ls("network/dns", "DNS logs", {"category": "dns"}, ["query", "answer", "src_ip"], ["src_ip"]),
    _ls("network/zeek", "Zeek logs", {"product": "zeek", "service": "conn"}, ["id.orig_h", "id.resp_h", "id.resp_p"], ["id.orig_h"]),
    _ls("network/vpn", "VPN authentication logs", {"product": "vpn", "service": "auth"},
        ["src_ip", "user", "action"], ["src_ip", "user"], standard=False),
    _ls("network/ids", "IDS or IPS alerts", {"category": "ids"}, ["src_ip", "dst_ip", "signature"], ["src_ip"], standard=False),
    _ls("web/webserver", "Web server logs", {"category": "webserver"},
        ["c-uri", "cs-method", "sc-status", "c-ip", "cs-user-agent"], ["c-ip"]),
    _ls("email/gateway", "Email gateway logs", {"product": "email", "service": "gateway"},
        ["sender", "recipient", "subject", "attachment_name", "url"], ["sender"], standard=False),
    _ls("cloud/aws_cloudtrail", "AWS CloudTrail", {"product": "aws", "service": "cloudtrail"},
        ["eventName", "eventSource", "sourceIPAddress", "userAgent"], ["sourceIPAddress"]),
    _ls("cloud/azure_activity", "Azure activity logs", {"product": "azure", "service": "activitylogs"},
        ["operationName", "callerIpAddress"], ["callerIpAddress"]),
    _ls("cloud/m365", "Microsoft 365 audit", {"product": "m365", "service": "audit"}, ["Operation", "ClientIP", "UserId"], ["ClientIP", "UserId"]),
    _ls("identity/active_directory", "Active Directory (Windows Security log)", {"service": "security", **_WIN},
        ["EventID", "TargetUserName", "SubjectUserName", "IpAddress", "WorkstationName"], ["IpAddress", "TargetUserName"]),
    _ls("endpoint/edr", "EDR telemetry", {"product": "edr"}, ["Image", "CommandLine", "TargetFilename", "DestinationIp"],
        ["Image"], standard=False),
])


def get(key: str) -> LogSource:
    """A known source, or a custom keyword-only source for other/<name>."""
    if key in LOGSOURCES:
        return LOGSOURCES[key]
    name = key.split("/", 1)[-1] or "unknown"
    return LogSource(key, name.replace("_", " ").capitalize() + " logs", {"product": "custom", "service": name}, (), (), False)
