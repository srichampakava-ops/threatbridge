"""Wazuh facts that code owns: severity levels, rule ID range, and per log source the parent, fixed conditions and fields.

IMPORTANT: this table is Claude's reading of Wazuh 4.x conventions (the Windows eventchannel decoder, Sysmon and
PowerShell event IDs, win.eventdata field names). It was NOT run against a real Wazuh manager. The owner checks it on the
lab at the end (see BACKEND_TASKS.md). A source that is not in the table is converted as "partly": the rule matches the
raw log text and the user must set the decoder.
"""
from dataclasses import dataclass, field

# Fixed table: our severity -> Wazuh level (0 to 15). LOW is never generated. Defaults, change here only.
LEVELS = {"high": 12, "medium": 8}
BASE_LEVEL = 2  # base rule under a frequency rule: below Wazuh's default alert threshold (3), so it does not flood

RULE_ID_MIN, RULE_ID_MAX = 100000, 119999  # custom rule range of local_rules.xml
DEFAULT_RULE_ID_START = 100100
FREQUENCY_MIN, FREQUENCY_MAX = 2, 9999
TIMEFRAME_MAX = 86400  # seconds
IGNORE_MAX = 86400


@dataclass(frozen=True)
class WazuhSource:
    parent: str | None  # decoder name for <decoded_as>; None = unknown decoder, partly converted
    fixed: tuple = ()  # (field name, regex text) conditions code always adds
    fields: dict = field(default_factory=dict)  # Sigma field -> Wazuh field name
    scope_field: str | None = None  # Wazuh field that holds the machine name


_PROV_SYSMON = ("win.system.providerName", "^Microsoft-Windows-Sysmon$")


def _evt(n: int) -> tuple:
    return ("win.system.eventID", f"^{n}$")


_E = "win.eventdata."
_COMMON = {"Image": _E + "image", "CommandLine": _E + "commandLine", "ParentImage": _E + "parentImage",
           "ParentCommandLine": _E + "parentCommandLine", "User": _E + "user", "OriginalFileName": _E + "originalFileName",
           "TargetFilename": _E + "targetFilename", "DestinationIp": _E + "destinationIp",
           "DestinationHostname": _E + "destinationHostname", "DestinationPort": _E + "destinationPort",
           "QueryName": _E + "queryName", "TargetObject": _E + "targetObject", "Details": _E + "details"}
_SEC = {"TargetUserName": _E + "targetUserName", "SubjectUserName": _E + "subjectUserName", "IpAddress": _E + "ipAddress",
        "WorkstationName": _E + "workstationName", "LogonType": _E + "logonType", "ServiceName": _E + "serviceName",
        "EventID": "win.system.eventID"}
_WIN = "windows_eventchannel"
_COMP = "win.system.computer"

SOURCES: dict[str, WazuhSource] = {
    "windows/process_creation": WazuhSource(_WIN, (_PROV_SYSMON, _evt(1)), _COMMON, _COMP),
    "windows/network_connection": WazuhSource(_WIN, (_PROV_SYSMON, _evt(3)), _COMMON, _COMP),
    "windows/file_event": WazuhSource(_WIN, (_PROV_SYSMON, _evt(11)), _COMMON, _COMP),
    "windows/registry": WazuhSource(_WIN, (_PROV_SYSMON, _evt(13)), _COMMON, _COMP),
    "windows/dns_query": WazuhSource(_WIN, (_PROV_SYSMON, _evt(22)), _COMMON, _COMP),
    "windows/sysmon": WazuhSource(_WIN, (_PROV_SYSMON,), {**_COMMON, "EventID": "win.system.eventID"}, _COMP),
    "windows/powershell": WazuhSource(_WIN, (_evt(4104),), {"ScriptBlockText": _E + "scriptBlockText"}, _COMP),
    "windows/security": WazuhSource(_WIN, (), _SEC, _COMP),
    "identity/active_directory": WazuhSource(_WIN, (), _SEC, _COMP),
    "windows/system": WazuhSource(_WIN, (), {"EventID": "win.system.eventID", "ServiceName": _E + "serviceName",
                                            "ImagePath": _E + "imagePath"}, _COMP),
    "windows/task_scheduler": WazuhSource(_WIN, (), {"EventID": "win.system.eventID", "TaskName": _E + "taskName",
                                                      "TaskContent": _E + "taskContent"}, _COMP),
    "windows/wmi": WazuhSource(_WIN, (), {"EventID": "win.system.eventID", "Query": _E + "query"}, _COMP),
}

# Fields a condition may name for a source, plus the machine name and event ID.
EXTRA_FIELDS = {"win.system.eventID", _COMP}


def get(key: str | None) -> WazuhSource:
    return SOURCES.get(key or "", WazuhSource(None))


def allowed_fields(key: str | None) -> set[str]:
    src = get(key)
    return (set(src.fields.values()) | EXTRA_FIELDS) if src.parent else set()
