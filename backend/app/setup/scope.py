"""Input checks for setup values. They end up inside rules later, so only plain names, addresses and wildcards pass."""
import ipaddress
import re

DEFAULT_RANGES = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"
ANSWERS = {"yes", "no", "not_sure"}
CHANNELS = {"slack", "teams", "telegram", "email", "webhook"}
TOKEN = re.compile(r"^[A-Za-z0-9_.*?:/\-]{1,253}$")  # a "/" is only allowed in a network such as 10.0.0.0/8
WHERE = re.compile(r"^[\w .:/*\-]{0,120}$")
TARGET = re.compile(r"^[\w .@#:+\-]{0,120}$")
NAME = re.compile(r"^[^\x00-\x1f\x7f<>]{1,80}$")
SPLIT = re.compile(r"[,\s;]+")

WHERE_LABEL = {
    "wazuh": "Wazuh agent group", "splunk": "Splunk index", "elastic": "Elastic data view",
    "sentinel": "Sentinel table (for example SecurityEvent)", "qradar": "QRadar log source name",
}
WHERE_DEFAULT = "Where the logs live"


class BadValue(ValueError):
    pass


def _short(token: str) -> str:
    return token if len(token) <= 30 else token[:30] + "..."


def _is_network(token: str) -> bool:
    try:
        ipaddress.ip_network(token, strict=False)
        return True
    except ValueError:
        return False


def clean_name(value: str, what: str = "name") -> str:
    v = (value or "").strip()
    if not NAME.match(v):
        raise BadValue(f"The {what} must be 1 to 80 characters, with no control characters or angle brackets.")
    return v


def clean_list(value: str, what: str, max_items: int = 200) -> str:
    """Names, IPs, subnets and wildcards, separated by commas, spaces or new lines."""
    items = [t for t in SPLIT.split((value or "").strip()) if t]
    if len(items) > max_items:
        raise BadValue(f"The {what} has too many entries (the limit is {max_items}).")
    for t in items:
        if not TOKEN.match(t) or ("/" in t and not _is_network(t)):
            raise BadValue(f"\"{_short(t)}\" is not allowed in the {what}. Use names, IP addresses, subnets and wildcards only. "
                           "Never put passwords, keys or URLs here.")
    seen: list[str] = []
    for t in items:
        if t not in seen:
            seen.append(t)
    return ", ".join(seen)


def clean_ranges(value: str) -> str:
    items = [t for t in SPLIT.split((value or "").strip()) if t]
    if len(items) > 50:
        raise BadValue("The internal ranges have too many entries (the limit is 50).")
    for t in items:
        try:
            ipaddress.ip_network(t, strict=False)
        except ValueError:
            raise BadValue(f"\"{_short(t)}\" is not an IP address or network such as 10.0.0.0/8.") from None
    return ", ".join(dict.fromkeys(items))


def clean_where(value: str) -> str:
    v = (value or "").strip()
    if not WHERE.match(v):
        raise BadValue("The location can only have letters, numbers, spaces and . : / * - _ (up to 120 characters).")
    return v


def clean_target(value: str | None, channel: str | None) -> str | None:
    """Where alerts go (a channel name, chat id or address). Webhook URLs and keys are never stored."""
    v = (value or "").strip()
    if channel == "webhook":
        return None  # the URL is typed when the playbook is downloaded, never stored
    if "://" in v or v.lower().startswith("http"):
        raise BadValue("Web addresses and keys are never stored. Give a channel name, chat id or email address instead.")
    if not TARGET.match(v):
        raise BadValue("The destination has characters that are not allowed.")
    return v or None


def where_label(siem: str) -> str:
    return WHERE_LABEL.get(siem, WHERE_DEFAULT)
