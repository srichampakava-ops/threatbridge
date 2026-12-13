"""Code checks on AI-written Wazuh rule XML, and the code that writes the final XML.

The AI writes XML. Code does not trust it: the XML is parsed with lxml (no entities, no DTD, no network), only a small
allow-list of condition tags is accepted, and then everything is REBUILT from the checked parts. What the AI cannot touch:
rule IDs, levels, frequency/timeframe/ignore, parent decoder, fixed event conditions, scope, description, group and
MITRE tags. Those are written by code from the Sigma draft, the setup page and the fixed tables in wazuh_map.py.

Every pattern value must trace back to the confirmed Sigma (the evidence rule): each run of literal characters of
three or more in a pattern must appear in the Sigma values.
"""
import ipaddress
import re
from dataclasses import dataclass

from lxml import etree

from app.generate import wazuh_map as wm
from app.generate.sigma_build import norm

MAX_XML = 12_000
MAX_RULES = 3  # alternatives the AI may write for one Sigma rule
MAX_CONDITIONS = 12
MAX_PATTERN = 300
MAX_GROUPS = 10
LABEL = "AI-written, untested"

CONDITION_TAGS = {"match", "regex", "field", "srcip", "dstip"}
# Written by code, so what the AI put there is ignored (and said so in the notes).
CODE_OWNED_TAGS = {"description", "group", "mitre", "info", "decoded_as", "if_sid", "if_group", "if_level", "category",
                   "if_matched_sid", "if_matched_group", "same_field", "same_source_ip", "same_srcip", "same_user",
                   "same_id", "same_location", "different_srcip", "different_field", "location", "options"}
# Anything else (active-response, command, list, var, check_diff, ...) is refused outright.
RULE_ATTRS_CODE_OWNED = {"id", "level", "frequency", "timeframe", "ignore"}
FORBIDDEN_TEXT = ("<!DOCTYPE", "<!ENTITY", "<?", "<![CDATA[")


class WazuhRejected(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


# ---------- pattern checks ----------

def literal_runs(pattern: str) -> list[str]:
    """Runs of literal characters in a regular expression. Classes, groups markers, quantifiers and escapes like \\d split runs."""
    runs: list[str] = []
    cur: list[str] = []

    def cut() -> None:
        if cur:
            runs.append("".join(cur))
            cur.clear()

    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if nxt.isalnum():
                cut()  # \d \s \w \b ... is not a literal
            else:
                cur.append(nxt)  # \. \\ \( is the character itself
            i += 2
        elif c == "[":
            cut()
            i += 1
            while i < n and pattern[i] != "]":
                i += 2 if pattern[i] == "\\" else 1
            i += 1
        elif c == "(" and pattern.startswith("(?", i):
            cut()
            i += 2
            while i < n and pattern[i] not in ":)":
                i += 1
            i += 1
        elif c == "{" and re.match(r"\{\d+(,\d*)?\}", pattern[i:]):
            cut()
            i += pattern[i:].index("}") + 1
        elif c in ".^$*+?{}()|":
            cut()
            i += 1
        else:
            cur.append(c)
            i += 1
    cut()
    return runs


def strip_anchors(text: str) -> str:
    """Drop a leading ^ and trailing $ (after any (?i) flag) from a whole-log pattern."""
    m = re.match(r"^(\(\?[a-z]+\))?", text)
    flag, rest = (m.group(1) or ""), text[m.end():]
    if rest.startswith("^"):
        rest = rest[1:]
    if rest.endswith("$") and not rest.endswith("\\$"):
        rest = rest[:-1]
    return (flag + rest) or text


def drop_short_branches(text: str) -> tuple[str, list[str]]:
    """A pipe inside a value ("curl ... | sh") becomes an OR in a regex, so "sh" alone would match almost every log line.
    Drop top-level alternatives with fewer than 3 literal characters. Works on  flag + (a|b|c)  and  flag + a|b|c."""
    m = re.match(r"^(\(\?[a-z]+\))?", text)
    flag, body = (m.group(1) or ""), text[m.end():]
    wrapped = body.startswith("(") and body.endswith(")") and not body.startswith("(?")
    inner = body[1:-1] if wrapped else body
    parts, depth, cur, i = [], 0, "", 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\" and i + 1 < len(inner):
            cur += inner[i:i + 2]
            i += 2
            continue
        depth += (ch == "(") - (ch == ")")
        if ch == "|" and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    parts.append(cur)
    if len(parts) < 2:
        return text, []
    keep = [x for x in parts if len(re.sub(r"\\(.)", r"\1", x).strip()) >= 3]
    if not keep or len(keep) == len(parts):
        return text, []
    joined = "|".join(keep)
    new = flag + (f"({joined})" if wrapped else joined)
    return new, [f"Removed a very short alternative from a text pattern ({len(parts) - len(keep)}): it would match almost every log line. "
                 "This usually means a | inside a value was read as OR."]


def check_pattern(text: str, blob: str, what: str) -> None:
    """Size, complexity, syntax and the evidence rule for one pattern. Raises WazuhRejected."""
    if not text or len(text) > MAX_PATTERN or any(ord(ch) < 32 for ch in text):
        raise WazuhRejected(f"A {what} pattern must be 1 to {MAX_PATTERN} characters with no control characters.")
    if text.count("(") > MAX_GROUPS or len(re.findall(r"\.[*+]", text)) > 3 or re.search(r"\\[1-9]", text):
        raise WazuhRejected(f"A {what} pattern is too complex (many groups, many .* or a back-reference).")
    if re.search(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]", text) or re.search(r"\([^()]*\|[^()]*\)[+*]", text):
        raise WazuhRejected(f"A {what} pattern has a repeated group that can run very slowly. Simplify it.")
    try:
        re.compile(text)  # Python's engine stands in for PCRE2: it catches broken syntax
    except re.error as e:
        raise WazuhRejected(f"A {what} pattern is not a valid regular expression ({e.msg}).") from None
    for run in literal_runs(text):
        if len(run.strip()) >= 3 and norm(run) not in blob:
            raise WazuhRejected(f"The text \"{run.strip()[:40]}\" in a {what} pattern is not in the confirmed Sigma rule. "
                                "Use only values from the rule.")


def evidence_blob(spec: dict) -> str:
    """Everything the Sigma rule says, normalised: the only text patterns may be built from."""
    texts = [v["text"] for it in spec.get("items", []) for v in it["values"]] + [v["text"] for v in spec.get("keywords", [])]
    return "\x00".join(norm(t) for t in texts)


# ---------- structure fixes that code owns (not the AI) ----------

TEXT_TAGS = ("match", "regex")
MAX_COMBINED_PATTERN = 900
UNTESTED_NOTE = "Combined"  # notes starting with this word mean a structure Wazuh docs do not show: label the rule "partly"
# Wazuh fields whose value Windows writes with a leading backslash (Task Scheduler writes "\Updater"), so an anchored
# pattern has to accept the name with and without it.
OPTIONAL_BACKSLASH_FIELDS = {"win.eventdata.taskName"}


def _scoped(pattern: str) -> str:
    """A pattern as a group of its own. A leading flag such as (?i) becomes (?i:...) so it covers only this pattern."""
    m = re.match(r"\(\?([a-z]+)\)", pattern)
    if m:
        return f"(?{m.group(1)}:{pattern[m.end():]})"
    return f"(?:{pattern})"


def combine_text_conditions(conds: list[dict]) -> tuple[list[dict], list[str]]:
    """Wazuh joins repeated <match> tags (and repeated <regex> tags) into ONE pattern, so two tags never mean "A and B".
    One <match> plus one <regex> does mean both must match (Wazuh checks each expression separately), and <field>
    elements are ANDed. So the text conditions of every rule are rewritten here, whatever the AI wrote:
    one -> as is; two -> one <match> and one <regex>; three or more -> one <match> and one <regex> made of lookaheads."""
    text = [c for c in conds if c["tag"] in TEXT_TAGS]
    if len(text) <= 1 or (len(text) == 2 and {c["tag"] for c in text} == set(TEXT_TAGS)):
        return conds, []
    first, rest = text[0]["text"], [c["text"] for c in text[1:]]
    if len(rest) == 1:
        second = rest[0]
        notes = ["Rewrote two text conditions as one <match> and one <regex>: Wazuh joins repeated tags into one "
                 "pattern, so only this pair means that both must match."]
    else:
        second = "".join(f"(?=.*{_scoped(p)})" for p in rest)
        if len(second) > MAX_COMBINED_PATTERN:
            raise WazuhRejected("The text conditions are too long to combine into one rule. Use fewer or shorter values.")
        notes = [f"{UNTESTED_NOTE} {len(text)} text conditions into one <match> and one <regex> with lookaheads, because "
                 "Wazuh joins repeated tags into one pattern. Test the rule with wazuh-logtest before using it."]
    out: list[dict] = []
    placed = False
    for c in conds:
        if c["tag"] in TEXT_TAGS:
            if not placed:
                out += [{"tag": "match", "text": first, "name": None}, {"tag": "regex", "text": second, "name": None}]
                placed = True
            continue
        out.append(c)
    return out, notes


def allow_optional_backslash(conds: list[dict]) -> list[str]:
    """Anchored patterns on a task-name field also match the name Windows writes with a leading backslash."""
    notes: list[str] = []
    for c in conds:
        if c["tag"] != "field" or c.get("name") not in OPTIONAL_BACKSLASH_FIELDS:
            continue
        m = re.match(r"(\(\?[a-z]+\))?\^", c["text"])
        if m and not c["text"][m.end():].startswith("\\\\"):
            c["text"] = c["text"][:m.end()] + "\\\\?" + c["text"][m.end():]
            notes.append("Allowed an optional leading backslash in the task name: Windows writes it as \\name.")
    return notes


def lint_rendered(xml_text: str) -> None:
    """Last check on the final XML: a rule with repeated <match> or <regex> tags never does what it seems to. Raises WazuhRejected."""
    root = etree.fromstring(xml_text.encode("utf-8"))
    for rule in root.iter("rule"):
        for tag in TEXT_TAGS:
            if len(rule.findall(tag)) > 1:
                raise WazuhRejected(f"Rule {rule.get('id')} has more than one <{tag}>: Wazuh joins them into one pattern.")


# ---------- parsing the AI XML ----------

def parse_ai_xml(xml: str, *, key: str | None, blob: str) -> tuple[list[list[dict]], list[str]]:
    """Return (alternatives, notes). Each alternative is a list of conditions; code turns each into one Wazuh rule."""
    if not isinstance(xml, str) or not xml.strip():
        raise WazuhRejected("The AI sent no XML.")
    if len(xml) > MAX_XML:
        raise WazuhRejected("The AI XML is too long.")
    if any(bad in xml for bad in FORBIDDEN_TEXT):
        raise WazuhRejected("The AI XML has a DOCTYPE, entity, processing instruction or CDATA, which are never accepted.")
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False,
                             huge_tree=False, remove_comments=True)
    try:
        root = etree.fromstring(f"<tb>{xml.strip()}</tb>".encode("utf-8"), parser)
    except etree.XMLSyntaxError as e:
        raise WazuhRejected(f"The AI XML does not parse: {str(e)[:120]}") from None

    rules: list[etree._Element] = []
    for top in root:
        if top.tag == "rule":
            rules.append(top)
        elif top.tag == "group":
            for ch in top:
                if ch.tag != "rule":
                    raise WazuhRejected(f"Only <rule> elements are accepted inside <group>, not <{ch.tag}>.")
                rules.append(ch)
        else:
            raise WazuhRejected(f"The tag <{top.tag}> is not accepted at the top level.")
    if not rules:
        raise WazuhRejected("The AI XML has no <rule>.")
    if len(rules) > MAX_RULES:
        raise WazuhRejected(f"The AI wrote {len(rules)} rules; the most accepted for one Sigma rule is {MAX_RULES}.")

    allowed = wm.allowed_fields(key)
    event_fixed = any(n == "win.system.eventID" for n, _ in wm.get(key).fixed)
    notes: list[str] = []
    out: list[list[dict]] = []
    raw_source = bool(key) and key.startswith("linux/")
    for rule in rules:
        for attr in rule.attrib:
            if attr not in RULE_ATTRS_CODE_OWNED:
                raise WazuhRejected(f"The rule attribute \"{attr}\" is not accepted.")
        conds: list[dict] = []
        for el in rule:
            tag = el.tag
            if not isinstance(tag, str):
                continue
            if tag in CODE_OWNED_TAGS:
                notes.append(f"Ignored <{tag}>: code writes it, not the AI.")
                continue
            if tag not in CONDITION_TAGS:
                raise WazuhRejected(f"The tag <{tag}> is not accepted in a rule.")
            if len(el):
                raise WazuhRejected(f"<{tag}> must contain text only.")
            if event_fixed and tag == "field" and el.get("name") == "win.system.eventID":
                notes.append("Ignored an event ID condition from the AI: the event ID of this log source is fixed by code.")
                continue
            c = _condition(el, allowed, blob)
            if c["tag"] in TEXT_TAGS:
                c["text"], short_notes = drop_short_branches(c["text"])
                notes += short_notes
            if raw_source and c["tag"] in TEXT_TAGS:
                stripped = strip_anchors(c["text"])  # ^ and $ never match a syslog line: make it a contains-match
                if stripped != c["text"]:
                    notes.append("Removed ^ or $ from a text pattern: this log source has no decoder fields, so the whole line is searched.")
                    c["text"] = stripped
            conds.append(c)
        if not conds:
            raise WazuhRejected("A rule had no usable condition.")
        if len(conds) > MAX_CONDITIONS:
            raise WazuhRejected(f"A rule has more than {MAX_CONDITIONS} conditions.")
        conds, combine_notes = combine_text_conditions(conds)
        notes += combine_notes + allow_optional_backslash(conds)
        out.append(conds)
    return out, notes


def _condition(el, allowed: set[str], blob: str) -> dict:
    tag = el.tag
    text = (el.text or "").strip()
    attrs = dict(el.attrib)
    if tag in ("srcip", "dstip"):
        if attrs:
            raise WazuhRejected(f"<{tag}> takes no attributes.")
        try:
            ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise WazuhRejected(f"<{tag}> must hold one IP address or network.") from None
        if norm(text) not in blob:
            raise WazuhRejected(f"The address {text} in <{tag}> is not in the confirmed Sigma rule.")
        return {"tag": tag, "text": text, "name": None}
    name = attrs.pop("name", None) if tag == "field" else None
    typ = attrs.pop("type", None)
    if attrs:
        raise WazuhRejected(f"<{tag}> has an attribute that is not accepted ({sorted(attrs)[0]}).")
    if typ not in (None, "pcre2"):
        raise WazuhRejected(f"<{tag}> must have type=\"pcre2\".")  # a missing type is fine: code writes it when rendering
    if tag == "field":
        if name not in allowed:
            raise WazuhRejected(f"The field name {name!r} is not one of the fields allowed for this log source.")
    check_pattern(text, blob, tag)
    return {"tag": tag, "text": text, "name": name}


# ---------- scope, fixed conditions, building ----------

def scope_condition(scope: str, key: str | None) -> tuple[dict | None, list[str]]:
    """Machine names from the setup page become one condition on the machine-name field. Anything else is 'set manually'."""
    items = [t for t in re.split(r"[,\s;]+", (scope or "").strip()) if t]
    if not items:
        return None, []
    names, other = [], []
    for t in items:
        try:
            ipaddress.ip_network(t, strict=False)
            other.append(t)
        except ValueError:
            names.append(t)
    notes: list[str] = []
    field = wm.get(key).scope_field
    cond = None
    if names and field:
        pat = "|".join(re.escape(n).replace(r"\*", ".*").replace(r"\?", ".") for n in names)
        cond = {"tag": "field", "name": field, "text": f"(?i)^({pat})$"}
    elif names:
        notes.append("Scope not applied: Wazuh has no machine-name field for this log source. Set the scope manually.")
    if other:
        notes.append("Scope addresses and subnets are not applied (a Wazuh rule cannot tell which machine sent an event). "
                     "Set them manually: " + ", ".join(other[:6]) + ("..." if len(other) > 6 else "") + ".")
    return cond, notes


def _clean_text(s: str, limit: int = 160) -> str:
    return re.sub(r"[\x00-\x1f\x7f<>&]", " ", s or "").strip()[:limit]


def coverage(spec: dict, alternatives: list[list[dict]]) -> list[str]:
    """Sigma values that no pattern of the AI rules contains. Not-covered values mean the rule does less than the Sigma."""
    covered = "\x00".join(norm("".join(literal_runs(c["text"]))) for alt in alternatives for c in alt)
    missing: list[str] = []
    for it in spec.get("items", []):
        for v in it["values"]:
            if norm(v["text"]) not in covered:
                missing.append(v["text"])
    for v in spec.get("keywords", []):
        if norm(v["text"]) not in covered:
            missing.append(v["text"])
    return missing


def build_plan(*, spec: dict, key: str | None, alternatives: list[list[dict]], title: str, technique_id: str,
               severity: str, sigma_id: str, scope: str, ai_notes: list[str]) -> tuple[dict, list[str], str]:
    """Combine the checked AI conditions with everything code owns. Returns (plan, notes, label).

    label: fully | partly | failed. Plan holds no rule IDs: IDs are assigned when the XML is rendered.
    """
    if severity not in wm.LEVELS:
        raise WazuhRejected("Only HIGH and MEDIUM findings produce rules.")
    notes = list(ai_notes)
    partial = any(n.startswith(UNTESTED_NOTE) for n in notes)
    src = wm.get(key)
    if src.parent is None:
        partial = True
        notes.append("No Wazuh decoder is known for this log source, so the rule matches the raw log text. "
                     "Set the decoder or parent rule yourself before using it.")

    fixed = [{"tag": "field", "name": n, "text": t} for n, t in src.fixed]
    if any(n == "win.system.eventID" for n, _ in src.fixed):
        for alt in alternatives:  # the event ID of this log source is fixed by code
            kept = [c for c in alt if not (c["tag"] == "field" and c.get("name") == "win.system.eventID")]
            if len(kept) != len(alt):
                notes.append("Ignored an event ID condition from the AI: the event ID of this log source is fixed by code.")
            alt[:] = kept
        alternatives = [a for a in alternatives if a]
        if not alternatives:
            raise WazuhRejected("After the checks no condition was left.")
    scope_cond, scope_notes = scope_condition(scope, key)
    notes += scope_notes
    if scope.strip() and (scope_notes or scope_cond is None):
        partial = True

    missing = coverage(spec, alternatives)
    all_values = sum(len(it["values"]) for it in spec.get("items", [])) + len(spec.get("keywords", []))
    if all_values and len(missing) >= all_values:
        raise WazuhRejected("None of the Sigma values are in the Wazuh rule, so nothing was converted.")
    if missing:
        partial = True
        notes.append("Not in the Wazuh rule: " + ", ".join(f"\"{m}\"" for m in missing[:8]) + ("..." if len(missing) > 8 else "") + ".")

    threshold = int(spec.get("threshold", 1))
    freq = timeframe = same_field = None
    if threshold > 1:
        freq = max(wm.FREQUENCY_MIN, min(threshold, wm.FREQUENCY_MAX))
        if freq != threshold:
            partial = True
            notes.append(f"The count {threshold} is above what Wazuh accepts; {freq} was used.")
        timeframe = max(1, min(int(spec["window_minutes"]) * 60, wm.TIMEFRAME_MAX))
        gb = spec.get("group_by")
        if gb:
            same_field = src.fields.get(gb)
            if same_field is None:
                partial = True
                notes.append(f"Counting per {gb} is not applied: no Wazuh field is known for it. Set it manually.")
    ignore = max(1, min(3600 // max(int(spec.get("repeat_limit_per_hour", 3)), 1), wm.IGNORE_MAX))

    plan = {
        "parent": src.parent, "fixed": fixed, "scope": scope_cond, "alternatives": alternatives,
        "level": wm.LEVELS[severity], "frequency": freq, "timeframe": timeframe, "same_field": same_field,
        "ignore": ignore, "title": _clean_text(title, 120), "technique_id": technique_id,
        "group": "tb_" + sigma_id.replace("-", "")[:8],
    }
    return plan, notes, ("partly" if partial else "fully")


# ---------- rendering with IDs ----------

def rule_count(plan: dict) -> int:
    return len(plan["alternatives"]) + (1 if plan["frequency"] else 0)


def _add(parent, tag: str, text: str | None = None, **attrs):
    el = etree.SubElement(parent, tag, **attrs)
    if text is not None:
        el.text = text
    return el


def render(plan: dict, first_id: int) -> tuple[str, list[dict]]:
    """Write the final XML with rule IDs first_id, first_id+1, ... Returns (xml text, summary of the rules)."""
    group = etree.Element("group", name="threatbridge,")
    n = rule_count(plan)
    ids = list(range(first_id, first_id + n))
    counted = bool(plan["frequency"])
    summary: list[dict] = []
    for i, alt in enumerate(plan["alternatives"]):
        level = wm.BASE_LEVEL if counted else plan["level"]
        attrs = {"id": str(ids[i]), "level": str(level)}
        if not counted:
            attrs["ignore"] = str(plan["ignore"])
        rule = etree.SubElement(group, "rule", **attrs)
        if plan["parent"]:
            _add(rule, "decoded_as", plan["parent"])
        for c in [*plan["fixed"], *([plan["scope"]] if plan["scope"] else []), *alt]:
            _cond(rule, c)
        suffix = f" (variant {i + 1})" if len(plan["alternatives"]) > 1 else ""
        _add(rule, "description", f"ThreatBridge: {plan['title']}{suffix}" + (" [event, counted]" if counted else ""))
        _add(rule, "group", f"threatbridge,{plan['group']}," if counted else "threatbridge,")
        if not counted:
            mitre = _add(rule, "mitre")
            _add(mitre, "id", plan["technique_id"])
        summary.append({"id": ids[i], "level": level, "role": "counted event" if counted else "alert"})
    if counted:
        rid = ids[-1]
        rule = etree.SubElement(group, "rule", id=str(rid), level=str(plan["level"]), frequency=str(plan["frequency"]),
                                timeframe=str(plan["timeframe"]), ignore=str(plan["ignore"]))
        _add(rule, "if_matched_group", plan["group"])
        if plan["same_field"]:
            _add(rule, "same_field", plan["same_field"])
        _add(rule, "description", f"ThreatBridge: {plan['title']} (repeated {plan['frequency']} times)")
        _add(rule, "group", "threatbridge,")
        mitre = _add(rule, "mitre")
        _add(mitre, "id", plan["technique_id"])
        summary.append({"id": rid, "level": plan["level"], "role": "alert", "frequency": plan["frequency"],
                        "timeframe": plan["timeframe"], "ignore": plan["ignore"]})
    text = etree.tostring(group, pretty_print=True, encoding="unicode")
    etree.fromstring(text.encode("utf-8"))  # the final text must parse
    lint_rendered(text)
    return text, summary


def _cond(rule, c: dict) -> None:
    if c["tag"] in ("srcip", "dstip"):
        _add(rule, c["tag"], c["text"])
    elif c["tag"] == "field":
        _add(rule, "field", c["text"], name=c["name"], type="pcre2")
    else:
        _add(rule, c["tag"], c["text"], type="pcre2")
