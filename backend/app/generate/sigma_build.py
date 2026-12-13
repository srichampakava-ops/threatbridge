"""Builds the Sigma text from a rule spec. Code writes every line; the AI only chooses values.

The spec is plain JSON kept in the database:
 items: [{field, op, values: [{text, origin, ref}]}]  keywords: [{text, origin, ref}]
 group_by, threshold, window_minutes, repeat_limit_per_hour, numbers_basis, sentence
origin: report (found in the finding's quote) | ioc (an indicator the report names) | generic | user (edited by a person).
"""
import json
import re
import uuid
from datetime import date

OPS = ("contains", "startswith", "endswith", "equals")
MAX_VALUE = 200
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_REFANG = (("[.]", "."), ("(.)", "."), ("[:]", ":"), ("hxxp", "http"), ("[at]", "@"))
LIMITS = {"threshold": 100_000, "window_minutes": 1440, "repeat_limit_per_hour": 10_000}


_PLAIN = {"\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u2026": "...", "\u00a0": " ", "\u2212": "-",
          **{chr(c): "-" for c in range(0x2010, 0x2016)}}
SHORT_VALUE = 4  # a value shorter than this is flagged as broad


def plain(s: str) -> str:
    """Curly quotes and special hyphens that the AI sometimes writes become plain characters (text only, never rule values)."""
    return "".join(_PLAIN.get(ch, ch) for ch in (s or ""))


def has_broad_value(spec: dict) -> bool:
    vals = [v for it in spec.get("items", []) for v in it["values"]] + list(spec.get("keywords", []))
    return any(len(v["text"]) < SHORT_VALUE for v in vals)


class SpecError(ValueError):
    pass


def refang(text: str) -> str:
    """Undo report defanging (hxxp, [.], [:], [at]) so a rule matches what logs really contain."""
    out = text
    for a, b in _REFANG:
        out = re.sub(re.escape(a), b, out, flags=re.I)
    return out


def norm(s: str) -> str:
    """Comparison form: lower case, defang undone, no spaces. Used for the evidence rule."""
    t = (s or "").lower()
    for a, b in _REFANG:
        t = t.replace(a, b)
    return re.sub(r"\s+", "", t)


def clean_value(text: str) -> str:
    v = (text or "").strip()
    if not v or len(v) > MAX_VALUE or _CTRL.search(v):
        raise SpecError(f"A value must be 1 to {MAX_VALUE} characters with no control characters or line breaks.")
    return v


def clean_number(value, what: str) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise SpecError(f"The {what} must be a whole number.") from None
    if n < 1 or n > LIMITS[what]:
        raise SpecError(f"The {what} must be between 1 and {LIMITS[what]}.")
    return n


def fidelity(spec: dict) -> str:
    origins = [v["origin"] for it in spec.get("items", []) for v in it["values"]] + [v["origin"] for v in spec.get("keywords", [])]
    if not origins or all(o == "generic" for o in origins):
        return "generic"
    return "report" if all(o != "generic" for o in origins) else "partly_generic"


def window_text(minutes: int) -> str:
    return f"{minutes // 60}h" if minutes % 60 == 0 and minutes >= 60 else f"{minutes}m"


def _q(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)  # a JSON string is a valid double-quoted YAML scalar


def _val(v: dict) -> str:
    t = v["text"]
    if v["origin"] in ("report", "ioc"):  # a * or ? written in a report is text, not a wildcard
        t = t.replace("*", "\\*").replace("?", "\\?")
    return _q(t)


def _uniq(values: list) -> list[str]:
    """The written values, with repeats dropped (the same text, ignoring upper and lower case). The spec keeps them all."""
    seen, out = set(), []
    for v in values:
        w = _val(v)
        if w.lower() not in seen:
            seen.add(w.lower())
            out.append(w)
    return out


def _tags(technique_id: str, tactics: list) -> list[str]:
    out = []
    for t in tactics or []:
        tag = "attack." + re.sub(r"[^a-z0-9]+", "_", str(t).lower()).strip("_")
        if tag not in out:
            out.append(tag)
    out.append("attack." + technique_id.lower())
    return out


def build_sigma(spec: dict, *, ls_logsource: dict, rule_id: str, title: str, description: str, technique_id: str,
                tactics: list, level: str, day: str | None = None) -> str:
    """Return Sigma YAML: the rule, plus a count rule (a second YAML document) when the threshold is above 1."""
    day = day or date.today().isoformat()
    name = "tb_" + rule_id.replace("-", "")[:12]
    L = [f"title: {_q(title)}", f"id: {rule_id}", f"name: {name}", "status: experimental",
         f"description: {_q(description)}", 'author: "ThreatBridge (AI draft, untested)"', f"date: {day}", "tags:"]
    L += [f"  - {t}" for t in _tags(technique_id, tactics)]
    L.append("logsource:")
    L += [f"  {k}: {_q(v)}" for k, v in ls_logsource.items()]
    L.append("detection:")
    conds = []
    if spec.get("items"):
        L.append("  selection:")
        for it in spec["items"]:
            key = it["field"] if it["op"] == "equals" else f"{it['field']}|{it['op']}"
            L.append(f"    {key}:")
            L += [f"      - {w}" for w in _uniq(it["values"])]
        conds.append("selection")
    if spec.get("keywords"):
        L.append("  keywords:")
        L += [f"    - {w}" for w in _uniq(spec["keywords"])]
        conds.append("keywords")
    if not conds:
        raise SpecError("A rule needs at least one detection value.")
    L.append(f"  condition: {' and '.join(conds)}")
    L += ["falsepositives:", '  - "Legitimate administrative activity"', f"level: {level}"]
    if int(spec.get("threshold", 1)) > 1:
        corr_id = str(uuid.uuid5(uuid.UUID(rule_id), "count"))
        L += ["---", f"title: {_q(title + ' (repeated)')}", f"id: {corr_id}", f"name: {name}_count", "status: experimental",
              f"description: {_q('Fires when the rule above matches repeatedly. ' + description)}",
              'author: "ThreatBridge (AI draft, untested)"', f"date: {day}", "tags:"]
        L += [f"  - {t}" for t in _tags(technique_id, tactics)]
        L += ["correlation:", "  type: event_count", "  rules:", f"    - {name}"]
        if spec.get("group_by"):
            L += ["  group-by:", f"    - {spec['group_by']}"]
        L += [f"  timespan: {window_text(int(spec['window_minutes']))}", "  condition:", f"    gte: {int(spec['threshold'])}",
              f"level: {level}"]
    return "\n".join(L) + "\n"
