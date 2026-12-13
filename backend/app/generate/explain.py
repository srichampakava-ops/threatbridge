"""Plain-language explanation under every rule. Code writes everything from the rule's own fields, so it stays correct
after edits. The AI's one sentence on the behavior (stored with the draft) is the headline.

Shape returned (the Results page shows `summary`, `why` and `do_before_use` always, the rest behind "More detail"):
  summary        one sentence, what the rule catches
  why            why it matters, from the finding the rule was built for (no extra AI call)
  do_before_use  things the analyst must do or check before the rule is used
  details        [{label, text}] Looks in, Matches, Alerts, Applies to (and Where to look when set)
  note           small grey line about the default numbers
"""
from app.generate import logsources
from app.generate.sigma_build import window_text

OPLABEL = {"contains": "contains", "startswith": "starts with", "endswith": "ends with", "equals": "is"}


def _vals(values: list[dict]) -> str:
    shown = [f"“{v['text']}”" for v in values[:4]]
    more = f" (and {len(values) - 4} more)" if len(values) > 4 else ""
    return " or ".join(shown) + more


def effective_scope(spec: dict, setup: dict) -> str:
    """A rule's own scope wins; with none set, the report-wide scope from Setup is used."""
    if spec and spec.get("scope") is not None:
        return (spec["scope"] or "").strip()
    return (setup.get("scope") or "").strip()


def _why(finding: dict | None) -> str:
    if not finding:
        return ""
    behavior = " ".join((finding.get("behavior") or "").split()).rstrip(".")
    tactics = [t for t in (finding.get("tactics") or []) if t]
    out = f"{behavior}." if behavior else ""
    if tactics:
        out += f" ATT&CK files it under {', '.join(tactics)}."
    return out.strip()


def explain(spec: dict, flags: list[str], setup: dict, finding: dict | None = None) -> dict:
    ls = logsources.get(spec["logsource"])
    parts = [f"{it['field']} {OPLABEL[it['op']]} {_vals(it['values'])}" for it in spec.get("items", [])]
    if spec.get("keywords"):
        parts.append(f"the text contains {_vals(spec['keywords'])}")
    t, w, r = spec["threshold"], window_text(spec["window_minutes"]), spec["repeat_limit_per_hour"]
    by = f" for the same {spec['group_by']}" if spec.get("group_by") else ""
    per_hour = f"at most {r} alert{'s' if r != 1 else ''} an hour, so one noisy burst does not flood your team"
    alerts = (f"Fires after {t} matching events within {w}{by}, but {per_hour}." if t > 1
              else f"Fires on every matching event, but {per_hour}.")
    scope = effective_scope(spec, setup)
    applies = (f"{scope}. You can change this for this rule only." if scope
               else "All machines that send these logs. You can narrow it for this rule only.")
    details = [
        {"label": "Looks in", "text": f"{ls.label}. If your machines do not record this log, the rule can never fire."},
        {"label": "Matches", "text": ", and ".join(parts) + ". If the attacker changes these values next time, this rule will miss it."},
        {"label": "Alerts", "text": alerts},
        {"label": "Applies to", "text": applies},
    ]
    where = (setup.get("where_to_look") or "").strip()
    label = setup.get("where_to_look_label") or "Where to look"
    todo: list[str] = []
    if where:
        details.append({"label": label, "text": where})
    else:
        todo.append(f"Set {label} (where your logs live) before using the rule.")
    if "not_sure" in flags:
        todo.append("You were not sure this log is collected, so the rule may never fire. Check the logging first.")
    if "generic" in flags:
        todo.append("This rule is built from the technique, not from the report. Expect more false alerts.")
    elif "partly_generic" in flags:
        todo.append("Some values are generic, built from the technique rather than the report. Check them.")
    if "broad_value" in flags:
        todo.append("A value is very short and may match more than you want. Check it.")
    if "custom_logsource" in flags:
        todo.append("This log source has no standard Sigma name. Map it to your real index or table.")
    basis = spec.get("numbers_basis")
    note = ("The numbers come from the report." if basis == "report" else
            "The numbers were set by you." if basis == "user" else
            "The numbers are AI defaults. Tune them for your environment.")
    return {"summary": spec.get("sentence") or "", "why": _why(finding), "do_before_use": todo, "details": details, "note": note}
