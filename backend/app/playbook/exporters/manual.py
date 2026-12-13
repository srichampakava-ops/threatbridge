"""A plain step list for the SOAR tools whose file format is not built yet (n8n, Splunk SOAR, Sentinel Playbooks, Tines).
The analyst builds it by hand in that tool. No secret is written."""
import json

from app.playbook import lookup
from app.playbook.steps import blanks


def _fmt(value) -> str:
    return json.dumps(value) if isinstance(value, (dict, list)) else str(value)


def build(*, tool: str, name: str, steps: list[dict], explanation: list[str], fields: dict) -> str:
    lines = [f"# {name}", "", f"Manual build for {tool}. UNTESTED draft: no ready-made file exists for this tool yet, so build these steps by hand.", "",
             "## What it does", ""] + [f"- {e}" for e in explanation] + ["", "## Steps, in order", ""]
    for n, st in enumerate(steps, 1):
        tag = " (MANUAL)" if st.get("manual") else ""
        tag += " (optional)" if st.get("optional") else ""
        lines.append(f"{n}. **{st['name']}**{tag}: type `{st['type']}`" + ("" if st["read_only"] else " (changes something)"))
        for k, v in st["settings"].items():
            lines.append(f"   - {k}: {_fmt(v)}")
        if st.get("note"):
            lines.append(f"   - note: {st['note']}")
    b = blanks(steps)
    lines += ["", "## Fill in before use", ""]
    lines += [f"- `{x['name']}` (step {x['step_id']}, {x['step']}): {x['what']}" for x in b] or ["- Nothing to fill in."]
    lines += ["", "## Alert field names", "", lookup.FIELD_NOTE, ""]
    lines += [f"- {lookup.FIELD_LABELS[k]}: `{v}`" for k, v in fields.items() if k in lookup.FIELD_LABELS]
    return "\n".join(lines) + "\n"
