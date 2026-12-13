"""One exporter per SOAR tool. Every export is an untested draft delivered as a download; no export holds a secret.

All five tools have a ready file now (Shuffle, n8n, Sentinel Playbooks, Tines, Splunk SOAR). Every format is written from memory and has
never been imported into the real tool, so each one is labelled UNTESTED. A tool the backend does not know falls back to a plain step list.
"""
from app.playbook.exporters import manual, n8n, sentinel, shuffle, splunk_soar, tines

LABEL = "Untested draft. Fill in the empty markers, then check every step in your SOAR tool before use."
TOOLS = {"shuffle": "Shuffle", "n8n": "n8n", "splunk_soar": "Splunk SOAR", "sentinel_playbooks": "Sentinel Playbooks (Logic Apps)", "tines": "Tines"}

# soar -> (module, file extension, media type, what the file is, one line for the README)
READY = {
    "shuffle": (shuffle, "json", "application/json", "a Shuffle workflow to import"),
    "n8n": (n8n, "json", "application/json", "an n8n workflow to import (saved inactive, the block node switched off)"),
    "sentinel_playbooks": (sentinel, "json", "application/json", "an ARM template that deploys a disabled Logic App (the Sentinel playbook)"),
    "tines": (tines, "json", "application/json", "a Tines story to import (the block action switched off)"),
    "splunk_soar": (splunk_soar, "py", "text/x-python", "Python playbook code for Splunk SOAR (code only, not an import package)"),
}
BUILT_FOR = set(READY)


def kind_text(soar: str) -> str:
    """The README sentence about what each file is."""
    if soar in READY:
        return f"Each file is {READY[soar][3]}. The file shape is from memory and untested."
    return "No ready-made file exists for this tool yet, so each file is a step list to build by hand."


def export(soar: str, *, name: str, steps: list[dict], explanation: list[str], fields: dict, rule_ids: list[str]) -> dict:
    """Returns {kind, ext, media, content, tool, built_for}. Known tools get a ready file; anything else gets a step list."""
    tool = TOOLS.get(soar, soar)
    if soar in READY:
        mod, ext, media, _ = READY[soar]
        return {"kind": "workflow", "ext": ext, "media": media, "tool": tool, "built_for": True,
                "content": mod.build(name=name, steps=steps, explanation=explanation, rule_ids=rule_ids, fields=fields)}
    return {"kind": "manual_build", "ext": "md", "media": "text/markdown", "tool": tool, "built_for": False,
            "content": manual.build(tool=tool, name=name, steps=steps, explanation=explanation, fields=fields)}
