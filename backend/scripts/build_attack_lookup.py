"""Build the small ATT&CK lookup file (run once, needs the big STIX file).

Usage:  python scripts/build_attack_lookup.py PATH_TO_enterprise-attack-20.0.json
Writes app/extract/attack_lookup.json (technique ID, name, tactics, flags).
"""
import json
import sys
from pathlib import Path

src = Path(sys.argv[1])
bundle = json.loads(src.read_text(encoding="utf-8"))
objs = bundle["objects"]
version = next((o.get("x_mitre_version") for o in objs if o["type"] == "x-mitre-collection"), None)
tactic_names = {o["x_mitre_shortname"]: o["name"] for o in objs if o["type"] == "x-mitre-tactic"}
out = {}
for o in objs:
    if o["type"] != "attack-pattern":
        continue
    ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
    if not ext or not ext.get("external_id"):
        continue
    out[ext["external_id"]] = {
        "name": o["name"],
        "tactics": [tactic_names.get(p["phase_name"], p["phase_name"]) for p in o.get("kill_chain_phases", [])],
        "revoked": bool(o.get("revoked")),
        "deprecated": bool(o.get("x_mitre_deprecated")),
    }
dest = Path(__file__).resolve().parent.parent / "app" / "extract" / "attack_lookup.json"
dest.write_text(json.dumps({"attack_version": version, "techniques": out}, separators=(",", ":")), encoding="utf-8")
print("version", version, "techniques", len(out), "->", dest)
