"""ATT&CK lookup. Names and tactics always come from here, never from the AI."""
import json
import re
from functools import lru_cache
from pathlib import Path

LOOKUP = Path(__file__).with_name("attack_lookup.json")
ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


@lru_cache
def _load() -> dict:
    return json.loads(LOOKUP.read_text(encoding="utf-8"))


def attack_version() -> str:
    return str(_load().get("attack_version"))


def clean_id(raw: str) -> str:
    return (raw or "").strip().upper().replace(" ", "")


def lookup(raw_id: str) -> tuple[dict | None, str | None]:
    """Return (technique, problem). A problem means the finding must be rejected."""
    tid = clean_id(raw_id)
    if not ID_RE.match(tid):
        return None, f"'{raw_id}' is not an ATT&CK technique ID."
    t = _load()["techniques"].get(tid)
    if t is None:
        return None, f"{tid} does not exist in ATT&CK v{attack_version()}."
    if t["revoked"]:
        return None, f"{tid} is revoked in ATT&CK v{attack_version()}."
    if t["deprecated"]:
        return None, f"{tid} is deprecated in ATT&CK v{attack_version()}."
    return {"id": tid, **t}, None


# Kill-chain order, used by the attack chain (v19+ names: Stealth, Defense Impairment).
TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Stealth", "Defense Impairment", "Credential Access", "Discovery",
    "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact",
]


def tactic_rank(tactics: list[str]) -> int:
    ranks = [TACTIC_ORDER.index(t) for t in tactics if t in TACTIC_ORDER]
    return min(ranks) if ranks else len(TACTIC_ORDER)
