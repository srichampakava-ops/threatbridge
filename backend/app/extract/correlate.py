"""Attack chain, timeline, risk score and priority action. All by code; the AI links nothing.

Risk score is a written heuristic, not a probability and not calibrated:
  raw   = sum over kept findings of  weight(severity) x confidence      (high 3, medium 1.5, low 0.5)
  bonus = 1 for each confirmed link between findings, at most 3
  score = 10 x (1 - exp(-(raw + bonus) / 12)), rounded to one decimal
The curve rises quickly for the first findings and flattens, so it never reaches 10 and a normal
incident (about six high findings) lands near 8, not at the ceiling.
A link is made when two findings share an indicator that is not a victim or unknown asset. It is
"confirmed" when both findings are stated (not inferred) and the second tactic is not earlier in the
kill chain than the first.
"""
import math

from app.extract.attack import tactic_rank
from app.models.db_models import Finding, Ioc

WEIGHT = {"high": 3.0, "medium": 1.5, "low": 0.5}
SCALE = 12.0
FORMULA = ("score = 10 x (1 - e^(-x/12)) where x = sum(weight x confidence) + 1 per confirmed link (max 3); "
           "weights high 3, medium 1.5, low 0.5. A heuristic, not a probability.")
LINK_ROLES = {"attacker", "c2", "lateral_movement"}


def correlate(findings: list[Finding], iocs: list[Ioc]) -> dict:
    live = [f for f in findings if not f.dropped]
    role = {i.label: i.role for i in iocs}
    chain_order = sorted(live, key=lambda f: f.quote_start or 0)  # the order the report tells it

    links = []
    for ai_, a in enumerate(chain_order):
        for b in chain_order[ai_ + 1:]:
            shared = sorted(l for l in set(a.ioc_labels) & set(b.ioc_labels) if role.get(l) in LINK_ROLES)
            if not shared:
                continue
            confirmed = (a.evidence_state == "stated" and b.evidence_state == "stated"
                         and tactic_rank(b.tactics) >= tactic_rank(a.tactics))
            links.append({"from": a.id, "to": b.id, "via": shared, "confirmed": confirmed})

    raw = sum(WEIGHT[f.severity] * f.confidence for f in live)
    bonus = min(sum(1 for l in links if l["confirmed"]), 3)
    score = round(10 * (1 - math.exp(-(raw + bonus) / SCALE)), 1) if live else 0.0

    timeline = [{"finding_id": f.id, "technique_id": f.technique_id, "technique_name": f.technique_name,
                 "page": f.page, "position": f.quote_start}
                for f in sorted(live, key=lambda f: f.quote_start or 0)]

    top = max(live, key=lambda f: WEIGHT[f.severity] * f.confidence, default=None)
    priority = None
    if top is not None:
        priority = (f"Start with {top.technique_id} {top.technique_name} ({top.severity.upper()}): {top.behavior}")

    return {
        "risk_score": score,
        "risk_formula": FORMULA,
        "risk_parts": {"weighted_findings": round(raw, 2), "confirmed_link_bonus": bonus},
        "attack_chain": {"order": [f.id for f in chain_order], "links": links},
        "timeline": {"ordered_by": "position in the report (not event time)", "items": timeline},
        "priority_action": priority,
        "contradictions": [f.id for f in live if f.evidence_state == "contradicted"],
    }
