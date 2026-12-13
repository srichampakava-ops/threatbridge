"""Which playbook actions can a report's HIGH findings use? The Setup page asks "what performs it?" only for those, and the
playbook builder uses the same answer, so the question and the playbook can never disagree (plan section 5, playbook questions).

The report decides which action FITS (IOC type, IOC role and ATT&CK technique, see lookup.plan). It never decides the target:
that is always a named field of the live alert."""
from sqlmodel import Session, select

from app.models.db_models import Finding, Ioc
from app.models.playbook_models import ReportActionTool
from app.playbook import actions as act
from app.playbook import lookup


def iocs_for(session: Session, f: Finding) -> list[Ioc]:
    rows = session.exec(select(Ioc).where(Ioc.report_id == f.report_id)).all()
    labels = set(f.ioc_labels or [])
    return [i for i in rows if i.label in labels]


def needed(session: Session, high: list[Finding]) -> dict[str, dict]:
    """action id -> {techniques, finding_ids, why}, for the newer actions that at least one HIGH finding can use, in catalog order."""
    found: dict[str, dict] = {}
    for f in high:
        cands, _, _ = lookup.plan(f.technique_id, iocs_for(session, f))
        for c in cands:
            if c["action"] in act.NEW_ACTIONS:
                e = found.setdefault(c["action"], {"techniques": [], "finding_ids": [], "why": c["why"]})
                if f.technique_id not in e["techniques"]:
                    e["techniques"].append(f.technique_id)
                e["finding_ids"].append(f.id)
    return {a: found[a] for a in act.NEW_ACTIONS if a in found}


def tools_for(session: Session, report_id: str) -> dict[str, str]:
    return {r.action: r.tool for r in session.exec(select(ReportActionTool).where(ReportActionTool.report_id == report_id)).all() if r.tool}
