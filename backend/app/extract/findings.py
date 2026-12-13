"""Code checks on what the AI returned, then storing. Nothing the AI says is trusted without a check."""
import re
from dataclasses import dataclass

from sqlmodel import Session

from app.extract import attack
from app.extract.classify import AiFinding
from app.extract.iocs import page_for
from app.extract.severity import ORDER, final_severity
from app.models.db_models import Finding, Ioc, RejectedFinding

MIN_QUOTE = 12
NEAR = 80  # an indicator counts for a finding when it appears in the quote or within this many characters of it


def locate_quote(text: str, quote: str) -> tuple[int, int] | None:
    """Find the quote in the report ignoring whitespace and case differences. Returns real offsets."""
    words = quote.split()
    if not words:
        return None
    pattern = r"\s+".join(re.escape(w) for w in words)
    m = re.search(pattern, text, flags=re.I)
    return (m.start(), m.end()) if m else None


@dataclass
class Checked:
    finding: Finding | None
    rejected: RejectedFinding | None


def check_finding(report_id: str, document_type: str, text: str, page_map: list | None,
                  ai: AiFinding, labels: set[str], ioc_values: dict[str, str] | None = None) -> Checked:
    def reject(reason: str) -> Checked:
        return Checked(None, RejectedFinding(report_id=report_id, technique_id=ai.technique_id[:20],
                                             quote=ai.quote[:400], reason=reason))

    tech, problem = attack.lookup(ai.technique_id)
    if problem:
        return reject(problem)
    if len(ai.quote.strip()) < MIN_QUOTE:
        return reject("The cited quote is too short to count as evidence.")
    pos = locate_quote(text, ai.quote)
    if pos is None:
        return reject("The cited quote does not appear in the report.")
    start, end = pos
    state, counter = ai.evidence_state, None
    if state == "contradicted":
        if ai.counter_quote and locate_quote(text, ai.counter_quote):
            counter = text[slice(*locate_quote(text, ai.counter_quote))]
        else:
            state = "inferred"  # a contradiction we cannot show is not shown as one
    severity, estimate, note = final_severity(document_type, ai.severity, state, ai.outcome)
    keep = {i for i in ai.ioc_ids if i in labels}
    if ioc_values is not None:  # drop an indicator the AI attached that is nowhere near the quote
        window = text[max(start - NEAR, 0):end + NEAR].lower()
        keep = {i for i in keep if ioc_values.get(i, "").lower() in window}
    return Checked(Finding(
        report_id=report_id, technique_id=tech["id"], technique_name=tech["name"], tactics=tech["tactics"],
        behavior=ai.behavior.strip(), quote=text[start:end], quote_start=start, quote_end=end,
        page=page_for(start, page_map), severity=severity, severity_reason=f"{ai.severity_reason.strip()} {note}".strip(),
        severity_is_estimate=estimate, confidence=ai.confidence, evidence_state=state, counter_quote=counter,
        ioc_labels=sorted(keep),
    ), None)


def merge_same_technique(items: list[Finding]) -> list[Finding]:
    """One finding per technique across chunks: keep the most confident, union the indicators, max severity."""
    best: dict[str, Finding] = {}
    for f in items:
        cur = best.get(f.technique_id)
        if cur is None:
            best[f.technique_id] = f
            continue
        keep, other = (f, cur) if f.confidence > cur.confidence else (cur, f)
        keep.ioc_labels = sorted(set(keep.ioc_labels) | set(other.ioc_labels))
        if ORDER.index(other.severity) > ORDER.index(keep.severity):
            keep.severity, keep.severity_reason = other.severity, other.severity_reason
        best[f.technique_id] = keep
    return sorted(best.values(), key=lambda f: f.quote_start or 0)


def apply_roles(session: Session, iocs: list[Ioc], roles: list) -> None:
    by_label = {i.label: i for i in iocs}
    for r in roles:
        ioc = by_label.get(r.id)
        if ioc is not None and not ioc.edited_by_user:
            ioc.role, ioc.role_source = r.role, "ai"
            session.add(ioc)
