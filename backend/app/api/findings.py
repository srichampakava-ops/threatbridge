"""Review endpoints: findings, indicators, correlation, Gate 1."""
from fastapi import APIRouter, Depends, HTTPException
from sqlmodel import Session, select

from app.core.db import get_session
from app.extract import attack
from app.extract.correlate import correlate
from app.extract.findings import MIN_QUOTE
from app.extract.iocs import extractor_name
from app.extract.iocs import page_for
from app.models.db_models import Finding, Gate1, Ioc, RejectedFinding, Report, now
from app.models.schemas import (FindingAdd, FindingOut, FindingPatch, FindingsOut, IocOut, IocPatch,
                                RejectedOut)

router = APIRouter()
SEVERITIES = ["high", "medium", "low"]
ROLES = {"attacker", "victim", "lateral_movement", "c2", "dns_resolver", "gateway", "unknown"}
KINDS = {"ip", "domain", "url", "md5", "sha1", "sha256", "email", "cve", "registry"}
LOW_LINE = "If you disagree with this severity, change it on this page and the finding will be used."
MAX_QUOTE = 600


def bad(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "message": message})


def _report(session: Session, report_id: str) -> Report:
    r = session.get(Report, report_id)
    if r is None:
        raise bad(404, "not_found", "No such report.")
    return r


def _finding(session: Session, finding_id: str) -> Finding:
    f = session.get(Finding, finding_id)
    if f is None:
        raise bad(404, "not_found", "No such finding.")
    return f


def _reopen_gate(session: Session, report_id: str) -> None:
    """Any change after confirming puts the findings back to unconfirmed."""
    g = session.get(Gate1, report_id)
    if g:
        session.delete(g)


def _out(f: Finding) -> FindingOut:
    why = None
    if f.severity == "low":
        why = f"{f.severity_reason} {LOW_LINE}".strip()
    return FindingOut(
        id=f.id, technique_id=f.technique_id, technique_name=f.technique_name, tactics=f.tactics,
        behavior=f.behavior, quote=f.quote, quote_start=f.quote_start, quote_end=f.quote_end, page=f.page,
        severity=f.severity, severity_reason=f.severity_reason, severity_is_estimate=f.severity_is_estimate,
        confidence=f.confidence, evidence_state=f.evidence_state, counter_quote=f.counter_quote,
        ioc_labels=f.ioc_labels, origin=f.origin, dropped=f.dropped, edited_by_user=f.edited_by_user,
        version=f.version, why_nothing_generated=why)


def _ioc_out(i: Ioc) -> IocOut:
    return IocOut(id=i.id, label=i.label, kind=i.kind, value_original=i.value_original,
                  value_normalized=i.value_normalized, start=i.start, end=i.end, page=i.page, role=i.role,
                  role_source=i.role_source, edited_by_user=i.edited_by_user, internal=i.internal, count=i.count)


def _snapshot(f: Finding) -> None:
    keep = {"version": f.version, "severity": f.severity, "behavior": f.behavior,
            "technique_id": f.technique_id, "saved_at": now().isoformat()}
    f.history = [*f.history, keep]
    f.version += 1
    f.edited_by_user = True
    f.updated_at = now()


def _findings(session: Session, report_id: str) -> list[Finding]:
    rows = session.exec(select(Finding).where(Finding.report_id == report_id)).all()
    return sorted(rows, key=lambda f: f.quote_start or 0)


def _iocs(session: Session, report_id: str) -> list[Ioc]:
    rows = session.exec(select(Ioc).where(Ioc.report_id == report_id)).all()
    return sorted(rows, key=lambda i: i.start)


@router.get("/reports/{report_id}/text")
def get_text(report_id: str, session: Session = Depends(get_session)) -> dict:
    r = _report(session, report_id)
    return {"text": r.text or "", "pages": r.page_map or []}


@router.get("/reports/{report_id}/findings", response_model=FindingsOut)
def list_findings(report_id: str, session: Session = Depends(get_session)) -> FindingsOut:
    _report(session, report_id)
    rej = session.exec(select(RejectedFinding).where(RejectedFinding.report_id == report_id)).all()
    return FindingsOut(
        findings=[_out(f) for f in _findings(session, report_id)],
        rejected=[RejectedOut(id=x.id, technique_id=x.technique_id, quote=x.quote, reason=x.reason) for x in rej],
        iocs=[_ioc_out(i) for i in _iocs(session, report_id)],
        confirmed=session.get(Gate1, report_id) is not None,
        attack_version=attack.attack_version(), extractor=extractor_name())


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def patch_finding(finding_id: str, body: FindingPatch, session: Session = Depends(get_session)) -> FindingOut:
    f = _finding(session, finding_id)
    changes = body.model_dump(exclude_none=True)
    if not changes:
        raise bad(400, "nothing_to_change", "Nothing to change.")
    if "severity" in changes and changes["severity"] not in SEVERITIES:
        raise bad(400, "bad_severity", "Severity must be high, medium or low.")
    tech = None
    if "technique_id" in changes:
        tech, problem = attack.lookup(changes["technique_id"])
        if problem:
            raise bad(400, "bad_technique", problem)
    if "behavior" in changes and not changes["behavior"].strip():
        raise bad(400, "bad_behavior", "The behavior cannot be empty.")
    _snapshot(f)
    if "severity" in changes:
        f.severity, f.severity_is_estimate = changes["severity"], False
    if "behavior" in changes:
        f.behavior = changes["behavior"].strip()[:600]
    if tech:
        f.technique_id, f.technique_name, f.tactics = tech["id"], tech["name"], tech["tactics"]
    _reopen_gate(session, f.report_id)
    session.add(f)
    session.commit()
    return _out(f)


@router.post("/findings/{finding_id}/drop", response_model=FindingOut)
def drop_finding(finding_id: str, session: Session = Depends(get_session)) -> FindingOut:
    return _set_dropped(session, finding_id, True)


@router.post("/findings/{finding_id}/restore", response_model=FindingOut)
def restore_finding(finding_id: str, session: Session = Depends(get_session)) -> FindingOut:
    return _set_dropped(session, finding_id, False)


def _set_dropped(session: Session, finding_id: str, value: bool) -> FindingOut:
    f = _finding(session, finding_id)
    f.dropped, f.updated_at = value, now()
    _reopen_gate(session, f.report_id)
    session.add(f)
    session.commit()
    return _out(f)


@router.post("/reports/{report_id}/findings", response_model=FindingOut, status_code=201)
def add_finding(report_id: str, body: FindingAdd, session: Session = Depends(get_session)) -> FindingOut:
    r = _report(session, report_id)
    text = r.text or ""
    if not (0 <= body.start < body.end <= len(text)):
        raise bad(400, "bad_range", "The highlighted text is outside the report.")
    quote = text[body.start:body.end]
    if len(quote.strip()) < MIN_QUOTE or len(quote) > MAX_QUOTE:
        raise bad(400, "bad_quote", f"Highlight between {MIN_QUOTE} and {MAX_QUOTE} characters.")
    if body.severity not in SEVERITIES:
        raise bad(400, "bad_severity", "Severity must be high, medium or low.")
    tech, problem = attack.lookup(body.technique_id)
    if problem:
        raise bad(400, "bad_technique", problem)
    known = {i.label for i in _iocs(session, report_id)}
    f = Finding(report_id=report_id, technique_id=tech["id"], technique_name=tech["name"], tactics=tech["tactics"],
                behavior=(body.behavior or quote).strip()[:600], quote=quote, quote_start=body.start,
                quote_end=body.end, page=page_for(body.start, r.page_map), severity=body.severity,
                severity_reason="Added by the analyst.", confidence=0.7, evidence_state="stated",
                ioc_labels=sorted(set(body.ioc_labels) & known), origin="user", edited_by_user=True)
    _reopen_gate(session, report_id)
    session.add(f)
    session.commit()
    return _out(f)


@router.patch("/iocs/{ioc_id}", response_model=IocOut)
def patch_ioc(ioc_id: str, body: IocPatch, session: Session = Depends(get_session)) -> IocOut:
    i = session.get(Ioc, ioc_id)
    if i is None:
        raise bad(404, "not_found", "No such indicator.")
    if body.role is not None:
        if body.role not in ROLES:
            raise bad(400, "bad_role", "Unknown role.")
        i.role, i.role_source = body.role, "user"
    if body.value_normalized is not None:
        v = body.value_normalized.strip()
        if not v or len(v) > 500:
            raise bad(400, "bad_value", "The value cannot be empty or longer than 500 characters.")
        i.value_normalized = v  # the original text stays as written
    i.edited_by_user = True
    _reopen_gate(session, i.report_id)
    session.add(i)
    session.commit()
    return _ioc_out(i)


@router.post("/reports/{report_id}/iocs", response_model=IocOut, status_code=201)
def add_ioc(report_id: str, start: int, end: int, kind: str, role: str = "unknown",
            session: Session = Depends(get_session)) -> IocOut:
    r = _report(session, report_id)
    text = r.text or ""
    if not (0 <= start < end <= len(text)) or end - start > 500:
        raise bad(400, "bad_range", "The highlighted text is outside the report or too long.")
    if kind not in KINDS or role not in ROLES:
        raise bad(400, "bad_kind", "Unknown indicator type or role.")
    existing = _iocs(session, report_id)
    value = text[start:end].strip()
    i = Ioc(report_id=report_id, label=f"i{len(existing) + 1}", kind=kind, value_original=value,
            value_normalized=value, start=start, end=end, page=page_for(start, r.page_map),
            role=role, role_source="user", edited_by_user=True)
    _reopen_gate(session, report_id)
    session.add(i)
    session.commit()
    return _ioc_out(i)


@router.get("/reports/{report_id}/correlation")
def get_correlation(report_id: str, session: Session = Depends(get_session)) -> dict:
    _report(session, report_id)
    return correlate(_findings(session, report_id), _iocs(session, report_id))


@router.post("/reports/{report_id}/confirm-findings")
def confirm_findings(report_id: str, session: Session = Depends(get_session)) -> dict:
    """Gate 1. Needs at least one kept finding."""
    _report(session, report_id)
    if not any(not f.dropped for f in _findings(session, report_id)):
        raise bad(400, "no_findings", "There are no kept findings to confirm.")
    session.merge(Gate1(report_id=report_id))
    session.commit()
    return {"confirmed": True}
