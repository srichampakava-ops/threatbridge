"""Setup page endpoints (Step 2b): log questions, scope, where to look, playbook questions.

GET writes the questions once per set of confirmed findings and keeps them (no AI call on every view).
PUT stores the answers. Answers go to the chosen profile too, or stay with this report only when no profile is chosen.
"""
import hashlib

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlmodel import Session, select

from app.api.findings import bad
from app.core.db import get_session
from app.core.llm import LlmError
from app.models.db_models import Finding, Gate1, Report, now
from app.models.playbook_models import ReportActionTool
from app.models.setup_models import (MachineGroup, Profile, ProfileAnswer, ReportSetup, SetupAnswer,
                                     SetupQuestion)
from app.playbook import actions as act
from app.playbook import applicable
from app.setup import questions as qs
from app.setup import scope as sc

router = APIRouter()
ASKED = {"high", "medium"}  # LOW findings produce no questions and nothing is generated for them


class PlaybookIn(BaseModel):
    channel: str | None = None
    channel_target: str | None = None
    action_tool: str | None = None
    case_tool: str | None = None
    action_tools: dict[str, str] | None = None  # action id -> a known tool key or a typed product name; replaces all of them when sent


class SetupIn(BaseModel):
    profile_id: str | None = None  # send null to continue without a profile
    answers: dict[str, str] | None = None  # stable key -> yes | no | not_sure
    scope: str | None = None
    where_to_look: str | None = None
    internal_ranges: str | None = None  # empty text goes back to the default ranges
    playbook: PlaybookIn | None = None  # replaces all four playbook fields when sent


def _report(session: Session, report_id: str) -> Report:
    r = session.get(Report, report_id)
    if r is None:
        raise bad(404, "not_found", "No such report.")
    return r


def _gate(session: Session, report_id: str) -> None:
    if session.get(Gate1, report_id) is None:
        raise bad(409, "not_confirmed", "Confirm the findings on the Review page first.")


def _relevant(session: Session, report_id: str) -> list[Finding]:
    rows = session.exec(select(Finding).where(Finding.report_id == report_id, Finding.dropped == False)).all()  # noqa: E712
    keep = [f for f in rows if f.severity in ASKED]
    return sorted(keep, key=lambda f: (f.quote_start if f.quote_start is not None else 10**9, f.id))


def _fingerprint(findings: list[Finding]) -> str:
    raw = "|".join(sorted(f"{f.id}:{f.technique_id}:{f.severity}" for f in findings))
    return hashlib.sha1(raw.encode()).hexdigest()


def _row(session: Session, report_id: str) -> ReportSetup:
    row = session.get(ReportSetup, report_id)
    if row is None:
        row = ReportSetup(report_id=report_id)
        session.add(row)
        session.commit()
    return row


def _ensure_questions(session: Session, row: ReportSetup, rel: list[Finding]) -> None:
    fp = _fingerprint(rel)
    if row.fingerprint == fp:
        return
    try:
        new = qs.generate_questions(session, rel) if rel else []
    except LlmError as e:
        raise HTTPException(status_code=502, detail={"code": "ai_failed", "message": e.message}) from None
    for q in session.exec(select(SetupQuestion).where(SetupQuestion.report_id == row.report_id)).all():
        session.delete(q)
    keys = {q["key"] for q in new}
    for a in session.exec(select(SetupAnswer).where(SetupAnswer.report_id == row.report_id)).all():
        if a.key not in keys:  # answers that still apply are kept
            session.delete(a)
    for n, q in enumerate(new):
        session.add(SetupQuestion(report_id=row.report_id, position=n, **q))
    row.fingerprint, row.updated_at = fp, now()
    session.add(row)
    session.commit()


def _payload(session: Session, report: Report, row: ReportSetup, rel: list[Finding]) -> dict:
    questions = session.exec(select(SetupQuestion).where(SetupQuestion.report_id == report.id)
                             .order_by(SetupQuestion.position)).all()
    mine = {a.key: a.answer for a in session.exec(select(SetupAnswer).where(SetupAnswer.report_id == report.id)).all()}
    profile = session.get(Profile, row.profile_id) if row.profile_id else None
    remembered: dict[str, str] = {}
    groups: list[dict] = []
    if profile:
        remembered = {a.key: a.answer for a in session.exec(
            select(ProfileAnswer).where(ProfileAnswer.profile_id == profile.id)).all()}
        groups = [{"id": g.id, "name": g.name, "scope": g.scope} for g in session.exec(
            select(MachineGroup).where(MachineGroup.profile_id == profile.id).order_by(MachineGroup.name)).all()]
    tech = {f.id: f.technique_id for f in rel}
    out_q = []
    for q in questions:
        if q.key in mine:
            answer, source = mine[q.key], "report"
        elif q.key in remembered:
            answer, source = remembered[q.key], "profile"
        else:
            answer, source = None, None
        out_q.append({"key": q.key, "text": q.text, "enable_hint": q.enable_hint, "finding_ids": q.finding_ids,
                      "techniques": sorted({tech[i] for i in q.finding_ids if i in tech}),
                      "answer": answer, "answer_source": source})
    needs_playbook = any(f.severity == "high" for f in rel)
    set_by_user = row.internal_ranges is not None
    ranges = row.internal_ranges if set_by_user else ((profile.internal_ranges if profile else "") or sc.DEFAULT_RANGES)
    tools = applicable.tools_for(session, report.id)
    high = [f for f in rel if f.severity == "high"]
    asks = []
    for action, e in (applicable.needed(session, high).items() if needs_playbook else []):
        info = act.ACTIONS[action]
        asks.append({"action": action, "label": info.label, "impact": info.impact, "question": info.performer_question,
                     "techniques": e["techniques"], "why": e["why"], "choices": [{"key": k, "label": lbl} for k, lbl in act.PERFORMERS[action]],
                     "tool": tools.get(action), "locked_approval": info.impact in act.LOCKED_IMPACT, "reversible": info.reversible})
    playbook = ({"channel": row.channel, "channel_target": row.channel_target,
                 "action_tool": row.action_tool, "case_tool": row.case_tool, "actions": asks} if needs_playbook else None)

    missing: list[str] = []
    if not rel:
        missing.append("Nothing will be generated: every kept finding is LOW. Change a severity on Review if you disagree.")
    for q in out_q:
        if q["answer"] is None:
            missing.append(f"Answer: {q['text']}")
    if needs_playbook:
        if not row.channel:
            missing.append("Choose a notification channel for the playbook.")
        elif row.channel != "webhook" and not row.channel_target:
            missing.append("Say where the notifications should go.")
    warnings: list[str] = []
    if needs_playbook and not (profile and profile.protected_hosts):
        warnings.append("No protected hosts are set (DNS servers, gateway, SIEM addresses). Block actions will only skip "
                        "the standard private ranges. Add them to a profile to protect them too.")
    for a in (playbook or {}).get("actions", []):
        if not a["tool"]:
            warnings.append(f"No tool is named for \"{a['label'].lower()}\" (needed for {', '.join(a['techniques'])}). The playbook gets a generic call to adjust by hand.")
    if any(q["answer"] == "not_sure" for q in out_q):
        warnings.append("Rules for \"Not sure\" answers are built with a warning: they may not fire if that log is not collected.")
    return {
        "report_id": report.id, "siem": report.siem, "profile_id": row.profile_id, "groups": groups,
        "questions": out_q, "scope": row.scope, "where_to_look_label": sc.where_label(report.siem),
        "where_to_look": row.where_to_look, "internal_ranges": ranges, "internal_ranges_is_default": not set_by_user and ranges == sc.DEFAULT_RANGES,
        "needs_playbook": needs_playbook, "playbook": playbook, "channels": sorted(sc.CHANNELS),
        "nothing_to_generate": not rel, "ready": not missing, "missing": missing, "warnings": warnings,
    }


@router.get("/reports/{report_id}/setup")
def get_setup(report_id: str, session: Session = Depends(get_session)) -> dict:
    report = _report(session, report_id)
    _gate(session, report_id)
    rel = _relevant(session, report_id)
    row = _row(session, report_id)
    _ensure_questions(session, row, rel)
    return _payload(session, report, row, rel)


def _opt(value: str | None, what: str) -> str | None:
    v = (value or "").strip()
    if not v:
        return None
    try:
        return sc.clean_name(v, what)
    except sc.BadValue as e:
        raise bad(400, "bad_value", str(e)) from None


@router.put("/reports/{report_id}/setup")
def put_setup(report_id: str, body: SetupIn, session: Session = Depends(get_session)) -> dict:
    report = _report(session, report_id)
    _gate(session, report_id)
    rel = _relevant(session, report_id)
    row = _row(session, report_id)
    if row.fingerprint != _fingerprint(rel):
        raise bad(409, "stale", "The findings changed since the questions were written. Reload this page.")
    asked = {q.key: q for q in session.exec(select(SetupQuestion).where(SetupQuestion.report_id == report_id)).all()}

    # Check everything first, so a bad value changes nothing.
    new_tools: dict[str, str] | None = None
    profile_id = row.profile_id
    if "profile_id" in body.model_fields_set:
        profile_id = body.profile_id or None
        if profile_id and session.get(Profile, profile_id) is None:
            raise bad(404, "not_found", "No such profile.")
    if body.answers:
        for key, value in body.answers.items():
            if key not in asked:
                raise bad(400, "unknown_question", "One of the answers is for a question this report does not have.")
            if value not in sc.ANSWERS:
                raise bad(400, "bad_answer", "Each answer must be yes, no or not_sure.")
    try:
        scope = sc.clean_list(body.scope, "scope") if body.scope is not None else None
        where = sc.clean_where(body.where_to_look) if body.where_to_look is not None else None
        ranges = None
        if body.internal_ranges is not None:
            ranges = sc.clean_ranges(body.internal_ranges)
        play = None
        if body.playbook is not None:
            pb = body.playbook
            channel = (pb.channel or "").strip().lower() or None
            if channel and channel not in sc.CHANNELS:
                raise sc.BadValue("The channel must be slack, teams, telegram, email or webhook.")
            play = (channel, sc.clean_target(pb.channel_target, channel), _opt(pb.action_tool, "action tool"),
                    _opt(pb.case_tool, "case management tool"))
            if pb.action_tools is not None:
                tools_in = {}
                for action, tool in pb.action_tools.items():
                    if action not in act.NEW_ACTIONS:
                        raise sc.BadValue(f"\"{action[:40]}\" is not an action that asks for a tool.")
                    v = _opt(tool, "tool")
                    if v and v != "not_sure":
                        tools_in[action] = v
                new_tools = tools_in
    except sc.BadValue as e:
        raise bad(400, "bad_value", str(e)) from None

    row.profile_id = profile_id
    if scope is not None:
        row.scope = scope
    if where is not None:
        row.where_to_look = where
    if body.internal_ranges is not None:
        row.internal_ranges = ranges or None
    if play is not None:
        row.channel, row.channel_target, row.action_tool, row.case_tool = play
    if new_tools is not None:
        for t in session.exec(select(ReportActionTool).where(ReportActionTool.report_id == report_id)).all():
            session.delete(t)
        session.flush()
        for action, tool in new_tools.items():
            session.add(ReportActionTool(report_id=report_id, action=action, tool=tool))
    row.updated_at = now()
    session.add(row)
    if body.answers:
        have = {a.key: a for a in session.exec(select(SetupAnswer).where(SetupAnswer.report_id == report_id)).all()}
        for key, value in body.answers.items():
            a = have.get(key) or SetupAnswer(report_id=report_id, key=key, answer=value)
            a.answer = value
            session.add(a)
            if profile_id:  # the chosen profile remembers it for next time
                pa = session.exec(select(ProfileAnswer).where(ProfileAnswer.profile_id == profile_id,
                                                              ProfileAnswer.key == key)).first()
                pa = pa or ProfileAnswer(profile_id=profile_id, key=key, answer=value)
                pa.answer, pa.question, pa.updated_at = value, asked[key].text, now()
                session.add(pa)
    session.commit()
    return _payload(session, report, row, rel)
