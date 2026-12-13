"""Profiles, machine groups and the answers a profile remembers (Part 3). One prototype user, no login."""
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlmodel import Session, select

from app.api.findings import bad
from app.core.db import get_session
from app.models.db_models import now
from app.models.setup_models import MachineGroup, Profile, ProfileAnswer, ReportSetup
from app.setup import scope as sc

router = APIRouter()
MAX_PROFILES = 50
MAX_GROUPS = 100


class ProfileIn(BaseModel):
    name: str
    internal_ranges: str = ""
    protected_hosts: str = ""


class GroupIn(BaseModel):
    name: str
    scope: str


class AnswerIn(BaseModel):
    answer: str


class GroupOut(BaseModel):
    id: str
    name: str
    scope: str


class AnswerOut(BaseModel):
    key: str
    question: str
    answer: str


class ProfileOut(BaseModel):
    id: str
    name: str
    internal_ranges: str
    protected_hosts: str
    groups: list[GroupOut]
    answers: list[AnswerOut]


def _profile(session: Session, profile_id: str) -> Profile:
    p = session.get(Profile, profile_id)
    if p is None:
        raise bad(404, "not_found", "No such profile.")
    return p


def _out(session: Session, p: Profile) -> ProfileOut:
    groups = session.exec(select(MachineGroup).where(MachineGroup.profile_id == p.id).order_by(MachineGroup.name)).all()
    answers = session.exec(select(ProfileAnswer).where(ProfileAnswer.profile_id == p.id).order_by(ProfileAnswer.key)).all()
    return ProfileOut(id=p.id, name=p.name, internal_ranges=p.internal_ranges, protected_hosts=p.protected_hosts,
                      groups=[GroupOut(id=g.id, name=g.name, scope=g.scope) for g in groups],
                      answers=[AnswerOut(key=a.key, question=a.question, answer=a.answer) for a in answers])


def _checked(body: ProfileIn) -> tuple[str, str, str]:
    try:
        return (sc.clean_name(body.name, "profile name"), sc.clean_ranges(body.internal_ranges),
                sc.clean_list(body.protected_hosts, "protected hosts"))
    except sc.BadValue as e:
        raise bad(400, "bad_value", str(e)) from None


def _name_taken(session: Session, name: str, except_id: str | None = None) -> bool:
    for p in session.exec(select(Profile)).all():
        if p.id != except_id and p.name.lower() == name.lower():
            return True
    return False


@router.get("/profiles", response_model=list[ProfileOut])
def list_profiles(session: Session = Depends(get_session)) -> list[ProfileOut]:
    return [_out(session, p) for p in session.exec(select(Profile).order_by(Profile.name)).all()]


@router.post("/profiles", response_model=ProfileOut, status_code=201)
def create_profile(body: ProfileIn, session: Session = Depends(get_session)) -> ProfileOut:
    name, ranges, hosts = _checked(body)
    if len(session.exec(select(Profile)).all()) >= MAX_PROFILES:
        raise bad(400, "too_many", f"The limit is {MAX_PROFILES} profiles.")
    if _name_taken(session, name):
        raise bad(409, "name_taken", "A profile with this name already exists.")
    p = Profile(name=name, internal_ranges=ranges, protected_hosts=hosts)
    session.add(p)
    session.commit()
    return _out(session, p)


@router.get("/profiles/{profile_id}", response_model=ProfileOut)
def get_profile(profile_id: str, session: Session = Depends(get_session)) -> ProfileOut:
    return _out(session, _profile(session, profile_id))


@router.put("/profiles/{profile_id}", response_model=ProfileOut)
def update_profile(profile_id: str, body: ProfileIn, session: Session = Depends(get_session)) -> ProfileOut:
    p = _profile(session, profile_id)
    name, ranges, hosts = _checked(body)
    if _name_taken(session, name, except_id=p.id):
        raise bad(409, "name_taken", "A profile with this name already exists.")
    p.name, p.internal_ranges, p.protected_hosts, p.updated_at = name, ranges, hosts, now()
    session.add(p)
    session.commit()
    return _out(session, p)


@router.delete("/profiles/{profile_id}", status_code=204)
def delete_profile(profile_id: str, session: Session = Depends(get_session)) -> None:
    p = _profile(session, profile_id)
    for model in (MachineGroup, ProfileAnswer):
        for row in session.exec(select(model).where(model.profile_id == p.id)).all():  # type: ignore[attr-defined]
            session.delete(row)
    for rs in session.exec(select(ReportSetup).where(ReportSetup.profile_id == p.id)).all():
        rs.profile_id = None  # old reports keep their own copy of the values used
        session.add(rs)
    session.delete(p)
    session.commit()


def _group(session: Session, profile_id: str, group_id: str) -> MachineGroup:
    g = session.get(MachineGroup, group_id)
    if g is None or g.profile_id != profile_id:
        raise bad(404, "not_found", "No such machine group.")
    return g


def _checked_group(body: GroupIn) -> tuple[str, str]:
    try:
        name = sc.clean_name(body.name, "group name")
        scope = sc.clean_list(body.scope, "group")
    except sc.BadValue as e:
        raise bad(400, "bad_value", str(e)) from None
    if not scope:
        raise bad(400, "bad_value", "A group needs at least one name, IP address, subnet or wildcard.")
    return name, scope


@router.post("/profiles/{profile_id}/groups", response_model=GroupOut, status_code=201)
def add_group(profile_id: str, body: GroupIn, session: Session = Depends(get_session)) -> GroupOut:
    p = _profile(session, profile_id)
    name, scope = _checked_group(body)
    existing = session.exec(select(MachineGroup).where(MachineGroup.profile_id == p.id)).all()
    if len(existing) >= MAX_GROUPS:
        raise bad(400, "too_many", f"The limit is {MAX_GROUPS} groups per profile.")
    if any(g.name.lower() == name.lower() for g in existing):
        raise bad(409, "name_taken", "This profile already has a group with that name.")
    g = MachineGroup(profile_id=p.id, name=name, scope=scope)
    session.add(g)
    session.commit()
    return GroupOut(id=g.id, name=g.name, scope=g.scope)


@router.put("/profiles/{profile_id}/groups/{group_id}", response_model=GroupOut)
def update_group(profile_id: str, group_id: str, body: GroupIn, session: Session = Depends(get_session)) -> GroupOut:
    g = _group(session, _profile(session, profile_id).id, group_id)
    name, scope = _checked_group(body)
    for other in session.exec(select(MachineGroup).where(MachineGroup.profile_id == profile_id)).all():
        if other.id != g.id and other.name.lower() == name.lower():
            raise bad(409, "name_taken", "This profile already has a group with that name.")
    g.name, g.scope = name, scope
    session.add(g)
    session.commit()
    return GroupOut(id=g.id, name=g.name, scope=g.scope)


@router.delete("/profiles/{profile_id}/groups/{group_id}", status_code=204)
def delete_group(profile_id: str, group_id: str, session: Session = Depends(get_session)) -> None:
    session.delete(_group(session, _profile(session, profile_id).id, group_id))
    session.commit()


@router.put("/profiles/{profile_id}/answers/{key:path}", response_model=AnswerOut)
def set_answer(profile_id: str, key: str, body: AnswerIn, session: Session = Depends(get_session)) -> AnswerOut:
    """Change a remembered log answer from the Profiles page."""
    _profile(session, profile_id)
    if body.answer not in sc.ANSWERS:
        raise bad(400, "bad_answer", "The answer must be yes, no or not_sure.")
    row = session.exec(select(ProfileAnswer).where(ProfileAnswer.profile_id == profile_id, ProfileAnswer.key == key)).first()
    if row is None:
        raise bad(404, "not_found", "This profile has no remembered answer for that log source.")
    row.answer, row.updated_at = body.answer, now()
    session.add(row)
    session.commit()
    return AnswerOut(key=row.key, question=row.question, answer=row.answer)


@router.delete("/profiles/{profile_id}/answers/{key:path}", status_code=204)
def forget_answer(profile_id: str, key: str, session: Session = Depends(get_session)) -> None:
    _profile(session, profile_id)
    row = session.exec(select(ProfileAnswer).where(ProfileAnswer.profile_id == profile_id, ProfileAnswer.key == key)).first()
    if row is not None:
        session.delete(row)
        session.commit()
