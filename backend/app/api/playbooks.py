"""Results, Stage C: playbooks (Part 6). One per HIGH finding, built by code from fixed templates. No AI call, no token cost.

Needs Gate 1 and a notification channel on the Setup page. The trigger matches the alert's rule ID against the Stage B rule ID;
when Stage B has no rule yet the ID is an empty marker the analyst fills in. Only highlighted values are editable (the alert field
names, the playbook name, the expiry, the approval timeout and the blocks-per-hour limit); each change is a new version.
Nothing private is ever stored or written: firewall and case-tool addresses and keys, and webhooks, are empty markers in the file.
Exports are downloads only; this tool never deploys a playbook.
"""
import hashlib
import io
import re
import zipfile

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict
from sqlmodel import Session, select

from app.api import siem as siem_api
from app.api.findings import bad
from app.api.setup import _gate, _report, _row
from app.core.db import get_session
from app.generate import sigma_convert as sconv
from app.models.db_models import Finding, Ioc, now
from app.models.rule_models import DraftRule
from app.models.playbook_models import PlaybookDraft
from app.models.setup_models import Profile, ReportSetup
from app.playbook import actions as act
from app.playbook import applicable, lookup, templates
from app.playbook.exporters import BUILT_FOR, LABEL, TOOLS, READY, export, kind_text
from app.playbook.explain import explain, explain_parts
from app.playbook.steps import blanks, resolve_rule_id
from app.setup import scope as sc

router = APIRouter()


class EditIn(BaseModel):
    model_config = ConfigDict(extra="forbid")  # only the highlighted values; anything else is a 422
    name: str | None = None
    fields: dict[str, str] | None = None  # alert field names, by key (rule_id, src_ip, dest_ip, domain, user, host)
    expiry_hours: int | None = None
    approval_timeout_minutes: int | None = None
    blocks_per_hour: int | None = None
    action: str | None = None  # switch to another action this finding can use (see candidates), or "none" to investigate and notify only


# ---------- inputs ----------

def _high(session: Session, report_id: str) -> list[Finding]:
    rows = session.exec(select(Finding).where(Finding.report_id == report_id, Finding.dropped == False)).all()  # noqa: E712
    return sorted([f for f in rows if f.severity == "high"], key=lambda f: (f.quote_start if f.quote_start is not None else 10**9, f.id))


def _profile(session: Session, row: ReportSetup) -> Profile | None:
    return session.get(Profile, row.profile_id) if row.profile_id else None


def _logsource(session: Session, finding_id: str) -> str | None:
    d = session.exec(select(DraftRule).where(DraftRule.finding_id == finding_id)).first()
    return d.logsource_key if d else None


def _ranges(row: ReportSetup, profile: Profile | None) -> str:
    return row.internal_ranges if row.internal_ranges is not None else ((profile.internal_ranges if profile else "") or sc.DEFAULT_RANGES)


def _iocs(session: Session, f: Finding) -> list[Ioc]:
    return applicable.iocs_for(session, f)


def _hash(session: Session, report, f: Finding, row: ReportSetup, profile: Profile | None, iocs: list[Ioc]) -> str:
    tools = ",".join(f"{a}={t}" for a, t in sorted(applicable.tools_for(session, report.id).items()))
    raw = "|".join([f.id, str(f.version), f.severity, report.siem, report.soar, _logsource(session, f.id) or "",
                    row.channel or "", row.channel_target or "", row.action_tool or "", row.case_tool or "", tools,
                    _ranges(row, profile), (profile.protected_hosts if profile else "") or "",
                    ",".join(sorted(f"{i.label}:{i.kind}:{i.role}:{i.value_normalized}" for i in iocs))])
    return hashlib.sha1(raw.encode()).hexdigest()


def _rule_refs(session: Session, report) -> dict[str, list[str]]:
    """finding id -> the IDs the alert will carry, from Stage B. Empty when Stage B has not converted that finding yet (or it is outdated)."""
    refs: dict[str, list[str]] = {}
    try:
        if report.siem == "wazuh":
            for it in siem_api._listing(session, report.id)["items"]:
                if it["status"] == "ready" and not it["outdated"] and it["rules"]:
                    top = max(r["level"] for r in it["rules"])  # the alerting rule has the highest level (counted events are level 2)
                    refs[it["finding_id"]] = [str(r["id"]) for r in it["rules"] if r["level"] == top]
        elif report.siem in sconv.CONVERTS:
            _, items, _ = siem_api._code_items(session, report)
            for it in items:
                if it["status"] == "ready" and not it["outdated"] and it["name"]:
                    refs[it["finding_id"]] = [it["name"]]
    except Exception:  # a Stage B problem must never stop the playbook page; the ID just stays an empty marker
        return {}
    return refs


# ---------- output ----------

def _snapshot(r: PlaybookDraft, note: str) -> dict:
    return {"version": r.version, "saved_at": r.updated_at.isoformat(), "note": note, "name": r.name, "values": r.values}


def _out(session: Session, report, r: PlaybookDraft, f: Finding | None, ctx: dict) -> dict:
    row, profile = ctx["row"], ctx["profile"]
    iocs = _iocs(session, f) if f else []
    outdated = (f is None or f.dropped or f.severity != "high" or r.finding_version != f.version
                or r.inputs_hash != _hash(session, report, f, row, profile, iocs))
    ids = ctx["refs"].get(r.finding_id, [])
    steps = resolve_rule_id(r.steps, ids)
    v = r.values
    defaults = lookup.default_fields(v["siem"], v.get("logsource_key"))
    used = templates.used_keys(v)
    editable_fields = [{"key": k, "label": lookup.FIELD_LABELS[k], "value": v["fields"].get(k, defaults[k]), "default": defaults[k],
                        "used": k in used} for k in lookup.FIELD_KEYS]
    info = act.ACTIONS.get(v["action"])
    numbers = {"approval_timeout_minutes": v["approval_timeout_minutes"], "blocks_per_hour": v["blocks_per_hour"]}
    if v["action"] in act.NETWORK or v["action"] == "none":
        numbers = {"expiry_hours": v["expiry_hours"], **numbers}  # only a block removes itself; the other actions never release by themselves
    cands = [{"action": c["action"], "label": act.ACTIONS[c["action"]].label, "impact": act.ACTIONS[c["action"]].impact,
              "why": c["why"] or ""} for c in v.get("candidates", [])]
    return {
        "id": r.id, "finding_id": r.finding_id, "technique_id": r.technique_id, "technique_name": f.technique_name if f else "",
        "severity": f.severity if f else None, "quote": f.quote if f else "", "status": r.status, "status_note": r.status_note,
        "name": r.name, "action": v["action"], "action_reason": v["action_reason"] or None, "blocker": v["blocker"],
        "action_label": info.label if info else None, "impact": info.impact if info else None,
        "approval_locked": bool(info and info.impact in act.LOCKED_IMPACT), "action_why": v.get("action_why") or None,
        "tool": v.get("tool") or None, "candidates": cands, "rate_noun": info.rate_noun if info else "blocks",
        "never_releases_itself": bool(info and v["action"] not in act.NETWORK),
        "channel": v["channel"], "steps": steps, "explanation": explain(v, ids), "explanation_parts": explain_parts(v, ids), "fill_in": blanks(steps, v.get("soar")),
        "fields": editable_fields, "field_note": lookup.FIELD_NOTE,
        "values": numbers,
        "defaults_tag": v["defaults_tag"], "rule_ids": ids, "rule_id_ready": bool(ids), "file_kind": "workflow" if report.soar in BUILT_FOR else "manual_build",
        "file_ext": READY[report.soar][1] if report.soar in READY else "md",
        "version": r.version, "history": r.history, "edited_by_user": r.edited_by_user, "outdated": outdated, "label": LABEL,
    }


def _ctx(session: Session, report) -> dict:
    row = _row(session, report.id)
    return {"row": row, "profile": _profile(session, row), "refs": _rule_refs(session, report)}


def _listing(session: Session, report_id: str) -> dict:
    report = _report(session, report_id)
    ctx = _ctx(session, report)
    rows = session.exec(select(PlaybookDraft).where(PlaybookDraft.report_id == report_id)).all()
    finds = {f.id: f for f in session.exec(select(Finding).where(Finding.report_id == report_id)).all()}
    rows.sort(key=lambda r: (finds[r.finding_id].quote_start if r.finding_id in finds and finds[r.finding_id].quote_start is not None else 10**9, r.id))
    # A playbook whose finding was dropped (or is no longer HIGH) is not used, so it is hidden and never blocks a download.
    rows = [r for r in rows if r.finding_id in finds and not finds[r.finding_id].dropped and finds[r.finding_id].severity == "high"]
    items = [_out(session, report, r, finds.get(r.finding_id), ctx) for r in rows]
    live = [x for x in items if not (x["outdated"] and x["status"] == "skipped")]
    return {"report_id": report_id, "siem": report.siem, "soar": report.soar, "soar_name": TOOLS.get(report.soar, report.soar),
            "built_for_soar": report.soar in BUILT_FOR, "generated": bool(rows), "items": live,
            "any_outdated": any(x["outdated"] and x["status"] != "skipped" for x in items),
            "ready_count": sum(1 for x in live if x["status"] == "ready"), "field_note": lookup.FIELD_NOTE, "label": LABEL}


# ---------- generate, list, edit ----------

@router.post("/reports/{report_id}/playbooks/generate")
def generate(report_id: str, session: Session = Depends(get_session)) -> dict:
    report = _report(session, report_id)
    _gate(session, report_id)
    high = _high(session, report_id)
    if not high:
        raise bad(409, "nothing_to_generate", "No kept finding is HIGH, so no playbook is made. Playbooks are only made for HIGH findings.")
    row = _row(session, report_id)
    if not row.channel or (row.channel != "webhook" and not row.channel_target):
        raise bad(409, "setup_incomplete", "Choose a notification channel (and where it goes) on the Setup page first.")
    profile = _profile(session, row)
    existing = {r.finding_id: r for r in session.exec(select(PlaybookDraft).where(PlaybookDraft.report_id == report_id)).all()}
    for f in high:
        iocs = _iocs(session, f)
        h = _hash(session, report, f, row, profile, iocs)
        r = existing.get(f.id)
        if r and r.inputs_hash == h and r.finding_version == f.version and r.status == "ready":
            continue  # still current: keep it, with the analyst's edits
        values = templates.new_values(finding=f, siem=report.siem, soar=report.soar, logsource_key=_logsource(session, f.id), iocs=iocs,
                                      setup=row, internal_ranges=_ranges(row, profile), protected_hosts=(profile.protected_hosts if profile else ""),
                                      action_tools=applicable.tools_for(session, report_id))
        if r is None:
            r = PlaybookDraft(report_id=report_id, finding_id=f.id, technique_id=f.technique_id)
        else:
            r.history = [*r.history, _snapshot(r, "replaced because the finding or the setup changed")]
            r.version += 1
            r.edited_by_user = False
        r.technique_id, r.values, r.name, r.status, r.status_note = f.technique_id, values, values["name"], "ready", ""
        r.steps = [s.to_dict() for s in templates.build(values)]
        r.inputs_hash, r.finding_version, r.updated_at = h, f.version, now()
        session.add(r)
        session.commit()
    keep = {f.id for f in high}
    for fid, r in existing.items():
        if fid not in keep and r.status != "skipped":
            r.status, r.status_note, r.updated_at = "skipped", "The finding was dropped or is no longer HIGH, so this is not used.", now()
            session.add(r)
    session.commit()
    return _listing(session, report_id)


@router.get("/reports/{report_id}/playbooks")
def list_playbooks(report_id: str, session: Session = Depends(get_session)) -> dict:
    return _listing(session, report_id)


def _check_field(key: str, value: str) -> str:
    if key not in lookup.FIELD_LABELS:
        raise bad(400, "unknown_field", f"There is no alert field called {key}.")
    v = (value or "").strip()
    if not templates.FIELD_OK.match(v):
        raise bad(400, "bad_value", "A field name can only have letters, numbers and . _ - @ : (up to 80 characters).")
    return v


def _check_int(value: int, what: str, top: int) -> int:
    if value < 1 or value > top:
        raise bad(400, "bad_value", f"The {what} must be a whole number from 1 to {top}.")
    return value


@router.patch("/playbooks/{item_id}")
def edit(item_id: str, body: EditIn, session: Session = Depends(get_session)) -> dict:
    r = session.get(PlaybookDraft, item_id)
    if r is None:
        raise bad(404, "not_found", "That playbook was not found.")
    report = _report(session, r.report_id)
    ctx = _ctx(session, report)
    f = session.get(Finding, r.finding_id)
    shown = _out(session, report, r, f, ctx)
    if r.status != "ready" or shown["outdated"]:
        raise bad(409, "outdated", "This playbook is outdated. Generate the playbooks again, then edit.")
    v = {**r.values, "fields": dict(r.values["fields"]), "action_tools": dict(r.values.get("action_tools") or {})}
    if body.name is not None:
        name = body.name.strip()
        if not templates.NAME_OK.match(name):
            raise bad(400, "bad_value", "The name can have letters, numbers, spaces and . : / - _ (up to 60 characters).")
        v["name"] = name
    for k, val in (body.fields or {}).items():
        v["fields"][k] = _check_field(k, val)
    if body.action is not None:
        ids = {c["action"] for c in v["candidates"]}
        if body.action != "none" and body.action not in ids:
            raise bad(400, "bad_value", "That action does not fit this finding. Pick one of the actions listed for it, or none.")
        if body.action != v["action"]:
            v["candidates"] = [dict(c) for c in v["candidates"]]
            templates.apply_action(v, body.action)
    if body.expiry_hours is not None:
        if v["action"] not in act.NETWORK and v["action"] != "none":
            raise bad(400, "bad_value", "This action never releases by itself, so it has no expiry. A person releases it after investigation.")
        v["expiry_hours"] = _check_int(body.expiry_hours, "expiry", 8760)
    if body.approval_timeout_minutes is not None:
        v["approval_timeout_minutes"] = _check_int(body.approval_timeout_minutes, "approval timeout", 10080)
    if body.blocks_per_hour is not None:
        v["blocks_per_hour"] = _check_int(body.blocks_per_hour, "per-hour limit", 1000)
    if v == r.values:
        return shown  # nothing really changed: no new version
    r.history = [*r.history, _snapshot(r, "edited by user")]
    r.version += 1
    r.values, r.name, r.edited_by_user, r.updated_at = v, v["name"], True, now()
    r.steps = [s.to_dict() for s in templates.build(v)]
    session.add(r)
    session.commit()
    return _out(session, report, r, f, ctx)


# ---------- downloads ----------

README = """ThreatBridge playbooks (UNTESTED drafts, built by code from fixed templates)

Playbooks are downloads only: ThreatBridge never deploys them. Each file is for {tool}.
{kind}

Before use:
1. Fill in every <FILL_IN:...> marker (listed below). Nothing private is stored or written by ThreatBridge.
2. Check the alert field names against what your SIEM really sends. {field_note}
3. Steps marked MANUAL need setting up by hand in your SOAR tool.
4. Test it on a harmless alert first. Approval never defaults to yes: no answer means nothing is blocked.

{sections}
"""


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)[:60] or "playbook"


def _file(content: str | bytes, media: str, filename: str) -> Response:
    return Response(content=content, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="{_safe(filename)}"', "X-Content-Type-Options": "nosniff"})


def _exports(session: Session, report_id: str) -> list[tuple[dict, dict]]:
    report = _report(session, report_id)
    data = _listing(session, report_id)
    if any(x["outdated"] for x in data["items"]):
        raise bad(409, "outdated", "Some playbooks are outdated. Generate again before downloading, so nothing is left out.")
    ready = [x for x in data["items"] if x["status"] == "ready"]
    if not ready:
        raise bad(409, "nothing_to_download", "There are no playbooks to download. Generate first (playbooks are only made for HIGH findings).")
    out = []
    for x in ready:
        fields = {f["key"]: f["value"] for f in x["fields"]}
        out.append((x, export(report.soar, name=x["name"], steps=x["steps"], explanation=x["explanation"], fields=fields, rule_ids=x["rule_ids"])))
    return out


@router.get("/playbooks/{item_id}/download")
def download_one(item_id: str, session: Session = Depends(get_session)) -> Response:
    r = session.get(PlaybookDraft, item_id)
    if r is None:
        raise bad(404, "not_found", "That playbook was not found.")
    hit = next(((x, e) for x, e in _exports(session, r.report_id) if x["id"] == item_id), None)
    if hit is None:
        raise bad(409, "nothing_to_download", "This item has no current playbook to download.")
    x, e = hit
    return _file(e["content"], e["media"], f"threatbridge_playbook_{x['technique_id']}_{x['id'][:8]}.{e['ext']}")


@router.get("/reports/{report_id}/playbooks/download.zip")
def download_zip(report_id: str, session: Session = Depends(get_session)) -> Response:
    report = _report(session, report_id)
    pairs = _exports(session, report_id)
    e0 = pairs[0][1]
    sections = []
    for x, e in pairs:
        lines = [f"== {x['name']} =="]
        lines += [f"- {ln}" for ln in x["explanation"]]
        lines += ["Fill in:"] + ([f"  {b['name']} (step {b['step_id']}, {b['step']}): {b['what']}" for b in x["fill_in"]] or ["  nothing"])
        lines += ["Alert fields:"] + [f"  {f['label']}: {f['value']}" for f in x["fields"] if f["used"]]
        sections.append("\n".join(lines))
    kind = kind_text(report.soar)
    text = README.format(tool=e0["tool"], kind=kind, field_note=lookup.FIELD_NOTE, sections="\n\n".join(sections))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", text)
        for x, e in pairs:
            z.writestr(f"playbooks/{_safe(x['technique_id'])}_{x['id'][:8]}.{e['ext']}", e["content"])
    return _file(buf.getvalue(), "application/zip", "threatbridge_playbooks.zip")
