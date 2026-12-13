"""Results, Stage A: Sigma drafts (one per finding), highlighted-value edits, Confirm Sigma.

POST generate keeps drafts that are still current and only asks the AI for new or changed findings,
so viewing or re-running never wastes tokens. There is no Regenerate button in the plan: a draft is redone only
because its finding or its log answers changed (it is then "outdated"). Every save is a new version.
"""
import copy
import hashlib
import uuid

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict
from sqlmodel import Session, select

from app.api.findings import bad
from app.api.setup import ASKED, _fingerprint, _gate, _payload, _relevant, _report, _row
from app.config import get_settings
from app.core.db import get_session
from app.core.llm import LlmError
from app.generate import logsources
from app.generate import sigma_draft as sd
from app.generate.explain import effective_scope, explain
from app.setup import scope as sc
from app.generate.sigma_build import SpecError, build_sigma, clean_number, clean_value, fidelity, has_broad_value, plain
from app.models.db_models import Finding, Ioc, now
from app.models.rule_models import DraftRule, SigmaConfirm

router = APIRouter()
LEVEL = {"high": "high", "medium": "medium", "low": "low"}


class RulePatch(BaseModel):
    """Only the highlighted values: the values in a rule and the three numbers. Nothing else can be sent."""
    model_config = ConfigDict(extra="forbid")
    values: dict[str, str] | None = None  # path like "items.0.1" or "keywords.2" -> new text
    threshold: int | None = None
    window_minutes: int | None = None
    repeat_limit_per_hour: int | None = None
    scope: str | None = None  # this rule's own scope; an empty text means all machines


def _rule(session: Session, rule_id: str) -> DraftRule:
    r = session.get(DraftRule, rule_id)
    if r is None:
        raise bad(404, "not_found", "No such rule.")
    return r


def _sources_for(finding: Finding, payload: dict) -> tuple[list[tuple[logsources.LogSource, str]], list[dict]]:
    """Log sources the user can use for this finding (Yes or Not sure), and the questions answered No."""
    allowed, refused = [], []
    for q in payload["questions"]:
        if finding.id not in q["finding_ids"]:
            continue
        if q["answer"] in ("yes", "not_sure"):
            allowed.append((logsources.get(q["key"]), q["answer"]))
        elif q["answer"] == "no":
            refused.append(q)
    allowed.sort(key=lambda p: p[1] != "yes")  # Yes before Not sure
    return allowed, refused


def _hash(f: Finding, payload: dict) -> str:
    answers = sorted(f"{q['key']}={q['answer']}" for q in payload["questions"] if f.id in q["finding_ids"])
    return hashlib.sha1(f"{f.id}:{f.version}:{f.severity}:{'|'.join(answers)}".encode()).hexdigest()


def _snapshot(r: DraftRule, note: str) -> dict:
    return {"version": r.version, "saved_at": r.updated_at.isoformat(), "edited_by_user": r.edited_by_user, "note": note,
            "status": r.status, "sigma": r.sigma, "spec": r.spec}


def _title(f: Finding) -> str:
    return f"{f.technique_id} {f.technique_name}"[:200]


def _flags(spec: dict, not_sure: bool, ls: logsources.LogSource) -> list[str]:
    fl = fidelity(spec)
    out = []
    if fl == "generic":
        out += ["generic", "low_fidelity"]
    elif fl == "partly_generic":
        out.append("partly_generic")
    if not_sure:
        out.append("not_sure")
    if has_broad_value(spec):
        out.append("broad_value")
    if not ls.standard:
        out.append("custom_logsource")
    return out


def _fill(r: DraftRule, f: Finding, spec: dict, key: str, not_sure: bool) -> None:
    ls = logsources.get(key)
    r.spec, r.logsource_key, r.fidelity = spec, key, fidelity(spec)
    r.flags = _flags(spec, not_sure, ls)
    r.title = _title(f)
    r.sigma_id = r.sigma_id or str(uuid.uuid4())
    r.sigma = build_sigma(spec, ls_logsource=ls.logsource, rule_id=r.sigma_id, title=r.title, description=plain(f.behavior)[:400],
                          technique_id=f.technique_id, tactics=f.tactics, level=LEVEL.get(f.severity, "medium"))


def narrow_scope(global_scope: str, f: Finding) -> str:
    """Per-rule default scope: machine names from the report-wide scope that this finding itself mentions.
    Returns "" (keep the report-wide scope) when the scope is empty, nothing is named, or everything is named."""
    import re

    items = [t for t in re.split(r"[,\s]+", global_scope.strip()) if t]
    if len(items) < 2:
        return ""
    text = f"{f.quote or ''} {f.behavior or ''}"
    hit = [t for t in items if "*" not in t and re.search(r"(?<![\w.-])" + re.escape(t) + r"(?![\w-])", text, re.I)]
    return ", ".join(hit) if hit and len(hit) < len(items) else ""


def _draft(session: Session, doc_type: str, f: Finding, iocs: list[Ioc], payload: dict, r: DraftRule, log_lines: list[str] | None = None) -> None:
    """Fill r (new or being redone) for finding f. Never raises: a failure is stored as a status."""
    allowed, refused = _sources_for(f, payload)
    r.spec, r.sigma, r.notes, r.flags, r.logsource_key = {}, "", [], [], None
    if not allowed:
        if refused:
            r.status, r.status_note = "no_telemetry", refused[0]["enable_hint"] or "You said this log is not collected."
        else:
            r.status, r.status_note = "skipped", "No log question covers this finding, so no rule was built."
        return
    try:
        ai = sd.ask_ai(session, doc_type, f, iocs, allowed, log_lines=log_lines)
        spec, key, notes = sd.assemble_spec(ai, f, iocs, allowed)
        _fill(r, f, spec, key, not_sure=dict((ls.key, a) for ls, a in allowed).get(key) == "not_sure")
        r.status, r.status_note, r.notes = "ready", "", notes
        narrow = narrow_scope(payload.get("scope") or "", f)
        if narrow and r.spec.get("scope") is None:
            r.spec = {**r.spec, "scope": narrow}
            r.notes = [*r.notes, f"Scope narrowed to {narrow}: the only machine(s) from the report-wide scope named in this finding. "
                                 "Edit the scope on this rule to change it."]
    except LlmError as e:
        r.status, r.status_note = "failed", e.message
    except (sd.RuleFailed, SpecError) as e:
        r.status, r.status_note = "failed", getattr(e, "message", None) or str(e)


def _iocs(session: Session, report_id: str, f: Finding) -> list[Ioc]:
    rows = session.exec(select(Ioc).where(Ioc.report_id == report_id)).all()
    return [i for i in rows if i.label in (f.ioc_labels or [])]


def _out(r: DraftRule, f: Finding | None, payload: dict) -> dict:
    outdated = (f is None or f.dropped or f.severity not in ASKED or r.finding_version != f.version
                or r.inputs_hash != _hash(f, payload))
    values: list[dict] = []
    spec = r.spec or {}
    for i, it in enumerate(spec.get("items", [])):
        for j, v in enumerate(it["values"]):
            values.append({"path": f"items.{i}.{j}", "label": f"{it['field']} {it['op']}", "text": v["text"], "origin": v["origin"]})
    for j, v in enumerate(spec.get("keywords", [])):
        values.append({"path": f"keywords.{j}", "label": "keyword", "text": v["text"], "origin": v["origin"]})
    ls = logsources.get(r.logsource_key) if r.logsource_key else None
    return {
        "id": r.id, "finding_id": r.finding_id, "technique_id": r.technique_id,
        "technique_name": f.technique_name if f else "", "severity": f.severity if f else None,
        "quote": f.quote if f else "", "title": r.title, "status": r.status, "status_note": r.status_note,
        "logsource": r.logsource_key, "logsource_label": ls.label if ls else None, "flags": r.flags,
        "fidelity": r.fidelity if spec else None,
        "values": values,
        "numbers": ({"threshold": spec["threshold"], "window_minutes": spec["window_minutes"],
                     "repeat_limit_per_hour": spec["repeat_limit_per_hour"], "basis": spec.get("numbers_basis", "default")}
                    if spec else None),
        "sigma": r.sigma, "notes": r.notes,
        "explanation": explain(spec, r.flags, payload, _finding_info(f)) if spec else None,
        "scope": effective_scope(spec, payload) if spec else "",
        "scope_is_own": bool(spec) and spec.get("scope") is not None,
        "report_scope": (payload.get("scope") or "") if spec else "",
        "version": r.version, "edited_by_user": r.edited_by_user, "outdated": outdated,
        "history": [{"version": h["version"], "saved_at": h["saved_at"], "edited_by_user": h["edited_by_user"], "note": h["note"]}
                    for h in r.history],
        "model": r.model, "prompt_version": r.prompt_version,
        "label": "AI draft, untested",
    }


def _finding_info(f: Finding | None) -> dict | None:
    return {"behavior": f.behavior, "tactics": f.tactics} if f else None


def _listing(session: Session, report_id: str) -> dict:
    report = _report(session, report_id)
    rel = _relevant(session, report_id)
    payload = _payload(session, report, _row(session, report_id), rel)
    rules = session.exec(select(DraftRule).where(DraftRule.report_id == report_id)).all()
    finds = {f.id: f for f in session.exec(select(Finding).where(Finding.report_id == report_id)).all()}
    rules.sort(key=lambda r: (finds[r.finding_id].quote_start if r.finding_id in finds and finds[r.finding_id].quote_start is not None else 10**9, r.id))
    out = [_out(r, finds.get(r.finding_id), payload) for r in rules]
    live = [x for x in out if not (x["outdated"] and x["status"] == "skipped")]
    any_outdated = any(x["outdated"] and x["status"] != "skipped" for x in out)
    ready = [x for x in live if x["status"] == "ready"]
    # A confirmation only counts while every draft is still current (findings or answers may have changed since).
    confirmed = session.get(SigmaConfirm, report_id) is not None and not any_outdated
    return {"report_id": report_id, "siem": report.siem, "generated": bool(rules), "rules": out, "confirmed": confirmed,
            "any_outdated": any_outdated, "ready_count": len(ready),
            "can_confirm": bool(ready) and not any_outdated and not confirmed,
            "label": "AI drafts, untested. Only the highlighted values can be edited."}


@router.post("/reports/{report_id}/generate")
def generate(report_id: str, session: Session = Depends(get_session)) -> dict:
    report = _report(session, report_id)
    _gate(session, report_id)
    rel = _relevant(session, report_id)
    row = _row(session, report_id)
    if not rel:
        raise bad(409, "nothing_to_generate", "Every kept finding is LOW or dropped, so nothing is generated.")
    if row.fingerprint != _fingerprint(rel):
        raise bad(409, "setup_incomplete", "Open the Setup page and answer the questions first.")
    payload = _payload(session, report, row, rel)
    if not payload["ready"]:
        raise bad(409, "setup_incomplete", payload["missing"][0] if payload["missing"] else "Finish the Setup page first.")

    model = get_settings().groq_model
    existing = {r.finding_id: r for r in session.exec(select(DraftRule).where(DraftRule.report_id == report_id)).all()}
    log_lines = sd.extract_log_lines(report.text)
    changed = False
    for f in rel:
        h = _hash(f, payload)
        r = existing.get(f.id)
        if r and r.inputs_hash == h and r.finding_version == f.version and r.status != "failed":
            continue  # still current: keep the generated draft
        if r is None:
            r = DraftRule(report_id=report_id, finding_id=f.id, technique_id=f.technique_id)
        else:
            r.history = [*r.history, _snapshot(r, "replaced because the finding or the log answers changed")]
            r.version += 1
        r.technique_id, r.inputs_hash, r.finding_version, r.edited_by_user = f.technique_id, h, f.version, False
        r.prompt_version, r.model, r.updated_at = sd.PROMPT_VERSION, model, now()
        _draft(session, report.document_type, f, _iocs(session, report_id, f), payload, r, log_lines=log_lines)
        session.add(r)
        session.commit()  # one finding at a time, so a later failure never loses earlier drafts
        changed = True
    relevant_ids = {f.id for f in rel}
    for fid, r in existing.items():
        if fid not in relevant_ids and r.status != "skipped":
            r.status, r.status_note, r.updated_at = "skipped", "The finding was dropped or is now LOW, so this draft is not used.", now()
            session.add(r)
            changed = True
    if changed:
        c = session.get(SigmaConfirm, report_id)
        if c:
            session.delete(c)
        session.commit()
    return _listing(session, report_id)


@router.get("/reports/{report_id}/rules")
def list_rules(report_id: str, session: Session = Depends(get_session)) -> dict:
    return _listing(session, report_id)


@router.patch("/rules/{rule_id}")
def patch_rule(rule_id: str, body: RulePatch, session: Session = Depends(get_session)) -> dict:
    r = _rule(session, rule_id)
    if r.status != "ready":
        raise bad(409, "not_editable", "Only a rule that was built can be edited.")
    f = session.get(Finding, r.finding_id)
    if f is None:
        raise bad(404, "not_found", "The finding for this rule no longer exists.")
    spec = copy.deepcopy(r.spec)
    try:
        for path, text in (body.values or {}).items():
            bits = path.split(".")
            try:
                if bits[0] == "items" and len(bits) == 3:
                    target = spec["items"][int(bits[1])]["values"][int(bits[2])]
                elif bits[0] == "keywords" and len(bits) == 2:
                    target = spec["keywords"][int(bits[1])]
                else:
                    raise IndexError
            except (IndexError, ValueError, KeyError):
                raise bad(400, "unknown_value", "That value does not exist in this rule. Only existing values can be edited.") from None
            new = clean_value(text)
            if new != target["text"]:
                target["text"], target["origin"], target["ref"] = new, "user", None
        numbers = {"threshold": body.threshold, "window_minutes": body.window_minutes,
                   "repeat_limit_per_hour": body.repeat_limit_per_hour}
        for name, val in numbers.items():
            if val is not None and val != spec[name]:
                spec[name], spec["numbers_basis"] = clean_number(val, name), "user"
        if body.scope is not None:
            report_scope = (_payload(session, _report(session, r.report_id), _row(session, r.report_id),
                                     _relevant(session, r.report_id)).get("scope") or "").strip()
            new_scope = sc.clean_list(body.scope, "scope")
            current = spec["scope"] if spec.get("scope") is not None else report_scope
            if new_scope != current:
                spec["scope"] = new_scope  # an empty text is kept: this rule then applies to all machines
    except (SpecError, sc.BadValue) as e:
        raise bad(400, "bad_value", str(e)) from None
    if spec["threshold"] > 1 and not spec.get("group_by"):
        # A count above 1 must be counted per source, so a rule raised from 1 gets the log source's first group field.
        groupable = logsources.get(r.logsource_key or spec["logsource"]).groupable
        if groupable:
            spec["group_by"] = groupable[0]
    if spec == r.spec:
        report = _report(session, r.report_id)
        return _out(r, f, _payload(session, report, _row(session, r.report_id), _relevant(session, r.report_id)))

    r.history = [*r.history, _snapshot(r, "saved before an edit")]
    r.version += 1
    r.edited_by_user, r.updated_at = True, now()
    _fill(r, f, spec, r.logsource_key or spec["logsource"], not_sure="not_sure" in r.flags)
    session.add(r)
    c = session.get(SigmaConfirm, r.report_id)
    if c:
        session.delete(c)  # an edit after confirming reopens the Sigma gate
    session.commit()
    report = _report(session, r.report_id)
    return _out(r, f, _payload(session, report, _row(session, r.report_id), _relevant(session, r.report_id)))


@router.post("/reports/{report_id}/confirm-sigma")
def confirm_sigma(report_id: str, session: Session = Depends(get_session)) -> dict:
    _report(session, report_id)
    _gate(session, report_id)
    listing = _listing(session, report_id)
    if not listing["generated"]:
        raise bad(409, "not_generated", "Generate the rule drafts first.")
    if listing["any_outdated"]:
        raise bad(409, "outdated", "The findings or answers changed since the drafts were made. Generate again first.")
    if listing["ready_count"] == 0:
        raise bad(409, "nothing_to_confirm", "No rule was built, so there is nothing to confirm.")
    old = session.get(SigmaConfirm, report_id)
    if old:
        session.delete(old)
        session.commit()
    versions = {x["id"]: x["version"] for x in listing["rules"] if x["status"] == "ready" and not x["outdated"]}
    session.add(SigmaConfirm(report_id=report_id, versions=versions))
    session.commit()
    return {"confirmed": True, "rule_count": len(versions)}


@router.get("/reports/{report_id}/ioc-rule")
def ioc_rule(report_id: str, session: Session = Depends(get_session)) -> dict:
    """One watchlist rule from the attacker and C2 indicators (works for any report)."""
    from app.generate import ioc_rule as ir

    _report(session, report_id)
    rows = session.exec(select(Ioc).where(Ioc.report_id == report_id)).all()
    return ir.build(list(rows))
