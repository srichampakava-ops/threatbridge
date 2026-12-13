"""Results: YARA drafts (Part 5c). One optional rule per MEDIUM or HIGH finding, only when the report names something a file can match.

Needs the findings confirmed (Gate 1), not the Setup page: YARA reads files, not logs. Generate keeps current drafts and
asks the AI only for new or changed findings. A finding with no file-level clue gets "No YARA rule applicable" without any AI call.
Every output is an untested draft, downloaded as a .yar file. YARA is not deployed by this tool.
"""
import hashlib
import io
import re
import zipfile

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from sqlmodel import Session, select

from app.api.findings import bad
from app.api.rules import _iocs
from app.api.setup import ASKED, _gate, _relevant, _report
from app.config import get_settings
from app.core.db import get_session
from app.core.llm import LlmError
from app.generate import yara_draft as yd
from app.models.db_models import Finding, now
from app.models.yara_models import YaraDraft

router = APIRouter()
LABEL = "AI draft, untested. Run it with a YARA scanner over files or memory; it does not read logs."
NOT_APPLICABLE = "No YARA rule applicable. "


def _hash(f: Finding) -> str:
    return hashlib.sha1(f"{f.id}:{f.version}:{f.severity}:{yd.PROMPT_VERSION}".encode()).hexdigest()


def _snapshot(r: YaraDraft, note: str) -> dict:
    return {"version": r.version, "saved_at": r.updated_at.isoformat(), "note": note, "status": r.status, "yara": r.yara, "spec": r.spec}


def _text(r: YaraDraft) -> str:
    return yd.compose([(r.yara, r.imports)])


def _fill(session, doc_type: str, f: Finding, r: YaraDraft) -> None:
    """Fill r for finding f. Never raises: a failure is stored as a status."""
    r.spec, r.yara, r.imports, r.flags, r.notes, r.checked, r.title = {}, "", [], [], [], False, f"{f.technique_id} {f.technique_name}"[:200]
    iocs = _iocs(session, f.report_id, f)
    if not yd.has_file_clue(f, iocs):
        r.status, r.status_note = "not_applicable", NOT_APPLICABLE + "The report names no file, path, hash or string that a file scan could match for this finding."
        return
    try:
        ai = yd.ask_ai(session, doc_type, f, iocs)
        spec, notes = yd.assemble(ai, f, iocs)
        if spec is None:
            r.status, r.status_note = "not_applicable", NOT_APPLICABLE + (notes[0] if notes else "")
            return
        r.rule_uid = r.rule_uid or yd.new_uid()
        r.rule_name = yd.rule_name(f.technique_id, r.rule_uid)
        text, imports = yd.build(spec, name=r.rule_name, technique_id=f.technique_id, severity=f.severity, behavior=f.behavior)
        checked, problem = yd.check(yd.compose([(text, imports)]), spec, r.rule_name)
        if problem:
            r.status, r.status_note = "failed", problem
            return
        r.spec, r.yara, r.imports, r.checked = spec, text, imports, checked
        r.flags, r.notes = yd.flags(spec), notes
        r.status, r.status_note = "ready", ""
    except LlmError as e:
        r.status, r.status_note = "failed", e.message


def _out(r: YaraDraft, f: Finding | None) -> dict:
    outdated = f is None or f.dropped or f.severity not in ASKED or r.finding_version != f.version or r.inputs_hash != _hash(f)
    spec = r.spec or {}
    return {
        "id": r.id, "finding_id": r.finding_id, "technique_id": r.technique_id, "technique_name": f.technique_name if f else "",
        "severity": f.severity if f else None, "quote": f.quote if f else "", "title": r.title, "status": r.status,
        "status_note": r.status_note, "rule_name": r.rule_name or None, "yara": _text(r) if r.status == "ready" else None,
        "strings": [s["text"] for s in spec.get("strings", [])], "hashes": [h["value"] for h in spec.get("hashes", [])],
        "match": spec.get("match"), "flags": r.flags, "notes": r.notes, "checked": r.checked,
        "explanation": yd.explain(spec, r.flags, r.checked) if r.status == "ready" else None,
        "version": r.version, "outdated": outdated, "model": r.model, "prompt_version": r.prompt_version, "label": "AI draft, untested",
    }


def _listing(session: Session, report_id: str) -> dict:
    report = _report(session, report_id)
    rows = session.exec(select(YaraDraft).where(YaraDraft.report_id == report_id)).all()
    finds = {f.id: f for f in session.exec(select(Finding).where(Finding.report_id == report_id)).all()}
    rows.sort(key=lambda r: (finds[r.finding_id].quote_start if r.finding_id in finds and finds[r.finding_id].quote_start is not None else 10**9, r.id))
    items = [_out(r, finds.get(r.finding_id)) for r in rows]
    live = [x for x in items if not (x["outdated"] and x["status"] == "skipped")]
    ready = [x for x in live if x["status"] == "ready"]
    parts = [(r.yara, r.imports) for r, x in zip(rows, items) if x["status"] == "ready" and not x["outdated"]]
    return {"report_id": report_id, "siem": report.siem, "generated": bool(rows), "items": live,
            "any_outdated": any(x["outdated"] and x["status"] != "skipped" for x in items), "ready_count": len(ready),
            "yara_all": yd.compose(parts) if parts else None, "artifact_file": FILE[0], "label": LABEL}


@router.post("/reports/{report_id}/yara/generate")
def generate(report_id: str, session: Session = Depends(get_session)) -> dict:
    report = _report(session, report_id)
    _gate(session, report_id)
    rel = _relevant(session, report_id)
    if not rel:
        raise bad(409, "nothing_to_generate", "Every kept finding is LOW or dropped, so nothing is generated.")
    model = get_settings().groq_model
    existing = {r.finding_id: r for r in session.exec(select(YaraDraft).where(YaraDraft.report_id == report_id)).all()}
    for f in rel:
        h = _hash(f)
        r = existing.get(f.id)
        if r and r.inputs_hash == h and r.finding_version == f.version and r.status != "failed":
            continue  # still current: keep it
        if r is None:
            r = YaraDraft(report_id=report_id, finding_id=f.id, technique_id=f.technique_id)
        else:
            r.history = [*r.history, _snapshot(r, "replaced because the finding changed")]
            r.version += 1
        r.technique_id, r.inputs_hash, r.finding_version, r.prompt_version, r.model, r.updated_at = (
            f.technique_id, h, f.version, yd.PROMPT_VERSION, model, now())
        _fill(session, report.document_type, f, r)
        session.add(r)
        session.commit()  # one finding at a time, so a later failure never loses earlier drafts
    keep = {f.id for f in rel}
    for fid, r in existing.items():
        if fid not in keep and r.status != "skipped":
            r.status, r.status_note, r.updated_at = "skipped", "The finding was dropped or is now LOW, so this is not used.", now()
            session.add(r)
    session.commit()
    return _listing(session, report_id)


@router.get("/reports/{report_id}/yara")
def list_yara(report_id: str, session: Session = Depends(get_session)) -> dict:
    return _listing(session, report_id)


# ---------- downloads ----------

FILE = ("threatbridge_yara_rules.yar", "text/plain")
README = """ThreatBridge YARA rules (AI-written, UNTESTED drafts)

threatbridge_yara_rules.yar  all rules in one file
by_finding/                  the same rules, one file per finding, for reading

To use: install YARA (or YARA-X) and run `yara threatbridge_yara_rules.yar <folder or file>` (YARA-X: `yr scan`).
These rules read files and memory, not logs. Test each one on known-clean files before relying on it, and tighten short strings.
"""


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)[:60] or "rule"


def _file(content: str | bytes, media: str, filename: str) -> Response:
    return Response(content=content, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="{_safe(filename)}"', "X-Content-Type-Options": "nosniff"})


def _files(session: Session, report_id: str) -> dict:
    _report(session, report_id)
    rows = session.exec(select(YaraDraft).where(YaraDraft.report_id == report_id)).all()
    finds = {f.id: f for f in session.exec(select(Finding).where(Finding.report_id == report_id)).all()}
    cur = [(r, _out(r, finds.get(r.finding_id))) for r in rows]
    cur = [(r, x) for r, x in cur if not (x["outdated"] and x["status"] == "skipped")]
    if any(x["outdated"] for _, x in cur):
        raise bad(409, "outdated", "Some YARA rules are outdated. Generate again before downloading, so nothing is left out.")
    ready = [(r, x) for r, x in cur if x["status"] == "ready"]
    if not ready:
        raise bad(409, "nothing_to_download", "There are no YARA rules to download. Generate first, or the findings had nothing a file scan could match.")
    ready.sort(key=lambda p: p[0].id)
    return {"all": yd.compose([(r.yara, r.imports) for r, _ in ready]),
            "items": [(r.id, r.technique_id, r.rule_name.rsplit("_", 1)[-1], _text(r)) for r, _ in ready]}


@router.get("/reports/{report_id}/yara/download")
def download_all(report_id: str, session: Session = Depends(get_session)) -> Response:
    return _file(_files(session, report_id)["all"], FILE[1], FILE[0])


@router.get("/yara/{item_id}/download")
def download_one(item_id: str, session: Session = Depends(get_session)) -> Response:
    r = session.get(YaraDraft, item_id)
    if r is None:
        raise bad(404, "not_found", "That YARA rule was not found.")
    hit = next((i for i in _files(session, r.report_id)["items"] if i[0] == item_id), None)
    if hit is None:
        raise bad(409, "nothing_to_download", "This item has no current rule to download.")
    return _file(hit[3], FILE[1], f"threatbridge_{hit[1]}_{hit[2]}.yar")


@router.get("/reports/{report_id}/yara/download.zip")
def download_zip(report_id: str, session: Session = Depends(get_session)) -> Response:
    f = _files(session, report_id)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", README)
        z.writestr(FILE[0], f["all"])
        for _id, tech, uid, text in f["items"]:
            z.writestr(f"by_finding/{_safe(tech)}_{_safe(uid)}.yar", text)
    return _file(buf.getvalue(), "application/zip", "threatbridge_yara_rules.zip")
