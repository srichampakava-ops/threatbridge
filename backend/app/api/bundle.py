"""Part 6: the zip of everything (Sigma, SIEM rules, YARA, playbooks) and the deployment record.

The bundle never fails because one part is missing: every part that is current goes in, and the README names every part that is
left out and why, so nothing is left out silently. It fails (409) only when there is nothing at all to put in.
Playbooks and rules are the same files the separate downloads give (one source of truth: their own `_files` / `_exports`).
"""
import io
import re
import zipfile

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlmodel import Session, select

from app.api import playbooks as pb_api
from app.api import rules as rules_api
from app.api import siem as siem_api
from app.api import yara as yara_api
from app.api.findings import bad
from app.api.setup import _report
from app.core.db import get_session
from app.models.deploy_models import DeploymentRecord
from app.playbook import lookup
from app.playbook.exporters import kind_text

router = APIRouter()

README = """ThreatBridge: everything for one report

Every file here is a DRAFT. The rules were written by an AI and the playbooks by code from fixed templates. Nothing in this zip has been
tested in your systems. Test each rule and each playbook on a lab or harmless data first, and read every file before you use it.
No password, key or token is in any file; private values are empty <FILL_IN:...> markers listed in playbooks/README.txt.

What is in this zip:
{included}

What is NOT in this zip, and why:
{left_out}
"""


def _reason(e: HTTPException) -> str:
    d = e.detail
    return d.get("message", "not available") if isinstance(d, dict) else str(d)


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)[:60] or "file"


def _sigma(session: Session, report_id: str) -> list[tuple[str, str]]:
    data = rules_api._listing(session, report_id)
    if data["any_outdated"]:
        raise bad(409, "outdated", "Some Sigma rules are outdated. Generate again, so nothing is left out.")
    ready = [r for r in data["rules"] if r["status"] == "ready" and r["sigma"]]
    if not ready:
        raise bad(409, "nothing_to_download", "There are no Sigma rules yet. Generate rules first.")
    return [(f"sigma/{_safe(r['technique_id'])}_{r['id'][:8]}.yml", r["sigma"]) for r in ready]


def _siem(session: Session, report) -> list[tuple[str, str]]:
    siem_api._need_built(report)
    f = siem_api._files(session, report)
    out = [(f"siem_rules/{f['name']}", f["all"]), ("siem_rules/README.txt", f["readme"])]
    out += [(f"siem_rules/by_finding/{_safe(t)}_{_safe(k)}.{f['ext']}", c) for _i, t, k, c in f["items"]]
    return out


def _yara(session: Session, report_id: str) -> list[tuple[str, str]]:
    f = yara_api._files(session, report_id)
    out = [(f"yara/{yara_api.FILE[0]}", f["all"]), ("yara/README.txt", yara_api.README)]
    out += [(f"yara/by_finding/{_safe(t)}_{_safe(u)}.yar", c) for _i, t, u, c in f["items"]]
    return out


def _playbooks(session: Session, report) -> list[tuple[str, str]]:
    pairs = pb_api._exports(session, report.id)
    e0 = pairs[0][1]
    sections = []
    for x, e in pairs:
        lines = [f"== {x['name']} =="] + [f"- {ln}" for ln in x["explanation"]]
        lines += ["Fill in:"] + ([f"  {b['name']} (step {b['step_id']}, {b['step']}): {b['what']}" for b in x["fill_in"]] or ["  nothing"])
        lines += ["Alert fields:"] + [f"  {f['label']}: {f['value']}" for f in x["fields"] if f["used"]]
        sections.append("\n".join(lines))
    text = pb_api.README.format(tool=e0["tool"], kind=kind_text(report.soar), field_note=lookup.FIELD_NOTE, sections="\n\n".join(sections))
    return [("playbooks/README.txt", text)] + [(f"playbooks/{_safe(x['technique_id'])}_{x['id'][:8]}.{e['ext']}", e["content"]) for x, e in pairs]


@router.get("/reports/{report_id}/bundle.zip")
def bundle_zip(report_id: str, session: Session = Depends(get_session)) -> Response:
    report = _report(session, report_id)
    parts = [("Sigma rules", "sigma/", lambda: _sigma(session, report_id)),
             ("SIEM rules", "siem_rules/", lambda: _siem(session, report)),
             ("YARA rules", "yara/", lambda: _yara(session, report_id)),
             ("Playbooks", "playbooks/", lambda: _playbooks(session, report))]
    files: list[tuple[str, str | bytes]] = []
    included, left_out = [], []
    for label, folder, make in parts:
        try:
            got = make()
        except HTTPException as e:
            left_out.append(f"- {label}: {_reason(e)}")
            continue
        files += got
        included.append(f"- {label} ({folder}): {sum(1 for n, _ in got if 'README' not in n)} file(s) (a combined file, if any, plus one per finding)")
    if not files:
        raise bad(409, "nothing_to_download", "There is nothing to bundle yet. " + " ".join(x[2:] for x in left_out))
    text = README.format(included="\n".join(included), left_out="\n".join(left_out) or "- nothing: every part is included")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", text)
        for name, content in files:
            z.writestr(name, content)
    return Response(content=buf.getvalue(), media_type="application/zip", headers={
        "Content-Disposition": 'attachment; filename="threatbridge_everything.zip"', "X-Content-Type-Options": "nosniff"})


# ---------- deployment record ----------

def _out(r: DeploymentRecord) -> dict:
    return {"id": r.id, "report_id": r.report_id, "target_kind": r.target_kind, "target_host": r.target_host, "status": r.status,
            "message": r.message, "steps": r.steps, "rule_ids": r.rule_ids, "file_name": r.file_name,
            "restart_requested": r.restart_requested, "tls_verified": r.tls_verified, "at": r.created_at.isoformat()}


@router.get("/reports/{report_id}/deployments")
def deployments(report_id: str, session: Session = Depends(get_session)) -> dict:
    _report(session, report_id)
    rows = session.exec(select(DeploymentRecord).where(DeploymentRecord.report_id == report_id)
                        .order_by(DeploymentRecord.created_at.desc())).all()
    return {"report_id": report_id, "items": [_out(r) for r in rows],
            "label": "What was sent to your systems and what came back. No password or key is ever stored."}
