"""Results, Stage B: SIEM rules built from the CONFIRMED Sigma. Wazuh only for now (the AI writes the XML, code checks it).

POST convert needs Gate 1 and a confirmed, current Sigma. It makes one Wazuh version per ready Sigma draft and keeps
the ones that are still current, so re-running never wastes tokens. Rule IDs are assigned when the XML is written:
the start number is editable (PUT siem-settings) and counts up across the whole batch. There is no direct edit of a
SIEM rule and no Regenerate: change the Sigma (a new version) and convert again, or edit the downloaded file yourself.
"""
import hashlib
import io
import re
import zipfile

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from lxml import etree
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlmodel import Session, select

from app.api import rules as rules_api
from app.api.findings import bad
from app.api.setup import _gate, _payload, _relevant, _report, _row
from app.config import get_settings
from app.core.db import get_session
from app.core.llm import LlmError
from app.deploy import wazuh as wazuh_deploy
from app.deploy.guard import UnsafeTarget, check_target
from app.extract import attack
from app.generate.explain import effective_scope
from app.generate import sigma_convert as sconv
from app.generate import wazuh_ai, wazuh_check as wc
from app.generate import wazuh_map as wm
from app.models.db_models import Finding, now
from app.models.deploy_models import DeploymentRecord
from app.models.rule_models import DraftRule
from app.models.siem_models import SiemConversion, SiemSettings, WazuhRule

router = APIRouter()


class SettingsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    wazuh_rule_id_start: int | None = None


class ConvertIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    wazuh_rule_id_start: int | None = None


class DeployIn(BaseModel):
    """Credentials are used once for this call and never stored, logged or returned."""
    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=300)
    username: str = Field(min_length=1, max_length=100)
    password: SecretStr
    restart: bool = False
    confirm: bool = False


def _settings(session: Session, report_id: str) -> SiemSettings:
    s = session.get(SiemSettings, report_id)
    if s is None:
        s = SiemSettings(report_id=report_id, wazuh_rule_id_start=wm.DEFAULT_RULE_ID_START)
        session.add(s)
        session.commit()
    return s


def _set_start(session: Session, s: SiemSettings, start: int) -> None:
    if start < wm.RULE_ID_MIN or start > wm.RULE_ID_MAX:
        raise bad(400, "bad_rule_id", f"The start number must be between {wm.RULE_ID_MIN} and {wm.RULE_ID_MAX}. "
                                      "Wazuh keeps that range for your own rules.")
    s.wazuh_rule_id_start, s.updated_at = start, now()
    session.add(s)
    session.commit()


def _hash(d: DraftRule, scope: str) -> str:
    return hashlib.sha1(f"{d.id}:{d.version}:{scope}:{wazuh_ai.PROMPT_VERSION}".encode()).hexdigest()


def _need_wazuh(report) -> None:
    if report.siem != "wazuh":
        raise bad(409, "not_built", "This only works for Wazuh so far.")


def _need_built(report) -> None:
    if report.siem != "wazuh" and report.siem not in sconv.CONVERTS:
        raise bad(409, "not_built", "Rules for this SIEM are not built yet. Wazuh, Splunk, Elastic, Sentinel and QRadar are built so far.")


def _convert_one(session: Session, d: DraftRule, f: Finding, scope: str, w: WazuhRule) -> None:
    """Fill w for draft d. Never raises: a failure is stored as a status."""
    w.plan, w.notes, w.status_note = {}, [], ""
    try:
        alts, ai_notes = wazuh_ai.convert(session, d.spec, d.logsource_key or d.spec["logsource"], d.title)
        plan, notes, label = wc.build_plan(
            spec=d.spec, key=d.logsource_key, alternatives=alts, title=d.title, technique_id=f.technique_id,
            severity=f.severity, sigma_id=d.sigma_id, scope=scope, ai_notes=ai_notes)
        wc.render(plan, wm.RULE_ID_MIN)  # a dry render: the final text must parse
        w.status, w.label, w.plan, w.notes = "ready", label, plan, notes
    except LlmError as e:
        w.status, w.label, w.status_note = "failed", "failed", e.message
    except wc.WazuhRejected as e:
        w.status, w.label, w.status_note = "failed", "failed", e.message


@router.post("/reports/{report_id}/convert")
def convert(report_id: str, body: ConvertIn | None = None, session: Session = Depends(get_session)) -> dict:
    report = _report(session, report_id)
    _need_built(report)
    _gate(session, report_id)
    listing = rules_api._listing(session, report_id)
    if not listing["confirmed"]:
        raise bad(409, "sigma_not_confirmed", "Confirm the Sigma drafts first. SIEM rules are built from the confirmed Sigma.")
    if report.siem != "wazuh":
        return _convert_code(session, report, listing)
    settings = _settings(session, report_id)
    if body and body.wazuh_rule_id_start is not None:
        _set_start(session, settings, body.wazuh_rule_id_start)
    payload = _payload(session, report, _row(session, report_id), _relevant(session, report_id))
    scope = payload["scope"] or ""
    model = get_settings().groq_model
    existing = {w.draft_id: w for w in session.exec(select(WazuhRule).where(WazuhRule.report_id == report_id)).all()}
    drafts = {d.id: d for d in session.exec(select(DraftRule).where(DraftRule.report_id == report_id)).all()}
    finds = {f.id: f for f in session.exec(select(Finding).where(Finding.report_id == report_id)).all()}
    for item in listing["rules"]:
        d = drafts.get(item["id"])
        if d is None or item["status"] != "ready" or item["outdated"]:
            continue
        f = finds.get(d.finding_id)
        if f is None:
            continue
        own = effective_scope(d.spec, {"scope": scope})
        h = _hash(d, own)
        w = existing.get(d.id)
        if w and w.inputs_hash == h and w.draft_version == d.version and w.status == "ready":
            continue  # still current
        if w is None:
            w = WazuhRule(report_id=report_id, draft_id=d.id)
        else:
            w.version += 1
        w.inputs_hash, w.draft_version, w.prompt_version, w.model, w.updated_at = h, d.version, wazuh_ai.PROMPT_VERSION, model, now()
        _convert_one(session, d, f, own, w)
        session.add(w)
        session.commit()  # one rule at a time, so a later failure never loses earlier ones
    return _listing(session, report_id)


@router.get("/reports/{report_id}/siem-rules")
def siem_rules(report_id: str, session: Session = Depends(get_session)) -> dict:
    report = _report(session, report_id)
    _need_built(report)
    return _current(session, report)


@router.put("/reports/{report_id}/siem-settings")
def put_settings(report_id: str, body: SettingsIn, session: Session = Depends(get_session)) -> dict:
    _need_wazuh(_report(session, report_id))
    s = _settings(session, report_id)
    if body.wazuh_rule_id_start is not None:
        _set_start(session, s, body.wazuh_rule_id_start)
    return _listing(session, report_id)


def _listing(session: Session, report_id: str) -> dict:
    sigma = rules_api._listing(session, report_id)
    settings = _settings(session, report_id)
    rows = {w.draft_id: w for w in session.exec(select(WazuhRule).where(WazuhRule.report_id == report_id)).all()}
    drafts = {d.id: d for d in session.exec(select(DraftRule).where(DraftRule.report_id == report_id)).all()}
    report = _report(session, report_id)
    payload = _payload(session, report, _row(session, report_id), _relevant(session, report_id))
    scope = payload["scope"] or ""
    out, nxt, merged = [], settings.wazuh_rule_id_start, []
    for item in sigma["rules"]:
        w, d = rows.get(item["id"]), drafts.get(item["id"])
        if w is None or d is None:
            continue
        outdated = (item["status"] != "ready" or item["outdated"] or w.draft_version != d.version
                    or w.inputs_hash != _hash(d, effective_scope(d.spec, {"scope": scope})))
        entry = {"id": w.id, "sigma_rule_id": d.id, "finding_id": d.finding_id, "technique_id": d.technique_id,
                 "title": d.title, "status": w.status, "status_note": w.status_note, "label": w.label,
                 "notes": w.notes, "outdated": outdated, "version": w.version, "model": w.model,
                 "prompt_version": w.prompt_version, "quote": item["quote"], "xml": None, "rules": [],
                 "tag": wc.LABEL}
        if w.status == "ready" and not outdated:
            xml, summary = wc.render(w.plan, nxt)
            entry["xml"], entry["rules"] = xml, summary
            nxt += len(summary)
            merged.append(xml)
        out.append(entry)
    last = nxt - 1
    id_ok = last <= wm.RULE_ID_MAX
    return {
        "report_id": report_id, "siem": "wazuh", "sigma_confirmed": sigma["confirmed"], "converted": bool(out),
        "rule_id_start": settings.wazuh_rule_id_start, "next_free_id": nxt, "id_range": [wm.RULE_ID_MIN, wm.RULE_ID_MAX],
        "id_ok": id_ok,
        "id_problem": None if id_ok else f"The rules need IDs up to {last}, above {wm.RULE_ID_MAX}. Lower the start number.",
        "items": out, "xml_all": _combine(merged) if merged else None,
        "any_outdated": any(x["outdated"] for x in out),
        "label": "AI-written, untested draft. Edit before use; the explanation describes the generated version only.",
    }


# ---------- Splunk and Elastic: converted by code, rebuilt from the Sigma on every view ----------

def _code_hash(session: Session, report) -> str:
    payload = _payload(session, report, _row(session, report.id), _relevant(session, report.id))
    return hashlib.sha1(f"{report.siem}|{payload['scope'] or ''}|{payload['where_to_look'] or ''}|{sconv.CONVERTER_VERSION}".encode()).hexdigest()


def _convert_code(session: Session, report, sigma: dict) -> dict:
    versions = {i["id"]: i["version"] for i in sigma["rules"] if i["status"] == "ready" and not i["outdated"]}
    row = session.get(SiemConversion, report.id) or SiemConversion(report_id=report.id)
    row.siem, row.versions, row.inputs_hash, row.converted_at = report.siem, versions, _code_hash(session, report), now()
    session.add(row)
    session.commit()
    return _code_listing(session, report)


def _code_items(session: Session, report) -> tuple[dict, list[dict], list[sconv.Converted]]:
    sigma = rules_api._listing(session, report.id)
    row = session.get(SiemConversion, report.id)
    if row is None or row.siem != report.siem:
        return sigma, [], []
    payload = _payload(session, report, _row(session, report.id), _relevant(session, report.id))
    scope, where = payload["scope"] or "", payload["where_to_look"] or ""
    stale_inputs = row.inputs_hash != _code_hash(session, report)
    drafts = {d.id: d for d in session.exec(select(DraftRule).where(DraftRule.report_id == report.id)).all()}
    items, parts = [], []
    for it in sigma["rules"]:
        d = drafts.get(it["id"])
        if d is None or it["status"] != "ready":
            continue
        outdated = it["outdated"] or stale_inputs or row.versions.get(d.id) != d.version
        entry = {"id": d.id, "sigma_rule_id": d.id, "finding_id": d.finding_id, "technique_id": d.technique_id, "title": d.title,
                 "status": "ready", "status_note": "", "label": "fully", "notes": [], "outdated": outdated, "version": d.version,
                 "model": "", "prompt_version": sconv.CONVERTER_VERSION, "quote": it["quote"], "xml": None, "rules": [],
                 "artifact": None, "artifact_kind": None, "name": None, "tag": "Converted by code, untested", "_download": None}
        if not outdated:
            tech, _ = attack.lookup(d.technique_id)
            c = sconv.convert(report.siem, sigma=d.sigma, spec=d.spec, title=d.title, sigma_id=d.sigma_id or d.id,
                              technique_id=d.technique_id, technique_name=(tech or {}).get("name", it["technique_name"]),
                              tactics=(tech or {}).get("tactics", []), severity=it["severity"] or "medium",
                              logsource_key=d.logsource_key, scope=effective_scope(d.spec, {"scope": scope}), where=where)
            entry.update(status=c.status, status_note=c.status_note, label=c.label, notes=c.notes, artifact=c.artifact or None,
                         artifact_kind=c.kind or None, name=c.name or None, _download=c.download or None)
            if c.status == "ready":
                parts.append(c)
        items.append(entry)
    return sigma, items, parts


def _code_listing(session: Session, report) -> dict:
    sigma, items, parts = _code_items(session, report)
    row = session.get(SiemConversion, report.id)
    return {
        "report_id": report.id, "siem": report.siem, "sigma_confirmed": sigma["confirmed"], "converted": bool(row and row.siem == report.siem),
        "rule_id_start": None, "next_free_id": None, "id_range": None, "id_ok": True, "id_problem": None,
        "items": [{k: v for k, v in i.items() if not k.startswith("_")} for i in items],
        "xml_all": None, "artifact_all": sconv.combine(report.siem, parts) if parts else None,
        "artifact_file": sconv.FILES[report.siem][0], "any_outdated": any(i["outdated"] for i in items),
        "label": "Converted by code from the confirmed Sigma. Untested draft: edit before use.",
    }


def _current(session: Session, report) -> dict:
    return _code_listing(session, report) if report.siem != "wazuh" else _listing(session, report.id)


def _combine(parts: list[str]) -> str:
    group = etree.Element("group", name="threatbridge,")
    for p in parts:
        for rule in etree.fromstring(p.encode("utf-8")):
            group.append(rule)
    return etree.tostring(group, pretty_print=True, encoding="unicode")


# ---------- downloads ----------

def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)[:60] or "rule"


def _file(content: str | bytes, media: str, filename: str) -> Response:
    return Response(content=content, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="{_safe(filename)}"', "X-Content-Type-Options": "nosniff"})


def _ready_items(session: Session, report_id: str) -> dict:
    data = _listing(session, report_id)
    items = [i for i in data["items"] if i["xml"]]
    if not items:
        raise bad(409, "nothing_to_download", "There are no current Wazuh rules to download. Convert first, and convert again if rules are outdated.")
    if not data["id_ok"]:
        raise bad(409, "id_range", data["id_problem"] or "The rule IDs are out of range. Lower the start number.")
    data["items"] = items
    return data


def _files(session: Session, report) -> dict:
    """What a download contains, for any built SIEM: the combined file, one file per finding, the README."""
    if report.siem == "wazuh":
        data = _ready_items(session, report.id)
        if data["any_outdated"]:
            raise bad(409, "outdated", "Some rules are outdated. Convert again before downloading, so nothing is left out.")
        items = [(i["id"], i["technique_id"], str(i["rules"][0]["id"]), i["xml"]) for i in data["items"]]
        return {"name": "threatbridge_wazuh_rules.xml", "media": "application/xml", "ext": "xml", "all": data["xml_all"],
                "items": items, "readme": README, "zip": "threatbridge_wazuh_rules.zip"}
    sigma, entries, parts = _code_items(session, report)
    if any(e["outdated"] for e in entries):
        raise bad(409, "outdated", "Some rules are outdated. Convert again before downloading, so nothing is left out.")
    ready = [e for e in entries if e["_download"]]
    if not ready:
        raise bad(409, "nothing_to_download", "There are no current rules to download. Convert first, and convert again if rules are outdated.")
    name, media, ext = sconv.FILES[report.siem]
    items = [(e["id"], e["technique_id"], e["id"][:8], e["_download"]) for e in ready]
    return {"name": name, "media": media, "ext": ext, "all": sconv.combine(report.siem, parts), "items": items,
            "readme": sconv.README[report.siem], "zip": f"threatbridge_{report.siem}_rules.zip"}


@router.get("/reports/{report_id}/siem-rules/download")
def download_all(report_id: str, session: Session = Depends(get_session)) -> Response:
    report = _report(session, report_id)
    _need_built(report)
    f = _files(session, report)
    return _file(f["all"], f["media"], f["name"])


@router.get("/siem-rules/{item_id}/download")
def download_one(item_id: str, session: Session = Depends(get_session)) -> Response:
    w = session.get(WazuhRule, item_id)
    d = None if w else session.get(DraftRule, item_id)
    if w is None and d is None:
        raise bad(404, "not_found", "That SIEM rule was not found.")
    report = _report(session, (w or d).report_id)
    _need_built(report)
    f = _files(session, report)
    hit = next((i for i in f["items"] if i[0] == item_id), None)
    if hit is None:
        raise bad(409, "nothing_to_download", "This rule is outdated or failed, so it cannot be downloaded. Convert again first.")
    return _file(hit[3], f["media"], f"threatbridge_{hit[1]}_{hit[2]}.{f['ext']}")


README = """ThreatBridge Wazuh rules (AI-written, UNTESTED drafts)

threatbridge_wazuh_rules.xml  all rules in one file (this is the file to install)
by_finding/                   the same rules, one file per finding, for reading

To install by hand: copy threatbridge_wazuh_rules.xml to /var/ossec/etc/rules/ on the Wazuh manager, check it with
`/var/ossec/bin/wazuh-analysisd -t`, then restart the manager. Test every rule with wazuh-logtest before relying on it.
"""


@router.get("/reports/{report_id}/siem-rules/download.zip")
def download_zip(report_id: str, session: Session = Depends(get_session)) -> Response:
    report = _report(session, report_id)
    _need_built(report)
    f = _files(session, report)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", f["readme"])
        z.writestr(f["name"], f["all"])
        for item_id, tech, key, content in f["items"]:
            z.writestr(f"by_finding/{_safe(tech)}_{_safe(key)}.{f['ext']}", content)
    return _file(buf.getvalue(), "application/zip", f["zip"])


# ---------- deploy ----------

def _record(session: Session, report_id: str, host: str, status: str, message: str, target_kind: str = "wazuh", **kw) -> None:
    """Write the deployment record. Never a password, URL path or query; a failure here must not hide the deploy result."""
    try:
        session.add(DeploymentRecord(report_id=report_id, target_kind=target_kind, target_host=host[:200], status=status,
                                     message=message[:500], **kw))
        session.commit()
    except Exception:  # noqa: BLE001
        session.rollback()


def _host_only(url: str) -> str:
    """host:port from whatever was typed, with no user name, password, path or query."""
    from urllib.parse import urlsplit
    try:
        p = urlsplit(url if "//" in url else "//" + url)
        host = p.hostname or ""
        return f"{host}:{p.port}" if p.port else host
    except ValueError:
        return ""


@router.post("/reports/{report_id}/deploy/wazuh")
def deploy_wazuh(report_id: str, body: DeployIn, session: Session = Depends(get_session)) -> dict:
    """Push the current Wazuh rule file to the user's manager: log in, upload, validate, and restart only if asked and valid."""
    _need_wazuh(_report(session, report_id))
    if not body.confirm:
        raise bad(400, "not_confirmed_deploy", "Tick the confirmation: this changes your Wazuh manager.")
    data = _ready_items(session, report_id)
    if data["any_outdated"]:
        raise bad(409, "outdated", "Some rules are outdated. Convert again before deploying.")
    host = _host_only(body.url)
    try:
        target = check_target(body.url, allow_private=get_settings().wazuh_allow_private_targets)
    except UnsafeTarget as e:
        _record(session, report_id, host, "blocked", e.message, restart_requested=body.restart)
        raise bad(400, "unsafe_target", e.message) from None
    rule_ids = [r["id"] for i in data["items"] for r in i["rules"]]
    result = wazuh_deploy.deploy(target, body.username, body.password.get_secret_value(), data["xml_all"], restart=body.restart)
    _record(session, report_id, f"{target.host}:{target.port}", result.status, result.message, steps=result.steps, rule_ids=rule_ids,
            file_name=result.file_name, restart_requested=body.restart, tls_verified=result.tls_verified)
    skipped = [i["technique_id"] for i in _listing(session, report_id)["items"] if not i["xml"]]
    return {"report_id": report_id, "status": result.status, "message": result.message, "steps": result.steps,
            "tls_verified": result.tls_verified, "file_name": result.file_name, "restart_requested": body.restart,
            "rule_ids": rule_ids,
            "not_deployed": skipped, "label": "AI-written, untested. Run the lab checks before relying on these rules."}
