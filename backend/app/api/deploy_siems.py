"""Deploy to Splunk, Elastic, Sentinel and QRadar (the Wazuh deploy stays in siem.py).

Same rules for every one of them: the person types the address and the credentials for this one call (never stored, never logged, never
returned), must tick the confirmation, and the rules must be current. Addresses the person types go through the guard; the Sentinel
hosts are fixed. Every attempt that reaches the address check is written to the deployment record.
"""
from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlmodel import Session

from app.api.findings import bad
from app.api.setup import _report
from app.api.siem import _code_items, _host_only, _record
from app.core.db import get_session
from app.deploy import common, elastic, qradar, sentinel, splunk
from app.deploy.guard import UnsafeTarget, check_target
from app.generate import sigma_convert as sconv

router = APIRouter()
LABEL = "Written from the vendor's official API pages and only run against fake servers. Check the result in your own tool."


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid")  # an unknown field is refused, never echoed
    confirm: bool = False


class SplunkIn(_Base):
    url: str = Field(max_length=300)
    username: str = Field(min_length=1, max_length=100)
    password: SecretStr
    app: str = Field(default="search", max_length=80)


class ElasticIn(_Base):
    url: str = Field(max_length=300)
    username: str | None = Field(default=None, max_length=100)
    password: SecretStr | None = None
    api_key: SecretStr | None = None
    space: str | None = Field(default=None, max_length=64)


class SentinelIn(_Base):
    tenant_id: str = Field(max_length=100)
    client_id: str = Field(max_length=60)
    client_secret: SecretStr
    subscription_id: str = Field(max_length=60)
    resource_group: str = Field(max_length=90)
    workspace: str = Field(max_length=63)


class QradarIn(_Base):
    url: str = Field(max_length=300)
    token: SecretStr


def _prepare(session: Session, report_id: str, siem: str, product: str) -> str:
    """The current converted rules for this report, as the same text the download gives. Refuses anything stale or missing."""
    report = _report(session, report_id)
    if report.siem != siem:
        raise bad(409, "wrong_siem", f"This report targets another SIEM, so it cannot be sent to {product}.")
    sigma, items, parts = _code_items(session, report)
    if not items or not parts:
        raise bad(409, "nothing_to_deploy", f"There are no {product} rules yet. Confirm Sigma on the Results page first.")
    if any(i["outdated"] for i in items):
        raise bad(409, "outdated", "Some rules are outdated. Confirm Sigma again on the Results page before deploying.")
    return sconv.combine(siem, parts)


def _need_confirm(body: _Base, what: str) -> None:
    if not body.confirm:
        raise bad(400, "not_confirmed_deploy", f"Tick the confirmation: this {what}.")


def _guard(session, report_id, url: str, kind: str, product: str, example: str):
    try:
        return check_target(url, allow_private=common.allow_private(), product=product, example=example)
    except UnsafeTarget as e:
        _record(session, report_id, _host_only(url), "blocked", e.message, target_kind=kind)
        raise bad(400, "unsafe_target", e.message) from None


def _answer(session, report_id, kind: str, host: str, res: common.Result) -> dict:
    _record(session, report_id, host, res.status, res.message, target_kind=kind, steps=res.steps, rule_ids=list(res.names),
            file_name=res.file_name, restart_requested=False, tls_verified=res.tls_verified)
    return {"report_id": report_id, "target_kind": kind, "status": res.status, "message": res.message, "steps": res.steps,
            "tls_verified": res.tls_verified, "file_name": res.file_name, "names": res.names, "label": LABEL}


@router.post("/reports/{report_id}/deploy/splunk")
def deploy_splunk(report_id: str, body: SplunkIn, session: Session = Depends(get_session)) -> dict:
    """Create the saved searches in the typed app. Every one is created with its schedule off."""
    text = _prepare(session, report_id, "splunk", "Splunk")
    _need_confirm(body, "creates saved searches in your Splunk")
    if not splunk.APP_RE.match(body.app):
        raise bad(400, "bad_app", "The app name has characters Splunk does not use. Use letters, digits, dots, dashes and underscores.")
    target = _guard(session, report_id, body.url, "splunk", "Splunk", "https://host:8089")
    res = splunk.deploy(target, body.username, body.password.get_secret_value(), text, app=body.app)
    return _answer(session, report_id, "splunk", f"{target.host}:{target.port}", res)


@router.post("/reports/{report_id}/deploy/elastic")
def deploy_elastic(report_id: str, body: ElasticIn, session: Session = Depends(get_session)) -> dict:
    """Import the rules into Kibana. Every one is created switched off."""
    text = _prepare(session, report_id, "elastic", "Elastic")
    _need_confirm(body, "imports detection rules into your Kibana")
    key = body.api_key.get_secret_value().strip() if body.api_key else ""
    user, pw = (body.username or "").strip(), body.password.get_secret_value() if body.password else ""
    if not key and not (user and pw):
        raise bad(400, "need_credentials", "Give a user name and password, or an API key.")
    if body.space and not elastic.SPACE_RE.match(body.space):
        raise bad(400, "bad_space", "The Kibana space name has characters Kibana does not use. Use lower case letters, digits, dashes and underscores.")
    target = _guard(session, report_id, body.url, "elastic", "Kibana", "https://host:5601")
    res = elastic.deploy(target, text, username=user, password=pw, api_key=key or None, space=(body.space or None))
    return _answer(session, report_id, "elastic", f"{target.host}:{target.port}", res)


@router.post("/reports/{report_id}/deploy/sentinel")
def deploy_sentinel(report_id: str, body: SentinelIn, session: Session = Depends(get_session)) -> dict:
    """Create the analytics rules in the typed workspace. Every one is created disabled."""
    text = _prepare(session, report_id, "sentinel", "Microsoft Sentinel")
    _need_confirm(body, "creates analytics rules in your Microsoft Sentinel workspace")
    problem = sentinel.check_inputs(body.tenant_id.strip(), body.client_id.strip(), body.subscription_id.strip(),
                                    body.resource_group.strip(), body.workspace.strip())
    if problem:
        raise bad(400, "bad_value", problem)
    res = sentinel.deploy(text, tenant=body.tenant_id.strip(), client_id=body.client_id.strip(), client_secret=body.client_secret.get_secret_value(),
                          subscription=body.subscription_id.strip(), group=body.resource_group.strip(), workspace=body.workspace.strip())
    return _answer(session, report_id, "sentinel", f"{body.workspace.strip()} (Azure)", res)


@router.post("/reports/{report_id}/deploy/qradar")
def deploy_qradar(report_id: str, body: QradarIn, session: Session = Depends(get_session)) -> dict:
    """Check the searches against QRadar. Nothing is created: QRadar cannot make a rule from a file."""
    text = _prepare(session, report_id, "qradar", "QRadar")
    _need_confirm(body, "runs each search check on your QRadar console")
    target = _guard(session, report_id, body.url, "qradar", "QRadar", "https://host")
    res = qradar.deploy(target, body.token.get_secret_value().strip(), text)
    return _answer(session, report_id, "qradar", f"{target.host}:{target.port}", res)
