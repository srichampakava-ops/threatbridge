"""Part 7: deploy to Splunk, Elastic, Sentinel and QRadar. Every server here is FAKE (httpx.MockTransport) and answers the way the
vendors' official API pages describe. Passing here means the calls match those pages, not that a real product accepts them."""
import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from app.config import get_settings
from app.deploy import common, elastic, qradar, sentinel, splunk
from tests.test_part4 import fs, questions  # noqa: F401
from tests.test_part5a import confirmed

PW = "S3cret-Pass!"
KEY = "k3y-VALUE-abc"
SPLUNK_URL = "https://192.168.1.20:8089"


@pytest.fixture
def lab(client):
    get_settings().deploy_allow_private_targets = True
    yield
    common.transport = None
    get_settings().deploy_allow_private_targets = False


def fake(monkeypatch, handler):
    calls = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)
    common.transport = httpx.MockTransport(wrapped)
    return calls


def ok_json(data, status=200):
    return httpx.Response(status, json=data)


def no_secret_anywhere(data, record_text, *secrets):
    blob = json.dumps(data) + record_text
    for s in secrets:
        assert s not in blob


def history(client, rid):
    return client.get(f"/reports/{rid}/deployments").json()["items"]


# ---------------- Splunk ----------------

def splunk_server(existing=()):
    state = {"created": {}, "updated": {}}

    def handler(r: httpx.Request) -> httpx.Response:
        path = urlsplit(str(r.url)).path
        assert r.headers["authorization"].startswith("Basic ")  # the form the reference's curl examples use
        base = "/servicesNS/admin/search/saved/searches"
        if r.method == "GET" and path == base:
            return ok_json({"entry": []})
        if r.method == "GET" and path.startswith(base + "/"):
            name = path[len(base) + 1:].replace("%20", " ")
            return httpx.Response(200 if name in existing else 404, json={"messages": [{"type": "ERROR", "text": "not found"}]})
        if r.method == "POST" and path == base:
            form = {k: v[0] for k, v in parse_qs(r.content.decode()).items()}
            state["created"][form["name"]] = form
            return ok_json({}, 201)
        if r.method == "POST" and path.startswith(base + "/"):
            form = {k: v[0] for k, v in parse_qs(r.content.decode()).items()}
            state["updated"][path[len(base) + 1:]] = form
            return ok_json({})
        return httpx.Response(500)
    return handler, state


def test_splunk_creates_every_search_unscheduled_with_rest_names(client, fake_ai, fs, questions, monkeypatch, lab):
    rid = confirmed(client, fake_ai, fs, "splunk")
    client.post(f"/reports/{rid}/convert")
    handler, state = splunk_server()
    calls = fake(monkeypatch, handler)
    r = client.post(f"/reports/{rid}/deploy/splunk", json={"url": SPLUNK_URL, "username": "admin", "password": PW, "confirm": True}).json()
    assert r["status"] == "created" and len(r["names"]) == 2 and r["steps"][0]["name"] == "Log in"
    assert len(state["created"]) == 2
    for form in state["created"].values():
        assert form["is_scheduled"] == "0" and form["output_mode"] == "json" and form["search"].strip()
        assert {"alert_type": "number of events", "alert_comparator": "greater than", "alert_threshold": "0"}.items() <= form.items()
        assert "enableSched" not in form and "counttype" not in form  # conf names are translated to the REST names
        assert form["cron_schedule"] == "*/5 * * * *" and form["alert.suppress"] == "1"
    assert all(c.url.scheme == "https" for c in calls)
    rec = history(client, rid)[0]
    assert rec["target_kind"] == "splunk" and rec["status"] == "created" and rec["target_host"] == "192.168.1.20:8089"
    no_secret_anywhere(r, json.dumps(rec), PW)


def test_splunk_updates_a_search_that_already_exists(client, fake_ai, fs, questions, monkeypatch, lab):
    rid = confirmed(client, fake_ai, fs, "splunk")
    data = client.post(f"/reports/{rid}/convert").json()
    existing = {i["name"] for i in data["items"]}
    handler, state = splunk_server(existing=existing)
    fake(monkeypatch, handler)
    r = client.post(f"/reports/{rid}/deploy/splunk", json={"url": SPLUNK_URL, "username": "admin", "password": PW, "confirm": True}).json()
    assert r["status"] == "created" and not state["created"] and len(state["updated"]) == 2
    assert all("name" not in f for f in state["updated"].values())  # an update never sends the name again


def test_splunk_refused_login_changes_nothing(client, fake_ai, fs, questions, monkeypatch, lab):
    rid = confirmed(client, fake_ai, fs, "splunk")
    client.post(f"/reports/{rid}/convert")
    calls = fake(monkeypatch, lambda r: httpx.Response(401, json={"messages": [{"type": "WARN", "text": "Unauthorized"}]}))
    r = client.post(f"/reports/{rid}/deploy/splunk", json={"url": SPLUNK_URL, "username": "admin", "password": PW, "confirm": True}).json()
    assert r["status"] == "failed" and "refused" in r["message"] and [c.method for c in calls] == ["GET"]


def test_splunk_partial_failure_is_needs_manual_and_names_the_bad_one(client, fake_ai, fs, questions, monkeypatch, lab):
    rid = confirmed(client, fake_ai, fs, "splunk")
    client.post(f"/reports/{rid}/convert")
    handler, state = splunk_server()
    seen = {"n": 0}

    def flaky(r):
        if r.method == "POST" and urlsplit(str(r.url)).path.endswith("/saved/searches"):
            seen["n"] += 1
            if seen["n"] == 2:
                return httpx.Response(400, json={"messages": [{"type": "ERROR", "text": "Search is invalid"}]})
        return handler(r)
    fake(monkeypatch, flaky)
    r = client.post(f"/reports/{rid}/deploy/splunk", json={"url": SPLUNK_URL, "username": "admin", "password": PW, "confirm": True}).json()
    assert r["status"] == "needs_manual" and "1 done, 1 not" in r["message"] and "Search is invalid" in r["message"]


def test_splunk_conf_parser_translates_names_and_keeps_multiline_searches():
    text = ("# comment\n[My Search]\ndescription = d\nsearch = index=x \\\n(a=1 \\\nOR b=2)\nenableSched = 0\ncounttype = number of events\n"
            "relation = greater than\nquantity = 0\nunknown_key = nope\n")
    (name, p), = splunk.parse_conf(text)
    assert name == "My Search" and p["search"] == "index=x\n(a=1\nOR b=2)" and p["is_scheduled"] == "0"
    assert p["alert_type"] == "number of events" and "unknown_key" not in p


# ---------------- Elastic ----------------

def kibana(import_reply=None, status=200):
    seen = {}

    def handler(r: httpx.Request) -> httpx.Response:
        path = urlsplit(str(r.url)).path
        seen["path"], seen["query"], seen["headers"], seen["body"] = path, urlsplit(str(r.url)).query, dict(r.headers), r.content
        if path.endswith("/api/detection_engine/rules/_import"):
            return httpx.Response(status, json=import_reply if import_reply is not None else {"success": True, "success_count": 2, "errors": []})
        return httpx.Response(404)
    return handler, seen


def test_elastic_imports_the_ndjson_as_multipart_with_the_xsrf_header(client, fake_ai, fs, questions, monkeypatch, lab):
    rid = confirmed(client, fake_ai, fs, "elastic")
    client.post(f"/reports/{rid}/convert")
    handler, seen = kibana()
    fake(monkeypatch, handler)
    r = client.post(f"/reports/{rid}/deploy/elastic", json={"url": "https://192.168.1.30:5601", "username": "elastic", "password": PW, "confirm": True}).json()
    assert r["status"] == "created" and len(r["names"]) == 2
    assert seen["path"] == "/api/detection_engine/rules/_import" and seen["query"] == "overwrite=true"
    assert seen["headers"]["kbn-xsrf"] == "true" and seen["headers"]["content-type"].startswith("multipart/form-data")
    assert b'name="file"' in seen["body"] and b'"enabled":false' in seen["body"].replace(b" ", b"")
    rec = history(client, rid)[0]
    assert rec["target_kind"] == "elastic" and rec["status"] == "created"
    no_secret_anywhere(r, json.dumps(rec), PW)


def test_elastic_api_key_and_space(client, fake_ai, fs, questions, monkeypatch, lab):
    rid = confirmed(client, fake_ai, fs, "elastic")
    client.post(f"/reports/{rid}/convert")
    handler, seen = kibana()
    fake(monkeypatch, handler)
    r = client.post(f"/reports/{rid}/deploy/elastic", json={"url": "https://192.168.1.30:5601", "api_key": KEY, "space": "security", "confirm": True}).json()
    assert r["status"] == "created" and seen["path"] == "/s/security/api/detection_engine/rules/_import"
    assert seen["headers"]["authorization"] == f"ApiKey {KEY}"
    no_secret_anywhere(r, json.dumps(history(client, rid)[0]), KEY)
    assert client.post(f"/reports/{rid}/deploy/elastic", json={"url": "https://192.168.1.30:5601", "api_key": KEY, "space": "../x", "confirm": True}).status_code == 400
    assert client.post(f"/reports/{rid}/deploy/elastic", json={"url": "https://192.168.1.30:5601", "confirm": True}).json()["detail"]["code"] == "need_credentials"


def test_elastic_partial_import_names_the_refused_rule(client, fake_ai, fs, questions, monkeypatch, lab):
    rid = confirmed(client, fake_ai, fs, "elastic")
    data = client.post(f"/reports/{rid}/convert").json()
    bad_id = json.loads(data["artifact_all"].splitlines()[0])["rule_id"]
    handler, _ = kibana({"success": False, "success_count": 1, "errors": [{"rule_id": bad_id, "error": {"status_code": 400, "message": "index pattern missing"}}]})
    fake(monkeypatch, handler)
    r = client.post(f"/reports/{rid}/deploy/elastic", json={"url": "https://192.168.1.30:5601", "username": "e", "password": PW, "confirm": True}).json()
    assert r["status"] == "needs_manual" and "index pattern missing" in r["message"]


@pytest.mark.parametrize("code,word", [(401, "refused"), (404, "not found")])
def test_elastic_auth_and_wrong_address(client, fake_ai, fs, questions, monkeypatch, lab, code, word):
    rid = confirmed(client, fake_ai, fs, "elastic")
    client.post(f"/reports/{rid}/convert")
    fake(monkeypatch, lambda r: httpx.Response(code, json={}))
    r = client.post(f"/reports/{rid}/deploy/elastic", json={"url": "https://192.168.1.30:5601", "username": "e", "password": PW, "confirm": True}).json()
    assert r["status"] == "failed" and word in r["message"]


# ---------------- Sentinel ----------------

TENANT, CLIENT, SUB = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "33333333-3333-3333-3333-333333333333"
SENT = {"tenant_id": TENANT, "client_id": CLIENT, "client_secret": "azure-secret-xyz", "subscription_id": SUB,
        "resource_group": "soc-rg", "workspace": "soc-ws", "confirm": True}


def azure(token_status=200, put_status=201):
    seen = {"puts": [], "token": None}

    def handler(r: httpx.Request) -> httpx.Response:
        u = urlsplit(str(r.url))
        if u.netloc == "login.microsoftonline.com":
            seen["token"] = {"path": u.path, "form": {k: v[0] for k, v in parse_qs(r.content.decode()).items()}}
            return httpx.Response(token_status, json={"access_token": "tok-123", "token_type": "Bearer"} if token_status == 200 else {"error_description": "AADSTS7000215: Invalid client secret"})
        assert u.netloc == "management.azure.com" and r.headers["authorization"] == "Bearer tok-123"
        seen["puts"].append({"path": u.path, "query": u.query, "body": json.loads(r.content)})
        return httpx.Response(put_status, json={})
    return handler, seen


def test_sentinel_signs_in_then_puts_each_rule_disabled(client, fake_ai, fs, questions, monkeypatch):
    rid = confirmed(client, fake_ai, fs, "sentinel")
    client.post(f"/reports/{rid}/convert")
    handler, seen = azure()
    fake(monkeypatch, handler)
    r = client.post(f"/reports/{rid}/deploy/sentinel", json=SENT).json()
    assert r["status"] == "created" and len(r["names"]) == 2 and r["steps"][0]["name"] == "Sign in to Azure"
    assert seen["token"]["path"] == f"/{TENANT}/oauth2/v2.0/token"
    assert seen["token"]["form"] == {"client_id": CLIENT, "client_secret": "azure-secret-xyz", "scope": "https://management.azure.com/.default", "grant_type": "client_credentials"}
    assert len(seen["puts"]) == 2
    for p in seen["puts"]:
        assert p["path"].startswith(f"/subscriptions/{SUB}/resourceGroups/soc-rg/providers/Microsoft.OperationalInsights/workspaces/soc-ws/providers/Microsoft.SecurityInsights/alertRules/")
        assert p["query"] == "api-version=2025-09-01" and p["body"]["kind"] == "Scheduled"
        assert p["body"]["properties"]["enabled"] is False and p["body"]["properties"]["query"]
    rec = history(client, rid)[0]
    assert rec["target_kind"] == "sentinel" and rec["target_host"] == "soc-ws (Azure)"
    no_secret_anywhere(r, json.dumps(rec), "azure-secret-xyz", "tok-123")


def test_sentinel_bad_secret_stops_before_any_rule(client, fake_ai, fs, questions, monkeypatch):
    rid = confirmed(client, fake_ai, fs, "sentinel")
    client.post(f"/reports/{rid}/convert")
    handler, seen = azure(token_status=401)
    fake(monkeypatch, handler)
    r = client.post(f"/reports/{rid}/deploy/sentinel", json=SENT).json()
    assert r["status"] == "failed" and "refused the sign-in" in r["message"] and not seen["puts"]


def test_sentinel_missing_workspace_is_reported_once_not_per_rule(client, fake_ai, fs, questions, monkeypatch):
    rid = confirmed(client, fake_ai, fs, "sentinel")
    client.post(f"/reports/{rid}/convert")
    handler, seen = azure(put_status=404)
    fake(monkeypatch, handler)
    r = client.post(f"/reports/{rid}/deploy/sentinel", json=SENT).json()
    assert r["status"] == "failed" and len(seen["puts"]) == 1 and "workspace was not found" in r["message"]


@pytest.mark.parametrize("field,value", [("tenant_id", "a b"), ("client_id", "nope"), ("subscription_id", "x"), ("resource_group", "a/b"), ("workspace", "a b")])
def test_sentinel_values_are_checked_before_any_call(client, fake_ai, fs, questions, monkeypatch, field, value):
    rid = confirmed(client, fake_ai, fs, "sentinel")
    client.post(f"/reports/{rid}/convert")
    calls = fake(monkeypatch, lambda r: httpx.Response(500))
    r = client.post(f"/reports/{rid}/deploy/sentinel", json={**SENT, field: value})
    assert r.status_code == 400 and r.json()["detail"]["code"] == "bad_value" and not calls


def test_sentinel_template_reader_finds_rule_ids():
    arm = json.dumps({"resources": [{"name": "[concat(parameters('workspace'), '/Microsoft.SecurityInsights/abc-123')]", "kind": "Scheduled", "properties": {"displayName": "x"}}]})
    assert sentinel.rules_from_template(arm)[0][0] == "abc-123"


# ---------------- QRadar ----------------

def qradar_server(bad=()):
    seen = {"searches": [], "cancelled": []}

    def handler(r: httpx.Request) -> httpx.Response:
        u = urlsplit(str(r.url))
        assert r.headers["sec"] == "qr-token-1"
        if u.path == "/api/ariel/searches":
            q = parse_qs(u.query)["query_expression"][0]
            seen["searches"].append(q)
            if any(b in q for b in bad):
                return httpx.Response(422, json={"code": 2000, "message": "The query_expression contains invalid AQL syntax."})
            return httpx.Response(201, json={"search_id": f"id-{len(seen['searches'])}", "status": "WAIT"})
        if u.path.startswith("/api/ariel/searches/"):
            seen["cancelled"].append((u.path, parse_qs(u.query)))
            return httpx.Response(200, json={})
        return httpx.Response(404)
    return handler, seen


def test_qradar_only_checks_the_search_text_and_never_claims_a_created_rule(client, fake_ai, fs, questions, monkeypatch, lab):
    rid = confirmed(client, fake_ai, fs, "qradar")
    client.post(f"/reports/{rid}/convert")
    handler, seen = qradar_server()
    fake(monkeypatch, handler)
    r = client.post(f"/reports/{rid}/deploy/qradar", json={"url": "https://192.168.1.40", "token": "qr-token-1", "confirm": True}).json()
    assert r["status"] == "validated_only" and "Nothing was created" in r["message"]
    assert len(seen["searches"]) == 2 and all(s.upper().startswith("SELECT") for s in seen["searches"])
    assert len(seen["cancelled"]) == 2 and seen["cancelled"][0][1] == {"status": ["CANCELED"]}
    no_secret_anywhere(r, json.dumps(history(client, rid)[0]), "qr-token-1")


def test_qradar_invalid_aql_is_reported_per_search(client, fake_ai, fs, questions, monkeypatch, lab):
    rid = confirmed(client, fake_ai, fs, "qradar")
    client.post(f"/reports/{rid}/convert")
    handler, seen = qradar_server(bad=("FROM",))
    fake(monkeypatch, handler)
    r = client.post(f"/reports/{rid}/deploy/qradar", json={"url": "https://192.168.1.40", "token": "qr-token-1", "confirm": True}).json()
    assert r["status"] == "failed" and "invalid AQL syntax" in r["message"]


def test_qradar_search_extractor_reads_the_export_text():
    text = "# ThreatBridge QRadar searches\n\n# ATT&CK: T1110 Brute Force\n# Copy only the SELECT line below.\nSELECT sourceip FROM events WHERE x = 1\n"
    assert qradar.searches_from_text(text) == [("ATT&CK: T1110 Brute Force", "SELECT sourceip FROM events WHERE x = 1")]


# ---------------- shared rules ----------------

@pytest.mark.parametrize("siem,url,body", [
    ("splunk", "splunk", {"url": SPLUNK_URL, "username": "a", "password": PW}),
    ("elastic", "elastic", {"url": "https://192.168.1.30:5601", "username": "a", "password": PW}),
    ("qradar", "qradar", {"url": "https://192.168.1.40", "token": "qr-token-1"}),
])
def test_every_deploy_needs_the_tick_current_rules_and_a_safe_address(client, fake_ai, fs, questions, monkeypatch, siem, url, body):
    rid = confirmed(client, fake_ai, fs, siem)
    calls = fake(monkeypatch, lambda r: httpx.Response(500))
    # not converted yet
    assert client.post(f"/reports/{rid}/deploy/{url}", json={**body, "confirm": True}).json()["detail"]["code"] == "nothing_to_deploy"
    client.post(f"/reports/{rid}/convert")
    # no tick
    assert client.post(f"/reports/{rid}/deploy/{url}", json=body).json()["detail"]["code"] == "not_confirmed_deploy"
    # private address while the lab switch is off: refused, recorded as blocked, nothing sent
    r = client.post(f"/reports/{rid}/deploy/{url}", json={**body, "confirm": True})
    assert r.status_code == 400 and r.json()["detail"]["code"] == "unsafe_target" and not calls
    assert history(client, rid)[0]["status"] == "blocked" and history(client, rid)[0]["target_kind"] == siem
    # loopback and the cloud metadata address are refused even with the lab switch on
    get_settings().deploy_allow_private_targets = True
    try:
        for ip in ("127.0.0.1", "169.254.169.254"):
            r = client.post(f"/reports/{rid}/deploy/{url}", json={**body, "url": f"https://{ip}:8089", "confirm": True})
            assert r.status_code == 400 and r.json()["detail"]["code"] == "unsafe_target"
        # unknown fields are refused
        assert client.post(f"/reports/{rid}/deploy/{url}", json={**body, "confirm": True, "evil": 1}).status_code == 422
    finally:
        get_settings().deploy_allow_private_targets = False
    assert not calls


def test_a_report_for_another_siem_cannot_be_sent_here(client, fake_ai, fs, questions):
    rid = confirmed(client, fake_ai, fs, "splunk")
    client.post(f"/reports/{rid}/convert")
    r = client.post(f"/reports/{rid}/deploy/elastic", json={"url": "https://192.168.1.30:5601", "username": "a", "password": PW, "confirm": True})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "wrong_siem"


def test_outdated_rules_are_never_deployed(client, fake_ai, fs, questions, monkeypatch, lab):
    rid = confirmed(client, fake_ai, fs, "splunk")
    client.post(f"/reports/{rid}/convert")
    one = next(r for r in client.get(f"/reports/{rid}/rules").json()["rules"] if r["status"] == "ready")
    client.patch(f"/rules/{one['id']}", json={"scope": "HOST-A"})
    calls = fake(monkeypatch, lambda r: httpx.Response(500))
    r = client.post(f"/reports/{rid}/deploy/splunk", json={"url": SPLUNK_URL, "username": "a", "password": PW, "confirm": True})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "outdated" and not calls


def test_an_unreachable_server_is_a_plain_failure(client, fake_ai, fs, questions, monkeypatch, lab):
    rid = confirmed(client, fake_ai, fs, "splunk")
    client.post(f"/reports/{rid}/convert")

    def boom(r):
        raise httpx.ConnectError("refused")
    fake(monkeypatch, boom)
    r = client.post(f"/reports/{rid}/deploy/splunk", json={"url": SPLUNK_URL, "username": "a", "password": PW, "confirm": True}).json()
    assert r["status"] == "failed" and "Cannot connect to Splunk" in r["message"]
