"""Part 6c: the zip of everything, the deployment record, and hardening (headers, rate limit, error handler)."""
import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.core import hardening
from app.core.db import get_engine
from tests.test_part3 import fq  # noqa: F401
from tests.test_part4 import fs, questions  # noqa: F401
from tests.test_part4b import fw  # noqa: F401
from tests.test_part4b2 import PASSWORD, URL, converted, deploy, mgr  # noqa: F401
from tests.test_part6 import attacker_report


def unzip(r):
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    return z, {n: z.read(n).decode() for n in z.namelist()}


# ---------- the zip of everything ----------

def test_the_bundle_holds_every_current_part_and_names_what_is_left_out(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai)
    client.post(f"/reports/{rid}/playbooks/generate")
    z, files = unzip(client.get(f"/reports/{rid}/bundle.zip"))
    assert any(n.startswith("playbooks/") and not n.endswith("README.txt") for n in files)
    readme = files["README.txt"]
    assert "Playbooks (playbooks/)" in readme and "DRAFT" in readme
    for left in ("Sigma rules", "SIEM rules", "YARA rules"):  # never left out silently
        assert f"- {left}:" in readme.split("NOT in this zip")[1]
    assert "<FILL_IN:" in "".join(files.values()) and "gsk_" not in "".join(files.values())


def test_the_bundle_has_sigma_and_siem_rules_with_the_same_files_as_the_separate_downloads(client, fake_ai, fs, questions, fw):
    rid, data = converted(client, fake_ai, fs)
    z, files = unzip(client.get(f"/reports/{rid}/bundle.zip"))
    assert any(n.startswith("sigma/") and n.endswith(".yml") for n in files)
    assert files["siem_rules/threatbridge_wazuh_rules.xml"] == data["xml_all"]
    sep = zipfile.ZipFile(io.BytesIO(client.get(f"/reports/{rid}/siem-rules/download.zip").content))
    for n in sep.namelist():
        assert files[f"siem_rules/{n}"] == sep.read(n).decode()
    assert "- Sigma rules (sigma/)" in files["README.txt"] and "- SIEM rules (siem_rules/)" in files["README.txt"]


def test_an_outdated_part_is_left_out_with_its_reason_not_shipped_stale(client, fake_ai, fs, questions, fw):
    rid, _ = converted(client, fake_ai, fs)
    rule = client.get(f"/reports/{rid}/rules").json()["rules"][0]  # a Sigma edit makes the converted SIEM rule outdated
    client.patch(f"/rules/{rule['id']}", json={"values": {rule["values"][0]["path"]: rule["values"][0]["text"] + "x"}})
    z, files = unzip(client.get(f"/reports/{rid}/bundle.zip"))
    assert not any(n.startswith("siem_rules/") and n.endswith(".xml") for n in files)
    assert "- SIEM rules:" in files["README.txt"].split("NOT in this zip")[1] and any(n.startswith("sigma/") for n in files)


def test_nothing_to_bundle_is_a_clear_409_and_an_unknown_report_is_404(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai)
    r = client.get(f"/reports/{rid}/bundle.zip")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "nothing_to_download"
    assert client.get("/reports/does-not-exist/bundle.zip").status_code == 404


def test_the_bundle_file_names_are_safe(client, fake_ai, fs, questions, fw):
    rid, _ = converted(client, fake_ai, fs)
    _, files = unzip(client.get(f"/reports/{rid}/bundle.zip"))
    for n in files:
        assert ".." not in n and not n.startswith("/") and "\\" not in n


# ---------- the deployment record ----------

def test_no_deploys_means_an_empty_record(client, fake_ai, fs, questions, fw):
    rid, _ = converted(client, fake_ai, fs)
    assert client.get(f"/reports/{rid}/deployments").json()["items"] == []


def test_a_deploy_is_recorded_without_any_secret(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    out = deploy(client, rid, restart=True).json()
    rec = client.get(f"/reports/{rid}/deployments").json()
    assert len(rec["items"]) == 1
    row = rec["items"][0]
    assert row["status"] == "restarted" and row["target_host"] == "192.168.1.10:55000" and row["restart_requested"] is True
    assert row["rule_ids"] == out["rule_ids"] and row["steps"] == out["steps"] and row["tls_verified"] is True and row["at"]
    blob = json.dumps(rec)
    for secret in (PASSWORD, "JWT.TOKEN", "Basic ", "wazuh-wui"):
        assert secret not in blob


def test_failed_and_blocked_deploys_are_recorded_too_newest_first(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    mgr.login = "refused"
    deploy(client, rid)
    r = deploy(client, rid, url="https://169.254.169.254:55000")
    assert r.json()["detail"]["code"] == "unsafe_target"
    items = client.get(f"/reports/{rid}/deployments").json()["items"]
    assert [i["status"] for i in items] == ["blocked", "failed"]
    assert items[0]["target_host"] == "169.254.169.254:55000" and PASSWORD not in json.dumps(items)


def test_a_url_with_a_password_in_it_never_reaches_the_record(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    deploy(client, rid, url="https://admin:hunter2@192.168.1.10:55000/path?token=abc")
    blob = json.dumps(client.get(f"/reports/{rid}/deployments").json())
    for secret in ("hunter2", "admin", "token=abc", "/path"):
        assert secret not in blob


def test_a_request_refused_before_the_attempt_is_not_recorded(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    client.post(f"/reports/{rid}/deploy/wazuh", json={"url": URL, "username": "u", "password": PASSWORD, "confirm": False})
    assert client.get(f"/reports/{rid}/deployments").json()["items"] == []


# ---------- hardening ----------

def test_every_reply_carries_the_safe_headers_and_errors_do_not_cache(client):
    r = client.get("/health")
    for k, v in hardening.HEADERS.items():
        assert r.headers[k] == v
    assert client.get("/reports/nope").headers["cache-control"] == "no-store"


def test_downloads_keep_their_own_content_type_options(client, fake_ai, fq):
    rid = attacker_report(client, fake_ai)
    client.post(f"/reports/{rid}/playbooks/generate")
    r = client.get(f"/reports/{rid}/playbooks/download.zip")
    assert r.headers["x-content-type-options"] == "nosniff" and "attachment" in r.headers["content-disposition"]


def test_limiter_counts_per_client_and_per_kind_and_forgets_after_the_window():
    lim = hardening.Limiter(normal=3, heavy=1, window=60)
    assert [lim.allow("a", False, now=0)[0] for _ in range(4)] == [True, True, True, False]
    assert lim.allow("b", False, now=0)[0] is True  # another client has its own budget
    assert lim.allow("a", True, now=0)[0] is True and lim.allow("a", True, now=1) == (False, 60)
    assert lim.allow("a", False, now=61)[0] is True  # the window passed
    off = hardening.Limiter(normal=0, heavy=0)
    assert all(off.allow("a", True)[0] for _ in range(1000))


def test_which_calls_are_heavy():
    assert hardening.is_heavy("POST", "/reports") and hardening.is_heavy("POST", "/reports/x/generate")
    assert hardening.is_heavy("POST", "/reports/x/convert") and hardening.is_heavy("POST", "/reports/x/deploy/wazuh")
    assert hardening.is_heavy("POST", "/reports/x/yara/generate") and hardening.is_heavy("POST", "/reports/x/playbooks/generate")
    assert not hardening.is_heavy("GET", "/reports/x/generate") and not hardening.is_heavy("GET", "/reports")
    assert not hardening.is_heavy("PATCH", "/rules/x") and not hardening.is_heavy("POST", "/reports/x/confirm-findings")


@pytest.fixture()
def tight(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/t.db")
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "d"))
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "5")
    monkeypatch.setenv("RATE_LIMIT_HEAVY_PER_MINUTE", "2")
    get_settings.cache_clear()
    get_engine.cache_clear()
    from app.main import create_app
    app = create_app()

    @app.get("/boom")
    def boom():
        raise RuntimeError("secret detail: password=hunter2")

    with TestClient(app, raise_server_exceptions=False) as c:
        yield c
    get_settings.cache_clear()
    get_engine.cache_clear()


def test_too_many_calls_get_429_with_a_wait_time_and_still_the_cors_headers(tight):
    origin = {"Origin": "http://localhost:3000"}
    codes = [tight.get("/health", headers=origin).status_code for _ in range(7)]
    assert codes[:5] == [200] * 5 and codes[5:] == [429, 429]
    r = tight.get("/health", headers=origin)
    assert r.json()["detail"]["code"] == "rate_limited" and int(r.headers["retry-after"]) >= 1
    assert r.headers["access-control-allow-origin"] == "http://localhost:3000" and r.headers["x-frame-options"] == "DENY"


def test_heavy_calls_have_a_smaller_budget_and_preflight_is_free(tight):
    for _ in range(10):
        assert tight.options("/reports", headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "POST"}).status_code == 200
    codes = [tight.post("/reports", data={}).status_code for _ in range(3)]
    assert codes[2] == 429 and codes[0] != 429 and codes[1] != 429


def test_an_unexpected_error_gives_a_fixed_message_and_leaks_nothing(tight):
    r = tight.get("/boom")
    assert r.status_code == 500 and r.json()["detail"]["code"] == "server_error"
    assert "hunter2" not in r.text and "RuntimeError" not in r.text and "Traceback" not in r.text


def test_the_normal_suite_is_not_limited_by_default(client):
    assert [client.get("/health").status_code for _ in range(50)] == [200] * 50

