"""Part 4b step 2: downloads, the address guard and the Wazuh deploy. The manager is FAKE (httpx.MockTransport)."""
import io
import json
import zipfile

import httpx
import pytest

from app.config import get_settings
from app.deploy import guard, wazuh as wd
from tests.test_part4 import fs, questions, ready_report  # noqa: F401
from tests.test_part4b import confirmed, fw  # noqa: F401

URL = "https://192.168.1.10:55000"
PASSWORD = "S3cret-Pass!"


# ---------- the address guard ----------

def pub(host, port, type=None):
    return [(2, 1, 6, "", ("8.8.8.8", port))]


@pytest.mark.parametrize("url", [
    "http://192.168.1.10:55000", "ftp://x.example", "https://user:pw@wazuh.example:55000", "https://wazuh.example/api",
    "https://wazuh.example:55000?x=1", "https://", "not a url", "https://wazuh.example:99999", "",
])
def test_bad_shapes_are_refused(url):
    with pytest.raises(guard.UnsafeTarget):
        guard.check_target(url, allow_private=True, resolver=pub)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "169.254.169.254", "0.0.0.0", "[::1]", "[::ffff:127.0.0.1]",
                                  "224.0.0.1", "[fe80::1]"])
def test_loopback_metadata_and_friends_are_always_blocked(host):
    def res(h, port, type=None):
        return [(2, 1, 6, "", ({"localhost": "127.0.0.1"}.get(h, h), port))]
    with pytest.raises(guard.UnsafeTarget):
        guard.check_target(f"https://{host}:55000", allow_private=True, resolver=res)


def test_private_addresses_need_the_operator_switch():
    with pytest.raises(guard.UnsafeTarget) as e:
        guard.check_target(URL, allow_private=False)
    assert "WAZUH_ALLOW_PRIVATE_TARGETS" in e.value.message
    t = guard.check_target(URL, allow_private=True)
    assert t.ip == "192.168.1.10" and t.port == 55000 and t.host_is_ip and t.pinned_base == "https://192.168.1.10:55000"
    for ip in ("10.1.1.2", "172.16.0.5", "[fd00::5]", "100.64.0.1"):
        with pytest.raises(guard.UnsafeTarget):
            guard.check_target(f"https://{ip}:55000", allow_private=False)


def test_names_are_resolved_and_every_answer_is_checked_then_pinned():
    t = guard.check_target("https://wazuh.example:55000", allow_private=False, resolver=pub)
    assert t.ip == "8.8.8.8" and not t.host_is_ip
    mixed = lambda h, p, type=None: [(2, 1, 6, "", ("8.8.8.8", p)), (2, 1, 6, "", ("127.0.0.1", p))]  # noqa: E731
    with pytest.raises(guard.UnsafeTarget):
        guard.check_target("https://wazuh.example:55000", allow_private=True, resolver=mixed)
    def gone(h, p, type=None):
        raise OSError("nope")
    with pytest.raises(guard.UnsafeTarget) as e:
        guard.check_target("https://wazuh.example", allow_private=True, resolver=gone)
    assert "could not be found" in e.value.message


# ---------- downloads ----------

def converted(client, fake_ai, fs):
    rid = confirmed(client, fake_ai, fs)
    return rid, client.post(f"/reports/{rid}/convert").json()


def test_downloads_give_the_same_xml_as_the_page(client, fake_ai, fs, questions, fw):
    rid, data = converted(client, fake_ai, fs)
    r = client.get(f"/reports/{rid}/siem-rules/download")
    assert r.status_code == 200 and r.text == data["xml_all"]
    assert "attachment" in r.headers["content-disposition"] and r.headers["x-content-type-options"] == "nosniff"
    one = data["items"][0]
    r = client.get(f"/siem-rules/{one['id']}/download")
    assert r.text == one["xml"] and f"threatbridge_{one['technique_id']}_" in r.headers["content-disposition"]
    z = zipfile.ZipFile(io.BytesIO(client.get(f"/reports/{rid}/siem-rules/download.zip").content))
    names = z.namelist()
    assert "README.txt" in names and "threatbridge_wazuh_rules.xml" in names
    assert z.read("threatbridge_wazuh_rules.xml").decode() == data["xml_all"]
    assert len([n for n in names if n.startswith("by_finding/")]) == len(data["items"])
    assert b"UNTESTED" in z.read("README.txt")


def test_downloads_refuse_when_nothing_current(client, fake_ai, fs, questions, fw):
    rid = confirmed(client, fake_ai, fs)
    assert client.get(f"/reports/{rid}/siem-rules/download").json()["detail"]["code"] == "nothing_to_download"
    assert client.get("/siem-rules/nope/download").status_code == 404
    client.post(f"/reports/{rid}/convert")
    client.put(f"/reports/{rid}/siem-settings", json={"wazuh_rule_id_start": 119999})
    assert client.get(f"/reports/{rid}/siem-rules/download.zip").json()["detail"]["code"] == "id_range"


# ---------- the deploy, against a fake manager ----------

class Manager:
    def __init__(self):
        self.calls, self.puts, self.auth_headers, self.bearers = [], [], [], []
        self.file = None
        self.login = "ok"
        self.upload_ok = True
        self.valid = True
        self.rollback_ok = True
        self.restart_ok = True

    def __call__(self, req: httpx.Request) -> httpx.Response:
        m, p = req.method, req.url.path
        self.calls.append(f"{m} {p}")
        if p == "/security/user/authenticate":
            self.auth_headers.append(req.headers.get("authorization", ""))
            return httpx.Response(401 if self.login == "refused" else 200, text="" if self.login == "refused" else "JWT.TOKEN.VALUE")
        self.bearers.append(req.headers.get("authorization"))
        ok = httpx.Response(200, json={"error": 0, "data": {"affected_items": ["x"], "failed_items": []}})
        if p == "/rules/files/threatbridge_rules.xml":
            if m == "GET":
                return httpx.Response(200, text=self.file) if self.file is not None else httpx.Response(404, json={"title": "Not found"})
            if m == "PUT":
                body = req.content.decode()
                self.puts.append(body)
                is_rollback = self.file is not None and body == self.file
                if (is_rollback and not self.rollback_ok) or (not is_rollback and not self.upload_ok):
                    return httpx.Response(200, json={"error": 1, "data": {"failed_items": [{"error": {"code": 1113}}]}})
                return ok
            if m == "DELETE":
                return ok if self.rollback_ok else httpx.Response(500, json={"title": "Internal"})
        if p == "/manager/configuration/validation":
            st = "OK" if self.valid else "KO"
            return httpx.Response(200, json={"error": 0, "data": {"affected_items": [
                {"name": "wazuh-manager", "status": st, "details": "" if self.valid else "Invalid rule id 100101"}], "failed_items": []}})
        if p == "/manager/restart":
            return ok if self.restart_ok else httpx.Response(500, json={"title": "Restart failed"})
        return httpx.Response(404)


@pytest.fixture()
def mgr(monkeypatch, client):
    get_settings().wazuh_allow_private_targets = True
    m = Manager()
    monkeypatch.setattr(wd, "_transport", httpx.MockTransport(m))
    return m


def body(**kw):
    return {"url": URL, "username": "wazuh-wui", "password": PASSWORD, "confirm": True, **kw}


def deploy(client, rid, **kw):
    return client.post(f"/reports/{rid}/deploy/wazuh", json=body(**kw))


def test_happy_path_uploads_and_validates_but_does_not_restart_unless_asked(client, fake_ai, fs, questions, fw, mgr):
    rid, data = converted(client, fake_ai, fs)
    r = deploy(client, rid)
    out = r.json()
    assert r.status_code == 200 and out["status"] == "uploaded_validated" and not out["restart_requested"]
    assert mgr.calls == ["POST /security/user/authenticate", "GET /rules/files/threatbridge_rules.xml",
                         "PUT /rules/files/threatbridge_rules.xml", "GET /manager/configuration/validation"]
    assert mgr.puts == [data["xml_all"]] and mgr.bearers[0] == "Bearer JWT.TOKEN.VALUE"
    assert mgr.auth_headers[0].startswith("Basic ") and out["rule_ids"] == [100100, 100101] and out["tls_verified"]
    assert PASSWORD not in json.dumps(out) and "JWT.TOKEN" not in json.dumps(out) and "Basic" not in json.dumps(out)
    assert all(s["ok"] for s in out["steps"])


def test_restart_happens_only_when_asked_and_valid(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    out = deploy(client, rid, restart=True).json()
    assert out["status"] == "restarted" and mgr.calls[-1] == "PUT /manager/restart"


def test_failed_validation_rolls_back_and_never_restarts(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    mgr.valid = False
    out = deploy(client, rid, restart=True).json()
    assert out["status"] == "rolled_back" and "PUT /manager/restart" not in mgr.calls
    assert mgr.calls[-1] == "DELETE /rules/files/threatbridge_rules.xml"  # there was no old file
    assert "Invalid rule id" in json.dumps(out)


def test_failed_validation_puts_the_old_file_back(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    mgr.file, mgr.valid = "<group name='old'/>", False
    out = deploy(client, rid).json()
    assert out["status"] == "rolled_back" and mgr.puts[-1] == "<group name='old'/>"


def test_a_failed_roll_back_says_fix_it_by_hand_and_does_not_restart(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    mgr.valid, mgr.rollback_ok = False, False
    out = deploy(client, rid, restart=True).json()
    assert out["status"] == "needs_manual" and "BEFORE restarting" in out["message"] and "PUT /manager/restart" not in mgr.calls


def test_a_refused_login_changes_nothing(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    mgr.login = "refused"
    out = deploy(client, rid).json()
    assert out["status"] == "failed" and mgr.calls == ["POST /security/user/authenticate"] and "Nothing was changed" in out["message"]


def test_a_refused_upload_is_failed_with_no_validation_or_restart(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    mgr.upload_ok = False
    out = deploy(client, rid, restart=True).json()
    assert out["status"] == "failed" and all("validation" not in c and "restart" not in c for c in mgr.calls)


def test_a_failed_restart_is_needs_manual(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    mgr.restart_ok = False
    out = deploy(client, rid, restart=True).json()
    assert out["status"] == "needs_manual" and "Restart Wazuh by hand" in out["message"]


def test_an_unreachable_manager_is_failed(client, fake_ai, fs, questions, fw, monkeypatch):
    get_settings().wazuh_allow_private_targets = True
    def boom(req):
        raise httpx.ConnectError("no route")
    monkeypatch.setattr(wd, "_transport", httpx.MockTransport(boom))
    rid, _ = converted(client, fake_ai, fs)
    out = deploy(client, rid).json()
    assert out["status"] == "failed" and "Cannot connect" in json.dumps(out)


def test_deploy_is_guarded_before_any_call(client, fake_ai, fs, questions, fw, mgr):
    rid = confirmed(client, fake_ai, fs)
    assert deploy(client, rid).json()["detail"]["code"] == "nothing_to_download"  # not converted yet
    client.post(f"/reports/{rid}/convert")
    assert client.post(f"/reports/{rid}/deploy/wazuh", json=body(confirm=False)).json()["detail"]["code"] == "not_confirmed_deploy"
    for bad_url in ("https://127.0.0.1:55000", "https://169.254.169.254", "http://192.168.1.10:55000", "https://u:p@192.168.1.10"):
        assert deploy(client, rid, url=bad_url).json()["detail"]["code"] == "unsafe_target"
    get_settings().wazuh_allow_private_targets = False
    assert deploy(client, rid).json()["detail"]["code"] == "unsafe_target"
    assert mgr.calls == []
    # extra fields are refused and the password is never echoed in an error
    r = client.post(f"/reports/{rid}/deploy/wazuh", json=body(verify=False))
    assert r.status_code == 422 and PASSWORD not in r.text


def test_outdated_rules_block_the_deploy(client, fake_ai, fs, questions, fw, mgr):
    rid, data = converted(client, fake_ai, fs)
    client.put(f"/reports/{rid}/siem-settings", json={"wazuh_rule_id_start": 100100})
    rid2 = rid
    # a Sigma edit makes the Wazuh rule outdated
    rule = client.get(f"/reports/{rid2}/rules").json()["rules"][0]
    path = rule["values"][0]["path"]
    client.patch(f"/rules/{rule['id']}", json={"values": {path: rule["values"][0]["text"] + "x"}})
    assert deploy(client, rid2).status_code == 409
    assert mgr.calls == []


def test_tls_is_checked_by_default_and_the_result_says_when_it_is_not(client, fake_ai, fs, questions, fw, mgr):
    rid, _ = converted(client, fake_ai, fs)
    assert deploy(client, rid).json()["tls_verified"] is True
    get_settings().wazuh_allow_insecure_tls = True
    assert deploy(client, rid).json()["tls_verified"] is False


def test_a_rejected_certificate_gets_a_clear_message(client, fake_ai, fs, questions, fw, monkeypatch):
    get_settings().wazuh_allow_private_targets = True
    def boom(req):
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] self-signed certificate")
    monkeypatch.setattr(wd, "_transport", httpx.MockTransport(boom))
    rid, _ = converted(client, fake_ai, fs)
    out = deploy(client, rid).json()
    assert out["status"] == "failed" and "WAZUH_CA_BUNDLE" in json.dumps(out)
