"""Deploy the checked rule file to a Wazuh manager through its API (Part 4b step 2).

Order, and why:
 1. log in (username and password -> short-lived token). The password is used once and never stored or logged.
 2. read the current file of the same name, as a backup.
 3. upload the new file with overwrite (Wazuh refuses files that are not well-formed XML).
 4. VALIDATE the manager's whole configuration. If it fails, put the backup back (or delete the new file) and stop.
 5. restart the manager ONLY if validation passed AND the user asked for it.
Every answer is a real status, never a bare "success". All Wazuh calls are from memory of the 4.x API and have only run
against fake responses: they are on the lab checklist.
"""
import ssl
from dataclasses import dataclass, field

import httpx

from app.config import get_settings
from app.deploy.guard import Target

FILE_NAME = "threatbridge_rules.xml"
TIMEOUT = httpx.Timeout(connect=10.0, read=60.0, write=30.0, pool=10.0)
_transport = None  # tests put an httpx.MockTransport here


class DeployError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


@dataclass
class Result:
    status: str = "failed"  # restarted | uploaded_validated | rolled_back | needs_manual | failed
    message: str = ""
    steps: list = field(default_factory=list)
    tls_verified: bool = True
    file_name: str = FILE_NAME

    def step(self, name: str, ok: bool, note: str = "") -> None:
        self.steps.append({"name": name, "ok": ok, "note": note})


def _verify():
    s = get_settings()
    if s.wazuh_allow_insecure_tls:
        return False
    if s.wazuh_ca_bundle.strip():
        try:
            return ssl.create_default_context(cafile=s.wazuh_ca_bundle.strip())
        except (OSError, ssl.SSLError):
            raise DeployError("The certificate file set in WAZUH_CA_BUNDLE cannot be read.") from None
    return True


def _clean(text: str, limit: int = 300) -> str:
    return " ".join(str(text).split())[:limit]


def _why(resp: httpx.Response) -> str:
    """A short, safe reason from a Wazuh error reply (never the whole body)."""
    try:
        d = resp.json()
        return _clean(d.get("detail") or d.get("title") or d.get("message") or "")
    except Exception:
        return ""


class _Api:
    def __init__(self, target: Target, verify):
        kw = {"verify": verify, "timeout": TIMEOUT, "follow_redirects": False}
        if _transport is not None:
            kw["transport"] = _transport
        self.target = target
        self.client = httpx.Client(base_url=target.pinned_base, headers={"Host": f"{target.host}:{target.port}"}, **kw)
        self.token: str | None = None

    def call(self, method: str, path: str, **kw) -> httpx.Response:
        headers = dict(kw.pop("headers", {}))
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        ext = {} if self.target.host_is_ip else {"sni_hostname": self.target.host}
        try:
            return self.client.request(method, path, headers=headers, extensions=ext, **kw)
        except httpx.TimeoutException:
            raise DeployError("The Wazuh API did not answer in time.") from None
        except httpx.HTTPError as e:
            if "CERTIFICATE" in str(e).upper() or "SSL" in str(e).upper():
                raise DeployError("The manager's certificate was not accepted. Set WAZUH_CA_BUNDLE to its certificate file "
                                  "(or, on a lab only, WAZUH_ALLOW_INSECURE_TLS=true).") from None
            if isinstance(e, httpx.ConnectError):
                raise DeployError("Cannot connect to the Wazuh API. Check the address, the port (usually 55000) and that it is reachable.") from None
            raise DeployError("The call to the Wazuh API failed.") from None

    def close(self) -> None:
        self.client.close()


def _ok(resp: httpx.Response) -> bool:
    """Wazuh answers 200 with {"error": 0, data: {failed_items: []}} on success."""
    if resp.status_code != 200:
        return False
    try:
        d = resp.json()
    except Exception:
        return False
    if d.get("error", 0) != 0:
        return False
    return not (d.get("data") or {}).get("failed_items")


def _validation(resp: httpx.Response) -> tuple[bool, str]:
    if resp.status_code != 200:
        return False, _why(resp) or f"The manager answered {resp.status_code}."
    try:
        d = resp.json()
    except Exception:
        return False, "The manager's validation answer was not understood."
    data = d.get("data") or {}
    items = data.get("affected_items") or []
    bad = [i for i in items if str(i.get("status", "")).upper() != "OK"]
    if d.get("error", 0) != 0 or data.get("failed_items") or bad or not items:
        detail = _clean((bad[0].get("details") if bad else "") or d.get("message") or "The manager did not report OK.")
        return False, detail
    return True, ""


def deploy(target: Target, username: str, password: str, xml: str, *, restart: bool) -> Result:
    res = Result()
    api = None
    try:
        verify = _verify()
        res.tls_verified = verify is not False
        api = _Api(target, verify)
        # 1. log in
        r = api.call("POST", "/security/user/authenticate", params={"raw": "true"}, auth=(username, password))
        if r.status_code in (401, 403):
            res.step("Log in", False, "The user name or password was refused.")
            res.message = "Wazuh refused the user name or password. Nothing was changed."
            return res
        token = r.text.strip().strip('"') if r.status_code == 200 else ""
        if not token:
            res.step("Log in", False, _why(r) or f"The manager answered {r.status_code}.")
            res.message = "Could not log in to the Wazuh API. Nothing was changed."
            return res
        api.token = token
        res.step("Log in", True)
        # 2. backup of an existing file of the same name
        path = f"/rules/files/{FILE_NAME}"
        r = api.call("GET", path, params={"raw": "true"})
        if r.status_code == 200:
            backup: str | None = r.text
            res.step("Back up the existing file", True, "A file with this name already exists and will be replaced.")
        elif r.status_code in (400, 404):
            backup = None
            res.step("Back up the existing file", True, "No file with this name yet.")
        else:
            res.step("Back up the existing file", False, _why(r) or f"The manager answered {r.status_code}.")
            res.message = "Could not read the existing rule file, so nothing was changed."
            return res
        # 3. upload
        r = api.call("PUT", path, params={"overwrite": "true"}, content=xml.encode("utf-8"),
                     headers={"Content-Type": "application/octet-stream"})
        if not _ok(r):
            res.step("Upload the rule file", False, _why(r) or "The manager did not accept the file.")
            res.message = "Wazuh did not accept the rule file. It was not changed."
            return res
        res.step("Upload the rule file", True)
        # 4. validate; roll back on failure
        r = api.call("GET", "/manager/configuration/validation")
        valid, why = _validation(r)
        if not valid:
            res.step("Validate the configuration", False, why)
            rb = api.call("PUT", path, params={"overwrite": "true"}, content=backup.encode("utf-8"),
                          headers={"Content-Type": "application/octet-stream"}) if backup is not None else api.call("DELETE", path)
            if _ok(rb):
                res.step("Roll back", True, "The previous file was put back." if backup is not None else "The new file was removed.")
                res.status = "rolled_back"
                res.message = "Wazuh's validation failed, so the change was undone and Wazuh was not restarted."
            else:
                res.step("Roll back", False, _why(rb) or "The manager did not accept the roll back.")
                res.status = "needs_manual"
                res.message = (f"Validation failed and the roll back also failed. Remove or fix {FILE_NAME} in the manager's "
                               "rules folder by hand BEFORE restarting Wazuh. Wazuh was not restarted.")
            return res
        res.step("Validate the configuration", True)
        res.status = "uploaded_validated"
        # 5. restart only when asked
        if not restart:
            res.message = "The rule file is uploaded and Wazuh's validation passed. Wazuh was not restarted: the rules start working after a restart."
            return res
        r = api.call("PUT", "/manager/restart")
        if _ok(r):
            res.step("Restart the manager", True)
            res.status = "restarted"
            res.message = "The rule file is uploaded, validated, and Wazuh was restarted."
        else:
            res.step("Restart the manager", False, _why(r) or "The manager did not accept the restart.")
            res.status = "needs_manual"
            res.message = "The rule file is uploaded and valid, but the restart request failed. Restart Wazuh by hand."
        return res
    except DeployError as e:
        res.step("Wazuh API", False, e.message)
        if res.status == "uploaded_validated":
            res.status = "needs_manual"
            res.message = e.message + " The rule file is uploaded and valid. Restart Wazuh by hand."
        elif res.status == "failed":
            changed = any(s["name"] == "Upload the rule file" and s["ok"] for s in res.steps)
            res.status = "needs_manual" if changed else "failed"
            res.message = (e.message + (f" The file may already be uploaded: check {FILE_NAME} in the manager's rules folder." if changed else " Nothing was changed."))
        return res
    finally:
        if api is not None:
            api.close()
