"""Shared parts of the Splunk, Elastic, Sentinel and QRadar deploys.

Every call is HTTPS, with the TLS certificate checked, no redirects followed, and (for addresses the user typed) the connection pinned
to the address the guard checked. Passwords, API keys and tokens are used for one deploy and never stored, logged or returned.
Statuses (plan section 4): created | validated_only | needs_manual | failed (and `blocked` when the guard refused the address).
All product calls were written from the vendors' official API pages and have only run against fake servers: see the lab checks.
"""
import ssl
from dataclasses import dataclass, field

import httpx

from app.config import get_settings
from app.deploy.guard import Target

TIMEOUT = httpx.Timeout(connect=10.0, read=60.0, write=30.0, pool=10.0)
transport = None  # tests put an httpx.MockTransport here


class DeployError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


@dataclass
class Result:
    status: str = "failed"
    message: str = ""
    steps: list = field(default_factory=list)
    tls_verified: bool = True
    file_name: str = ""
    names: list = field(default_factory=list)  # rule or search names that were created, updated or checked

    def step(self, name: str, ok: bool, note: str = "") -> None:
        self.steps.append({"name": name, "ok": ok, "note": note})


def allow_private() -> bool:
    s = get_settings()
    return s.deploy_allow_private_targets or s.wazuh_allow_private_targets


def verify():
    s = get_settings()
    if s.deploy_allow_insecure_tls or s.wazuh_allow_insecure_tls:
        return False
    bundle = (s.deploy_ca_bundle or s.wazuh_ca_bundle).strip()
    if bundle:
        try:
            return ssl.create_default_context(cafile=bundle)
        except (OSError, ssl.SSLError):
            raise DeployError("The certificate file set in DEPLOY_CA_BUNDLE cannot be read.") from None
    return True


def clean(text, limit: int = 300) -> str:
    return " ".join(str(text).split())[:limit]


def why(resp: httpx.Response) -> str:
    """A short, safe reason from an error reply (never the whole body, never anything we sent)."""
    try:
        d = resp.json()
    except Exception:  # noqa: BLE001
        return ""
    if isinstance(d, dict):
        if isinstance(d.get("messages"), list) and d["messages"]:  # Splunk
            m = d["messages"][0]
            return clean(m.get("text", "") if isinstance(m, dict) else m)
        err = d.get("error")
        if isinstance(err, dict):  # Azure
            return clean(f"{err.get('code', '')} {err.get('message', '')}")
        for k in ("message", "detail", "error_description", "error", "reason"):
            if isinstance(d.get(k), str):
                return clean(d[k])
    return ""


class Api:
    """A client for an address the user typed: pinned to the checked IP, certificate name checked against what was typed."""

    def __init__(self, target: Target, product: str, headers: dict | None = None):
        kw = {"verify": verify(), "timeout": TIMEOUT, "follow_redirects": False}
        if transport is not None:
            kw["transport"] = transport
        self.target, self.product = target, product
        self.tls_verified = kw["verify"] is not False
        self.client = httpx.Client(base_url=target.pinned_base, headers={"Host": f"{target.host}:{target.port}", **(headers or {})}, **kw)

    def call(self, method: str, path: str, **kw) -> httpx.Response:
        ext = {} if self.target.host_is_ip else {"sni_hostname": self.target.host}
        try:
            return self.client.request(method, path, extensions=ext, **kw)
        except httpx.TimeoutException:
            raise DeployError(f"{self.product} did not answer in time.") from None
        except httpx.HTTPError as e:
            if "CERTIFICATE" in str(e).upper() or "SSL" in str(e).upper():
                raise DeployError("The certificate was not accepted. Set DEPLOY_CA_BUNDLE to its certificate file "
                                  "(or, on a lab only, DEPLOY_ALLOW_INSECURE_TLS=true).") from None
            if isinstance(e, httpx.ConnectError):
                raise DeployError(f"Cannot connect to {self.product}. Check the address and port and that it is reachable.") from None
            raise DeployError(f"The call to {self.product} failed.") from None

    def close(self) -> None:
        self.client.close()


class PublicApi:
    """A client for a fixed public host (Microsoft's login and management addresses). The host is ours, never the user's."""

    def __init__(self, base: str, product: str):
        kw = {"verify": True, "timeout": TIMEOUT, "follow_redirects": False}
        if transport is not None:
            kw["transport"] = transport
        self.product = product
        self.client = httpx.Client(base_url=base, **kw)

    def call(self, method: str, path: str, **kw) -> httpx.Response:
        try:
            return self.client.request(method, path, **kw)
        except httpx.TimeoutException:
            raise DeployError(f"{self.product} did not answer in time.") from None
        except httpx.HTTPError:
            raise DeployError(f"Cannot reach {self.product}. Check this server's internet access.") from None

    def close(self) -> None:
        self.client.close()


def finish(res: Result, done: list[str], failed: list[tuple[str, str]], *, ok_status: str, ok_msg: str, none_msg: str) -> Result:
    """One honest status from per-rule results: all good, partly done (needs a person), or nothing done."""
    res.names = done
    if done and not failed:
        res.status, res.message = ok_status, ok_msg
    elif done:
        res.status = "needs_manual"
        res.message = (f"{len(done)} done, {len(failed)} not. Fix these by hand: "
                       + "; ".join(f"{n} ({w})" for n, w in failed[:5]) + ("; ..." if len(failed) > 5 else "") + ".")
    else:
        res.status, res.message = "failed", none_msg + (" " + "; ".join(f"{n} ({w})" for n, w in failed[:3]) if failed else "")
    return res
