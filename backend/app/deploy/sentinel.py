"""Create the converted analytics rules in a Microsoft Sentinel workspace through the Azure management API.

Sources: Microsoft's REST API reference "Alert Rules - Create Or Update" (Microsoft.SecurityInsights, api-version 2025-09-01):
  PUT https://management.azure.com/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{ws}
      /providers/Microsoft.SecurityInsights/alertRules/{ruleId}?api-version=2025-09-01      body {"kind": "Scheduled", "properties": {...}}
and the OAuth 2.0 client credentials flow:
  POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token   client_id, client_secret, scope=https://management.azure.com/.default,
  grant_type=client_credentials  -> access_token (sent as a Bearer token).
Both hosts are fixed here, so the user cannot point this at another address. The client secret is used once and never stored.
Every rule is created disabled (enabled=false). The app registration needs the Microsoft Sentinel Contributor role on the workspace.
"""
import json
import re

from app.deploy.common import DeployError, PublicApi, Result, clean, finish, why

API_VERSION = "2025-09-01"
GUID = re.compile(r"^[0-9a-fA-F-]{36}$")
TENANT_RE = re.compile(r"^[A-Za-z0-9.-]{1,100}$")
RG_RE = re.compile(r"^[\w.()-]{1,90}$")
WS_RE = re.compile(r"^[A-Za-z0-9-]{1,63}$")
RULE_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
MAX_RULES = 50


def check_inputs(tenant: str, client_id: str, subscription: str, group: str, workspace: str) -> str | None:
    if not TENANT_RE.match(tenant):
        return "The tenant ID is not valid. Use the directory (tenant) ID, a GUID."
    if not GUID.match(client_id):
        return "The client ID is not valid. Use the application (client) ID, a GUID."
    if not GUID.match(subscription):
        return "The subscription ID is not valid. It is a GUID."
    if not RG_RE.match(group):
        return "The resource group name has characters Azure does not allow."
    if not WS_RE.match(workspace):
        return "The workspace name has characters Azure does not allow."
    return None


def rules_from_template(arm_json: str) -> list[tuple[str, dict]]:
    """Our ARM template text -> [(rule id, {kind, properties})]."""
    out = []
    for r in json.loads(arm_json).get("resources", []):
        rid = str(r.get("name", "")).rsplit("/", 1)[-1].rstrip("')]")
        if RULE_ID_RE.match(rid) and isinstance(r.get("properties"), dict):
            out.append((rid, {"kind": r.get("kind", "Scheduled"), "properties": r["properties"]}))
    return out


def deploy(arm_json: str, *, tenant: str, client_id: str, client_secret: str, subscription: str, group: str, workspace: str) -> Result:
    res = Result(file_name="analytics rules")
    try:
        rules = rules_from_template(arm_json)
    except ValueError:
        res.message = "The rule template could not be read, so nothing was sent."
        return res
    if not rules:
        res.message = "There were no rules to send."
        return res
    if len(rules) > MAX_RULES:
        res.message = f"Too many rules in one deploy (the limit is {MAX_RULES})."
        return res
    login = mgmt = None
    try:
        login = PublicApi("https://login.microsoftonline.com", "Microsoft sign-in")
        t = login.call("POST", f"/{tenant}/oauth2/v2.0/token", data={
            "client_id": client_id, "client_secret": client_secret, "scope": "https://management.azure.com/.default",
            "grant_type": "client_credentials"})
        token = ""
        if t.status_code == 200:
            try:
                token = str(t.json().get("access_token") or "")
            except ValueError:
                token = ""
        if not token:
            res.step("Sign in to Azure", False, why(t) or f"Microsoft answered {t.status_code}.")
            res.message = "Azure refused the sign-in (check the tenant ID, client ID and secret). Nothing was changed."
            return res
        res.step("Sign in to Azure", True)
        mgmt = PublicApi("https://management.azure.com", "Azure")
        base = (f"/subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.OperationalInsights/workspaces/{workspace}"
                "/providers/Microsoft.SecurityInsights/alertRules")
        done: list[str] = res.names  # the same list, so a stop part-way still shows what was done
        failed: list[tuple[str, str]] = []
        for rid, body in rules:
            name = clean(body["properties"].get("displayName") or rid, 120)
            r = mgmt.call("PUT", f"{base}/{rid}", params={"api-version": API_VERSION}, json=body, headers={"Authorization": f"Bearer {token}"})
            if r.status_code in (200, 201):
                done.append(name)
                res.step(f"{'Created' if r.status_code == 201 else 'Updated'} {name}", True, "Switched off: enable it after you review it.")
            else:
                reason = why(r) or f"Azure answered {r.status_code}"
                if r.status_code in (401, 403):
                    reason = "this app registration may not create Sentinel rules (it needs the Microsoft Sentinel Contributor role)"
                elif r.status_code == 404:
                    reason = "the subscription, resource group or workspace was not found"
                failed.append((name, reason))
                res.step(f"Create {name}", False, reason)
                if r.status_code in (401, 403, 404) and not done:
                    break  # the same answer would come for every rule
        return finish(res, done, failed, ok_status="created",
                      ok_msg=f"{len(done)} analytics rule{'s' if len(done) != 1 else ''} created in workspace '{workspace}'. "
                             "Every one is switched off: review it, then enable it.",
                      none_msg="No rule was created.")
    except DeployError as e:
        res.step("Connect", False, e.message)
        res.message = e.message + (f" It stopped part-way: {len(res.names)} rule(s) were already created." if res.names else " Nothing was changed.")
        return res
    finally:
        for c in (login, mgmt):
            if c:
                c.close()
