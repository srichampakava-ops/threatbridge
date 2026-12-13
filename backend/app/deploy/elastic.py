"""Import the converted rules into Kibana's detection engine.

Source: Elastic's Kibana API reference, "Import detection rules":
  POST /api/detection_engine/rules/_import?overwrite=true   (multipart form field "file" = an .ndjson file, header kbn-xsrf: true)
  Auth: basic (user name and password) or an API key (Authorization: ApiKey <key>). Optional space: /s/{space}/api/...
The reply holds success, success_count and an errors list. Every rule in our file is already enabled=false.
`overwrite=true` replaces a rule that has the same rule_id, so deploying again updates the earlier copy.
"""
import json
import re

import httpx

from app.deploy.common import Api, DeployError, Result, clean, finish, why
from app.deploy.guard import Target

SPACE_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
MAX_RULES = 100


def deploy(target: Target, ndjson: str, *, username: str | None, password: str | None, api_key: str | None, space: str | None) -> Result:
    res = Result(file_name="threatbridge_elastic_rules.ndjson")
    rules = []
    for line in ndjson.splitlines():
        if line.strip():
            try:
                rules.append(json.loads(line))
            except ValueError:
                res.message = "One of the rules is not valid JSON, so nothing was sent."
                return res
    if not rules:
        res.message = "There were no rules to send."
        return res
    if len(rules) > MAX_RULES:
        res.message = f"Too many rules in one deploy (the limit is {MAX_RULES})."
        return res
    headers = {"kbn-xsrf": "true", "elastic-api-version": "2023-10-31"}
    kw = {}
    if api_key:
        headers["Authorization"] = f"ApiKey {api_key}"
    else:
        kw["auth"] = (username or "", password or "")
    prefix = f"/s/{space}" if space else ""
    api = None
    try:
        api = Api(target, "Kibana", headers)
        res.tls_verified = api.tls_verified
        r = api.call("POST", f"{prefix}/api/detection_engine/rules/_import", params={"overwrite": "true"},
                     files={"file": ("threatbridge_elastic_rules.ndjson", ndjson.encode("utf-8"), "application/x-ndjson")}, **kw)
        if r.status_code in (401, 403):
            res.step("Import the rules", False, "Kibana refused the credentials, or this user may not manage detection rules.")
            res.message = "Kibana refused the credentials. Nothing was changed."
            return res
        if r.status_code == 404:
            res.step("Import the rules", False, "That address has no detection engine API (wrong address, or the space does not exist).")
            res.message = "Kibana's detection rules API was not found at that address. Nothing was changed."
            return res
        try:
            d = r.json()
        except ValueError:
            d = {}
        if r.status_code != 200 or not isinstance(d, dict):
            res.step("Import the rules", False, why(r) or f"Kibana answered {r.status_code}.")
            res.message = "Kibana did not accept the import. Nothing was changed."
            return res
        count = int(d.get("success_count") or 0)
        errors = d.get("errors") or []
        failed: list[tuple[str, str]] = []
        for e in errors if isinstance(errors, list) else []:
            if isinstance(e, dict):
                inner = e.get("error") if isinstance(e.get("error"), dict) else {}
                failed.append((clean(e.get("rule_id") or "a rule", 80), clean(inner.get("message") or "not accepted", 160)))
        res.step("Import the rules", count > 0, f"{count} imported, {len(failed)} refused.")
        ids = [str(x.get("name") or x.get("rule_id") or "") for x in rules]
        done = ids[:count] if not failed else [i for i in ids if i not in {f[0] for f in failed}][:count]
        return finish(res, done, failed, ok_status="created",
                      ok_msg=f"{count} rule{'s' if count != 1 else ''} imported into Kibana. Every one is switched off: "
                             "review it, set the data view, then turn it on.",
                      none_msg="Kibana imported no rule.")
    except DeployError as e:
        res.step("Connect", False, e.message)
        res.message = e.message + " Nothing was changed."
        return res
    finally:
        if api:
            api.close()
