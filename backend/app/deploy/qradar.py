"""Check the converted AQL searches against a QRadar console. QRadar rules cannot be created from a file, so this never creates one.

Sources: IBM's QRadar REST API reference:
  POST /api/ariel/searches?query_expression=<AQL>   -> 201 with a search_id; 422 (code 2000) when the AQL syntax is invalid; SELECT only.
  POST /api/ariel/searches/{search_id}?status=CANCELED  -> stops the search again.
Authentication: an authorized service token in the SEC header (IBM's recommended form for integrations).
The best honest result is `validated_only`: the console accepted the search text. Nothing is created in QRadar.
"""
import re

from app.deploy.common import Api, DeployError, Result, clean, finish, why
from app.deploy.guard import Target

MAX_SEARCHES = 50


def searches_from_text(text: str) -> list[tuple[str, str]]:
    """[(label, AQL)] from our export text: the comment line before each SELECT names it."""
    out, label = [], ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("#"):
            if "ATT&CK" in line or not label:
                label = line.lstrip("# ").strip()
            continue
        if re.match(r"(?i)^select\s", line):
            out.append((clean(label or f"search {len(out) + 1}", 120), line))
            label = ""
    return out


def deploy(target: Target, token: str, text: str) -> Result:
    res = Result(file_name="AQL searches")
    searches = searches_from_text(text)
    if not searches:
        res.message = "There were no searches to check."
        return res
    if len(searches) > MAX_SEARCHES:
        res.message = f"Too many searches in one check (the limit is {MAX_SEARCHES})."
        return res
    api = None
    try:
        api = Api(target, "QRadar", {"SEC": token, "Accept": "application/json"})
        res.tls_verified = api.tls_verified
        done: list[str] = res.names  # the same list, so a stop part-way still shows what was done
        failed: list[tuple[str, str]] = []
        for label, aql in searches:
            r = api.call("POST", "/api/ariel/searches", params={"query_expression": aql})
            if r.status_code in (401, 403):
                res.step("Check the token", False, "QRadar refused the token, or it may not run searches.")
                res.message = "QRadar refused the token. Nothing was changed."
                return res
            if r.status_code == 422:
                reason = why(r) or "the AQL syntax is invalid"
                failed.append((label, reason))
                res.step(f"Check {label}", False, reason)
                continue
            if r.status_code not in (200, 201):
                reason = why(r) or f"QRadar answered {r.status_code}"
                failed.append((label, reason))
                res.step(f"Check {label}", False, reason)
                continue
            done.append(label)
            res.step(f"Check {label}", True, "The console accepted the search text.")
            try:  # stop the test search again; failing to do so does not matter
                sid = str(r.json().get("search_id") or "")
                if re.match(r"^[A-Za-z0-9-]{1,64}$", sid):
                    api.call("POST", f"/api/ariel/searches/{sid}", params={"status": "CANCELED"})
            except (ValueError, AttributeError, DeployError):
                pass
        return finish(res, done, failed, ok_status="validated_only",
                      ok_msg=f"QRadar accepted {len(done)} search{'es' if len(done) != 1 else ''}. Nothing was created: QRadar cannot make a "
                             "rule from a file, so build each rule from its search in the rule wizard.",
                      none_msg="QRadar accepted no search.")
    except DeployError as e:
        res.step("Connect", False, e.message)
        res.message = e.message + (f" It stopped part-way: {len(res.names)} already checked." if res.names else " Nothing was changed.")
        return res
    finally:
        if api:
            api.close()
