"""Create the converted searches in a Splunk deployment through its REST API (management port, usually 8089).

Source: Splunk's REST API reference, "Search endpoint descriptions" (saved/searches). Used here:
  GET  /servicesNS/{user}/{app}/saved/searches/{name}  -> does a saved search of this name exist?  (200 yes, 404 no)
  POST /servicesNS/{user}/{app}/saved/searches          -> create (form fields: name, search, cron_schedule, is_scheduled, ...)
  POST /servicesNS/{user}/{app}/saved/searches/{name}   -> update an existing one (same fields, without name)
The user name and password are sent as HTTP Basic (the form the reference's own curl examples use) over TLS, once per call, never stored.
Every search is created with is_scheduled=0: it exists but does not run until a person turns the schedule on.
"""
import re
from urllib.parse import quote

from app.deploy.common import Api, DeployError, Result, clean, finish, why
from app.deploy.guard import Target

APP_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
# The only keys that are ever sent, mapped from the savedsearches.conf names our stanza uses to the REST names.
CONF_TO_REST = {
    "search": "search", "description": "description", "dispatch.earliest_time": "dispatch.earliest_time",
    "dispatch.latest_time": "dispatch.latest_time", "cron_schedule": "cron_schedule", "enableSched": "is_scheduled",
    "alert.track": "alert.track", "alert.severity": "alert.severity", "alert.suppress": "alert.suppress",
    "alert.suppress.period": "alert.suppress.period", "counttype": "alert_type", "relation": "alert_comparator",
    "quantity": "alert_threshold",
}
MAX_SEARCHES = 50


def parse_conf(text: str) -> list[tuple[str, dict]]:
    """Our own savedsearches.conf text -> [(stanza name, REST parameters)]. Lines ending in a backslash continue on the next line."""
    out: list[tuple[str, dict]] = []
    name, params = None, {}
    pending = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if pending:
            line = pending + "\n" + line.strip()
            pending = ""
        if line.endswith("\\"):
            pending = line[:-1].rstrip()
            continue
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            if name is not None:
                out.append((name, params))
            name, params = s[1:-1], {}
            continue
        if name is not None and "=" in s:
            k, _, v = s.partition("=")
            k, v = k.strip(), v.strip()
            if k in CONF_TO_REST:
                params[CONF_TO_REST[k]] = v
    if name is not None:
        out.append((name, params))
    return out


def deploy(target: Target, username: str, password: str, conf_text: str, *, app: str) -> Result:
    res = Result(file_name="saved searches")
    searches = parse_conf(conf_text)
    if not searches:
        res.message = "There were no searches to send."
        return res
    if len(searches) > MAX_SEARCHES:
        res.message = f"Too many searches in one deploy (the limit is {MAX_SEARCHES})."
        return res
    api = None
    try:
        api = Api(target, "Splunk")
        res.tls_verified = api.tls_verified
        auth = (username, password)
        ns = f"/servicesNS/{quote(username, safe='')}/{quote(app, safe='')}/saved/searches"
        # 1. can this user read saved searches in this app?
        r = api.call("GET", ns, params={"output_mode": "json", "count": "1"}, auth=auth)
        if r.status_code in (401, 403):
            res.step("Log in", False, "The user name or password was refused, or this user may not use saved searches.")
            res.message = "Splunk refused the user name or password. Nothing was changed."
            return res
        if r.status_code == 404:
            res.step("Log in", False, f"The app '{app}' was not found.")
            res.message = f"Splunk has no app called '{app}' for this user. Nothing was changed."
            return res
        if r.status_code != 200:
            res.step("Log in", False, why(r) or f"Splunk answered {r.status_code}.")
            res.message = "Could not use the Splunk API. Nothing was changed."
            return res
        res.step("Log in", True, f"App: {app}")
        done: list[str] = res.names  # the same list, so a stop part-way still shows what was done
        failed: list[tuple[str, str]] = []
        for name, params in searches:
            if not params.get("search"):
                failed.append((name, "the search text is empty"))
                continue
            params = {**params, "is_scheduled": "0", "output_mode": "json"}
            exists = api.call("GET", f"{ns}/{quote(name, safe='')}", params={"output_mode": "json"}, auth=auth)
            if exists.status_code == 200:
                verb, resp = "Updated", api.call("POST", f"{ns}/{quote(name, safe='')}", data=params, auth=auth)
            elif exists.status_code == 404:
                verb, resp = "Created", api.call("POST", ns, data={"name": name, **params}, auth=auth)
            else:
                failed.append((name, why(exists) or f"Splunk answered {exists.status_code}"))
                res.step(f"Check {name}", False, why(exists) or f"Splunk answered {exists.status_code}.")
                continue
            if resp.status_code in (200, 201):
                done.append(name)
                res.step(f"{verb} {name}", True, "Not scheduled: turn the schedule on after you review it.")
            else:
                reason = why(resp) or f"Splunk answered {resp.status_code}"
                failed.append((name, reason))
                res.step(f"{verb} {name}", False, reason)
        return finish(res, done, failed, ok_status="created",
                      ok_msg=f"{len(done)} saved search{'es' if len(done) != 1 else ''} created or updated in the '{app}' app. "
                             "None is scheduled yet: review each one, then turn its schedule on.",
                      none_msg="No search was created.")
    except DeployError as e:
        res.step("Connect", False, e.message)
        res.message = e.message + (f" It stopped part-way: {len(res.names)} already done." if res.names else " Nothing was changed.")
        return res
    finally:
        if api:
            api.close()
