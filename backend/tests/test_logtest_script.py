import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import wazuh_logtest as wl  # noqa: E402


def client(fire_on: str):
    def handler(req: httpx.Request) -> httpx.Response:
        event = __import__("json").loads(req.content)["event"]
        rid = "100100" if fire_on in event else None
        return httpx.Response(200, json={"data": {"output": {"rule": {"id": rid} if rid else {}}}})
    return httpx.Client(base_url="https://x", transport=httpx.MockTransport(handler))


def test_pass_when_rule_fires_on_hit_and_not_on_miss():
    res = wl.check(client("evil"), "t", 100100, ["evil run"], ["good run"])
    assert res["pass"] and [r["fired"] for r in res["rows"]] == [["100100"], []]


def test_fail_when_it_fires_on_a_miss_or_not_on_a_hit():
    assert not wl.check(client("run"), "t", "100100", ["evil run"], ["good run"])["pass"]
    assert not wl.check(client("zzz"), "t", "100100", ["evil run"], [])["pass"]
    assert not wl.check(client("x"), "t", "100100", [], [])["pass"]  # nothing tested is not a pass
