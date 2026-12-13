import json

import httpx
import pytest

from app.core import llm
from app.core.llm import LlmError, call_json


@pytest.fixture()
def session(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/t.db")
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setenv("DAILY_TOKEN_CAP", "100000")
    from app.config import get_settings
    from app.core.db import get_engine, init_db
    get_settings.cache_clear(); get_engine.cache_clear()
    init_db()
    from sqlmodel import Session
    with Session(get_engine()) as s:
        yield s
    get_settings.cache_clear(); get_engine.cache_clear()


def reply(content: str, tokens: int = 100, status: int = 200, headers=None):
    body = {"choices": [{"message": {"content": content}}], "usage": {"total_tokens": tokens}}
    return httpx.Response(status, json=body, headers=headers)


def fake_post(monkeypatch, responses):
    calls = []

    def post(url, **kw):
        calls.append(kw)
        return responses.pop(0)

    monkeypatch.setattr(llm.httpx, "post", post)
    monkeypatch.setattr(llm.time, "sleep", lambda s: None)
    return calls


def test_retries_bad_json_then_succeeds(session, monkeypatch):
    calls = fake_post(monkeypatch, [reply("not json"), reply('{"x": 1}')])
    assert call_json(session, "s", "u", lambda d: d["x"]) == 1
    assert len(calls) == 2 and calls[0]["follow_redirects"] is False
    assert llm.tokens_used_today(session) == 200  # the unusable answer was billed too, so it counts


def test_stops_after_three_bad_answers(session, monkeypatch):
    calls = fake_post(monkeypatch, [reply("nope")] * 3)
    with pytest.raises(LlmError) as e:
        call_json(session, "s", "u", lambda d: d)
    assert len(calls) == 3 and "Stopped after 3 tries" in e.value.message


def test_rate_limit_backs_off_and_key_error_is_clear(session, monkeypatch):
    fake_post(monkeypatch, [reply("", status=429, headers={"retry-after": "1"}), reply('{"x": 2}')])
    assert call_json(session, "s", "u", lambda d: d["x"]) == 2
    fake_post(monkeypatch, [reply("", status=401)])
    with pytest.raises(LlmError) as e:
        call_json(session, "s", "u", lambda d: d)
    assert "rejected the key" in e.value.message and "test-key" not in e.value.message


def test_daily_cap_checked_before_the_call(session, monkeypatch):
    llm.add_usage(session, 99_000)
    calls = fake_post(monkeypatch, [reply('{"x": 1}')])
    with pytest.raises(LlmError) as e:
        call_json(session, "s", "u", lambda d: d)
    assert calls == [] and "daily AI token cap" in e.value.message


def test_purpose_keys_have_separate_budgets(session, monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "shared")
    monkeypatch.setenv("GROQ_API_KEY_RULES", "rules-key")
    from app.config import get_settings
    get_settings.cache_clear()
    s = get_settings()
    assert s.key_for("analysis") == ("shared", "shared")
    assert s.key_for("rules") == ("rules-key", "rules")
    llm.add_usage(session, 500, "rules")
    assert llm.tokens_used_today(session, "rules") == 500
    assert llm.tokens_used_today(session, "shared") == 0
    get_settings.cache_clear()


def test_gpt_oss_gets_reasoning_effort_and_room_to_think(session, monkeypatch):
    monkeypatch.setenv("GROQ_MODEL", "openai/gpt-oss-120b")
    from app.config import get_settings
    get_settings.cache_clear()
    calls = fake_post(monkeypatch, [reply('{"ok": 1}')])
    call_json(session, "s", "u", lambda d: d, max_tokens=3000)
    body = calls[0]["json"]
    assert body["reasoning_effort"] == "low" and body["max_tokens"] == 8000


def test_other_models_get_no_reasoning_effort(session, monkeypatch):
    monkeypatch.setenv("GROQ_MODEL", "llama-3.1-8b-instant")
    from app.config import get_settings
    get_settings.cache_clear()
    calls = fake_post(monkeypatch, [reply('{"ok": 1}')])
    call_json(session, "s", "u", lambda d: d, max_tokens=3000)
    assert "reasoning_effort" not in calls[0]["json"] and calls[0]["json"]["max_tokens"] == 3000


def test_cut_off_answer_is_retried(session, monkeypatch):
    cut = httpx.Response(200, json={"choices": [{"message": {"content": '{"a":'}, "finish_reason": "length"}],
                                    "usage": {"total_tokens": 50}})
    calls = fake_post(monkeypatch, [cut, reply('{"ok": 1}')])
    assert call_json(session, "s", "u", lambda d: d) == {"ok": 1}
    assert len(calls) == 2
