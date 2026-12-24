"""OpenAI-compatible chat client (NVIDIA NIM / Groq) with a local daily token budget, JSON mode and bounded retries.

Every answer is validated by our code and retried at most MAX_TRIES times. Nothing here logs prompts or answers.
"""
import json
import logging
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import TypeVar

import httpx
from sqlmodel import Session

from app.config import get_settings
from app.models.db_models import TokenUsage

log = logging.getLogger("threatbridge.llm")
MAX_TRIES = 3
T = TypeVar("T")


class LlmError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _bucket(budget: str) -> str:
    return f"{_today()}:{budget}"  # one counter per day and per key


def tokens_used_today(session: Session, budget: str = "shared") -> int:
    row = session.get(TokenUsage, _bucket(budget))
    return row.tokens if row else 0


def add_usage(session: Session, tokens: int, budget: str = "shared") -> None:
    row = session.get(TokenUsage, _bucket(budget)) or TokenUsage(day=_bucket(budget), tokens=0)
    row.tokens += max(tokens, 0)
    session.add(row)
    session.commit()


def estimate_tokens(*parts: str) -> int:
    return sum(len(p) for p in parts) // 3 + 1  # rough, on the cautious side


ENV_NAME = {
    "analysis": "NVIDIA_API_KEY_ANALYSIS",
    "rules": "NVIDIA_API_KEY_RULES",
    "playbooks": "NVIDIA_API_KEY_PLAYBOOKS",
}


def call_json(session: Session, system: str, user: str, validate: Callable[[dict], T], max_tokens: int = 3000,
              purpose: str = "analysis") -> T:
    """purpose picks the key: analysis, rules or playbooks. Without its own key it uses NVIDIA_API_KEY (or GROQ_API_KEY)."""
    s = get_settings()
    key, budget = s.key_for(purpose)
    name = ENV_NAME.get(purpose, "NVIDIA_API_KEY")
    if not key:
        raise LlmError(
            f"The AI key is missing. Put {name} (or NVIDIA_API_KEY / GROQ_API_KEY) in the backend's .env file and restart it."
        )
    headers = {"Authorization": f"Bearer {key}"}
    last = "The AI returned unusable output."
    for attempt in range(1, MAX_TRIES + 1):
        need = estimate_tokens(system, user) + max_tokens
        if tokens_used_today(session, budget) + need > s.daily_token_cap:
            raise LlmError("The daily AI token cap was reached. Try again tomorrow, or raise DAILY_TOKEN_CAP in .env.")
        body = {
            "model": s.groq_model,
            "temperature": 0.1,
            "max_tokens": max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        if s.groq_model.startswith("openai/gpt-oss"):
            # These models think before answering and the thinking counts against max_tokens, so keep it short
            # and leave room, or the JSON gets cut off.
            body["reasoning_effort"] = s.groq_reasoning_effort
            body["max_tokens"] = max(max_tokens, s.groq_min_max_tokens)
        elif s.groq_model.startswith("mistralai/mistral-large-4"):
            # NVIDIA NIM rejects reasoning_effort "none" for this model with a 400 ("Invalid request").
            # Only send it when thinking is wanted, and leave room for the thinking tokens.
            if s.groq_reasoning_effort.strip().lower() == "high":
               body["reasoning_effort"] = "high"
               body["max_tokens"] = max(max_tokens, s.groq_min_max_tokens)
        try:
            r = httpx.post(s.llm_base_url, json=body, headers=headers, timeout=90, follow_redirects=False)
        except httpx.HTTPError:
            last = "Could not reach the AI provider."
            time.sleep(2 * attempt)
            continue
        if r.status_code == 429:
            last = "The AI provider is rate limiting requests."
            try:
                wait = min(float(r.headers.get("retry-after", "5")), 30)
            except ValueError:
                wait = 5
            time.sleep(wait)
            continue
        if r.status_code in (401, 403):
            raise LlmError(f"The AI provider rejected the key. Check {name} in .env.")
        if r.status_code >= 400:
            last = f"The AI provider answered {r.status_code}."
            time.sleep(2 * attempt)
            continue
        try:
            data = r.json()
            add_usage(session, int(data.get("usage", {}).get("total_tokens") or need), budget)
            choice = data["choices"][0]
            if choice.get("finish_reason") == "length":
                last = "The AI answer was cut off before it finished."
                log.warning("AI answer hit max_tokens (attempt %d)", attempt)
                continue
            return validate(json.loads(choice["message"]["content"]))
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            log.warning("AI answer failed validation (attempt %d): %s", attempt, type(exc).__name__)
            last = "The AI returned unusable output."
    raise LlmError(f"{last} Stopped after {MAX_TRIES} tries. Nothing was passed on.")
