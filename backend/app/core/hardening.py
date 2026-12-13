"""Hardening (Part 6): safe response headers, a rate limit, and an error handler that never leaks details.

The rate limit is in memory and per client address: it stops a script or a stuck page from hammering the backend, and it protects
the AI budget and the deploy call. It is NOT a login or a defence against a determined attacker. Behind a reverse proxy every
request may look like one address: set RATE_LIMIT_TRUST_PROXY=true only if a proxy you control sets X-Forwarded-For.
"""
import logging
import time
from collections import defaultdict, deque

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import get_settings

log = logging.getLogger("threatbridge.hardening")

HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",  # this backend only returns data, never a page
}
# Heavy = POST calls that cost AI tokens, change a customer system or take a file: far fewer per minute than a normal read.


def is_heavy(method: str, path: str) -> bool:
    if method != "POST":
        return False
    return path == "/reports" or path.endswith("/generate") or path.endswith("/convert") or "/deploy/" in path


class Limiter:
    def __init__(self, normal: int, heavy: int, window: float = 60.0):
        self.normal, self.heavy, self.window = normal, heavy, window
        self.hits: dict[tuple[str, bool], deque] = defaultdict(deque)

    def allow(self, who: str, heavy: bool, now: float | None = None) -> tuple[bool, int]:
        """(allowed, seconds to wait). A limit of 0 switches that limit off."""
        limit = self.heavy if heavy else self.normal
        if limit <= 0:
            return True, 0
        now = time.monotonic() if now is None else now
        q = self.hits[(who, heavy)]
        while q and now - q[0] >= self.window:
            q.popleft()
        if len(q) >= limit:
            return False, max(1, int(self.window - (now - q[0])) + 1)
        q.append(now)
        if len(self.hits) > 5000:  # forget idle clients so memory cannot grow without end
            for k in [k for k, v in self.hits.items() if not v or now - v[-1] >= self.window]:
                self.hits.pop(k, None)
        return True, 0


class Hardening(BaseHTTPMiddleware):
    def __init__(self, app, limiter: Limiter, trust_proxy: bool = False):
        super().__init__(app)
        self.limiter, self.trust_proxy = limiter, trust_proxy

    def _who(self, request: Request) -> str:
        if self.trust_proxy:
            fwd = request.headers.get("x-forwarded-for", "")
            if fwd:
                return fwd.split(",")[0].strip()[:64]
        return request.client.host if request.client else "unknown"

    async def dispatch(self, request: Request, call_next):
        if request.method != "OPTIONS":  # CORS preflight is never counted
            ok, wait = self.limiter.allow(self._who(request), is_heavy(request.method, request.url.path))
            if not ok:
                resp = JSONResponse(status_code=429, content={"detail": {
                    "code": "rate_limited", "message": f"Too many requests. Wait {wait} seconds and try again."}})
                resp.headers["Retry-After"] = str(wait)
                for k, v in HEADERS.items():
                    resp.headers[k] = v
                return resp
        resp = await call_next(request)
        for k, v in HEADERS.items():
            resp.headers.setdefault(k, v)
        return resp


def install(app: FastAPI) -> None:
    s = get_settings()
    app.add_middleware(Hardening, limiter=Limiter(s.rate_limit_per_minute, s.rate_limit_heavy_per_minute), trust_proxy=s.rate_limit_trust_proxy)

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception):
        # The cause goes to the log only (never the request body, which may hold a password); the caller gets a fixed message.
        log.error("Unhandled error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
        return JSONResponse(status_code=500, content={"detail": {"code": "server_error", "message": "Something went wrong on the server. Nothing was changed by this call unless the message above it said so. Check the backend log."}})
