import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlmodel import Session

from app.api import bundle, deploy_siems, findings, health, playbooks, profiles, reports, rules, setup, siem, yara
from app.config import get_settings
from app.core.db import get_engine, init_db
from app.core.jobs import fail_stuck_jobs
from app.core import hardening
from app.models import deploy_models, playbook_models, rule_models, setup_models, siem_models, yara_models  # noqa: F401  (registers the Part 3 and 4 tables)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    with Session(get_engine()) as session:
        fail_stuck_jobs(session)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title="ThreatBridge backend", version=health.VERSION, lifespan=lifespan)

    hardening.install(app)  # added BEFORE CORS, so CORS is the outer layer and a rate-limited reply still carries the CORS headers

    # No cookies are used, so credentials stay off (the old backend had "*" with credentials).
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.origins,
        allow_origin_regex=settings.cors_origin_regex or None,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["Content-Disposition"],
    )

    @app.exception_handler(RequestValidationError)
    async def validation_handler(_: Request, exc: RequestValidationError):
        # FastAPI's default 422 echoes the rejected input. Never do that here.
        errors = [{"loc": [str(p) for p in e["loc"]], "msg": e["msg"]} for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": errors})

    app.include_router(health.router)
    app.include_router(reports.router)
    app.include_router(findings.router)
    app.include_router(profiles.router)
    app.include_router(setup.router)
    app.include_router(rules.router)
    app.include_router(siem.router)
    app.include_router(deploy_siems.router)
    app.include_router(yara.router)
    app.include_router(playbooks.router)
    app.include_router(bundle.router)
    return app


app = create_app()
