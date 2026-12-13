from fastapi import APIRouter

from app.core.db import db_ok

router = APIRouter()
VERSION = "0.1.0"


@router.get("/health")
def health() -> dict:
    return {"status": "ok", "app": "threatbridge-backend", "version": VERSION, "database": "ok" if db_ok() else "down"}
