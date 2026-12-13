from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

from sqlalchemy import Engine, text
from sqlmodel import Session, SQLModel, create_engine

from app.config import get_settings
from app.models import db_models  # noqa: F401  (registers the tables)


@lru_cache
def get_engine() -> Engine:
    url = get_settings().database_url
    args: dict = {}
    if url.startswith("sqlite"):
        args["check_same_thread"] = False
        if url.startswith("sqlite:///") and ":memory:" not in url:
            Path(url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
    return create_engine(url, connect_args=args, pool_pre_ping=True)


def init_db() -> None:
    SQLModel.metadata.create_all(get_engine())


def get_session() -> Iterator[Session]:
    with Session(get_engine()) as session:
        yield session


def db_ok() -> bool:
    try:
        with Session(get_engine()) as s:
            s.exec(text("select 1"))  # type: ignore[call-overload]
        return True
    except Exception:
        return False
