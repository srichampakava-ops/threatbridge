import io

import os

import pytest
from fastapi.testclient import TestClient

# Tests must never read the owner's real .env (it holds a real key and tuned settings): switch the file off and clear the real
# environment values that settings would otherwise pick up.
from app.config import Settings  # noqa: E402

Settings.model_config["env_file"] = None
for _name in list(os.environ):
    if _name.upper().startswith(("GROQ_", "NVIDIA_", "LLM_", "WAZUH_", "DAILY_TOKEN", "DATABASE_URL", "DATA_DIR", "CORS_")):
        del os.environ[_name]


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/test.db")
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("MAX_UPLOAD_MB", "1")
    from app.config import get_settings
    from app.core.db import get_engine

    get_settings.cache_clear()
    get_engine.cache_clear()
    from app.main import create_app

    with TestClient(create_app()) as c:
        yield c
    get_settings.cache_clear()
    get_engine.cache_clear()


def pdf_bytes(pages: list[str]) -> bytes:
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    for text in pages:
        if text:
            y = 800
            for line in text.split("\n"):
                c.drawString(72, y, line)
                y -= 16
        c.showPage()
    c.save()
    return buf.getvalue()


def docx_bytes(paragraphs: list[str]) -> bytes:
    from docx import Document

    d = Document()
    for p in paragraphs:
        d.add_paragraph(p)
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


class FakeAi:
    """Stands in for the AI in tests. Set .result before uploading."""
    def __init__(self):
        from app.extract.classify import AiResult
        self.result = AiResult()
        self.calls = 0


@pytest.fixture(autouse=True)
def fake_ai(monkeypatch):
    fake = FakeAi()

    def _classify(session, doc_type, text, span, iocs):
        fake.calls += 1
        return fake.result

    monkeypatch.setattr("app.extract.pipeline.classify_chunk", _classify)
    return fake
