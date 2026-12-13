from tests.conftest import docx_bytes, pdf_bytes

FORM = {"document_type": "report", "siem": "wazuh", "soar": "shuffle"}
LONG = "The attacker ran powershell from 203.0.113.9 and dumped credentials on host WS-01. " * 3


def upload(client, name, data, form=None, ctype="application/octet-stream"):
    return client.post("/reports", data=form or FORM, files={"file": (name, data, ctype)})


def finish(client, resp):
    assert resp.status_code == 202, resp.text
    job = client.get(f"/jobs/{resp.json()['job_id']}").json()
    return job, client.get(f"/reports/{resp.json()['report_id']}").json()


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["database"] == "ok"


def test_txt_report(client):
    job, rep = finish(client, upload(client, "r.txt", LONG.encode()))
    assert job["status"] == "done"
    assert [s["status"] for s in job["stages"]] == ["done"] * 5
    assert rep["page_count"] == 1 and rep["text_preview"].startswith("The attacker")
    assert rep["original_name"] == "r.txt"


def test_docx_report(client):
    job, rep = finish(client, upload(client, "r.docx", docx_bytes([LONG, "Second paragraph."])))
    assert job["status"] == "done" and "Second paragraph." in rep["text_preview"]


def test_pdf_pages_joined_with_newline(client):
    job, rep = finish(client, upload(client, "r.pdf", pdf_bytes([LONG, "Page two text here and more words to be safe."])))
    assert job["status"] == "done" and rep["page_count"] == 2
    from app.core.db import get_engine
    from app.models.db_models import Report
    from sqlmodel import Session

    with Session(get_engine()) as s:
        r = s.get(Report, rep["id"])
        p1, p2 = r.page_map
        assert r.text[p1["end"]] == "\n" and p2["start"] == p1["end"] + 1


def test_scanned_pdf_rejected_with_message(client):
    job, _ = finish(client, upload(client, "scan.pdf", pdf_bytes(["", ""])))
    assert job["status"] == "failed" and "scanned" in job["error"]
    assert job["stages"][1]["status"] == "failed"


def test_wrong_extension(client):
    r = upload(client, "r.exe", b"MZ....")
    assert r.status_code == 400 and r.json()["detail"]["code"] == "unsupported_type"


def test_fake_pdf(client):
    r = upload(client, "r.pdf", b"this is not a pdf")
    assert r.status_code == 400 and r.json()["detail"]["code"] == "wrong_content"


def test_too_large(client):
    r = upload(client, "big.txt", b"a" * (1024 * 1024 + 10))
    assert r.status_code == 413


def test_report_needs_file(client):
    r = client.post("/reports", data=FORM)
    assert r.status_code == 400 and r.json()["detail"]["code"] == "file_required"


def test_attack_description_typed(client):
    form = {**FORM, "document_type": "attack_description", "text": "Phishing then ransomware."}
    job, rep = finish(client, client.post("/reports", data=form))
    assert job["status"] == "done" and rep["source_kind"] == "text"
    assert rep["text_preview"] == "Phishing then ransomware."


def test_attack_description_file_and_text_rejected(client):
    form = {**FORM, "document_type": "attack_description", "text": "x"}
    r = client.post("/reports", data=form, files={"file": ("a.txt", b"hello", "text/plain")})
    assert r.status_code == 400 and r.json()["detail"]["code"] == "file_or_text"


def test_422_does_not_echo_input(client):
    r = client.post("/reports", data={**FORM, "document_type": "SECRET-VALUE"})
    assert r.status_code == 422
    assert "SECRET-VALUE" not in r.text and "input" not in r.text


def test_stuck_jobs_failed_at_startup(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/s.db")
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "d"))
    from app.config import get_settings
    from app.core.db import get_engine, init_db
    from app.core.jobs import fail_stuck_jobs
    from app.models.db_models import Job
    from sqlmodel import Session

    get_settings.cache_clear(); get_engine.cache_clear()
    init_db()
    with Session(get_engine()) as s:
        s.add(Job(report_id="x", status="running")); s.commit()
        assert fail_stuck_jobs(s) == 1
        assert s.query(Job).first().status == "failed"
    get_settings.cache_clear(); get_engine.cache_clear()


def test_cors_allows_frontend_only(client):
    ok = client.options("/reports", headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "POST"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"
    no = client.options("/reports", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in no.headers
