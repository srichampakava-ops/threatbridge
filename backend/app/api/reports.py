import logging
import re
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from sqlmodel import Session

from app.config import get_settings
from app.core.db import get_engine, get_session
from app.core.jobs import new_stages, set_stage
from app.core.llm import LlmError
from app.extract.pipeline import run_extraction
from app.ingest.extract_text import ExtractionError, extract_file, extract_typed
from app.models.db_models import Job, Report, now
from app.models.schemas import DocumentType, JobOut, ReportCreated, ReportOut, SiemId, SoarId, StageOut

log = logging.getLogger("threatbridge.reports")
router = APIRouter()

ALLOWED_EXT = {".pdf", ".docx", ".txt"}


def bad(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "message": message})


def safe_name(name: str | None) -> str | None:
    if not name:
        return None
    name = Path(name.replace("\\", "/")).name
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()
    return name[:200] or None


def looks_right(ext: str, head: bytes) -> bool:
    if ext == ".pdf":
        return head.startswith(b"%PDF")
    if ext == ".docx":
        return head.startswith(b"PK\x03\x04")
    return b"\x00" not in head[:8000]  # txt must be text


def _fail_running(job: Job) -> None:
    job.stages = [{**st, "status": "failed"} if st["status"] == "running" else st for st in job.stages]


def run_job(job_id: str) -> None:
    """Background work: read the file, then find indicators, classify and store findings."""
    from sqlmodel import Session as S

    settings = get_settings()
    with S(get_engine()) as session:
        job = session.get(Job, job_id)
        if job is None:
            return
        report = session.get(Report, job.report_id)
        job.status = "running"
        set_stage(job, "check_file", "done")  # the upload request already checked the file
        set_stage(job, "extract_text", "running")
        session.add(job)
        session.commit()
        try:
            if report.source_kind == "file":
                path = Path(report.stored_path)
                result = extract_file(
                    path, path.suffix, max_pages=settings.max_pdf_pages, max_chars=settings.max_text_chars
                )
            else:
                result = extract_typed(report.text or "", max_chars=settings.max_description_chars)
            report.text = result.text
            report.page_count = result.page_count
            report.page_map = result.pages
            report.char_count = len(result.text)
            session.add(report)
            set_stage(job, "extract_text", "done")
            session.add(job)
            session.commit()
            run_extraction(session, job, report)
        except ExtractionError as exc:
            set_stage(job, "extract_text", "failed")
            job.status = "failed"
            job.error = exc.message
        except LlmError as exc:
            _fail_running(job)
            job.status = "failed"
            job.error = exc.message
        except Exception:  # never put the document or the traceback in the response
            log.exception("Job %s failed unexpectedly", job_id)
            _fail_running(job)
            job.status = "failed"
            job.error = "Something went wrong while analyzing the document."
        job.updated_at = now()
        session.add(job)
        session.commit()


@router.post("/reports", status_code=202, response_model=ReportCreated)
async def create_report(
    background: BackgroundTasks,
    document_type: DocumentType = Form(...),
    siem: SiemId = Form(...),
    soar: SoarId = Form(...),
    file: UploadFile | None = File(None),
    text: str | None = Form(None),
    session: Session = Depends(get_session),
) -> ReportCreated:
    settings = get_settings()
    has_file = file is not None and bool(file.filename)
    has_text = text is not None and text.strip() != ""

    if document_type == DocumentType.report:
        if not has_file:
            raise bad(400, "file_required", "An incident report needs a PDF, DOCX or TXT file.")
        if has_text:
            raise bad(400, "text_not_allowed", "Typed text is only for an attack scenario.")
    else:
        if has_file and has_text:
            raise bad(400, "file_or_text", "Give either a file or typed text, not both.")
        if not has_file and not has_text:
            raise bad(400, "input_required", "Upload a file or type a description of the attacks.")

    report = Report(document_type=document_type.value, siem=siem.value, soar=soar.value,
                    source_kind="file" if has_file else "text")

    if has_file:
        ext = Path(file.filename).suffix.lower()
        if ext not in ALLOWED_EXT:
            raise bad(400, "unsupported_type", "Use a PDF, DOCX or TXT file.")
        limit = settings.max_upload_mb * 1024 * 1024
        folder = Path(settings.data_dir) / "uploads" / report.id
        folder.mkdir(parents=True, exist_ok=True)
        dest = folder / f"original{ext}"  # never build a path from the user's file name
        size, head = 0, b""
        with dest.open("wb") as out:
            while chunk := await file.read(1024 * 1024):
                if not head:
                    head = chunk[:8192]
                size += len(chunk)
                if size > limit:
                    out.close()
                    dest.unlink(missing_ok=True)
                    raise bad(413, "too_large", f"The file is larger than {settings.max_upload_mb} MB.")
                out.write(chunk)
        if size == 0 or not looks_right(ext, head):
            dest.unlink(missing_ok=True)
            raise bad(400, "wrong_content", f"This does not look like a real {ext[1:].upper()} file.")
        report.original_name = safe_name(file.filename)
        report.stored_path = str(dest)
    else:
        if len(text) > settings.max_description_chars:
            raise bad(400, "too_long", f"The description is too long. The limit is {settings.max_description_chars:,} characters.")
        report.text = text

    job = Job(report_id=report.id, stages=new_stages())
    session.add(report)
    session.add(job)
    session.commit()
    background.add_task(run_job, job.id)
    return ReportCreated(report_id=report.id, job_id=job.id)


@router.get("/jobs/{job_id}", response_model=JobOut)
def get_job(job_id: str, session: Session = Depends(get_session)) -> JobOut:
    job = session.get(Job, job_id)
    if job is None:
        raise bad(404, "not_found", "No such job.")
    return JobOut(id=job.id, report_id=job.report_id, status=job.status,
                  stages=[StageOut(**s) for s in job.stages], error=job.error, updated_at=job.updated_at)


@router.get("/reports/{report_id}", response_model=ReportOut)
def get_report(report_id: str, session: Session = Depends(get_session)) -> ReportOut:
    r = session.get(Report, report_id)
    if r is None:
        raise bad(404, "not_found", "No such report.")
    return ReportOut(
        id=r.id, document_type=DocumentType(r.document_type), siem=SiemId(r.siem), soar=SoarId(r.soar),
        source_kind=r.source_kind, original_name=r.original_name, page_count=r.page_count,
        char_count=r.char_count, text_preview=(r.text or "")[:500] if r.page_count else None,
        created_at=r.created_at,
    )
