"""Part 2 pipeline: find indicators (code), classify (AI), check and store findings (code)."""
from sqlmodel import Session, delete

from app.config import get_settings
from app.core.jobs import set_stage
from app.core.llm import LlmError
from app.extract.classify import AiResult, classify_chunk, retry_unknown_roles, split_chunks
from app.extract.findings import apply_roles, check_finding, merge_same_technique
from app.extract.iocs import find_iocs, page_for
from app.hooks.validation_hooks import after_extraction
from app.models.db_models import Finding, Ioc, RejectedFinding, Report, Job


def _save(session: Session, job: Job) -> None:
    session.add(job)
    session.commit()


def run_extraction(session: Session, job: Job, report: Report) -> None:
    s = get_settings()
    text = report.text or ""

    # Stage: find indicators (code only)
    set_stage(job, "find_indicators", "running")
    _save(session, job)
    for model in (Ioc, Finding, RejectedFinding):  # a rerun starts clean
        session.exec(delete(model).where(model.report_id == report.id))  # type: ignore[arg-type]
    iocs = []
    for n, f in enumerate(find_iocs(text), start=1):
        iocs.append(Ioc(report_id=report.id, label=f"i{n}", kind=f.kind, value_original=f.original,
                        value_normalized=f.normalized, start=f.start, end=f.end,
                        page=page_for(f.start, report.page_map), internal=f.internal, count=f.count))
    session.add_all(iocs)
    set_stage(job, "find_indicators", "done")
    _save(session, job)

    # Stage: classify (AI), then check every claim in code
    set_stage(job, "classify", "running")
    _save(session, job)
    chunks = split_chunks(text, s.chunk_chars)
    if len(chunks) > s.max_chunks:
        raise LlmError(f"This document is too long for one run ({len(chunks)} pieces, the limit is {s.max_chunks}).")
    labels = {i.label for i in iocs}
    ioc_values = {i.label: i.value_original for i in iocs}
    kept: list[Finding] = []
    rejected: list[RejectedFinding] = []
    for span in chunks:
        result: AiResult = classify_chunk(session, report.document_type, text, span, iocs)
        apply_roles(session, iocs, result.roles)
        for ai in result.findings:
            checked = check_finding(report.id, report.document_type, text, report.page_map, ai, labels, ioc_values)
            (kept if checked.finding else rejected).append(checked.finding or checked.rejected)
        for _ in range(result.malformed):
            rejected.append(RejectedFinding(report_id=report.id, technique_id="?", quote="",
                                            reason="The AI wrote a finding in the wrong format."))
    retry_unknown_roles(session, text, iocs)
    set_stage(job, "classify", "done")
    _save(session, job)

    # Stage: severity (decided inside the checks above, so this stage stores the result)
    set_stage(job, "estimate_severity", "running")
    _save(session, job)
    final = merge_same_technique(kept)
    session.add_all(final)
    session.add_all(rejected)
    set_stage(job, "estimate_severity", "done")
    job.status = "done"
    _save(session, job)
    after_extraction(report.id, final)
