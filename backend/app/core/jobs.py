import logging

from sqlmodel import Session, select

from app.models.db_models import Job, now

log = logging.getLogger("threatbridge.jobs")

# The five stages the Analyzing page shows. Later parts build the rest.
STAGE_DEFS = [
    ("check_file", "Check the file"),
    ("extract_text", "Extract text"),
    ("find_indicators", "Find indicators"),
    ("classify", "Classify"),
    ("estimate_severity", "Estimate severity"),
]


def new_stages() -> list[dict]:
    return [{"key": k, "label": label, "status": "pending"} for k, label in STAGE_DEFS]


def set_stage(job: Job, key: str, status: str) -> None:
    # Reassign the list so the JSON column notices the change.
    job.stages = [{**s, "status": status} if s["key"] == key else s for s in job.stages]
    job.updated_at = now()


def mark_unbuilt(job: Job) -> None:
    job.stages = [
        {**s, "status": "not_built"} if s["status"] == "pending" else s for s in job.stages
    ]


def fail_stuck_jobs(session: Session) -> int:
    """At startup, jobs left queued or running by a restart can never finish."""
    stuck = session.exec(select(Job).where(Job.status.in_(["queued", "running"]))).all()  # type: ignore[attr-defined]
    for job in stuck:
        job.status = "failed"
        job.error = "The server restarted while this ran. Upload the file again."
        job.updated_at = now()
        session.add(job)
    session.commit()
    if stuck:
        log.warning("Marked %d stuck job(s) as failed", len(stuck))
    return len(stuck)
