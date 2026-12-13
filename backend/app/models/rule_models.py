"""Tables for Sigma drafts (Part 4). Kept in their own module so old databases keep working."""
from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.models.db_models import new_id, now


class DraftRule(SQLModel, table=True):
    """One Sigma draft per finding. Every save or regeneration is a new version; earlier ones go to history."""
    id: str = Field(default_factory=new_id, primary_key=True)
    report_id: str = Field(index=True)
    finding_id: str = Field(index=True)
    technique_id: str
    status: str = "ready"  # ready | no_telemetry | skipped | failed
    status_note: str = ""
    title: str = ""
    sigma_id: str = ""  # the Sigma rule id (a UUID), stable across versions
    logsource_key: str | None = None
    flags: list = Field(default_factory=list, sa_column=Column(JSON))
    fidelity: str = "report"  # report | partly_generic | generic
    spec: dict = Field(default_factory=dict, sa_column=Column(JSON))
    sigma: str = ""
    notes: list = Field(default_factory=list, sa_column=Column(JSON))  # what the code dropped from the AI draft
    inputs_hash: str = ""  # what the draft was made from; a different hash means outdated
    finding_version: int = 1
    prompt_version: str = ""
    model: str = ""
    version: int = 1
    history: list = Field(default_factory=list, sa_column=Column(JSON))
    edited_by_user: bool = False
    created_at: datetime = Field(default_factory=now)
    updated_at: datetime = Field(default_factory=now)


class SigmaConfirm(SQLModel, table=True):
    """Set when the user confirms the Sigma drafts. Any later edit removes it."""
    report_id: str = Field(primary_key=True)
    confirmed_at: datetime = Field(default_factory=now)
    versions: dict = Field(default_factory=dict, sa_column=Column(JSON))  # rule id -> version confirmed
