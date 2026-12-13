"""Table for YARA drafts (Part 5c). Own module so old databases keep working."""
from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.models.db_models import new_id, now


class YaraDraft(SQLModel, table=True):
    """One YARA draft (or a 'not applicable' answer) per finding. A new version replaces the old one; the old goes to history."""
    id: str = Field(default_factory=new_id, primary_key=True)
    report_id: str = Field(index=True)
    finding_id: str = Field(index=True)
    technique_id: str
    status: str = "ready"  # ready | not_applicable | failed
    status_note: str = ""
    title: str = ""
    rule_name: str = ""  # the YARA rule identifier, stable across versions
    rule_uid: str = ""  # a UUID, stable across versions (used for the rule name suffix)
    spec: dict = Field(default_factory=dict, sa_column=Column(JSON))  # {"strings": [...], "hashes": [...], "match": ...}
    yara: str = ""  # the rule text, without the import line
    imports: list = Field(default_factory=list, sa_column=Column(JSON))
    flags: list = Field(default_factory=list, sa_column=Column(JSON))
    notes: list = Field(default_factory=list, sa_column=Column(JSON))
    checked: bool = False  # compiled and self-tested with yara-x
    inputs_hash: str = ""
    finding_version: int = 1
    prompt_version: str = ""
    model: str = ""
    version: int = 1
    history: list = Field(default_factory=list, sa_column=Column(JSON))
    created_at: datetime = Field(default_factory=now)
    updated_at: datetime = Field(default_factory=now)
