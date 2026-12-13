"""Table for playbooks (Part 6). Own module so old databases keep working."""
from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.models.db_models import new_id, now


class PlaybookDraft(SQLModel, table=True):
    """One playbook per HIGH finding. Built by code from a fixed template; the AI writes nothing.
    `values` holds everything the steps are built from; `steps` is the plain ordered step list built from it.
    The {RULE_ID} placeholder stays in `steps` and is filled from Stage B whenever the playbook is read or exported."""
    id: str = Field(default_factory=new_id, primary_key=True)
    report_id: str = Field(index=True)
    finding_id: str = Field(index=True)
    technique_id: str
    status: str = "ready"  # ready | skipped
    status_note: str = ""
    name: str = ""
    values: dict = Field(default_factory=dict, sa_column=Column(JSON))
    steps: list = Field(default_factory=list, sa_column=Column(JSON))
    inputs_hash: str = ""  # what the playbook was made from; a different hash means outdated
    finding_version: int = 1
    version: int = 1
    history: list = Field(default_factory=list, sa_column=Column(JSON))
    edited_by_user: bool = False
    created_at: datetime = Field(default_factory=now)
    updated_at: datetime = Field(default_factory=now)


class ReportActionTool(SQLModel, table=True):
    """What the analyst said performs one action for one report (Setup page): isolating a host, disabling an account and so on.
    A known tool key (microsoft_defender, okta, ...) or a typed product name. A copy per report, never a credential.
    IP and domain blocks keep using ReportSetup.action_tool."""
    report_id: str = Field(primary_key=True)
    action: str = Field(primary_key=True)
    tool: str = ""
    updated_at: datetime = Field(default_factory=now)
