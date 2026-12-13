"""Tables for profiles and the setup page (Part 3). Kept in their own module so old databases keep working."""
from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.models.db_models import new_id, now


class Profile(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    owner: str = "prototype"  # one fixed prototype user; real accounts are a future plan
    name: str
    internal_ranges: str = ""  # comma separated networks, blank = use the standard private ranges
    protected_hosts: str = ""  # DNS servers, gateway, SIEM addresses. Never credentials.
    created_at: datetime = Field(default_factory=now)
    updated_at: datetime = Field(default_factory=now)


class MachineGroup(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    profile_id: str = Field(index=True)
    name: str
    scope: str  # names, IPs, subnets and wildcards


class ProfileAnswer(SQLModel, table=True):
    """A log answer a profile remembers, found again by the stable key (the log source)."""
    id: str = Field(default_factory=new_id, primary_key=True)
    profile_id: str = Field(index=True)
    key: str
    question: str = ""  # the wording last asked, for display only
    answer: str  # yes | no | not_sure
    updated_at: datetime = Field(default_factory=now)


class ReportSetup(SQLModel, table=True):
    """The values used for one report. A copy, so later profile edits never change old reports."""
    report_id: str = Field(primary_key=True)
    profile_id: str | None = None
    fingerprint: str = ""  # which findings the stored questions were written for
    scope: str = ""
    where_to_look: str = ""
    internal_ranges: str | None = None  # None = profile value or the standard private ranges
    channel: str | None = None  # slack | teams | telegram | email | webhook
    channel_target: str | None = None  # never a URL or a key
    action_tool: str | None = None
    case_tool: str | None = None
    updated_at: datetime = Field(default_factory=now)


class SetupQuestion(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    report_id: str = Field(index=True)
    key: str  # stable key, the normalized Sigma-style log source
    text: str
    enable_hint: str = ""
    finding_ids: list = Field(default_factory=list, sa_column=Column(JSON))
    position: int = 0


class SetupAnswer(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    report_id: str = Field(index=True)
    key: str
    answer: str  # yes | no | not_sure
