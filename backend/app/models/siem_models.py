"""Tables for SIEM rules (Part 4b, Stage B). Own module so old databases keep working."""
from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.models.db_models import new_id, now


class WazuhRule(SQLModel, table=True):
    """The Wazuh version of one confirmed Sigma draft. The plan holds the checked conditions, never rule IDs:
    IDs are assigned when the XML is written, so changing the start number needs no AI call."""
    id: str = Field(default_factory=new_id, primary_key=True)
    report_id: str = Field(index=True)
    draft_id: str = Field(index=True)
    draft_version: int = 1
    inputs_hash: str = ""
    status: str = "ready"  # ready | failed
    status_note: str = ""
    label: str = "fully"  # fully | partly | failed
    notes: list = Field(default_factory=list, sa_column=Column(JSON))  # what was dropped or must be set by hand
    plan: dict = Field(default_factory=dict, sa_column=Column(JSON))
    prompt_version: str = ""
    model: str = ""
    version: int = 1
    created_at: datetime = Field(default_factory=now)
    updated_at: datetime = Field(default_factory=now)


class SiemSettings(SQLModel, table=True):
    """Per-report values the user can edit in Stage B."""
    report_id: str = Field(primary_key=True)
    wazuh_rule_id_start: int = 100100
    updated_at: datetime = Field(default_factory=now)


class SiemConversion(SQLModel, table=True):
    """Marks that the code-converted SIEMs (Splunk, Elastic) were converted for a report, and from what.
    The conversion itself is deterministic, so the rules are rebuilt from the Sigma on every view and nothing else is stored."""
    report_id: str = Field(primary_key=True)
    siem: str = ""
    versions: dict = Field(default_factory=dict, sa_column=Column(JSON))  # draft id -> Sigma version converted
    inputs_hash: str = ""  # scope, where to look and converter version at conversion time
    converted_at: datetime = Field(default_factory=now)
