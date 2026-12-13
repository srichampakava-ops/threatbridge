from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel


def new_id() -> str:
    return uuid4().hex


def now() -> datetime:
    return datetime.now(timezone.utc)


class Report(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    document_type: str
    siem: str
    soar: str
    source_kind: str  # file | text
    original_name: str | None = None
    stored_path: str | None = None
    page_count: int | None = None
    char_count: int | None = None
    text: str | None = None
    # [{"page": 1, "start": 0, "end": 1200}, ...] offsets into text
    page_map: list | None = Field(default=None, sa_column=Column(JSON))
    created_at: datetime = Field(default_factory=now)


class Job(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    report_id: str = Field(index=True)
    status: str = "queued"  # queued | running | done | failed
    stages: list = Field(default_factory=list, sa_column=Column(JSON))
    error: str | None = None
    created_at: datetime = Field(default_factory=now)
    updated_at: datetime = Field(default_factory=now)


class Ioc(SQLModel, table=True):
    """An indicator found by code, with its position in the report text."""
    id: str = Field(default_factory=new_id, primary_key=True)
    report_id: str = Field(index=True)
    label: str  # short id the AI sees, like "i7"
    kind: str  # ip, domain, url, md5, sha1, sha256, email, cve, registry
    value_original: str  # exactly as written (may be defanged)
    value_normalized: str
    start: int
    end: int
    page: int | None = None
    # attacker | victim | lateral_movement | c2 | dns_resolver | gateway | unknown
    role: str = "unknown"
    role_source: str = "code"  # code | ai | user
    edited_by_user: bool = False
    note: str | None = None
    count: int = 1  # how many times the value appears in the report
    internal: bool = False  # private, loopback or link-local address (found by our own ipaddress pass)


class Finding(SQLModel, table=True):
    id: str = Field(default_factory=new_id, primary_key=True)
    report_id: str = Field(index=True)
    technique_id: str
    technique_name: str  # always from ATT&CK data, never from the AI
    tactics: list = Field(default_factory=list, sa_column=Column(JSON))
    behavior: str
    quote: str  # read-only evidence, exact text from the report
    quote_start: int | None = None
    quote_end: int | None = None
    page: int | None = None
    severity: str  # high | medium | low
    severity_reason: str = ""
    severity_is_estimate: bool = False  # attack descriptions only
    confidence: float = 0.5  # strength of evidence, separate from severity
    evidence_state: str = "stated"  # stated | inferred | contradicted
    counter_quote: str | None = None  # the other side when the report contradicts itself
    ioc_labels: list = Field(default_factory=list, sa_column=Column(JSON))
    origin: str = "ai"  # ai | user
    dropped: bool = False
    edited_by_user: bool = False
    version: int = 1
    history: list = Field(default_factory=list, sa_column=Column(JSON))  # earlier versions
    created_at: datetime = Field(default_factory=now)
    updated_at: datetime = Field(default_factory=now)


class RejectedFinding(SQLModel, table=True):
    """AI findings that failed a code check. Listed for the user, never shown as results."""
    id: str = Field(default_factory=new_id, primary_key=True)
    report_id: str = Field(index=True)
    technique_id: str
    quote: str
    reason: str


class TokenUsage(SQLModel, table=True):
    """Local daily token budget for the whole prototype (checked before each AI call)."""
    day: str = Field(primary_key=True)  # YYYY-MM-DD, UTC
    tokens: int = 0


class Gate1(SQLModel, table=True):
    """Set when the user confirms the findings (Gate 1). A separate table keeps old databases working."""
    report_id: str = Field(primary_key=True)
    confirmed_at: datetime = Field(default_factory=now)
