from datetime import datetime
from enum import Enum

from pydantic import BaseModel


class DocumentType(str, Enum):
    report = "report"
    attack_description = "attack_description"


class SiemId(str, Enum):
    wazuh = "wazuh"
    splunk = "splunk"
    elastic = "elastic"
    sentinel = "sentinel"
    qradar = "qradar"


class SoarId(str, Enum):
    shuffle = "shuffle"
    n8n = "n8n"
    splunk_soar = "splunk_soar"
    sentinel_playbooks = "sentinel_playbooks"
    tines = "tines"


class StageOut(BaseModel):
    key: str
    label: str
    status: str  # pending | running | done | failed | not_built


class ReportCreated(BaseModel):
    report_id: str
    job_id: str


class JobOut(BaseModel):
    id: str
    report_id: str
    status: str  # queued | running | done | failed
    stages: list[StageOut]
    error: str | None
    updated_at: datetime


class ReportOut(BaseModel):
    id: str
    document_type: DocumentType
    siem: SiemId
    soar: SoarId
    source_kind: str  # file | text
    original_name: str | None
    page_count: int | None
    char_count: int | None
    text_preview: str | None
    created_at: datetime


class IocOut(BaseModel):
    id: str
    label: str
    kind: str
    value_original: str
    value_normalized: str
    start: int
    end: int
    page: int | None
    role: str
    role_source: str
    edited_by_user: bool
    internal: bool
    count: int


class FindingOut(BaseModel):
    id: str
    technique_id: str
    technique_name: str
    tactics: list[str]
    behavior: str
    quote: str  # read-only
    quote_start: int | None
    quote_end: int | None
    page: int | None
    severity: str
    severity_reason: str
    severity_is_estimate: bool
    confidence: float
    evidence_state: str
    counter_quote: str | None
    ioc_labels: list[str]
    origin: str
    dropped: bool
    edited_by_user: bool
    version: int
    why_nothing_generated: str | None  # LOW findings only


class RejectedOut(BaseModel):
    id: str
    technique_id: str
    quote: str
    reason: str


class FindingsOut(BaseModel):
    findings: list[FindingOut]
    rejected: list[RejectedOut]
    iocs: list[IocOut]
    confirmed: bool
    attack_version: str
    extractor: str  # which indicator finders ran


class FindingPatch(BaseModel):
    severity: str | None = None
    behavior: str | None = None
    technique_id: str | None = None


class IocPatch(BaseModel):
    role: str | None = None
    value_normalized: str | None = None


class FindingAdd(BaseModel):
    start: int
    end: int
    technique_id: str
    severity: str = "medium"
    behavior: str | None = None
    ioc_labels: list[str] = []
