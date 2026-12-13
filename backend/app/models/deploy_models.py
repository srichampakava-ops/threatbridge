"""Table for the deployment record (Part 6). Own module so old databases keep working (new tables are created at startup)."""
from datetime import datetime

from sqlalchemy import JSON, Column
from sqlmodel import Field, SQLModel

from app.models.db_models import new_id, now


class DeploymentRecord(SQLModel, table=True):
    """One row per deploy attempt to a customer system. Never holds a password, a token, a URL path or a query string."""
    id: str = Field(default_factory=new_id, primary_key=True)
    report_id: str = Field(index=True)
    target_kind: str = "wazuh"
    target_host: str = ""  # host name or IP and port only, e.g. "wazuh.lab:55000"
    status: str = "failed"  # restarted | uploaded_validated | rolled_back | needs_manual | failed | blocked
    message: str = ""
    steps: list = Field(default_factory=list, sa_column=Column(JSON))
    rule_ids: list = Field(default_factory=list, sa_column=Column(JSON))
    file_name: str = ""
    restart_requested: bool = False
    tls_verified: bool = True
    created_at: datetime = Field(default_factory=now)
