from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.services.target_validation import validate_target


ScanProfile = Literal["quick", "standard", "deep"]


class ScanCreate(BaseModel):
    name: str = Field(min_length=2, max_length=255)
    target: str = Field(min_length=3, max_length=512)
    authorization_confirmed: bool
    profile: ScanProfile = "standard"

    @field_validator("target")
    @classmethod
    def target_must_be_valid(cls, value: str) -> str:
        validate_target(value)
        return value.strip()


class ScanRead(BaseModel):
    id: int
    target_id: int
    name: str
    status: str
    progress: int
    current_step: str
    risk_score: int
    target_value: str | None = None
    created_at: datetime
    completed_at: datetime | None

    model_config = {"from_attributes": True}


class FindingRead(BaseModel):
    id: int
    title: str
    severity: str
    cvss: float
    description: str
    recommendation: str
    owasp: str | None = None
    mitre_attack: str | None = None
    cwe: str | None = None
    evidence: str | None = None
    remediation_priority: str | None = None
    triage_status: str = "open"
    triage_note: str | None = None
    created_at: datetime | None = None

    model_config = {"from_attributes": True}


TriageStatus = Literal["open", "in_progress", "accepted_risk", "resolved"]


class FindingTriageUpdate(BaseModel):
    status: TriageStatus
    note: str | None = Field(default=None, max_length=1000)


class ScanLogRead(BaseModel):
    id: int
    level: str
    message: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanDetail(ScanRead):
    findings: list[FindingRead] = []
    logs: list[ScanLogRead] = []
