from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    vulnerability_id: int | None
    scan_task_id: int | None
    asset_id: int | None
    kind: str
    source: str
    url: str
    parameter: str
    request_data: dict[str, Any]
    response_data: dict[str, Any]
    raw_data: dict[str, Any]
    captured_at: str
    request_hash: str
    response_hash: str
    content_hash: str
    evidence_level: str
    evidence_class: str
    schema_version: str
    observation: dict[str, Any]
    revision: int
    supersedes_id: int | None
    created_at: datetime
    updated_at: datetime


class EvidenceIntegrityOut(BaseModel):
    id: int
    valid: bool
    request_hash_ok: bool
    response_hash_ok: bool
    content_hash_ok: bool
    request_hash: str
    response_hash: str
    content_hash: str


class EvidenceRelationCreate(BaseModel):
    evidence_id: int
    relation_type: str = Field(default="supports", pattern="^(supports|contradicts|derives_from)$")
    note: str = ""


class EvidenceRelationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    vulnerability_id: int
    evidence_id: int
    relation_type: str
    note: str
    created_at: datetime
