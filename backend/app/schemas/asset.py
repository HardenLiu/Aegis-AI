from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AssetCreate(BaseModel):
    asset_type: str
    value: str = Field(min_length=1, max_length=512)
    name: str = ""
    tags: list[str] = []
    attributes: dict[str, Any] = {}


class AssetUpdate(BaseModel):
    name: str | None = None
    status: str | None = None
    tags: list[str] | None = None
    attributes: dict[str, Any] | None = None


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    asset_type: str
    value: str
    name: str
    source: str
    status: str
    first_seen: datetime
    last_seen: datetime
    tags: list[str]
    attributes: dict[str, Any]


class AuthorizationCreate(BaseModel):
    asset_id: int
    status: str = "pending"
    authorized_by: str = ""
    authorization_scope: str = ""
    evidence_ref: str = ""
    start_date: datetime | None = None
    end_date: datetime | None = None
    notes: str = ""


class AuthorizationUpdate(BaseModel):
    status: str | None = None
    authorization_scope: str | None = None
    evidence_ref: str | None = None
    start_date: datetime | None = None
    end_date: datetime | None = None
    notes: str | None = None


class AuthorizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    asset_id: int
    status: str
    authorized_by: str
    authorization_scope: str
    evidence_ref: str
    start_date: datetime | None
    end_date: datetime | None
    notes: str
    created_at: datetime
    updated_at: datetime
