from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    code: str | None = None
    description: str = ""


class ProjectUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    status: str | None = None


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    code: str
    description: str
    status: str
    owner_id: int
    created_at: datetime
    updated_at: datetime


class ProjectStats(BaseModel):
    assets: int = 0
    vulnerabilities: int = 0
    scan_tasks: int = 0
    by_severity: dict[str, int] = {}
