from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ScanPolicyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    mode: str = "balanced"
    enabled_plugins: list[str] = []
    max_concurrency: int = 10
    rate_limit_rps: float = 5.0
    timeout_seconds: int = 300
    allow_destructive: bool = False
    stop_on_critical: bool = False
    description: str = ""


class ScanPolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    mode: str
    enabled_plugins: list[str]
    max_concurrency: int
    rate_limit_rps: float
    timeout_seconds: int
    allow_destructive: bool
    stop_on_critical: bool
    description: str


class ScanTaskCreate(BaseModel):
    project_id: int
    name: str
    mode: str = "balanced"
    policy_id: int | None = None
    target_assets: list[int] = []
    plugins: list[str] | None = None


class ScanTaskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    policy_id: int | None
    name: str
    mode: str
    status: str
    target_assets: list[Any]
    progress: float
    started_at: datetime | None
    finished_at: datetime | None
    created_by: int
    error_message: str
    summary: dict[str, Any]
    created_at: datetime
    updated_at: datetime
