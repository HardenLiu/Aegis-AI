from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ReportCreate(BaseModel):
    project_id: int
    scan_task_id: int | None = None
    title: str = Field(min_length=1)
    report_type: str = "full"
    format: str = "html"


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    scan_task_id: int | None
    title: str
    report_type: str
    format: str
    status: str
    content: str
    summary: dict[str, Any]
    generated_by: str
    created_at: Any
    updated_at: Any
