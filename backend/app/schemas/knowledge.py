from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class KnowledgeCreate(BaseModel):
    title: str = Field(min_length=1, max_length=512)
    content: str
    category: str = "general"
    tags: list[str] = []
    source: str = "manual"


class KnowledgeUpdate(BaseModel):
    title: str | None = None
    content: str | None = None
    category: str | None = None
    tags: list[str] | None = None


class KnowledgeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    title: str
    content: str
    category: str
    tags: list[str]
    source: str
    meta: dict[str, Any]
    created_at: Any
    updated_at: Any
