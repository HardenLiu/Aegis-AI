from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ModelConfigCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    provider: str = "openai-compatible"
    base_url: str
    api_key: str = ""
    model_name: str
    is_default: bool = False
    enabled: bool = True
    extra_config: dict[str, Any] = {}


class ModelConfigUpdate(BaseModel):
    provider: str | None = None
    base_url: str | None = None
    api_key: str | None = None
    model_name: str | None = None
    is_default: bool | None = None
    enabled: bool | None = None
    extra_config: dict[str, Any] | None = None


class ModelConfigOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    provider: str
    base_url: str
    model_name: str
    is_default: bool
    enabled: bool
    extra_config: dict[str, Any]
    created_at: Any
    updated_at: Any


class ModelConfigOutSafe(ModelConfigOut):
    api_key: str = ""
