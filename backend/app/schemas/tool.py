from typing import Any

from pydantic import BaseModel, ConfigDict


class ToolConfigUpdate(BaseModel):
    display_name: str | None = None
    binary_path: str | None = None
    enabled: bool | None = None
    default_args: list[Any] | None = None
    extra_config: dict[str, Any] | None = None
    description: str | None = None


class ToolConfigOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    display_name: str
    category: str
    binary_path: str
    version: str
    installed: bool
    enabled: bool
    default_args: list[Any]
    extra_config: dict[str, Any]
    description: str
    detection_state: str
    detection_error: str
    detection_warnings: list[str]
