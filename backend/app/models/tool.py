from typing import Any

from sqlalchemy import JSON, Boolean, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class ToolConfig(Base, TimestampMixin):
    __tablename__ = "tool_configs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    category: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    binary_path: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    version: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    installed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    default_args: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    extra_config: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)

    @property
    def detection_state(self) -> str:
        """Last detection outcome: installed / missing / unavailable / unknown."""
        meta = (self.extra_config or {}).get("detection") or {}
        return str(meta.get("state") or "unknown")

    @property
    def detection_error(self) -> str:
        meta = (self.extra_config or {}).get("detection") or {}
        return str(meta.get("error") or "")

    @property
    def detection_warnings(self) -> list[str]:
        """Installed-but-degraded conditions (e.g. nuclei without templates)."""
        meta = (self.extra_config or {}).get("detection") or {}
        return [str(w) for w in (meta.get("warnings") or [])]
