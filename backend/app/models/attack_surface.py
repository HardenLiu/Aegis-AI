from typing import Any

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String, Text, Index
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class Endpoint(Base, TimestampMixin):
    """攻击面端点清单（Endpoint Inventory）。

    端点去重使用 `project_id + dedup_key` 唯一索引；`dedup_key` 由
    `method + 规范化 url` 稳定计算，避免同一端点被重复扫描产生重复记录。
    """

    __tablename__ = "endpoints"
    __table_args__ = (
        Index("ix_endpoints_project_status", "project_id", "exploration_status"),
        Index("ix_endpoints_dedup", "project_id", "dedup_key", unique=True),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_task_id: Mapped[int | None] = mapped_column(ForeignKey("scan_tasks.id", ondelete="SET NULL"), nullable=True, index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    method: Mapped[str] = mapped_column(String(16), default="GET", nullable=False)
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    path: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    query: Mapped[str] = mapped_column(String(1024), default="", nullable=False)
    params: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    source: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    auth_context: Mapped[str] = mapped_column(String(64), default="anonymous", nullable=False)
    in_scope: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    exploration_status: Mapped[str] = mapped_column(String(32), default="discovered", nullable=False)
    dedup_key: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_ids: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
