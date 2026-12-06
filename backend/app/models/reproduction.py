from typing import Any

from sqlalchemy import JSON, ForeignKey, Integer, String, Text, Index
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class ReproductionPackage(Base, TimestampMixin):
    """可复现的漏洞复现包。

    从真实证据装配，请求/响应经过脱敏（sanitize），携带完整性哈希
    （integrity_hash）防止篡改，版本化，可导出 Markdown/JSON。
    """

    __tablename__ = "reproduction_packages"
    __table_args__ = (Index("ix_repro_packages_vuln", "vulnerability_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    title: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    prerequisites: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reproduction_steps: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    sanitized_request: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
    sanitized_response: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
    expected_behavior: Mapped[str] = mapped_column(Text, default="", nullable=False)
    observed_behavior: Mapped[str] = mapped_column(Text, default="", nullable=False)
    validation_criteria: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
    evidence_ids: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    execution_ids: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    verification_result: Mapped[str] = mapped_column(String(32), default="not_replayed", nullable=False)
    integrity_hash: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    limitations: Mapped[str] = mapped_column(Text, default="", nullable=False)
