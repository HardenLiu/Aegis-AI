from typing import Any

from sqlalchemy import JSON, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class ResearchPlan(Base, TimestampMixin):
    """研究规划器每一轮的决策记录。

    记录为何规划这些任务（reasoning）、规划了什么（strategy_ids/endpoint_ids/
    detection_tasks/verification_tasks），以及执行结果与停止原因，供研究时间线
    （Research Timeline）回放「AI 实际做了什么、为什么、结果如何」。
    """

    __tablename__ = "research_plans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_task_id: Mapped[int | None] = mapped_column(ForeignKey("scan_tasks.id", ondelete="CASCADE"), nullable=True, index=True)
    round_number: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    mode: Mapped[str] = mapped_column(String(32), default="balanced", nullable=False)
    strategy_ids: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    endpoint_ids: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    detection_tasks: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    verification_tasks: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="planned", nullable=False)
    reasoning: Mapped[str] = mapped_column(Text, default="", nullable=False)
    result: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
    stop_reasons: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)


class ResearchCoverage(Base, TimestampMixin):
    """端点 × 检测插件的覆盖情况（V1.3 Research Intelligence）。

    记录某个端点是否已被某个插件检测过、结果如何，用于计算覆盖缺口并生成
    下一步研究建议。
    """

    __tablename__ = "research_coverage"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_task_id: Mapped[int | None] = mapped_column(ForeignKey("scan_tasks.id", ondelete="CASCADE"), nullable=True, index=True)
    endpoint_id: Mapped[int | None] = mapped_column(ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=True, index=True)
    plugin_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="tested", nullable=False)  # tested | skipped | blocked | excluded
    outcome: Mapped[str] = mapped_column(String(32), default="clean", nullable=False)  # clean | finding | error
    finding_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    result_summary: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
    round_number: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
