from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text, Index
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, utcnow


class ScanPolicy(Base, TimestampMixin):
    __tablename__ = "scan_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    mode: Mapped[str] = mapped_column(String(32), default="balanced", nullable=False)
    enabled_plugins: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    max_concurrency: Mapped[int] = mapped_column(Integer, default=10, nullable=False)
    rate_limit_rps: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=300, nullable=False)
    allow_destructive: Mapped[bool] = mapped_column(default=False, nullable=False)
    stop_on_critical: Mapped[bool] = mapped_column(default=False, nullable=False)
    # V1.3 probe governance: authorization scope, exclusion rules, budget, risk gates.
    exclusions: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    budget: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
    risk_gate: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)


class ExecutionPlan(Base, TimestampMixin):
    __tablename__ = "execution_plans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_task_id: Mapped[int | None] = mapped_column(ForeignKey("scan_tasks.id"), nullable=True, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    steps: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    context: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)


class ScanTask(Base, TimestampMixin):
    __tablename__ = "scan_tasks"
    __table_args__ = (Index("ix_scan_tasks_project_status", "project_id", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    policy_id: Mapped[int | None] = mapped_column(ForeignKey("scan_policies.id"), nullable=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    mode: Mapped[str] = mapped_column(String(32), default="balanced", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True, nullable=False)
    target_assets: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    progress: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    error_message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    summary: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)


class ToolExecution(Base, TimestampMixin):
    __tablename__ = "tool_executions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_task_id: Mapped[int | None] = mapped_column(ForeignKey("scan_tasks.id", ondelete="CASCADE"), nullable=True, index=True)
    tool_name: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    command: Mapped[str] = mapped_column(Text, default="", nullable=False)
    args: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    stdout: Mapped[str] = mapped_column(Text, default="", nullable=False)
    stderr: Mapped[str] = mapped_column(Text, default="", nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)


class ScanResult(Base, TimestampMixin):
    __tablename__ = "scan_results"
    __table_args__ = (Index("ix_scan_results_task_tool", "scan_task_id", "tool_name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_task_id: Mapped[int] = mapped_column(ForeignKey("scan_tasks.id", ondelete="CASCADE"), nullable=False, index=True)
    tool_execution_id: Mapped[int | None] = mapped_column(ForeignKey("tool_executions.id", ondelete="SET NULL"), nullable=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    result_type: Mapped[str] = mapped_column(String(64), default="generic", nullable=False)
    target: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    raw_data: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
    normalized: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="info", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
