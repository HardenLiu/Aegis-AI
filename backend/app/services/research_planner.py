"""Research Planner (V1.2): multi-round, budgeted, gap-driven planning.

Aggregates real state (endpoints + findings + verification) and decides what to
detect/verify next, under explicit budgets and stop conditions. Records every
plan so the Research Timeline can answer "why did the agent do this next?".
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.attack_surface import Endpoint
from app.models.enums import EndpointStatus
from app.models.research import ResearchPlan
from app.models.vulnerability import VerificationRecord, Vulnerability


@dataclass
class PlannerBudget:
    max_rounds: int = 2
    time_budget_seconds: int = 3600
    request_budget: int | None = None
    rate_limit_rps: float = 5.0


@dataclass
class PlannedTask:
    kind: str                 # "detect" | "verify"
    endpoint_id: int | None = None
    vulnerability_id: int | None = None
    strategy_ids: list[str] = field(default_factory=list)
    reason: str = ""


@dataclass
class PlannedRound:
    tasks: list[PlannedTask] = field(default_factory=list)
    stop: bool = False
    stop_reasons: list[str] = field(default_factory=list)


class BudgetTracker:
    def __init__(self, budget: PlannerBudget):
        self.budget = budget
        self._requests = 0

    def consume(self, n: int = 1) -> None:
        self._requests += n

    def exhausted(self) -> list[str]:
        reasons: list[str] = []
        if self.budget.request_budget is not None and self._requests >= self.budget.request_budget:
            reasons.append(f"请求预算耗尽（{self.budget.request_budget} 次）")
        return reasons


def aggregate_state(db: Session, project_id: int, scan_task_id: int) -> dict[str, Any]:
    endpoints = list(db.scalars(select(Endpoint).where(
        Endpoint.project_id == project_id,
        Endpoint.scan_task_id == scan_task_id,
    )).all())
    findings = list(db.scalars(select(Vulnerability).where(Vulnerability.scan_task_id == scan_task_id)).all())

    endpoint_dicts: list[dict[str, Any]] = []
    for e in endpoints:
        endpoint_dicts.append({
            "id": e.id, "url": e.url, "method": e.method, "params": e.params or [],
            "source": e.source, "exploration_status": e.exploration_status,
            "in_scope": e.in_scope, "asset_id": e.asset_id,
        })

    finding_dicts: list[dict[str, Any]] = []
    for v in findings:
        vc = db.scalar(select(VerificationRecord).where(
            VerificationRecord.vulnerability_id == v.id).order_by(VerificationRecord.id.desc()))
        finding_dicts.append({
            "vulnerability_id": v.id, "finding_status": v.finding_status,
            "evidence_status": v.evidence_status,
            "supporting": 0, "contradicting": 0, "missing_evidence": [],
            "all_probes_failed": False, "verification_count": 1 if vc else 0,
            "is_verified": bool(v.is_verified),
        })

    authorized_asset_ids: list[int] = []
    for e in endpoints:
        if e.asset_id not in authorized_asset_ids:
            authorized_asset_ids.append(e.asset_id)

    return {
        "authorized_asset_ids": authorized_asset_ids,
        "endpoints": endpoint_dicts,
        "findings": finding_dicts,
        "totals": {
            "endpoints": len(endpoints),
            "parameterized_endpoints": sum(1 for e in endpoints if e.params),
            "detected_endpoints": sum(1 for e in endpoints if e.exploration_status == EndpointStatus.DETECTED),
            "findings": len(findings),
            "verified_findings": sum(1 for v in findings if v.is_verified),
        },
    }


def plan_next_round(state: dict[str, Any], round_no: int, budget: PlannerBudget) -> PlannedRound:
    endpoints = state.get("endpoints", [])
    findings = state.get("findings", [])
    planned = PlannedRound()

    if round_no > budget.max_rounds:
        planned.stop = True
        planned.stop_reasons.append(f"已达最大轮数（{budget.max_rounds}）")
        return planned

    # Gap 1: in-scope endpoints not yet detected. Parameterized endpoints are
    # scheduled first; paramless endpoints are still detected so that paramless
    # plugins (exposed services, misconfiguration, known CVE) and common-parameter
    # probing (baseline_params) can run. A bare homepage must not be skipped.
    pending = [ep for ep in endpoints
               if ep.get("in_scope", True) and ep.get("exploration_status") != EndpointStatus.DETECTED]
    pending.sort(key=lambda ep: 0 if ep.get("params") else 1)
    for ep in pending:
        reason = (f"端点 {ep['url']} 有参数且未检测" if ep.get("params")
                  else f"端点 {ep['url']} 无参数且未检测")
        planned.tasks.append(PlannedTask(kind="detect", endpoint_id=ep["id"], reason=reason))

    # Gap 2: findings still needing verification (unverified, not confirmed/FP).
    for f in findings:
        if f.get("finding_status") in ("confirmed", "false_positive"):
            continue
        if f.get("is_verified"):
            continue
        if f.get("verification_count", 0) < 1:
            planned.tasks.append(PlannedTask(kind="verify", vulnerability_id=f["vulnerability_id"],
                                             reason=f"发现 {f['vulnerability_id']} 尚未验证"))

    if not planned.tasks:
        planned.stop = True
        planned.stop_reasons.append("无待执行的检测或验证任务（覆盖已收敛）")

    return planned


def record_plan(
    db: Session,
    project_id: int,
    scan_task_id: int | None,
    planned: PlannedRound,
    state: dict[str, Any],
    round_no: int,
    mode: str = "balanced",
) -> ResearchPlan:
    totals = state.get("totals", {})
    reasoning = (
        f"第{round_no}轮：端点{totals.get('endpoints', 0)}"
        f"(已检测{totals.get('detected_endpoints', 0)}"
        f",已参数化{totals.get('parameterized_endpoints', 0)})"
        f" 发现{totals.get('findings', 0)}(已验证{totals.get('verified_findings', 0)})"
        f" 规划任务{len(planned.tasks)}项"
    )
    plan = ResearchPlan(
        project_id=project_id, scan_task_id=scan_task_id, round_number=round_no,
        mode=mode, strategy_ids=[], endpoint_ids=[t.endpoint_id for t in planned.tasks if t.endpoint_id],
        detection_tasks=[{"kind": t.kind, "endpoint_id": t.endpoint_id, "reason": t.reason}
                         for t in planned.tasks if t.kind == "detect"],
        verification_tasks=[{"kind": t.kind, "vulnerability_id": t.vulnerability_id, "reason": t.reason}
                            for t in planned.tasks if t.kind == "verify"],
        status="completed" if planned.stop else "planned",
        reasoning=reasoning, result={}, stop_reasons=list(planned.stop_reasons),
    )
    db.add(plan)
    db.commit()
    db.refresh(plan)
    return plan


def finalize_plan(db: Session, plan: ResearchPlan, result: dict[str, Any]) -> None:
    plan.result = result
    plan.status = "completed"
    if result.get("stop_reasons"):
        plan.stop_reasons = list(result["stop_reasons"])
    db.commit()
