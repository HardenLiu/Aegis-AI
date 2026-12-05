"""Orchestrator Agent: task decomposition, dispatch, aggregation, next-step planning."""
import logging
from typing import Any

from sqlalchemy.orm import Session

from app.agents.base import BaseAgent

logger = logging.getLogger(__name__)


class OrchestratorAgent(BaseAgent):
    name = "orchestrator"
    role = "总控：任务分解、Agent 调度、状态管理、结果汇总、下一步规划"
    description = "多 Agent 调度总控"
    model_key = "orchestrator"

    def _run(self, db: Session, ctx: dict[str, Any]) -> dict[str, Any]:
        steps = ctx.get("steps", [])
        results: dict[str, Any] = {}
        step_records: list[dict[str, Any]] = []
        for step in steps:
            agent_name = step.get("agent")
            agent = self._resolve_agent(agent_name)
            if agent is None:
                step_records.append({"step": step.get("name"), "status": "skipped", "reason": f"未知 Agent: {agent_name}"})
                continue
            try:
                out = agent.execute({**ctx, **step.get("context", {})})
                results[agent_name] = out
                step_records.append({"step": step.get("name"), "agent": agent_name, "status": "done"})
            except Exception as exc:  # noqa: BLE001
                logger.exception("orchestrator dispatch %s failed", agent_name)
                step_records.append({"step": step.get("name"), "agent": agent_name, "status": "failed", "error": str(exc)})

        # Determine next steps (planning)
        next_steps = self._plan_next(ctx, results)
        return {"steps": step_records, "results": results, "next_steps": next_steps}

    def _resolve_agent(self, name: str) -> BaseAgent | None:
        from app.agents.asset_agent import AssetAgent
        from app.agents.strategy_agent import StrategyAgent
        from app.agents.analysis_agent import AnalysisAgent
        from app.agents.verification_agent import VerificationAgent
        from app.agents.reviewer_agent import ReviewerAgent
        from app.agents.report_agent import ReportAgent

        mapping = {
            "asset-agent": AssetAgent,
            "strategy-agent": StrategyAgent,
            "analysis-agent": AnalysisAgent,
            "verification-agent": VerificationAgent,
            "reviewer-agent": ReviewerAgent,
            "report-agent": ReportAgent,
        }
        cls = mapping.get(name)
        return cls(self.session_factory) if cls else None

    def _plan_next(self, ctx: dict[str, Any], results: dict[str, Any]) -> list[dict[str, Any]]:
        nxt: list[dict[str, Any]] = []
        if "analysis-agent" in results and ctx.get("findings"):
            nxt.append({"agent": "verification-agent", "reason": "对发现的漏洞进行证据复核"})
        if "verification-agent" in results:
            nxt.append({"agent": "report-agent", "reason": "生成漏洞报告"})
        return nxt
