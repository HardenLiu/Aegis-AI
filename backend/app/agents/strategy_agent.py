"""Strategy Agent: select detection plugins per asset based on features."""
from typing import Any

from sqlalchemy.orm import Session

from app.agents.base import BaseAgent
from app.scanners.plugin_base import MODE_LEVEL, all_plugins


class StrategyAgent(BaseAgent):
    name = "strategy-agent"
    role = "根据资产特征制定检测计划，选择检测插件"
    description = "检测策略制定"
    model_key = "strategy-agent"

    def _run(self, db: Session, ctx: dict[str, Any]) -> dict[str, Any]:
        mode = ctx.get("mode", "balanced")
        assets = ctx.get("assets", [])
        level = MODE_LEVEL.get(mode, 1)
        available = [c for c in all_plugins() if c.min_mode_level <= level]

        plan: list[dict[str, Any]] = []
        for a in assets:
            selected = self._select_for_asset(a, available)
            plan.append({"asset_id": a.get("id"), "value": a.get("value"), "plugins": selected})

        suggestions = [c.id for c in available]
        llm_out = self._ask_llm(
            db,
            "你是渗透测试策略专家。根据资产特征与可用插件列表，输出 JSON：{\"strategy\": 策略说明, \"priority\": [优先检测项]}。",
            self._to_json({"mode": mode, "assets": assets, "available_plugins": suggestions}),
        )
        return {"mode": mode, "plan": plan, "available_plugins": suggestions, "ai_strategy": llm_out or {}}

    def _select_for_asset(self, asset: dict[str, Any], available: list[Any]) -> list[str]:
        atype = asset.get("asset_type", "")
        attrs = asset.get("attributes", {}) or {}
        selected: set[str] = set()
        if atype in ("url", "host", "ip"):
            selected.update(["misconfiguration", "exposed-services", "known-cve", "api-security"])
            # Active plugins are selected when the target is an HTTP URL
            if asset.get("attributes", {}).get("http") or atype == "url":
                selected.update(["sql-injection", "command-injection", "xss", "ssti", "xxe", "path-traversal"])
            if (attrs.get("open_ports") or attrs.get("service")):
                selected.update(["exposed-services"])
        elif atype in ("subdomain", "domain"):
            selected.update(["misconfiguration", "known-cve"])
        # filter to available
        return [p for p in sorted(selected) if p in {c.id for c in available}]
