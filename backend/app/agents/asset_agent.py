"""Asset Agent: discovery, classification, correlation, attack-surface mapping."""
from typing import Any

from sqlalchemy.orm import Session

from app.agents.base import BaseAgent


class AssetAgent(BaseAgent):
    name = "asset-agent"
    role = "负责资产发现、分类、关联与攻击面整理"
    description = "资产发现与分类"
    model_key = "asset-agent"

    def _run(self, db: Session, ctx: dict[str, Any]) -> dict[str, Any]:
        assets = ctx.get("assets", [])
        classified: dict[str, list[dict[str, Any]]] = {}
        for a in assets:
            atype = a.get("asset_type", "unknown")
            classified.setdefault(atype, []).append(a)

        attack_surface: list[dict[str, Any]] = []
        for a in assets:
            surface = {"asset_id": a.get("id"), "value": a.get("value"), "type": a.get("asset_type")}
            attrs = a.get("attributes", {}) or {}
            if a.get("asset_type") in ("url", "host") and (attrs.get("open_ports") or attrs.get("service")):
                surface["exposed_services"] = attrs.get("open_ports") or attrs.get("service")
            if a.get("asset_type") == "subdomain":
                surface["note"] = "子域名资产，需解析 IP 并探测端口"
            attack_surface.append(surface)

        # Optional LLM enrichment
        llm_out = self._ask_llm(
            db,
            "你是资产分析专家。根据给定资产列表，输出 JSON：{\"summary\": 简短中文总结, \"classification\": {类型: 数量}, \"risks\": [风险点]}。",
            self._to_json({"assets": assets}),
        )

        return {
            "total": len(assets),
            "classification": {k: len(v) for k, v in classified.items()},
            "attack_surface": attack_surface,
            "ai_insight": llm_out or {},
        }
