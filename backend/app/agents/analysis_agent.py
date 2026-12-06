"""Analysis Agent: analyze findings, false-positive assessment, risk & correlation."""
from typing import Any

from sqlalchemy.orm import Session

from app.agents.base import BaseAgent


class AnalysisAgent(BaseAgent):
    name = "analysis-agent"
    role = "漏洞结果分析、误报识别、风险判断与关联分析"
    description = "漏洞分析"
    model_key = "analysis-agent"

    def _run(self, db: Session, ctx: dict[str, Any]) -> dict[str, Any]:
        findings = ctx.get("findings", [])
        analyses: list[dict[str, Any]] = []
        seen: set[str] = set()
        for f in findings:
            key = (f.get("plugin_id"), f.get("url"), f.get("parameter"))
            dup = key in seen
            seen.add(key)
            conf = float(f.get("confidence", 0.5))
            fp_likelihood = "low" if conf >= 0.8 else ("medium" if conf >= 0.5 else "high")
            analyses.append({
                "finding_ref": f.get("ref"),
                "title": f.get("title"),
                "severity": f.get("severity"),
                "confidence": conf,
                "false_positive_likelihood": fp_likelihood,
                "is_duplicate": dup,
                "risk": self._risk(conf, f.get("severity", "medium")),
            })
        ranked = sorted(findings, key=lambda f: self._sev_rank(f.get("severity", "info")))
        llm_out = self._ask_llm(
            db,
            "你是漏洞分析专家。分析漏洞列表，输出 JSON：{\"summary\": 总结, \"false_positives\": [疑似误报], \"correlations\": [关联分析]}。",
            self._to_json({"findings": ranked[:100], "total": len(findings),
                           "truncated": len(findings) > 100}),
        )
        return {"total": len(findings), "analyses": analyses, "ai_analysis": llm_out or {}}

    @staticmethod
    def _sev_rank(severity: str) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(severity, 5)

    def _risk(self, conf: float, severity: str) -> str:
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(severity, 0)
        score = rank * conf
        if score >= 3:
            return "critical"
        if score >= 2:
            return "high"
        if score >= 1:
            return "medium"
        return "low"
