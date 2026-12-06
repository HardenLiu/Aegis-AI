"""Report Agent: assemble report summary and technical content."""
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.agents.base import BaseAgent
from app.models.vulnerability import Vulnerability


class ReportAgent(BaseAgent):
    name = "report-agent"
    role = "自动生成报告、技术细节整理、风险说明与修复建议"
    description = "报告生成"
    model_key = "report-agent"

    def _run(self, db: Session, ctx: dict[str, Any]) -> dict[str, Any]:
        project_id = ctx.get("project_id")
        findings = ctx.get("findings", [])
        by_severity: dict[str, int] = {}
        for f in findings:
            s = f.get("severity", "info")
            by_severity[s] = by_severity.get(s, 0) + 1

        ranked = sorted(findings, key=lambda f: self._sev_rank(f.get("severity", "info")))
        llm_out = self._ask_llm(
            db,
            "你是安全报告撰写专家。基于漏洞列表生成报告摘要，输出 JSON：{\"executive_summary\": 中文摘要, \"key_findings\": [关键发现], \"recommendations\": [总体修复建议]}。",
            self._to_json({"project_id": project_id, "findings": ranked[:100],
                           "total": len(findings), "truncated": len(findings) > 100,
                           "by_severity": by_severity}),
        )
        return {
            "project_id": project_id,
            "total_findings": len(findings),
            "by_severity": by_severity,
            "report": llm_out or {
                "executive_summary": f"本次扫描共发现 {len(findings)} 个安全问题。",
                "key_findings": [f["title"] for f in findings[:10]],
                "recommendations": ["按风险优先级修复高危漏洞。"],
            },
        }

    @staticmethod
    def _sev_rank(severity: str) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(severity, 5)
