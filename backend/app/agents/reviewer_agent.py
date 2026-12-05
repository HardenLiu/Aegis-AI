"""Reviewer Agent: independent evidence review.

Recomputes the evidence-gate decision from scratch (independent of any prior
gate run) and, when an LLM is configured, appends a textual second opinion. The
decision itself stays deterministic (from ``compute_gate_status``) so a model
cannot silently flip a finding to CONFIRMED on prose alone.
"""
from typing import Any

from sqlalchemy.orm import Session

from app.agents.base import BaseAgent
from app.evidence.analyzer import analyze_vulnerability
from app.evidence.gate import compute_gate_status
from app.models.enums import GateStatus
from app.models.evidence import EvidenceReview
from app.models.vulnerability import Vulnerability


class ReviewerAgent(BaseAgent):
    name = "reviewer-agent"
    role = "独立复核：证据充分性、误报识别与风险判断"
    description = "独立证据复核"
    model_key = "reviewer-agent"

    def _run(self, db: Session, ctx: dict[str, Any]) -> dict[str, Any]:
        vuln_ids = ctx.get("vulnerability_ids", [])
        results: list[dict[str, Any]] = []
        for vid in vuln_ids:
            vuln = db.get(Vulnerability, vid)
            if not vuln:
                continue
            review = self._review(db, vuln)
            results.append({
                "vulnerability_id": vid,
                "decision": review.decision,
                "supporting": len(review.supporting_evidence_ids or []),
                "contradicting": len(review.contradicting_evidence_ids or []),
                "missing": review.missing_evidence or [],
            })
        return {"reviewed": len(results), "results": results}

    def _review(self, db: Session, vuln: Vulnerability) -> EvidenceReview:
        analysis = analyze_vulnerability(db, vuln)
        decision = compute_gate_status(
            has_supporting=bool(analysis["supporting_evidence_ids"]),
            has_contradicting=bool(analysis["contradicting_evidence_ids"]),
            has_missing=bool(analysis["missing_evidence"]),
            all_probes_failed=analysis["all_probes_failed"],
            total_evidence=analysis["total_evidence"],
            confidence=vuln.confidence or 0.0,
            is_verified=vuln.is_verified,
        )
        reasoning = self._reasoning(analysis, vuln, decision)
        llm_note = self._ask_llm(
            db,
            "你是独立安全复核员。基于漏洞与证据给出简短复核意见，输出 JSON：{\"opinion\": 意见, \"confidence\": 0-1}。",
            self._to_json({
                "title": vuln.title, "category": vuln.category, "severity": vuln.severity,
                "plugin_confidence": vuln.confidence, "evidence_status": vuln.evidence_status,
                "facts": analysis["facts"], "missing_evidence": analysis["missing_evidence"],
            }),
        )
        if llm_note and llm_note.get("opinion"):
            reasoning += f"\nLLM 复核意见：{llm_note.get('opinion')}"

        review = EvidenceReview(
            vulnerability_id=vuln.id,
            reviewer=self.name,
            decision=decision,
            reasoning=reasoning,
            supporting_evidence_ids=analysis["supporting_evidence_ids"],
            contradicting_evidence_ids=analysis["contradicting_evidence_ids"],
            missing_evidence=analysis["missing_evidence"],
            recommendation=self._recommendation(decision),
            reviewer_version="1.1",
        )
        db.add(review)
        db.commit()
        db.refresh(review)
        return review

    def _reasoning(self, analysis: dict[str, Any], vuln: Vulnerability, decision: str) -> str:
        return (
            f"独立复核（确定性）：支持证据 {len(analysis['supporting_evidence_ids'])}，"
            f"反证 {len(analysis['contradicting_evidence_ids'])}，缺失 {len(analysis['missing_evidence'])}，"
            f"判定 {decision}。"
        )

    def _recommendation(self, decision: str) -> str:
        return {
            GateStatus.CONFIRMED: "证据充分，建议确认并进入修复。",
            GateStatus.LIKELY: "建议补充验证或人工确认。",
            GateStatus.INCONCLUSIVE: "证据不足，建议补充探测。",
            GateStatus.NOT_VULNERABLE: "存在反证，建议标记误报。",
            GateStatus.BLOCKED: "探测受阻，建议检查授权与可达性。",
            GateStatus.NOT_APPLICABLE: "无证据可评。",
        }.get(decision, "需人工复核。")
