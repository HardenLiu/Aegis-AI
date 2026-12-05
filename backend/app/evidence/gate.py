"""Evidence gate: a deterministic state machine that decides a finding's status.

The gate never invents evidence. It consumes the analyzer's classification and
promotes a finding only when supporting evidence exists and contradicting
evidence is absent. The decision is persisted as an EvidenceReview row (audit
trail) and mirrored to ``vulnerability.evidence_status`` for cheap listing.
"""
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.evidence.analyzer import analyze_vulnerability
from app.models.enums import GateStatus, RelationType
from app.models.evidence import EvidenceRelation, EvidenceReview
from app.models.vulnerability import Vulnerability

logger = logging.getLogger(__name__)

REVIEWER = "evidence-gate"
REVIEWER_VERSION = "1.1"


def compute_gate_status(
    *,
    has_supporting: bool,
    has_contradicting: bool,
    has_missing: bool,
    all_probes_failed: bool,
    total_evidence: int,
    confidence: float,
    is_verified: bool,
) -> str:
    if total_evidence == 0:
        return GateStatus.NOT_APPLICABLE
    if all_probes_failed:
        return GateStatus.BLOCKED
    if has_contradicting and not has_supporting:
        return GateStatus.NOT_VULNERABLE
    if not has_supporting:
        return GateStatus.INCONCLUSIVE
    # Supporting evidence exists.
    if has_contradicting:
        return GateStatus.INCONCLUSIVE
    if is_verified or confidence >= 0.8:
        return GateStatus.CONFIRMED
    if has_missing:
        return GateStatus.LIKELY
    if confidence >= 0.5:
        return GateStatus.LIKELY
    return GateStatus.INCONCLUSIVE


def gate_vulnerability(db: Session, vulnerability: Vulnerability, reviewer: str = REVIEWER) -> EvidenceReview:
    analysis = analyze_vulnerability(db, vulnerability)

    decision = compute_gate_status(
        has_supporting=bool(analysis["supporting_evidence_ids"]),
        has_contradicting=bool(analysis["contradicting_evidence_ids"]),
        has_missing=bool(analysis["missing_evidence"]),
        all_probes_failed=analysis["all_probes_failed"],
        total_evidence=analysis["total_evidence"],
        confidence=vulnerability.confidence or 0.0,
        is_verified=vulnerability.is_verified,
    )

    review = EvidenceReview(
        vulnerability_id=vulnerability.id,
        reviewer=reviewer,
        decision=decision,
        reasoning=_render_reasoning(decision, analysis, vulnerability),
        supporting_evidence_ids=analysis["supporting_evidence_ids"],
        contradicting_evidence_ids=analysis["contradicting_evidence_ids"],
        missing_evidence=analysis["missing_evidence"],
        recommendation=_recommendation(decision),
        reviewer_version=REVIEWER_VERSION,
    )
    db.add(review)
    db.commit()
    db.refresh(review)

    # Persist the supporting/contradicting relations from the analyzer.
    _write_relations(db, vulnerability.id, "supports", analysis["supporting_evidence_ids"])
    _write_relations(db, vulnerability.id, "contradicts", analysis["contradicting_evidence_ids"])

    vulnerability.evidence_status = decision
    db.commit()

    logger.info("evidence gate %s -> %s (supporting=%d contradicting=%d missing=%d)",
                vulnerability.id, decision,
                len(analysis["supporting_evidence_ids"]),
                len(analysis["contradicting_evidence_ids"]),
                len(analysis["missing_evidence"]))
    return review


def _write_relations(db: Session, vulnerability_id: int, relation_type: str, evidence_ids: list[int]) -> None:
    for eid in evidence_ids:
        existing = db.scalar(
            select(EvidenceRelation).where(
                EvidenceRelation.vulnerability_id == vulnerability_id,
                EvidenceRelation.evidence_id == eid,
                EvidenceRelation.relation_type == relation_type,
            )
        )
        if existing:
            continue
        db.add(EvidenceRelation(vulnerability_id=vulnerability_id, evidence_id=eid, relation_type=relation_type))
    db.commit()


def _render_reasoning(decision: str, analysis: dict[str, Any], vuln: Vulnerability) -> str:
    return (
        f"支持证据 {len(analysis['supporting_evidence_ids'])} 条，"
        f"反证 {len(analysis['contradicting_evidence_ids'])} 条，"
        f"缺失 {len(analysis['missing_evidence'])} 项，"
        f"全部探测失败={analysis['all_probes_failed']}，"
        f"置信度={vuln.confidence:.2f}，已验证={vuln.is_verified}。"
    )


def _recommendation(decision: str) -> str:
    return {
        GateStatus.CONFIRMED: "证据充分，建议进入修复流程。",
        GateStatus.LIKELY: "证据较充分，建议补充人工验证或带外确认。",
        GateStatus.INCONCLUSIVE: "证据不足以判定，需补充探测或人工分析。",
        GateStatus.NOT_VULNERABLE: "存在反证，建议标记为误报或降级处理。",
        GateStatus.BLOCKED: "探测未取得有效响应，需检查目标可达性与授权窗口。",
        GateStatus.NOT_APPLICABLE: "无可用证据，无法评估。",
    }.get(decision, "需人工复核。")
