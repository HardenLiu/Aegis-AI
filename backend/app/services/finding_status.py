"""Deterministic finding-status derivation (V1.2).

The user-facing `FindingStatus` is derived from the evidence gate (`evidence_status`),
verification verdicts and reviewer evidence relations. AI output is never allowed to
set a finding's final status on its own.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import FindingStatus, GateStatus
from app.models.vulnerability import VerificationRecord, Vulnerability
from app.models.evidence import EvidenceRelation
from app.models.enums import RelationType

# Ordered by strength; used when multiple signals disagree.
_STATUS_PRIORITY = [
    FindingStatus.FALSE_POSITIVE,
    FindingStatus.NOT_REPRODUCED,
    FindingStatus.CONFIRMED,
    FindingStatus.LIKELY,
    FindingStatus.NEEDS_VERIFICATION,
    FindingStatus.INCONCLUSIVE,
]

_VERDICT_TO_STATUS = {
    "confirmed": FindingStatus.CONFIRMED,
    "true_positive": FindingStatus.CONFIRMED,
    "false_positive": FindingStatus.FALSE_POSITIVE,
    "not_reproduced": FindingStatus.NOT_REPRODUCED,
    "unverified": None,
    "inconclusive": None,
}


def derive_finding_status(
    gate_status: str | None = None,
    verification_verdict: str | None = None,
    is_verified: bool = False,
    has_supporting: bool = False,
    has_contradicting: bool = False,
    all_probes_failed: bool = False,
    total_evidence: int = 0,
) -> str:
    candidates: list[str] = []

    if (total_evidence == 0 and not has_supporting and not has_contradicting
            and not verification_verdict and gate_status in (None, GateStatus.INCONCLUSIVE)):
        return FindingStatus.INCONCLUSIVE

    if is_verified or verification_verdict in ("confirmed", "true_positive"):
        candidates.append(FindingStatus.CONFIRMED)
    elif verification_verdict in ("false_positive",):
        candidates.append(FindingStatus.FALSE_POSITIVE)
    elif verification_verdict in ("not_reproduced",) or all_probes_failed or gate_status == GateStatus.BLOCKED:
        candidates.append(FindingStatus.NOT_REPRODUCED)

    if gate_status == GateStatus.CONFIRMED:
        candidates.append(FindingStatus.CONFIRMED)
    elif gate_status == GateStatus.NOT_VULNERABLE:
        candidates.append(FindingStatus.FALSE_POSITIVE)
    elif gate_status == GateStatus.LIKELY:
        candidates.append(FindingStatus.LIKELY)
    elif gate_status == GateStatus.INCONCLUSIVE:
        if has_supporting and not has_contradicting:
            candidates.append(FindingStatus.NEEDS_VERIFICATION)
        elif has_contradicting and not has_supporting:
            candidates.append(FindingStatus.INCONCLUSIVE)
        else:
            candidates.append(FindingStatus.INCONCLUSIVE)

    # If a positive verdict exists alongside gate inconclusive, verification wins.
    if not candidates:
        return FindingStatus.INCONCLUSIVE

    for status in _STATUS_PRIORITY:
        if status in candidates:
            return status
    return FindingStatus.INCONCLUSIVE


def _evidence_signals(db: Session, vulnerability_id: int) -> dict[str, Any]:
    supporting = 0
    contradicting = 0
    for rel in db.scalars(select(EvidenceRelation).where(EvidenceRelation.vulnerability_id == vulnerability_id)).all():
        if rel.relation_type == RelationType.SUPPORTS:
            supporting += 1
        elif rel.relation_type == RelationType.CONTRADICTS:
            contradicting += 1
    return {"supporting": supporting, "contradicting": contradicting}


def apply_finding_status(db: Session, vuln: Vulnerability) -> str:
    verdicts = list(db.scalars(
        select(VerificationRecord.verdict).where(VerificationRecord.vulnerability_id == vuln.id)).all())
    signals = _evidence_signals(db, vuln.id)
    status = derive_finding_status(
        gate_status=vuln.evidence_status,
        verification_verdict=verdicts[-1] if verdicts else None,
        is_verified=bool(vuln.is_verified),
        has_supporting=signals["supporting"] > 0,
        has_contradicting=signals["contradicting"] > 0,
        all_probes_failed=False,
        total_evidence=signals["supporting"] + signals["contradicting"],
    )
    vuln.finding_status = status
    return status
