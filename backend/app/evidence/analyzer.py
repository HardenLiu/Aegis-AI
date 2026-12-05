"""Evidence analyzer: separate facts from inferences, classify evidence, detect gaps.

The analyzer does NOT re-derive a vulnerability from raw bytes — that is the
plugin/AI's job. It gives every stored evidence row a *role* relative to the
vulnerability conclusion (supports / contradicts / neutral) using deterministic,
auditable rules, and reports which evidence types are missing for the category.
"""
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import EvidenceClass, EvidenceKind
from app.models.vulnerability import Evidence, Vulnerability

logger = logging.getLogger(__name__)

# Outcome values that mean "we actually received a response", i.e. an observation
# that can back a conclusion. Everything else is a failed/aborted probe.
_OBSERVED_OUTCOMES = {"response_received", "redirect"}
_FAILED_OUTCOMES = {"timeout", "connection_error", "request_error", "parse_error"}

# Evidence kinds that are meaningful for each vulnerability category. A finding
# should not be promoted without the corresponding observation being present.
REQUIRED_KINDS_BY_CATEGORY: dict[str, set[str]] = {
    "injection": {EvidenceKind.HTTP_REQUEST, EvidenceKind.HTTP_RESPONSE, EvidenceKind.HTTP_EXCHANGE},
    "authorization": {EvidenceKind.HTTP_REQUEST, EvidenceKind.HTTP_RESPONSE},
    "authentication": {EvidenceKind.HTTP_REQUEST, EvidenceKind.HTTP_RESPONSE},
    "misconfiguration": {EvidenceKind.HTTP_REQUEST, EvidenceKind.HTTP_RESPONSE},
    "known-cve": {EvidenceKind.HTTP_REQUEST, EvidenceKind.HTTP_RESPONSE},
    "exposed-services": {EvidenceKind.DNS_EVIDENCE, EvidenceKind.TLS_EVIDENCE},
    "api": {EvidenceKind.HTTP_REQUEST, EvidenceKind.HTTP_RESPONSE},
}

_FALSE_POSITIVE_MARKERS = ("误报", "false positive", "false-positive", "not vulnerable", "已修复")


def _outcome_of(evidence: Evidence) -> str:
    return (evidence.observation or {}).get("outcome", "")


def classify_evidence(vulnerability: Vulnerability, evidence: Evidence) -> tuple[str, str]:
    """Return ``(role, reason)`` where role is supports/contradicts/neutral."""
    outcome = _outcome_of(evidence)

    # AI/analysis text is an inference, not a direct observation. If it asserts a
    # false positive it contradicts; otherwise it is neutral for the raw evidence
    # role (it never *supports* on its own).
    if evidence.evidence_class == EvidenceClass.ANALYSIS or evidence.kind == EvidenceKind.ANALYSIS_EVIDENCE:
        text = " ".join([evidence.source, str(evidence.observation or {})]).lower()
        if any(m in text for m in _FALSE_POSITIVE_MARKERS):
            return "contradicts", "分析证据判定为误报"
        return "neutral", "分析性证据（推断，非直接观测）"

    if outcome in _FAILED_OUTCOMES:
        return "neutral", f"探测未收到有效响应（{outcome}），不足以支撑结论"

    if outcome in _OBSERVED_OUTCOMES:
        body_length = (evidence.response_data or {}).get("body_length", 0)
        if body_length == 0:
            return "neutral", "收到响应但正文为空，证据强度弱"
        return "supports", f"已捕获真实请求/响应（outcome={outcome}）"

    return "neutral", "证据缺少 outcome 分类，按中性处理"


def analyze_vulnerability(db: Session, vulnerability: Vulnerability) -> dict[str, Any]:
    evidences = list(
        db.scalars(select(Evidence).where(Evidence.vulnerability_id == vulnerability.id).order_by(Evidence.id))
    )

    facts: list[str] = []
    inferences: list[str] = [vulnerability.description, vulnerability.impact]
    supporting: list[int] = []
    contradicting: list[int] = []
    neutral: list[int] = []
    limitations: list[str] = []

    for ev in evidences:
        role, reason = classify_evidence(vulnerability, ev)
        if role == "supports":
            supporting.append(ev.id)
        elif role == "contradicts":
            contradicting.append(ev.id)
        else:
            neutral.append(ev.id)
        obs = ev.observation or {}
        for fact in obs.get("facts", []):
            if fact not in facts:
                facts.append(fact)
        for lim in obs.get("limitations", []):
            if lim not in limitations:
                limitations.append(lim)
        if ev.response_data and ev.response_data.get("status_code") is not None:
            facts.append(f"HTTP {ev.response_data['status_code']} @ {ev.url or '-'}")

    # Missing evidence: required kinds for the category that no raw evidence covers.
    present_kinds = {ev.kind for ev in evidences}
    required = REQUIRED_KINDS_BY_CATEGORY.get(vulnerability.category, {EvidenceKind.HTTP_REQUEST, EvidenceKind.HTTP_RESPONSE})
    # HTTP_REQUEST/HTTP_RESPONSE are satisfied when a raw exchange of either kind exists.
    observed_kinds = {ev.kind for ev in evidences if _outcome_of(ev) in _OBSERVED_OUTCOMES}
    missing = []
    if required - present_kinds:
        # Only report a gap if no observed exchange/response exists at all; the
        # HTTP_EXCHANGE/REQUEST/RESPONSE trio collapses to one meaningful fact.
        if not ({EvidenceKind.HTTP_REQUEST, EvidenceKind.HTTP_RESPONSE, EvidenceKind.HTTP_EXCHANGE} & observed_kinds) and any(
            k in required for k in (EvidenceKind.HTTP_REQUEST, EvidenceKind.HTTP_RESPONSE, EvidenceKind.HTTP_EXCHANGE)
        ):
            missing.append("http_exchange")
        for k in sorted(required - present_kinds):
            if k not in (EvidenceKind.HTTP_REQUEST, EvidenceKind.HTTP_RESPONSE, EvidenceKind.HTTP_EXCHANGE):
                missing.append(k)

    raw_evidences = [ev for ev in evidences if ev.evidence_class == EvidenceClass.RAW]
    all_probes_failed = bool(raw_evidences) and not supporting and not contradicting and all(
        _outcome_of(ev) in _FAILED_OUTCOMES for ev in raw_evidences
    )

    return {
        "total_evidence": len(evidences),
        "facts": facts,
        "inferences": inferences,
        "supporting_evidence_ids": supporting,
        "contradicting_evidence_ids": contradicting,
        "neutral_evidence_ids": neutral,
        "missing_evidence": sorted(set(missing)),
        "limitations": limitations,
        "all_probes_failed": all_probes_failed,
    }
