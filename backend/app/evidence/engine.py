"""Evidence engine: persists raw request/response and tool output tied to findings."""
import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.evidence.integrity import compute_all_hashes, verify_hashes
from app.models.enums import EvidenceClass, EvidenceKind
from app.models.vulnerability import Evidence

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "1.1"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def record_evidence(
    db: Session,
    *,
    vulnerability_id: int | None = None,
    scan_task_id: int | None = None,
    asset_id: int | None = None,
    kind: str = EvidenceKind.TOOL_OUTPUT,
    source: str = "",
    url: str = "",
    parameter: str = "",
    request_data: dict[str, Any] | None = None,
    response_data: dict[str, Any] | None = None,
    raw_data: dict[str, Any] | None = None,
    observation: dict[str, Any] | None = None,
    evidence_level: str = "E0",
    evidence_class: str = "raw",
    revision: int = 1,
    supersedes_id: int | None = None,
) -> Evidence:
    request = request_data or {}
    response = response_data or {}
    raw = raw_data or {}
    obs = observation or {}
    hashes = compute_all_hashes(request, response, raw, obs)
    ev = Evidence(
        vulnerability_id=vulnerability_id,
        scan_task_id=scan_task_id,
        asset_id=asset_id,
        kind=kind,
        source=source,
        url=url,
        parameter=parameter,
        request_data=request,
        response_data=response,
        raw_data=raw,
        captured_at=now_iso(),
        request_hash=hashes["request_hash"],
        response_hash=hashes["response_hash"],
        content_hash=hashes["content_hash"],
        evidence_level=evidence_level,
        evidence_class=evidence_class,
        schema_version=SCHEMA_VERSION,
        observation=obs,
        revision=revision,
        supersedes_id=supersedes_id,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return ev


def record_evidence_revision(
    db: Session,
    evidence_id: int,
    *,
    request_data: dict[str, Any] | None = None,
    response_data: dict[str, Any] | None = None,
    raw_data: dict[str, Any] | None = None,
    observation: dict[str, Any] | None = None,
) -> Evidence:
    """Create a new evidence version instead of overwriting the original.

    Raw evidence is immutable: corrections or supplements produce a new row that
    references the one it supersedes via ``supersedes_id``, preserving the full
    history and audit trail.
    """
    original = db.get(Evidence, evidence_id)
    if not original:
        raise ValueError(f"证据 {evidence_id} 不存在")
    new = record_evidence(
        db,
        vulnerability_id=original.vulnerability_id,
        scan_task_id=original.scan_task_id,
        asset_id=original.asset_id,
        kind=original.kind,
        source=original.source,
        url=original.url,
        parameter=original.parameter,
        request_data=request_data if request_data is not None else original.request_data,
        response_data=response_data if response_data is not None else original.response_data,
        raw_data=raw_data if raw_data is not None else original.raw_data,
        observation=observation if observation is not None else original.observation,
        evidence_level=original.evidence_level,
        evidence_class=original.evidence_class,
        revision=original.revision + 1,
        supersedes_id=original.id,
    )
    return new


def verify_integrity(evidence: Evidence) -> dict[str, bool]:
    """Recompute the hashes of a stored evidence row and report tampering."""
    return verify_hashes(
        evidence.request_data or {},
        evidence.response_data or {},
        evidence.raw_data or {},
        evidence.observation or {},
        request_hash=evidence.request_hash,
        response_hash=evidence.response_hash,
        content_hash=evidence.content_hash,
    )


def record_from_transaction(
    db: Session,
    tx: Any,
    *,
    vulnerability_id: int | None = None,
    scan_task_id: int | None = None,
    asset_id: int | None = None,
    source: str = "plugin",
    parameter: str = "",
) -> Evidence:
    data = tx.to_evidence()
    outcome = data.get("outcome")
    observation = {
        "outcome": outcome,
        "redirect_chain": data.get("redirect_chain", []),
        "facts": [f"outcome={outcome}"],
        "limitations": [] if outcome == "response_received" else [f"未收到完整响应（{outcome}）"],
    }
    # A complete request+response exchange is stronger than a failed attempt.
    level = "E2" if outcome == "response_received" else "E1"
    return record_evidence(
        db,
        vulnerability_id=vulnerability_id,
        scan_task_id=scan_task_id,
        asset_id=asset_id,
        kind=EvidenceKind.HTTP_REQUEST,
        source=source,
        url=data["request"]["url"],
        parameter=parameter,
        request_data=data["request"],
        response_data=data["response"],
        raw_data={"elapsed_ms": data.get("elapsed_ms"), "outcome": outcome},
        observation=observation,
        evidence_level=level,
        evidence_class=EvidenceClass.RAW,
    )


def record_from_finding(
    db: Session,
    *,
    vulnerability_id: int,
    scan_task_id: int | None,
    asset_id: int | None,
    source: str,
    url: str,
    parameter: str,
    method: str,
    evidence_items: list[dict[str, Any]],
) -> list[Evidence]:
    created = []
    for item in evidence_items:
        req = item.get("request", {})
        resp = item.get("response", {})
        outcome = item.get("outcome")
        if not outcome:
            outcome = "response_received" if resp.get("status_code") is not None else "request_error"
        observation = {
            "outcome": outcome,
            "redirect_chain": item.get("redirect_chain", []),
            "facts": [f"outcome={outcome}"],
            "limitations": [] if outcome in ("response_received", "redirect") else [f"未收到完整响应（{outcome}）"],
        }
        level = "E2" if outcome in ("response_received", "redirect") else "E1"
        ev = record_evidence(
            db,
            vulnerability_id=vulnerability_id,
            scan_task_id=scan_task_id,
            asset_id=asset_id,
            kind=EvidenceKind.HTTP_REQUEST if "request" in item else EvidenceKind.TOOL_OUTPUT,
            source=source,
            url=item.get("request", {}).get("url", url),
            parameter=parameter,
            request_data=req,
            response_data=resp,
            raw_data={"method": method, **{k: v for k, v in item.items() if k not in ("request", "response")}},
            observation=observation,
            evidence_level=level,
            evidence_class=EvidenceClass.RAW,
        )
        created.append(ev)
    return created
