"""Evidence engine: persists raw request/response and tool output tied to findings."""
import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models.enums import EvidenceKind
from app.models.vulnerability import Evidence

logger = logging.getLogger(__name__)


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
) -> Evidence:
    ev = Evidence(
        vulnerability_id=vulnerability_id,
        scan_task_id=scan_task_id,
        asset_id=asset_id,
        kind=kind,
        source=source,
        url=url,
        parameter=parameter,
        request_data=request_data or {},
        response_data=response_data or {},
        raw_data=raw_data or {},
        captured_at=now_iso(),
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return ev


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
        raw_data={"elapsed_ms": data.get("elapsed_ms")},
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
        ev = record_evidence(
            db,
            vulnerability_id=vulnerability_id,
            scan_task_id=scan_task_id,
            asset_id=asset_id,
            kind=EvidenceKind.HTTP_REQUEST if "request" in item else EvidenceKind.TOOL_OUTPUT,
            source=source,
            url=item.get("request", {}).get("url", url),
            parameter=parameter,
            request_data=item.get("request", {}),
            response_data=item.get("response", {}),
            raw_data={"method": method, **{k: v for k, v in item.items() if k not in ("request", "response")}},
        )
        created.append(ev)
    return created
