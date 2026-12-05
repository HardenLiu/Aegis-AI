from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.user import User
from app.models.vulnerability import Evidence

router = APIRouter(prefix="/evidence", tags=["证据"])


def evidence_to_dict(e: Evidence) -> dict:
    return {
        "id": e.id, "vulnerability_id": e.vulnerability_id, "scan_task_id": e.scan_task_id,
        "asset_id": e.asset_id, "kind": e.kind, "source": e.source, "url": e.url,
        "parameter": e.parameter, "request_data": e.request_data, "response_data": e.response_data,
        "raw_data": e.raw_data, "captured_at": e.captured_at,
        "request_hash": e.request_hash, "response_hash": e.response_hash, "content_hash": e.content_hash,
        "evidence_level": e.evidence_level, "evidence_class": e.evidence_class,
        "schema_version": e.schema_version, "observation": e.observation,
        "revision": e.revision, "supersedes_id": e.supersedes_id,
        "created_at": e.created_at, "updated_at": e.updated_at,
    }


@router.get("")
def list_evidence(vulnerability_id: int | None = None, scan_task_id: int | None = None,
                  page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
                  db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    stmt = select(Evidence)
    if vulnerability_id:
        stmt = stmt.where(Evidence.vulnerability_id == vulnerability_id)
    if scan_task_id:
        stmt = stmt.where(Evidence.scan_task_id == scan_task_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = list(db.scalars(stmt.order_by(Evidence.id.desc()).offset((page - 1) * page_size).limit(page_size)).all())
    return {"items": [evidence_to_dict(e) for e in items], "total": total, "page": page, "page_size": page_size}


@router.get("/{evidence_id}")
def get_evidence(evidence_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    e = db.get(Evidence, evidence_id)
    if not e:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="证据不存在")
    return evidence_to_dict(e)
