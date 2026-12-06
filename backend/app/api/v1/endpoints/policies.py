from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.scan import ScanPolicy
from app.models.user import User
from app.services import audit

router = APIRouter(prefix="/scan-policies", tags=["扫描策略"])


def _policy_dict(p: ScanPolicy) -> dict:
    return {
        "id": p.id, "name": p.name, "mode": p.mode, "enabled_plugins": p.enabled_plugins or [],
        "max_concurrency": p.max_concurrency, "rate_limit_rps": p.rate_limit_rps,
        "timeout_seconds": p.timeout_seconds, "allow_destructive": p.allow_destructive,
        "stop_on_critical": p.stop_on_critical, "exclusions": p.exclusions or [],
        "budget": p.budget or {}, "risk_gate": p.risk_gate or {}, "description": p.description,
    }


@router.get("")
def list_policies(page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
                  db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    total = db.scalar(select(func.count()).select_from(ScanPolicy)) or 0
    items = list(db.scalars(select(ScanPolicy).order_by(ScanPolicy.id).offset((page - 1) * page_size).limit(page_size)).all())
    return {"items": [_policy_dict(p) for p in items], "total": total, "page": page, "page_size": page_size}


@router.post("")
def create_policy(payload: dict, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    name = (payload.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=422, detail="name 必填")
    if db.scalar(select(ScanPolicy).where(ScanPolicy.name == name)):
        raise HTTPException(status_code=409, detail="同名策略已存在")
    p = ScanPolicy(
        name=name, mode=payload.get("mode", "balanced"),
        enabled_plugins=payload.get("enabled_plugins", []),
        max_concurrency=int(payload.get("max_concurrency", 10)),
        rate_limit_rps=float(payload.get("rate_limit_rps", 5.0)),
        timeout_seconds=int(payload.get("timeout_seconds", 300)),
        allow_destructive=bool(payload.get("allow_destructive", False)),
        stop_on_critical=bool(payload.get("stop_on_critical", False)),
        exclusions=payload.get("exclusions", []),
        budget=payload.get("budget", {}),
        risk_gate=payload.get("risk_gate", {}),
        description=payload.get("description", ""),
    )
    db.add(p); db.commit(); db.refresh(p)
    audit.log_audit(db, "scan_policy.create", "scan_policy", p.id, username=user.username, message=f"创建扫描策略 {p.name}")
    return _policy_dict(p)


@router.patch("/{policy_id}")
def update_policy(policy_id: int, payload: dict, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    p = db.get(ScanPolicy, policy_id)
    if not p:
        raise HTTPException(status_code=404, detail="策略不存在")
    for field in ("mode", "name", "description"):
        if field in payload:
            setattr(p, field, payload[field])
    for field in ("enabled_plugins", "exclusions", "budget", "risk_gate"):
        if field in payload and payload[field] is not None:
            setattr(p, field, payload[field])
    for field in ("max_concurrency", "timeout_seconds"):
        if field in payload:
            setattr(p, field, int(payload[field]))
    if "rate_limit_rps" in payload:
        p.rate_limit_rps = float(payload["rate_limit_rps"])
    if "allow_destructive" in payload:
        p.allow_destructive = bool(payload["allow_destructive"])
    if "stop_on_critical" in payload:
        p.stop_on_critical = bool(payload["stop_on_critical"])
    db.commit(); db.refresh(p)
    audit.log_audit(db, "scan_policy.update", "scan_policy", p.id, username=user.username, message=f"更新扫描策略 {p.name}")
    return _policy_dict(p)
