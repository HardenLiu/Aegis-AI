from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.asset import AssetAuthorization
from app.models.enums import TaskStatus
from app.models.project import Project
from app.models.scan import ScanResult, ScanTask
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.schemas.asset import AssetCreate
from app.schemas.scan import ScanTaskCreate, ScanTaskOut, classify_target
from app.services import asset as asset_service
from app.services import audit, task_manager
from app.services.scan_engine import _wait_if_paused  # noqa: F401

router = APIRouter(prefix="/scan-tasks", tags=["扫描任务"])


@router.get("")
def list_tasks(project_id: int | None = None, status: str | None = None,
               page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
               db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    stmt = select(ScanTask)
    if project_id:
        stmt = stmt.where(ScanTask.project_id == project_id)
    if status:
        stmt = stmt.where(ScanTask.status == status)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = list(db.scalars(stmt.order_by(ScanTask.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).all())
    return {"items": [ScanTaskOut.model_validate(i) for i in items], "total": total, "page": page, "page_size": page_size}


@router.post("", response_model=ScanTaskOut)
def create_task(payload: ScanTaskCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    project = db.get(Project, payload.project_id)
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="项目不存在")

    # Typed-in targets become real assets so results and evidence can be
    # attributed to an asset id, and so the authorization gate applies to them
    # exactly like manually entered assets.
    asset_ids = list(payload.target_assets)
    for raw in payload.targets:
        asset_type, value = classify_target(raw)
        asset = asset_service.create_asset(
            db, payload.project_id,
            AssetCreate(asset_type=asset_type, value=value, name=value),
            source="scan_target",
        )
        if asset.id not in asset_ids:
            asset_ids.append(asset.id)

    # Only targets the operator explicitly attested to are authorized; anything
    # else keeps its existing (or absent) authorization and stays passive-only.
    auth = payload.authorization
    if auth.confirmed:
        for asset_id in asset_ids:
            if asset_service.authorization_status(db, payload.project_id, asset_id) == "authorized":
                continue
            db.add(AssetAuthorization(
                project_id=payload.project_id, asset_id=asset_id, status="authorized",
                authorized_by=auth.authorized_by or user.username, authorization_scope=auth.scope,
                notes=auth.notes,
            ))
        db.commit()
        audit.log_audit(db, "authorization.attest", "project", payload.project_id, username=user.username,
                        message=f"任务创建时确认 {len(asset_ids)} 个目标的测试授权（{auth.authorized_by or user.username}）")

    task = task_manager.create_task(
        db, project_id=payload.project_id,
        name=payload.name.strip() or (f"扫描 {len(asset_ids)} 个目标" if asset_ids else "扫描项目全部资产"),
        mode=payload.mode, policy_id=payload.policy_id, target_assets=asset_ids, created_by=user.id,
    )
    audit.log_audit(db, "scan_task.create", "scan_task", task.id, username=user.username,
                    message=f"创建扫描任务 {task.name}（{len(asset_ids)} 个目标）")
    return task


@router.get("/{task_id}", response_model=ScanTaskOut)
def get_task(task_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    task = db.get(ScanTask, task_id)
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")
    return task


@router.post("/{task_id}/start", response_model=ScanTaskOut)
def start_task(task_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    task = task_manager.start_task(db, task_id)
    audit.log_audit(db, "scan_task.start", "scan_task", task.id, username=user.username, message=f"启动扫描任务 {task.name}")
    return task


@router.post("/{task_id}/pause", response_model=ScanTaskOut)
def pause_task(task_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return task_manager.pause_task(db, task_id)


@router.post("/{task_id}/resume", response_model=ScanTaskOut)
def resume_task(task_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return task_manager.resume_task(db, task_id)


@router.post("/{task_id}/cancel", response_model=ScanTaskOut)
def cancel_task(task_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return task_manager.cancel_task(db, task_id)


@router.get("/{task_id}/results")
def task_results(task_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    results = list(db.scalars(select(ScanResult).where(ScanResult.scan_task_id == task_id).order_by(ScanResult.id)).all())
    vulns = list(db.scalars(select(Vulnerability).where(Vulnerability.scan_task_id == task_id).order_by(Vulnerability.id)).all())
    return {
        "results": [{"id": r.id, "tool_name": r.tool_name, "result_type": r.result_type, "target": r.target, "raw_data": r.raw_data} for r in results],
        "vulnerabilities": [{"id": v.id, "title": v.title, "severity": v.severity, "url": v.url, "confidence": v.confidence} for v in vulns],
    }
