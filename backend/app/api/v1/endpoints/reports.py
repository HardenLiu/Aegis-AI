from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.report import Report
from app.models.user import User
from app.schemas.report import ReportCreate, ReportOut
from app.services import audit
from app.services.report_service import build_report_export, generate_report

router = APIRouter(prefix="/reports", tags=["报告"])


@router.get("")
def list_reports(project_id: int | None = None, page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
                 db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    stmt = select(Report)
    if project_id:
        stmt = stmt.where(Report.project_id == project_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = list(db.scalars(stmt.order_by(Report.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).all())
    return {"items": [ReportOut.model_validate(i) for i in items], "total": total, "page": page, "page_size": page_size}


@router.post("", response_model=ReportOut)
def create_report(payload: ReportCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    report = generate_report(db, payload.project_id, scan_task_id=payload.scan_task_id,
                             title=payload.title, fmt=payload.format, generated_by=user.username)
    audit.log_audit(db, "report.create", "report", report.id, username=user.username, message=f"生成报告 {report.title}")
    return report


@router.get("/{report_id}", response_model=ReportOut)
def get_report(report_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    r = db.get(Report, report_id)
    if not r:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="报告不存在")
    return r


@router.get("/{report_id}/export")
def export_report(report_id: int, fmt: str = Query("markdown", pattern="^(markdown|html|json)$"),
                  db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    r = db.get(Report, report_id)
    if not r:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="报告不存在")
    return build_report_export(db, r, fmt)


@router.delete("/{report_id}")
def delete_report(report_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    r = db.get(Report, report_id)
    if not r:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="报告不存在")
    db.delete(r)
    db.commit()
    return {"message": "已删除"}
