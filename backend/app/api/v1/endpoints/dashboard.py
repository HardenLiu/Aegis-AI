from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.asset import Asset
from app.models.enums import Severity
from app.models.project import Project
from app.models.scan import ScanTask
from app.models.user import User
from app.models.vulnerability import Vulnerability

router = APIRouter(prefix="/dashboard", tags=["仪表盘"])


@router.get("")
def dashboard(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    projects = db.scalar(select(func.count()).select_from(Project)) or 0
    assets = db.scalar(select(func.count()).select_from(Asset)) or 0
    vulns = db.scalar(select(func.count()).select_from(Vulnerability)) or 0
    tasks = db.scalar(select(func.count()).select_from(ScanTask)) or 0
    by_severity = {}
    for sev, cnt in db.execute(select(Vulnerability.severity, func.count()).group_by(Vulnerability.severity)).all():
        by_severity[sev] = cnt
    running = db.scalar(select(func.count()).select_from(ScanTask).where(ScanTask.status == "running")) or 0
    recent_tasks = list(db.scalars(select(ScanTask).order_by(ScanTask.created_at.desc()).limit(10)).all())
    recent_vulns = list(db.scalars(select(Vulnerability).order_by(Vulnerability.created_at.desc()).limit(10)).all())
    return {
        "projects": projects, "assets": assets, "vulnerabilities": vulns, "tasks": tasks,
        "running_tasks": running, "by_severity": by_severity,
        "recent_tasks": [{"id": t.id, "name": t.name, "status": t.status, "progress": t.progress} for t in recent_tasks],
        "recent_vulns": [{"id": v.id, "title": v.title, "severity": v.severity, "url": v.url} for v in recent_vulns],
    }
