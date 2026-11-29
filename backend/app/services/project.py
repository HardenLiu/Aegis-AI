import secrets

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.enums import Severity
from app.models.project import Project, ProjectMember
from app.models.scan import ScanTask
from app.models.vulnerability import Vulnerability
from app.schemas.project import ProjectCreate, ProjectStats


def generate_code(db: Session, name: str) -> str:
    base = "".join(c for c in name.lower() if c.isalnum())[:24] or "proj"
    code = base
    while db.scalar(select(Project).where(Project.code == code)):
        code = f"{base}-{secrets.token_hex(3)}"
    return code


def create_project(db: Session, payload: ProjectCreate, owner_id: int) -> Project:
    code = payload.code or generate_code(db, payload.name)
    if db.scalar(select(Project).where(Project.code == code)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="项目代号已存在")
    project = Project(name=payload.name, code=code, description=payload.description, owner_id=owner_id)
    db.add(project)
    db.flush()
    db.add(ProjectMember(project_id=project.id, user_id=owner_id, role="owner"))
    db.commit()
    db.refresh(project)
    return project


def get_project_or_404(db: Session, project_id: int) -> Project:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="项目不存在")
    return project


def list_projects(db: Session, page: int, page_size: int, search: str | None = None) -> tuple[list[Project], int]:
    stmt = select(Project)
    if search:
        stmt = stmt.where(Project.name.ilike(f"%{search}%") | Project.code.ilike(f"%{search}%"))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = db.scalars(stmt.order_by(Project.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    return list(items), total


def project_stats(db: Session, project_id: int) -> ProjectStats:
    assets = db.scalar(select(func.count()).select_from(Asset).where(Asset.project_id == project_id)) or 0
    vulns = db.scalar(select(func.count()).select_from(Vulnerability).where(Vulnerability.project_id == project_id)) or 0
    tasks = db.scalar(select(func.count()).select_from(ScanTask).where(ScanTask.project_id == project_id)) or 0
    by_severity = {}
    rows = db.execute(
        select(Vulnerability.severity, func.count()).where(Vulnerability.project_id == project_id).group_by(Vulnerability.severity)
    ).all()
    for sev, cnt in rows:
        by_severity[sev] = cnt
    return ProjectStats(assets=assets, vulnerabilities=vulns, scan_tasks=tasks, by_severity=by_severity)
