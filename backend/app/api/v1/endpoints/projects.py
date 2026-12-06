from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.user import User
from app.schemas.project import ProjectCreate, ProjectOut, ProjectStats, ProjectUpdate
from app.services import audit, project as project_service

router = APIRouter(prefix="/projects", tags=["项目"])


@router.get("")
def list_projects(page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
                  search: str | None = None, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    items, total = project_service.list_projects(db, page, page_size, search)
    return {"items": [ProjectOut.model_validate(i) for i in items], "total": total, "page": page, "page_size": page_size}


@router.post("", response_model=ProjectOut)
def create_project(payload: ProjectCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    project = project_service.create_project(db, payload, user.id)
    audit.log_audit(db, "project.create", "project", project.id, username=user.username, message=f"创建项目 {project.name}")
    return project


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    return project_service.get_project_or_404(db, project_id)


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(project_id: int, payload: ProjectUpdate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    project = project_service.get_project_or_404(db, project_id)
    data = payload.model_dump(exclude_unset=True)
    for k, v in data.items():
        setattr(project, k, v)
    db.commit()
    db.refresh(project)
    audit.log_audit(db, "project.update", "project", project.id, username=user.username, message=f"更新项目 {project.name}")
    return project


@router.get("/{project_id}/stats", response_model=ProjectStats)
def get_stats(project_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    project_service.get_project_or_404(db, project_id)
    return project_service.project_stats(db, project_id)


@router.get("/{project_id}/research-intelligence")
def research_intelligence(project_id: int, mode: str = Query("deep"),
                          db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    from app.services.research_intelligence import compute_intelligence
    project_service.get_project_or_404(db, project_id)
    return compute_intelligence(db, project_id, mode=mode)
