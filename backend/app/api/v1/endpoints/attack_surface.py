from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.attack_surface import Endpoint
from app.models.user import User
from app.services.attack_surface import attack_surface_metrics

router = APIRouter(prefix="/attack-surface", tags=["攻击面"])


@router.get("")
def list_endpoints(project_id: int | None = None, status_filter: str | None = Query(None, alias="status"),
                   page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200),
                   db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    stmt = select(Endpoint)
    if project_id:
        stmt = stmt.where(Endpoint.project_id == project_id)
    if status_filter:
        stmt = stmt.where(Endpoint.exploration_status == status_filter)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = list(db.scalars(stmt.order_by(Endpoint.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).all())
    return {
        "items": [
            {"id": e.id, "project_id": e.project_id, "scan_task_id": e.scan_task_id, "asset_id": e.asset_id,
             "method": e.method, "url": e.url, "path": e.path, "query": e.query, "params": e.params or [],
             "source": e.source, "auth_context": e.auth_context, "in_scope": e.in_scope,
             "exploration_status": e.exploration_status, "created_at": e.created_at.isoformat() if e.created_at else ""}
            for e in items
        ],
        "total": total, "page": page, "page_size": page_size,
    }


@router.get("/metrics")
def endpoint_metrics(project_id: int | None = None, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    if not project_id:
        return {"total_endpoints": 0, "parameterized_endpoints": 0, "detected_endpoints": 0,
                "total_parameters": 0, "coverage_ratio": 0.0, "unexplored_endpoints": 0}
    return attack_surface_metrics(db, project_id)


@router.get("/graph")
def get_graph(project_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    from app.models.graph import GraphNode
    from app.services.attack_graph import build_project_graph, get_graph as _get_graph
    if db.scalar(select(func.count()).select_from(GraphNode).where(GraphNode.project_id == project_id)) == 0:
        build_project_graph(db, project_id)
    return _get_graph(db, project_id)


@router.post("/graph/build")
def build_graph(project_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    from app.services.attack_graph import build_project_graph
    counts = build_project_graph(db, project_id)
    from app.services import audit
    audit.log_audit(db, "attack_surface.graph_build", "project", project_id, username=user.username,
                    message=f"重建攻击面图 nodes={counts['nodes']} edges={counts['edges']}")
    return counts


@router.get("/{endpoint_id}")
def get_endpoint(endpoint_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    e = db.get(Endpoint, endpoint_id)
    if not e:
        raise HTTPException(status_code=404, detail="端点不存在")
    return {"id": e.id, "project_id": e.project_id, "scan_task_id": e.scan_task_id, "asset_id": e.asset_id,
            "method": e.method, "url": e.url, "path": e.path, "query": e.query, "params": e.params or [],
            "source": e.source, "auth_context": e.auth_context, "in_scope": e.in_scope,
            "exploration_status": e.exploration_status, "dedup_key": e.dedup_key}
