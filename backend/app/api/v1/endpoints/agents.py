from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.ai import AgentMessage, AgentRun
from app.models.user import User

router = APIRouter(prefix="/agents", tags=["Agent"])

AGENT_CATALOG = [
    {"name": "orchestrator", "role": "总控：任务分解、调度、汇总", "description": "多 Agent 调度总控"},
    {"name": "asset-agent", "role": "资产发现与分类", "description": "资产发现与攻击面整理"},
    {"name": "strategy-agent", "role": "检测策略制定", "description": "选择检测插件与计划"},
    {"name": "analysis-agent", "role": "漏洞分析与误报识别", "description": "漏洞分析"},
    {"name": "verification-agent", "role": "证据复核与置信度判断", "description": "漏洞验证"},
    {"name": "reviewer-agent", "role": "独立证据复核与误报识别", "description": "独立证据复核"},
    {"name": "report-agent", "role": "报告生成", "description": "报告生成"},
]


@router.get("/catalog")
def agent_catalog(_: User = Depends(get_current_user)):
    return AGENT_CATALOG


@router.get("/runs")
def list_runs(scan_task_id: int | None = None, agent_name: str | None = None,
              page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
              db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    stmt = select(AgentRun)
    if scan_task_id:
        stmt = stmt.where(AgentRun.scan_task_id == scan_task_id)
    if agent_name:
        stmt = stmt.where(AgentRun.agent_name == agent_name)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = list(db.scalars(stmt.order_by(AgentRun.id.desc()).offset((page - 1) * page_size).limit(page_size)).all())
    return {"items": [{"id": r.id, "agent_name": r.agent_name, "status": r.status, "scan_task_id": r.scan_task_id,
                       "attempts": r.attempts, "error_message": r.error_message,
                       "input_payload": r.input_payload, "output_payload": r.output_payload,
                       "started_at": r.started_at, "finished_at": r.finished_at} for r in items],
            "total": total, "page": page, "page_size": page_size}


@router.get("/runs/{run_id}/messages")
def run_messages(run_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    msgs = list(db.scalars(select(AgentMessage).where(AgentMessage.agent_run_id == run_id).order_by(AgentMessage.id)).all())
    return [{"id": m.id, "sender": m.sender, "recipient": m.recipient, "message_type": m.message_type,
             "content": m.content, "text": m.text, "created_at": m.created_at} for m in msgs]
