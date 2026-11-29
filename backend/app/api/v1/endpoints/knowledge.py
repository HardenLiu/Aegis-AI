from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.knowledge import KnowledgeItem
from app.models.user import User
from app.schemas.knowledge import KnowledgeCreate, KnowledgeOut, KnowledgeUpdate
from app.services import audit, knowledge as knowledge_service

router = APIRouter(prefix="/knowledge", tags=["知识库"])


@router.get("")
def list_knowledge(category: str | None = None, page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
                   db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    stmt = select(KnowledgeItem)
    if category:
        stmt = stmt.where(KnowledgeItem.category == category)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = list(db.scalars(stmt.order_by(KnowledgeItem.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).all())
    return {"items": [KnowledgeOut.model_validate(i) for i in items], "total": total, "page": page, "page_size": page_size}


@router.post("", response_model=KnowledgeOut)
def add_knowledge(payload: KnowledgeCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    item = knowledge_service.create_knowledge(db, title=payload.title, content=payload.content,
                                              category=payload.category, tags=payload.tags, source="manual")
    audit.log_audit(db, "knowledge.create", "knowledge", item.id, username=user.username, message=f"新增知识 {item.title}")
    return item


@router.get("/search")
def search_knowledge(q: str = Query(..., min_length=1), top_k: int = 5, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    results = knowledge_service.search_knowledge(db, q, top_k)
    return [{"id": it.id, "title": it.title, "content": it.content[:300], "category": it.category, "score": round(score, 4)} for it, score in results]


@router.patch("/{item_id}", response_model=KnowledgeOut)
def update_knowledge(item_id: int, payload: KnowledgeUpdate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    item = db.get(KnowledgeItem, item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="知识不存在")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(item, k, v)
    item.embedding = knowledge_service.simple_embed(item.title + " " + item.content)
    db.commit()
    db.refresh(item)
    return item


@router.delete("/{item_id}")
def delete_knowledge(item_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    item = db.get(KnowledgeItem, item_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="知识不存在")
    db.delete(item)
    db.commit()
    return {"message": "已删除"}
