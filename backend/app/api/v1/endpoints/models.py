from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.ai import ModelConfig
from app.models.user import User
from app.schemas.ai import ModelConfigCreate, ModelConfigOut, ModelConfigUpdate
from app.services import audit
from app.services.llm import LLMClient, LLMError

router = APIRouter(prefix="/models", tags=["模型管理"])


def _serialize(mc: ModelConfig) -> dict:
    d = ModelConfigOut.model_validate(mc).model_dump()
    d["has_api_key"] = bool(mc.api_key)
    d.pop("api_key", None)
    return d


@router.get("")
def list_models(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    items = list(db.scalars(select(ModelConfig).order_by(ModelConfig.id)).all())
    return [_serialize(m) for m in items]


@router.post("")
def create_model(payload: ModelConfigCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    if db.scalar(select(ModelConfig).where(ModelConfig.name == payload.name)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="模型名称已存在")
    if payload.is_default:
        _clear_default(db)
    mc = ModelConfig(**payload.model_dump())
    db.add(mc)
    db.commit()
    db.refresh(mc)
    audit.log_audit(db, "model.create", "model_config", mc.id, username=user.username, message=f"创建模型配置 {mc.name}")
    return _serialize(mc)


@router.patch("/{model_id}")
def update_model(model_id: int, payload: ModelConfigUpdate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    mc = db.get(ModelConfig, model_id)
    if not mc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="模型配置不存在")
    data = payload.model_dump(exclude_unset=True)
    if data.get("is_default"):
        _clear_default(db)
    for k, v in data.items():
        setattr(mc, k, v)
    db.commit()
    db.refresh(mc)
    audit.log_audit(db, "model.update", "model_config", mc.id, username=user.username, message=f"更新模型配置 {mc.name}")
    return _serialize(mc)


@router.delete("/{model_id}")
def delete_model(model_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    mc = db.get(ModelConfig, model_id)
    if not mc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="模型配置不存在")
    db.delete(mc)
    db.commit()
    audit.log_audit(db, "model.delete", "model_config", model_id, username=user.username, message=f"删除模型配置 {mc.name}")
    return {"message": "已删除"}


@router.post("/{model_id}/test")
def test_model(model_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    mc = db.get(ModelConfig, model_id)
    if not mc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="模型配置不存在")
    client = LLMClient(base_url=mc.base_url, api_key=mc.api_key or None, model=mc.model_name, max_retries=1)
    try:
        result = client.complete([{"role": "user", "content": "请回复 OK"}], max_tokens=10)
        return {"ok": True, "reply": result.text, "model": result.model, "tokens": result.usage.total_tokens}
    except LLMError as exc:
        return {"ok": False, "error": str(exc)}


def _clear_default(db: Session) -> None:
    for m in db.scalars(select(ModelConfig).where(ModelConfig.is_default == True)).all():  # noqa: E712
        m.is_default = False
