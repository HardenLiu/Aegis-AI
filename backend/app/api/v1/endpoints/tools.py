from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.tool import ToolConfig
from app.models.user import User
from app.schemas.tool import ToolConfigOut, ToolConfigUpdate
from app.scanners.tools import all_adapters, get_adapter, load_tools
from app.services import audit

router = APIRouter(prefix="/tools", tags=["扫描工具"])


def _sync_tool_configs(db: Session) -> None:
    load_tools()
    for cls in all_adapters():
        existing = db.scalar(select(ToolConfig).where(ToolConfig.name == cls.name))
        if not existing:
            installed, version = cls().detect_version()
            db.add(ToolConfig(name=cls.name, display_name=cls.display_name, category=cls.category,
                              binary_path=cls.default_binary, version=version, installed=installed,
                              enabled=True, default_args=[], extra_config={}, description=cls.description))
    db.commit()


@router.get("", response_model=list[ToolConfigOut])
def list_tools(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _sync_tool_configs(db)
    return list(db.scalars(select(ToolConfig).order_by(ToolConfig.name)).all())


@router.post("/{name}/detect")
def detect_tool(name: str, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    adapter_cls = get_adapter(name)
    if not adapter_cls:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="工具适配器不存在")
    cfg = db.scalar(select(ToolConfig).where(ToolConfig.name == name))
    installed, version = adapter_cls().detect_version(cfg.extra_config if cfg else None)
    if cfg:
        cfg.installed = installed
        cfg.version = version
        db.commit()
    return {"name": name, "installed": installed, "version": version}


@router.patch("/{name}", response_model=ToolConfigOut)
def update_tool(name: str, payload: ToolConfigUpdate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    cfg = db.scalar(select(ToolConfig).where(ToolConfig.name == name))
    if not cfg:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="工具配置不存在")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(cfg, k, v)
    db.commit()
    db.refresh(cfg)
    audit.log_audit(db, "tool.update", "tool_config", cfg.id, username=user.username, message=f"更新工具配置 {name}")
    return cfg
