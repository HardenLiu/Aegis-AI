import logging
from datetime import datetime, timezone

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

logger = logging.getLogger(__name__)


def _detect_in_worker(name: str, config: dict | None = None) -> dict:
    """Detect a tool inside the scanner worker container.

    Result: ``{"state", "installed", "version", "source", "error"}`` where
    ``state`` is one of:

    * ``installed``   – the worker ran the binary and it reported its version.
    * ``missing``     – the worker ran and the binary really is absent/broken.
    * ``unavailable`` – the worker could not be reached, so nothing is known.

    The API container does not ship the scanning binaries, and it *does* carry
    a Python ``httpx`` console script that would masquerade as the scanner if
    detection fell back to a local check. So detection never falls back and
    never guesses: an unreachable worker must stay distinguishable from a
    genuinely missing tool, otherwise a transient outage permanently marks
    every tool as "not installed" in the UI.
    """
    try:
        from app.workers.celery_app import detect_tool_task

        result = detect_tool_task.apply_async((name, config), retry=False).get(timeout=20)
    except Exception as exc:  # noqa: BLE001
        logger.warning("worker tool detection failed for %s: %s", name, exc)
        return {
            "state": "unavailable",
            "installed": False,
            "version": "",
            "source": "unavailable",
            "error": f"无法连接扫描 Worker（Celery/Redis）：{exc}",
        }
    installed = bool(result.get("installed"))
    error = str(result.get("error") or "")
    return {
        "state": "installed" if installed else "missing",
        "installed": installed,
        "version": str(result.get("version") or ""),
        "source": "worker",
        "warnings": list(result.get("warnings") or []),
        "error": "" if installed else (error or "Worker 中未找到该工具二进制"),
    }


def _apply_detection(cfg: ToolConfig, result: dict) -> None:
    # Only authoritative answers from the worker may overwrite the installed
    # flag; an unreachable worker keeps the last known state so the UI does not
    # flip to "not installed" because of a temporary outage.
    if result["state"] != "unavailable":
        cfg.installed = result["installed"]
        cfg.version = result["version"] if result["installed"] else ""
    extra = dict(cfg.extra_config or {})
    extra["detection"] = {
        "state": result["state"],
        "source": result["source"],
        "error": result["error"],
        "warnings": list(result.get("warnings") or []),
        "at": datetime.now(timezone.utc).isoformat(),
    }
    cfg.extra_config = extra


def _sync_tool_configs(db: Session) -> None:
    load_tools()
    for cls in all_adapters():
        existing = db.scalar(select(ToolConfig).where(ToolConfig.name == cls.name))
        if not existing:
            db.add(ToolConfig(name=cls.name, display_name=cls.display_name, category=cls.category,
                              binary_path=cls.default_binary, version="", installed=False,
                              enabled=True, default_args=[], extra_config={}, description=cls.description))
    db.commit()


@router.get("", response_model=list[ToolConfigOut])
def list_tools(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _sync_tool_configs(db)
    return list(db.scalars(select(ToolConfig).order_by(ToolConfig.name)).all())


@router.post("/detect-all")
def detect_all_tools(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    _sync_tool_configs(db)
    results = []
    configs = list(db.scalars(select(ToolConfig).order_by(ToolConfig.name)).all())
    for cfg in configs:
        result = _detect_in_worker(cfg.name, cfg.extra_config)
        _apply_detection(cfg, result)
        results.append({"name": cfg.name, **result})
    db.commit()

    unavailable = [r["name"] for r in results if r["state"] == "unavailable"]
    if unavailable and len(unavailable) == len(results):
        # Every probe failed the same way: the worker is down, not the tools.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"无法连接扫描 Worker，工具状态保持不变（未做任何降级推断）：{results[0]['error']}",
        )
    return results


@router.post("/{name}/detect")
def detect_tool(name: str, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    if not get_adapter(name):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="工具适配器不存在")
    cfg = db.scalar(select(ToolConfig).where(ToolConfig.name == name))
    result = _detect_in_worker(name, cfg.extra_config if cfg else None)
    if cfg:
        _apply_detection(cfg, result)
        db.commit()
    if result["state"] == "unavailable":
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=result["error"])
    return {"name": name, **result}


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
