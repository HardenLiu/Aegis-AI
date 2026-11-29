from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings as app_settings
from app.core.database import get_db
from app.core.deps import get_current_admin
from app.models.settings import SystemSetting
from app.models.user import User

router = APIRouter(prefix="/settings", tags=["系统设置"])


@router.get("")
def get_settings(db: Session = Depends(get_db), _: User = Depends(get_current_admin)):
    stored = {s.key: s.value for s in db.scalars(select(SystemSetting)).all()}
    return {
        "app": {"name": app_settings.APP_NAME, "version": app_settings.APP_VERSION, "environment": app_settings.ENVIRONMENT},
        "scanner": {"max_concurrency": app_settings.SCANNER_MAX_CONCURRENCY, "default_timeout": app_settings.SCANNER_DEFAULT_TIMEOUT,
                    "rate_limit_rps": app_settings.SCANNER_RATE_LIMIT_RPS, "oob_callback_base_url": app_settings.OOB_CALLBACK_BASE_URL},
        "ai_configured": app_settings.is_configured_for_ai,
        "custom": stored,
    }


@router.post("")
def set_setting(key: str, value: str, description: str = "", db: Session = Depends(get_db), _: User = Depends(get_current_admin)):
    existing = db.scalar(select(SystemSetting).where(SystemSetting.key == key))
    if existing:
        existing.value = value
    else:
        db.add(SystemSetting(key=key, value=value, description=description))
    db.commit()
    return {"message": "已保存", "key": key}
