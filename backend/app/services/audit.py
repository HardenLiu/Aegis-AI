from typing import Any

from sqlalchemy.orm import Session

from app.models.audit import AuditLog


def log_audit(
    db: Session,
    action: str,
    resource_type: str = "",
    resource_id: str = "",
    username: str = "",
    user_id: int | None = None,
    detail: dict[str, Any] | None = None,
    message: str = "",
    ip_address: str = "",
    user_agent: str = "",
) -> AuditLog:
    entry = AuditLog(
        user_id=user_id,
        username=username,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        ip_address=ip_address,
        user_agent=user_agent,
        detail=detail or {},
        message=message,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
