from fastapi import APIRouter, Request
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.ai import OOBEvent

router = APIRouter(prefix="/oob", tags=["OOB"])


@router.get("/{token}")
@router.post("/{token}")
async def oob_callback(token: str, request: Request):
    db = SessionLocal()
    try:
        db.add(OOBEvent(token=token, kind="http", source_ip=request.client.host if request.client else "",
                        payload={"method": request.method, "headers": dict(request.headers)}))
        db.commit()
    finally:
        db.close()
    return {"ok": True}
