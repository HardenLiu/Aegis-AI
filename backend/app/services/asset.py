from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.asset import Asset, AssetAuthorization
from app.schemas.asset import AssetCreate


def now() -> datetime:
    return datetime.now(timezone.utc)


def create_asset(db: Session, project_id: int, payload: AssetCreate, source: str = "manual") -> Asset:
    existing = db.scalar(
        select(Asset).where(Asset.project_id == project_id, Asset.asset_type == payload.asset_type, Asset.value == payload.value)
    )
    if existing:
        existing.last_seen = now()
        if payload.tags:
            existing.tags = sorted(set(existing.tags or []) | set(payload.tags))
        db.commit()
        db.refresh(existing)
        return existing
    asset = Asset(
        project_id=project_id,
        asset_type=payload.asset_type,
        value=payload.value,
        name=payload.name or payload.value,
        source=source,
        tags=payload.tags,
        attributes=payload.attributes,
        first_seen=now(),
        last_seen=now(),
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def get_asset_or_404(db: Session, asset_id: int) -> Asset:
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="资产不存在")
    return asset


def list_assets(
    db: Session, project_id: int, page: int, page_size: int, search: str | None = None, asset_type: str | None = None
) -> tuple[list[Asset], int]:
    stmt = select(Asset).where(Asset.project_id == project_id)
    if search:
        stmt = stmt.where(Asset.value.ilike(f"%{search}%") | Asset.name.ilike(f"%{search}%"))
    if asset_type:
        stmt = stmt.where(Asset.asset_type == asset_type)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = db.scalars(stmt.order_by(Asset.updated_at.desc()).offset((page - 1) * page_size).limit(page_size)).all()
    return list(items), total


def list_authorizations(db: Session, project_id: int, asset_id: int | None = None) -> list[AssetAuthorization]:
    stmt = select(AssetAuthorization).where(AssetAuthorization.project_id == project_id)
    if asset_id:
        stmt = stmt.where(AssetAuthorization.asset_id == asset_id)
    return list(db.scalars(stmt.order_by(AssetAuthorization.created_at.desc())).all())


def authorization_status(db: Session, project_id: int, asset_id: int) -> str:
    auth = db.scalar(
        select(AssetAuthorization)
        .where(AssetAuthorization.project_id == project_id, AssetAuthorization.asset_id == asset_id)
        .order_by(AssetAuthorization.created_at.desc())
        .limit(1)
    )
    if not auth:
        return "none"
    if auth.status == "authorized" and auth.end_date and auth.end_date < now():
        return "expired"
    return auth.status
