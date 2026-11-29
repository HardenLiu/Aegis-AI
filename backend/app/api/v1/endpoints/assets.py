from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.asset import Asset
from app.models.asset import AssetAuthorization
from app.models.user import User
from app.schemas.asset import AssetCreate, AssetOut, AssetUpdate, AuthorizationCreate, AuthorizationOut, AuthorizationUpdate
from app.services import asset as asset_service
from app.services import audit

router = APIRouter(prefix="/projects/{project_id}/assets", tags=["资产"])


@router.get("")
def list_assets(project_id: int, page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
                search: str | None = None, asset_type: str | None = None,
                db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    items, total = asset_service.list_assets(db, project_id, page, page_size, search, asset_type)
    return {"items": [AssetOut.model_validate(i) for i in items], "total": total, "page": page, "page_size": page_size}


@router.post("", response_model=AssetOut)
def create_asset(project_id: int, payload: AssetCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    asset = asset_service.create_asset(db, project_id, payload, source="manual")
    audit.log_audit(db, "asset.create", "asset", asset.id, username=user.username, message=f"录入资产 {asset.value}")
    return asset


@router.patch("/{asset_id}", response_model=AssetOut)
def update_asset(project_id: int, asset_id: int, payload: AssetUpdate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    asset = asset_service.get_asset_or_404(db, asset_id)
    data = payload.model_dump(exclude_unset=True)
    for k, v in data.items():
        setattr(asset, k, v)
    db.commit()
    db.refresh(asset)
    return asset


@router.delete("/{asset_id}")
def delete_asset(project_id: int, asset_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    asset = asset_service.get_asset_or_404(db, asset_id)
    db.delete(asset)
    db.commit()
    audit.log_audit(db, "asset.delete", "asset", asset_id, username=user.username, message=f"删除资产 {asset.value}")
    return {"message": "已删除"}


@router.get("/{asset_id}/authorizations", response_model=list[AuthorizationOut])
def list_auths(project_id: int, asset_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    return asset_service.list_authorizations(db, project_id, asset_id)


@router.post("/{asset_id}/authorizations", response_model=AuthorizationOut)
def create_auth(project_id: int, asset_id: int, payload: AuthorizationCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    asset_service.get_asset_or_404(db, asset_id)
    data = payload.model_dump()
    data.pop("asset_id", None)
    auth = AssetAuthorization(project_id=project_id, asset_id=asset_id, **data)
    db.add(auth)
    db.commit()
    db.refresh(auth)
    audit.log_audit(db, "authorization.create", "authorization", auth.id, username=user.username, message=f"新增资产授权 status={auth.status}")
    return auth


@router.patch("/{asset_id}/authorizations/{auth_id}", response_model=AuthorizationOut)
def update_auth(project_id: int, asset_id: int, auth_id: int, payload: AuthorizationUpdate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    auth = db.get(AssetAuthorization, auth_id)
    if not auth:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="授权记录不存在")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(auth, k, v)
    db.commit()
    db.refresh(auth)
    audit.log_audit(db, "authorization.update", "authorization", auth.id, username=user.username, message=f"更新资产授权 status={auth.status}")
    return auth


asset_router = APIRouter(prefix="/assets", tags=["资产"])


@asset_router.get("/{asset_id}", response_model=AssetOut)
def get_asset(asset_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    return asset_service.get_asset_or_404(db, asset_id)


@asset_router.get("/{asset_id}/authorizations", response_model=list[AuthorizationOut])
def get_asset_auths(asset_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    asset = asset_service.get_asset_or_404(db, asset_id)
    return asset_service.list_authorizations(db, asset.project_id, asset_id)


@asset_router.post("/{asset_id}/authorizations", response_model=AuthorizationOut)
def create_asset_auth(asset_id: int, payload: AuthorizationCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    asset = asset_service.get_asset_or_404(db, asset_id)
    data = payload.model_dump()
    data.pop("asset_id", None)
    auth = AssetAuthorization(project_id=asset.project_id, asset_id=asset_id, **data)
    db.add(auth)
    db.commit()
    db.refresh(auth)
    audit.log_audit(db, "authorization.create", "authorization", auth.id, username=user.username, message=f"新增资产授权 status={auth.status}")
    return auth
