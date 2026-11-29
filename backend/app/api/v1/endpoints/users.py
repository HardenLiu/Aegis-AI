from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_admin
from app.core.security import hash_password
from app.models.user import User
from app.schemas.auth import UserCreate, UserOut, UserUpdate
from app.services import audit
from app.services.auth import create_user

router = APIRouter(prefix="/users", tags=["用户"])


@router.get("", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), _: User = Depends(get_current_admin)):
    return list(db.scalars(select(User).order_by(User.id)).all())


@router.post("", response_model=UserOut)
def add_user(payload: UserCreate, db: Session = Depends(get_db), admin: User = Depends(get_current_admin)):
    user = create_user(db, payload)
    audit.log_audit(db, "user.create", "user", user.id, username=admin.username, message=f"创建用户 {user.username}")
    return user


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: int, payload: UserUpdate, db: Session = Depends(get_db), admin: User = Depends(get_current_admin)):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="用户不存在")
    data = payload.model_dump(exclude_unset=True)
    if "password" in data and data["password"]:
        user.hashed_password = hash_password(data.pop("password"))
    for k, v in data.items():
        setattr(user, k, v)
    db.commit()
    db.refresh(user)
    audit.log_audit(db, "user.update", "user", user.id, username=admin.username, message=f"更新用户 {user.username}")
    return user
