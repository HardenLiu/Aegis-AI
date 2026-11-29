from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.core.security import hash_password, verify_password
from app.models.user import User
from app.schemas.auth import LoginRequest, PasswordChange, Token, UserCreate, UserOut
from app.services import audit
from app.services.auth import create_user, login

router = APIRouter(prefix="/auth", tags=["认证"])


@router.post("/login", response_model=Token)
def login_endpoint(payload: LoginRequest, db: Session = Depends(get_db)):
    token = login(db, payload)
    audit.log_audit(db, "auth.login", "user", payload.username, username=payload.username, message="用户登录")
    return token


@router.post("/register", response_model=UserOut)
def register(payload: UserCreate, db: Session = Depends(get_db)):
    user = create_user(db, payload)
    audit.log_audit(db, "auth.register", "user", user.id, username=user.username, message="用户注册")
    return user


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user


@router.post("/change-password")
def change_password(payload: PasswordChange, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verify_password(payload.old_password, user.hashed_password):
        from fastapi import HTTPException, status
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="旧密码错误")
    user.hashed_password = hash_password(payload.new_password)
    db.commit()
    audit.log_audit(db, "auth.change_password", "user", user.id, username=user.username, message="修改密码")
    return {"message": "密码已更新"}
