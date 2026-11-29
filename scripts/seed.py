"""初始化演示数据（项目 + 资产 + 授权），便于快速体验。

用法：cd backend && DATABASE_URL=... python ../scripts/seed.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from app.core.database import SessionLocal
from app.core.security import hash_password
from app.models.asset import Asset, AssetAuthorization
from app.models.enums import AssetType
from app.models.project import Project, ProjectMember
from app.models.user import User


def main() -> None:
    db = SessionLocal()
    try:
        if not db.query(User).first():
            db.add(User(username="admin", email="admin@aegis.local", hashed_password=hash_password("admin123"), role="admin", full_name="Administrator"))
            db.commit()
        admin = db.query(User).first()
        proj = Project(name="演示项目", code="demo", description="用于体验的演示项目", owner_id=admin.id)
        db.add(proj)
        db.flush()
        db.add(ProjectMember(project_id=proj.id, user_id=admin.id, role="owner"))
        asset = Asset(project_id=proj.id, asset_type=AssetType.DOMAIN, value="example.com", name="example.com", source="manual")
        db.add(asset)
        db.flush()
        db.add(AssetAuthorization(project_id=proj.id, asset_id=asset.id, status="authorized", authorized_by="演示", authorization_scope="仅限演示"))
        db.commit()
        print(f"演示数据已创建，项目 ID={proj.id}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
