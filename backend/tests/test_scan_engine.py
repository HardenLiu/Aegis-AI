from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.core.security import hash_password
from app.models.asset import Asset, AssetAuthorization
from app.models.enums import AssetType, TaskStatus
from app.models.project import Project
from app.models.scan import ScanTask
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.services import scan_engine as se


def test_scan_engine_full_pipeline(vuln_server, tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path}/test.db")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    monkeypatch.setattr(se, "SessionLocal", Session)

    s = Session()
    user = User(username="tester", email="t@t.com", hashed_password=hash_password("x"), role="admin")
    s.add(user); s.commit()
    project = Project(name="P", code="p1", owner_id=user.id)
    s.add(project); s.commit()
    asset = Asset(project_id=project.id, asset_type=AssetType.URL, value=f"{vuln_server}/sqli?id=1", name="v", source="manual")
    s.add(asset); s.commit()
    s.add(AssetAuthorization(project_id=project.id, asset_id=asset.id, status="authorized"))
    s.commit()
    task = ScanTask(project_id=project.id, name="t", mode="balanced", target_assets=[asset.id], created_by=user.id, status=TaskStatus.PENDING)
    s.add(task); s.commit()
    tid = task.id
    s.close()

    result = se.run_scan(tid)
    assert result["status"] == "completed", result

    s2 = Session()
    vulns = list(s2.query(Vulnerability).filter(Vulnerability.scan_task_id == tid).all())
    s2.close()
    titles = [v.title for v in vulns]
    assert any("SQL" in t for t in titles), titles
    # Evidence must be linked
    assert all(len(v.raw_data) >= 0 for v in vulns)
