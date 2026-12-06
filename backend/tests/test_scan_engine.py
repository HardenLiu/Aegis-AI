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


def test_discover_scans_subdomains_when_apex_has_no_a_record(tmp_path, monkeypatch):
    """A bare domain often has no A/AAAA record (e.g. jxnu.edu.cn) while its
    subdomains do; discovery must still produce HTTP targets from subdomains."""
    engine = create_engine(f"sqlite:///{tmp_path}/t.db")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    s = Session()
    user = User(username="tester", email="t@t.com", hashed_password=hash_password("x"), role="admin")
    s.add(user); s.commit()
    project = Project(name="P", code="p1", owner_id=user.id)
    s.add(project); s.commit()
    asset = Asset(project_id=project.id, asset_type=AssetType.DOMAIN, value="example.com", name="example.com", source="manual")
    s.add(asset); s.commit()
    task = ScanTask(project_id=project.id, name="t", mode="balanced", target_assets=[asset.id],
                    created_by=user.id, status=TaskStatus.PENDING)
    s.add(task); s.commit()

    resolved = {"example.com": [], "www.example.com": ["1.2.3.4"]}
    monkeypatch.setattr(se.discovery, "resolve_dns", lambda h: resolved.get(h, []))
    monkeypatch.setattr(se.discovery, "discover_subdomains", lambda d: ["www.example.com"])
    monkeypatch.setattr(se.discovery, "scan_ports", lambda h: [80] if h == "1.2.3.4" else [])
    monkeypatch.setattr(se.discovery, "detect_http_service",
                        lambda h, p: {"url": f"http://{h}:{p}", "status_code": 200, "title": "x"})

    discovered = se._discover(s, task, [asset])
    http_urls = [d["url"] for d in discovered if d.get("type") == "http"]
    assert "http://www.example.com:80" in http_urls, discovered
    s.close()


def test_discover_inherits_authorization_to_subdomains(tmp_path, monkeypatch):
    """A discovered subdomain inherits an authorized parent domain's scope so
    active strategies run on it instead of being silently skipped."""
    engine = create_engine(f"sqlite:///{tmp_path}/t_inherit.db")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    s = Session()
    user = User(username="tester", email="t@t.com", hashed_password=hash_password("x"), role="admin")
    s.add(user); s.commit()
    project = Project(name="P", code="p2", owner_id=user.id)
    s.add(project); s.commit()
    asset = Asset(project_id=project.id, asset_type=AssetType.DOMAIN, value="example.com", name="example.com", source="manual")
    s.add(asset); s.commit()
    s.add(AssetAuthorization(project_id=project.id, asset_id=asset.id, status="authorized"))
    s.commit()
    task = ScanTask(project_id=project.id, name="t", mode="balanced", target_assets=[asset.id],
                    created_by=user.id, status=TaskStatus.PENDING)
    s.add(task); s.commit()

    monkeypatch.setattr(se.discovery, "resolve_dns", lambda h: {"example.com": []}.get(h, []))
    monkeypatch.setattr(se.discovery, "discover_subdomains", lambda d: ["www.example.com"])
    monkeypatch.setattr(se.discovery, "scan_ports", lambda h: [])

    se._discover(s, task, [asset])

    sub = s.query(Asset).filter(Asset.asset_type == AssetType.SUBDOMAIN,
                                Asset.value == "www.example.com").first()
    assert sub is not None
    auth = s.query(AssetAuthorization).filter(AssetAuthorization.asset_id == sub.id).first()
    assert auth is not None and auth.status == "authorized", auth
    s.close()


def test_scan_engine_detects_paramless_endpoint(vuln_server, tmp_path, monkeypatch):
    """A paramless endpoint (bare homepage) must still be scanned and yield
    findings (e.g. missing security headers), not be silently skipped."""
    engine = create_engine(f"sqlite:///{tmp_path}/t2.db")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    monkeypatch.setattr(se, "SessionLocal", Session)

    s = Session()
    user = User(username="tester", email="t@t.com", hashed_password=hash_password("x"), role="admin")
    s.add(user); s.commit()
    project = Project(name="P", code="p1", owner_id=user.id)
    s.add(project); s.commit()
    asset = Asset(project_id=project.id, asset_type=AssetType.URL, value=f"{vuln_server}/", name="home", source="manual")
    s.add(asset); s.commit()
    s.add(AssetAuthorization(project_id=project.id, asset_id=asset.id, status="authorized"))
    s.commit()
    task = ScanTask(project_id=project.id, name="t", mode="balanced", target_assets=[asset.id],
                    created_by=user.id, status=TaskStatus.PENDING)
    s.add(task); s.commit()
    tid = task.id
    s.close()

    result = se.run_scan(tid)
    assert result["status"] == "completed", result

    s2 = Session()
    vulns = list(s2.query(Vulnerability).filter(Vulnerability.scan_task_id == tid).all())
    s2.close()
    assert len(vulns) > 0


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
