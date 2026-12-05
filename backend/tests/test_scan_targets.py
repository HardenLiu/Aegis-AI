import pytest

from app.core.database import Base
from app.core.security import create_access_token, hash_password
from app.models.asset import Asset, AssetAuthorization
from app.models.project import Project
from app.models.scan import ScanTask
from app.models.user import User
from app.schemas.scan import classify_target

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("example.com", ("domain", "example.com")),
        ("Example.COM.", ("domain", "example.com")),
        ("sub.example.co.uk", ("domain", "sub.example.co.uk")),
        ("10.0.0.5", ("ip", "10.0.0.5")),
        ("::1", ("ip", "::1")),
        ("10.0.0.0/24", ("cidr", "10.0.0.0/24")),
        ("10.0.0.7/24", ("cidr", "10.0.0.0/24")),
        ("https://a.example.com:8443/x?y=1", ("url", "https://a.example.com:8443/x?y=1")),
        ("  example.com  ", ("domain", "example.com")),
    ],
)
def test_classify_target_accepts_operator_input(raw, expected):
    assert classify_target(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", "   ", "not a domain", "http://", "ftp://x/y", "exa mple.com", "-bad.com", "bad-.com", "a" * 300],
)
def test_classify_target_rejects_garbage(raw):
    with pytest.raises(ValueError):
        classify_target(raw)


@pytest.fixture()
def client_and_session(monkeypatch):
    """Real app + real DB session, with only the DB dependency swapped."""
    from app.core import database as db_module
    from app.main import app

    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def _get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    monkeypatch.setattr(db_module, "SessionLocal", Session)
    app.dependency_overrides[db_module.get_db] = _get_db

    s = Session()
    user = User(username="op", email="op@t.com", hashed_password=hash_password("x"), role="admin")
    s.add(user)
    s.commit()
    project = Project(name="P", code="p", owner_id=user.id)
    s.add(project)
    s.commit()
    uid, pid = user.id, project.id
    s.close()

    token = create_access_token(uid, extra={"role": "admin"})
    # Not used as a context manager on purpose: that fires the startup hook,
    # which calls create_all() against the real PostgreSQL engine. The test
    # provisions its own schema above and overrides get_db, so the hook is not
    # needed here.
    c = TestClient(app)
    c.headers.update({"Authorization": f"Bearer {token}"})
    try:
        yield c, Session, pid, uid
    finally:
        c.close()
        app.dependency_overrides.clear()


def test_typed_domain_creates_asset_and_is_scanned(client_and_session):
    client, Session, pid, _ = client_and_session

    resp = client.post(
        "/api/v1/scan-tasks",
        json={"project_id": pid, "mode": "balanced", "targets": ["Example.com", "10.0.0.5"]},
    )

    assert resp.status_code == 200, resp.text
    body = resp.json()
    # A blank name still yields something identifiable in the task list.
    assert body["name"] == "扫描 2 个目标"

    s = Session()
    assets = {a.value: a for a in s.query(Asset).filter(Asset.project_id == pid).all()}
    s.close()
    assert set(assets) == {"example.com", "10.0.0.5"}
    assert assets["example.com"].asset_type == "domain"
    assert assets["10.0.0.5"].asset_type == "ip"
    # The task must reference the real asset ids, otherwise findings and
    # evidence have nothing to attach to.
    assert sorted(body["target_assets"]) == sorted(a.id for a in assets.values())


def test_typed_targets_are_deduplicated_against_existing_assets(client_and_session):
    client, Session, pid, _ = client_and_session
    s = Session()
    s.add(Asset(project_id=pid, asset_type="domain", value="dup.com", name="dup.com"))
    s.commit()
    existing = s.query(Asset).filter(Asset.value == "dup.com").one().id
    s.close()

    resp = client.post("/api/v1/scan-tasks", json={"project_id": pid, "targets": ["dup.com"]})

    assert resp.status_code == 200, resp.text
    assert resp.json()["target_assets"] == [existing]
    s = Session()
    assert s.query(Asset).filter(Asset.value == "dup.com").count() == 1
    s.close()


def test_invalid_target_is_rejected_not_scanned(client_and_session):
    client, Session, pid, _ = client_and_session

    resp = client.post("/api/v1/scan-tasks", json={"project_id": pid, "targets": ["not a domain"]})

    assert resp.status_code == 422
    s = Session()
    assert s.query(Asset).filter(Asset.project_id == pid).count() == 0
    assert s.query(ScanTask).count() == 0
    s.close()


def test_empty_target_still_means_all_project_assets(client_and_session):
    """Legacy behaviour: leaving targets blank scans the whole project."""
    client, Session, pid, _ = client_and_session
    s = Session()
    s.add(Asset(project_id=pid, asset_type="domain", value="only.com", name="only.com"))
    s.commit()
    s.close()

    resp = client.post("/api/v1/scan-tasks", json={"project_id": pid, "name": "all"})

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["target_assets"] == []
    assert body["name"] == "all"


def test_blank_name_without_targets_says_all_assets(client_and_session):
    """A default name must not claim "0 targets" when it means the whole project."""
    client, _, pid, _ = client_and_session

    resp = client.post("/api/v1/scan-tasks", json={"project_id": pid})

    assert resp.status_code == 200, resp.text
    assert resp.json()["name"] == "扫描项目全部资产"


def test_unknown_project_is_404(client_and_session):
    client, _, _, _ = client_and_session

    resp = client.post("/api/v1/scan-tasks", json={"project_id": 99999, "targets": ["example.com"]})

    assert resp.status_code == 404


def test_targets_are_not_authorized_by_default(client_and_session):
    """Active scanning must never be enabled as a side effect of typing a target."""
    client, Session, pid, _ = client_and_session

    resp = client.post("/api/v1/scan-tasks", json={"project_id": pid, "targets": ["passive-only.com"]})

    assert resp.status_code == 200, resp.text
    s = Session()
    assert s.query(AssetAuthorization).filter(AssetAuthorization.project_id == pid).count() == 0
    s.close()


def test_confirmed_authorization_is_recorded_with_attribution(client_and_session):
    client, Session, pid, _ = client_and_session

    resp = client.post(
        "/api/v1/scan-tasks",
        json={
            "project_id": pid,
            "targets": ["authorized.com"],
            "authorization": {
                "confirmed": True,
                "authorized_by": "CISO",
                "scope": "Q1 pentest",
            },
        },
    )

    assert resp.status_code == 200, resp.text
    asset_id = resp.json()["target_assets"][0]
    s = Session()
    auth = s.query(AssetAuthorization).filter(AssetAuthorization.asset_id == asset_id).one()
    s.close()
    assert auth.status == "authorized"
    assert auth.authorized_by == "CISO"
    assert auth.authorization_scope == "Q1 pentest"


def test_confirmed_authorization_defaults_to_current_user(client_and_session):
    client, Session, pid, uid = client_and_session

    resp = client.post(
        "/api/v1/scan-tasks",
        json={"project_id": pid, "targets": ["who.com"], "authorization": {"confirmed": True}},
    )

    assert resp.status_code == 200, resp.text
    s = Session()
    auth = s.query(AssetAuthorization).filter(AssetAuthorization.asset_id == resp.json()["target_assets"][0]).one()
    s.close()
    assert auth.authorized_by == "op"


def test_authorization_does_not_duplicate_existing_records(client_and_session):
    client, Session, pid, _ = client_and_session
    s = Session()
    asset = Asset(project_id=pid, asset_type="domain", value="already.com", name="already.com")
    s.add(asset)
    s.commit()
    s.add(AssetAuthorization(project_id=pid, asset_id=asset.id, status="authorized", authorized_by="prev"))
    s.commit()
    s.close()

    resp = client.post(
        "/api/v1/scan-tasks",
        json={
            "project_id": pid,
            "targets": ["already.com"],
            "authorization": {"confirmed": True, "authorized_by": "new"},
        },
    )

    assert resp.status_code == 200, resp.text
    s = Session()
    rows = s.query(AssetAuthorization).filter(AssetAuthorization.project_id == pid).all()
    s.close()
    assert len(rows) == 1
    assert rows[0].authorized_by == "prev"
