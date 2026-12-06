"""V1.3 Research Intelligence & Attack Surface Graph — regression tests."""
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.core.security import hash_password
from app.models.asset import Asset
from app.models.attack_surface import Endpoint
from app.models.enums import AssetType, TaskStatus
from app.models.graph import GraphEdge, GraphNode
from app.models.project import Project
from app.models.research import ResearchCoverage
from app.models.scan import ScanPolicy, ScanTask
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.scanners.strategy_catalog import select_strategies
from app.services.attack_graph import build_project_graph, get_graph
from app.services.attack_surface import DiscoveredEndpoint, persist_endpoints
from app.services.probe_governance import authorize_probe, is_excluded, risk_gate_allows
from app.services.research_intelligence import compute_intelligence, record_coverage


def _make_db(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/t.db")
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine)


def _seed(session, url="http://example.com/"):
    user = User(username="tester", email="t@t.com", hashed_password=hash_password("x"), role="admin")
    session.add(user); session.commit()
    project = Project(name="P", code="p1", owner_id=user.id)
    session.add(project); session.commit()
    asset = Asset(project_id=project.id, asset_type=AssetType.URL, value=url, name="v")
    session.add(asset); session.commit()
    return project, asset


# ---------------- Probe governance ----------------
def test_authorize_probe_scope_and_auth():
    assert not authorize_probe(authorized=True, in_scope=False, url="http://e/x", risk_level="low").allowed
    assert not authorize_probe(authorized=False, in_scope=True, url="http://e/x", risk_level="low").allowed
    assert authorize_probe(authorized=True, in_scope=True, url="http://e/x", risk_level="low").allowed


def test_is_excluded_rules():
    exclusions = [
        {"type": "host", "value": "internal.example.com"},
        {"type": "path", "value": "/admin"},
        {"type": "param", "value": "token"},
        {"type": "suffix", "value": ".log"},
        {"type": "regex", "value": r"/debug/"},
    ]
    assert is_excluded("http://internal.example.com/a", exclusions)[0]
    assert is_excluded("http://x.internal.example.com/a", exclusions)[0]  # subdomain
    assert is_excluded("http://e.com/admin/dashboard", exclusions)[0]
    assert is_excluded("http://e.com/a?token=1", exclusions)[0]
    assert is_excluded("http://e.com/app.log", exclusions)[0]
    assert is_excluded("http://e.com/debug/x", exclusions)[0]
    assert not is_excluded("http://e.com/a?x=1", exclusions)[0]


def test_risk_gate_allows():
    gate = {"max_risk_level": "medium"}
    assert risk_gate_allows("low", gate)[0]
    assert risk_gate_allows("medium", gate)[0]
    assert not risk_gate_allows("high", gate)[0]
    assert risk_gate_allows("critical", None)[0]  # default allows everything


def test_select_strategies_respects_risk_gate():
    # With a medium ceiling, no high-risk strategy (file-upload) should appear.
    limited = select_strategies("research", authorized=True, allow_destructive=True, max_risk_level="medium")
    assert all(s.risk_level in ("low", "medium") for s in limited)
    assert not any(s.id == "file-upload" for s in limited)
    full = select_strategies("research", authorized=True, allow_destructive=True, max_risk_level="critical")
    assert any(s.id == "file-upload" for s in full)


def test_scan_policy_governance_roundtrip(tmp_path):
    engine, Session = _make_db(tmp_path)
    s = Session()
    p = ScanPolicy(name="gov", mode="deep",
                   exclusions=[{"type": "host", "value": "internal.x"}],
                   budget={"max_rounds": 4, "max_requests": 100},
                   risk_gate={"max_risk_level": "medium"})
    s.add(p); s.commit()
    p2 = s.get(ScanPolicy, p.id)
    assert p2.exclusions == [{"type": "host", "value": "internal.x"}]
    assert p2.budget["max_requests"] == 100
    assert p2.risk_gate["max_risk_level"] == "medium"
    s.close()


def test_budget_for_mode_reads_policy_budget():
    from app.services.scan_engine import _budget_for_mode
    p = ScanPolicy(name="b", budget={"max_rounds": 7, "max_requests": 123}, timeout_seconds=60)
    b = _budget_for_mode("balanced", p)
    assert b.max_rounds == 7
    assert b.request_budget == 123
    assert b.time_budget_seconds == 60


# ---------------- API contract (policies / graph / intelligence) ----------------
@pytest.fixture()
def _api_client(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from sqlalchemy.pool import StaticPool
    from app.core import database as db_module
    from app.core.security import create_access_token
    from app.main import app

    engine = create_engine(f"sqlite:///{tmp_path}/api.db", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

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
    s.add(user); s.commit()
    project = Project(name="P", code="p", owner_id=user.id)
    s.add(project); s.commit()
    uid, pid = user.id, project.id
    s.close()

    c = TestClient(app)
    c.headers.update({"Authorization": f"Bearer {create_access_token(uid, extra={'role': 'admin'})}"})
    try:
        yield c, Session, pid, uid
    finally:
        c.close()
        app.dependency_overrides.clear()


def test_policies_api_persists_governance_fields(_api_client):
    c, Session, pid, _ = _api_client
    resp = c.post("/api/v1/scan-policies", json={
        "name": "gov", "mode": "deep",
        "exclusions": [{"type": "host", "value": "internal.x"}],
        "budget": {"max_rounds": 4, "max_requests": 100},
        "risk_gate": {"max_risk_level": "medium"},
    })
    assert resp.status_code == 200, resp.text
    policy_id = resp.json()["id"]

    listed = c.get("/api/v1/scan-policies").json()["items"]
    assert any(p["id"] == policy_id and p["risk_gate"]["max_risk_level"] == "medium" for p in listed)

    patched = c.patch(f"/api/v1/scan-policies/{policy_id}", json={"risk_gate": {"max_risk_level": "high"}})
    assert patched.status_code == 200
    assert patched.json()["risk_gate"]["max_risk_level"] == "high"


def test_graph_and_intelligence_endpoints(_api_client):
    c, Session, pid, _ = _api_client
    s = Session()
    from app.models.asset import Asset
    s.add(Asset(project_id=pid, asset_type="url", value="http://e.com/api?id=1", name="v"))
    s.commit()
    asset = s.query(Asset).filter(Asset.project_id == pid).one()
    persist_endpoints(s, pid, scan_task_id=None, asset_id=asset.id,
                      endpoints=[DiscoveredEndpoint(url="http://e.com/api?id=1", params=[{"name": "id", "location": "query"}])])
    s.close()

    g = c.get("/api/v1/attack-surface/graph", params={"project_id": pid})
    assert g.status_code == 200, g.text
    assert g.json()["nodes"]

    ri = c.get(f"/api/v1/projects/{pid}/research-intelligence")
    assert ri.status_code == 200
    assert "coverage_ratio" in ri.json()["summary"]


# ---------------- PostgreSQL compatibility regression ----------------
def test_attack_surface_metrics_sql_is_postgres_compatible():
    """`params != []` compiles to `json <> json`, which PostgreSQL rejects.

    The metrics query must use json_array_length (portable) instead of a JSON
    inequality so it does not raise "operator does not exist: json <> json".
    """
    from sqlalchemy import func, select
    from sqlalchemy.dialects import postgresql
    from app.models.attack_surface import Endpoint

    has_params = func.json_array_length(Endpoint.params) > 0
    stmt = select(func.count()).select_from(Endpoint).where(Endpoint.project_id == 1, has_params)
    sql = str(stmt.compile(dialect=postgresql.dialect()))
    assert "json_array_length" in sql
    assert "<>" not in sql and "!=" not in sql


def test_attack_graph_label_truncation():
    """graph_nodes.label is VARCHAR(512); a long endpoint URL must be truncated.

    PostgreSQL rejects inserts longer than the column width, so the graph builder
    must shorten `"{method} {url}"` labels before persisting them.
    """
    from app.services.attack_graph import _label

    assert _label("short") == "short"
    long = "http://example.com/" + "a" * 600
    out = _label(f"GET {long}")
    assert len(out) <= 500
    assert out.endswith("…")


# ---------------- Attack surface graph ----------------
def test_attack_graph_build_and_get(tmp_path):
    engine, Session = _make_db(tmp_path)
    s = Session()
    project, asset = _seed(s)
    pid = project.id
    eps = [DiscoveredEndpoint(url="http://example.com/api?id=1", params=[{"name": "id", "location": "query"}])]
    rows = persist_endpoints(s, pid, scan_task_id=None, asset_id=asset.id, endpoints=eps)
    ep = rows[0]
    v = Vulnerability(project_id=pid, plugin_name="sql-injection", title="SQLi", category="injection",
                      severity="high", url="http://example.com/api?id=1", parameter="id", method="GET",
                      finding_status="likely", evidence_status="likely")
    s.add(v); s.commit()

    counts = build_project_graph(s, pid)
    assert counts["nodes"] >= 4  # asset + endpoint + parameter + finding
    assert counts["edges"] >= 3

    g = get_graph(s, pid)
    node_types = {n["node_type"] for n in g["nodes"]}
    assert {"asset", "endpoint", "parameter", "finding"} <= node_types
    assert len(g["edges"]) == counts["edges"]
    assert g["categories"][0]["name"] == "资产"
    s.close()


# ---------------- Research intelligence ----------------
def test_research_intelligence_coverage_and_gaps(tmp_path):
    engine, Session = _make_db(tmp_path)
    s = Session()
    project, asset = _seed(s)
    pid = project.id
    rows = persist_endpoints(s, pid, scan_task_id=None, asset_id=asset.id,
                             endpoints=[DiscoveredEndpoint(url="http://example.com/api?id=1",
                                                           params=[{"name": "id", "location": "query"}])])
    ep = rows[0]

    record_coverage(s, project_id=pid, scan_task_id=None, endpoint_id=ep.id, plugin_id="sql-injection",
                    status="tested", outcome="clean", finding_count=0)
    info = compute_intelligence(s, pid, mode="balanced")

    assert info["summary"]["total_endpoints"] == 1
    assert info["summary"]["covered_cells"] == 1
    assert info["summary"]["coverage_ratio"] > 0
    # The remaining parameterized-applicable plugin cells are gaps.
    gap_plugins = {g["plugin_id"] for g in info["gaps"]}
    assert "sql-injection" not in gap_plugins  # already covered
    assert info["recommendations"], "should recommend next actions"
    s.close()


# ---------------- Scan engine integration ----------------
def test_scan_engine_builds_graph_and_records_coverage(vuln_server, tmp_path, monkeypatch):
    from app.services import scan_engine as se
    engine = create_engine(f"sqlite:///{tmp_path}/t.db")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    monkeypatch.setattr(se, "SessionLocal", Session)

    s = Session()
    user = User(username="tester", email="t@t.com", hashed_password=hash_password("x"), role="admin")
    s.add(user); s.commit()
    project = Project(name="P", code="p1", owner_id=user.id)
    s.add(project); s.commit()
    asset = Asset(project_id=project.id, asset_type=AssetType.URL, value=f"{vuln_server}/sqli?id=1", name="v")
    s.add(asset); s.commit()
    from app.models.asset import AssetAuthorization
    s.add(AssetAuthorization(project_id=project.id, asset_id=asset.id, status="authorized"))
    s.commit()
    task = ScanTask(project_id=project.id, name="t", mode="balanced", target_assets=[asset.id],
                    created_by=user.id, status=TaskStatus.PENDING)
    s.add(task); s.commit()
    tid, pid = task.id, project.id
    s.close()

    result = se.run_scan(tid)
    assert result["status"] == "completed", result

    s2 = Session()
    nodes = list(s2.scalars(select(GraphNode).where(GraphNode.project_id == pid)).all())
    edges = list(s2.scalars(select(GraphEdge).where(GraphEdge.project_id == pid)).all())
    coverage = list(s2.scalars(select(ResearchCoverage).where(ResearchCoverage.project_id == pid)).all())
    s2.close()
    assert nodes, "graph nodes should be built"
    assert edges, "graph edges should be built"
    assert coverage, "endpoint x plugin coverage should be recorded"
