"""V1.2 Deep Research & Reproducible Findings — regression tests."""
import hashlib
import json

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.core.security import hash_password
from app.models.asset import Asset, AssetAuthorization
from app.models.attack_surface import Endpoint
from app.models.enums import AssetType, EvidenceKind, TaskStatus
from app.models.project import Project
from app.models.research import ResearchPlan
from app.models.reproduction import ReproductionPackage
from app.models.scan import ScanTask
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.reproduction.builder import build_reproduction_package, compute_integrity_hash
from app.reproduction.sanitize import sanitize_request, sanitize_url
from app.scanners.strategy_catalog import select_strategies, strategy_plugin_ids
from app.services.attack_surface import (
    DiscoveredEndpoint,
    attack_surface_metrics,
    endpoint_dedup_key,
    persist_endpoints,
)
from app.services.finding_status import apply_finding_status, derive_finding_status
from app.services.research_planner import PlannerBudget, aggregate_state, plan_next_round
from app.services.report_service import build_report_summary, generate_report


def _make_db(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/t.db")
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine)


def _seed_project(session, url="http://example.com/"):
    user = User(username="tester", email="t@t.com", hashed_password=hash_password("x"), role="admin")
    session.add(user); session.commit()
    project = Project(name="P", code="p1", owner_id=user.id)
    session.add(project); session.commit()
    asset = Asset(project_id=project.id, asset_type=AssetType.URL, value=url, name="v")
    session.add(asset); session.commit()
    return project, asset


# ---------------- Strategy Engine ----------------
def test_strategy_catalog_selects_by_mode_and_auth():
    passive_anon = select_strategies("passive", authorized=False)
    assert all(s.mode_level == 0 for s in passive_anon)
    balanced_auth = select_strategies("balanced", authorized=True)
    assert any(s.id == "sqli-error-based" for s in balanced_auth)
    # Unauthorized balanced must not include active strategies requiring auth.
    balanced_anon = select_strategies("balanced", authorized=False)
    assert all(not s.authorization_required for s in balanced_anon)
    # Destructive file-upload only under research + allow_destructive.
    assert not any(s.id == "file-upload" for s in select_strategies("research", True, allow_destructive=False))
    assert any(s.id == "file-upload" for s in select_strategies("research", True, allow_destructive=True))


def test_strategy_plugin_ids_dedup():
    strategies = select_strategies("balanced", authorized=True)
    ids = strategy_plugin_ids(strategies)
    assert len(ids) == len(set(ids))
    assert "sql-injection" in ids


# ---------------- Attack surface / endpoints ----------------
def test_endpoint_dedup_and_persistence(tmp_path):
    engine, Session = _make_db(tmp_path)
    s = Session()
    project, asset = _seed_project(s)
    pid, aid = project.id, asset.id
    eps = [DiscoveredEndpoint(url="http://example.com/api?id=1", params=[{"name": "id", "location": "query"}]),
           DiscoveredEndpoint(url="http://example.com/api?id=2", params=[{"name": "id", "location": "query"}])]
    rows = persist_endpoints(s, pid, scan_task_id=None, asset_id=aid, endpoints=eps)
    assert len(rows) == 1  # deduped by normalized URL (query ignored for dedup)
    assert rows[0].dedup_key == endpoint_dedup_key("GET", "http://example.com/api?id=1")
    metrics = attack_surface_metrics(s, pid)
    assert metrics["total_endpoints"] == 1
    assert metrics["parameterized_endpoints"] == 1
    s.close()


# ---------------- Research planner ----------------
def _state():
    return {
        "authorized_asset_ids": [1],
        "endpoints": [
            {"id": 10, "url": "http://e/api", "method": "GET", "params": [{"name": "id"}],
             "source": "crawl", "exploration_status": "discovered", "in_scope": True, "asset_id": 1},
            {"id": 11, "url": "http://e/static", "method": "GET", "params": [],
             "source": "crawl", "exploration_status": "detected", "in_scope": True, "asset_id": 1},
        ],
        "findings": [
            {"vulnerability_id": 7, "finding_status": "needs_verification", "evidence_status": "likely",
             "supporting": 1, "contradicting": 0, "missing_evidence": [], "all_probes_failed": False,
             "verification_count": 0, "is_verified": False},
        ],
        "totals": {"endpoints": 2, "parameterized_endpoints": 1, "detected_endpoints": 1,
                   "findings": 1, "verified_findings": 0},
    }


def test_planner_plans_detect_and_verify():
    planned = plan_next_round(_state(), 1, PlannerBudget(max_rounds=3))
    kinds = [t.kind for t in planned.tasks]
    assert "detect" in kinds and "verify" in kinds
    assert not planned.stop


def test_planner_schedules_paramless_endpoints():
    """Paramless endpoints (e.g. a bare homepage) must still be detected."""
    state = _state()
    state["endpoints"].append(
        {"id": 12, "url": "http://e/home", "method": "GET", "params": [],
         "source": "crawl", "exploration_status": "discovered", "in_scope": True, "asset_id": 1})
    planned = plan_next_round(state, 1, PlannerBudget(max_rounds=3))
    detect_ids = [t.endpoint_id for t in planned.tasks if t.kind == "detect"]
    assert 12 in detect_ids


def test_planner_stops_on_convergence():
    state = _state()
    for ep in state["endpoints"]:
        ep["exploration_status"] = "detected"
    for f in state["findings"]:
        f["is_verified"] = True
    planned = plan_next_round(state, 2, PlannerBudget(max_rounds=3))
    assert planned.stop
    assert any("收敛" in r for r in planned.stop_reasons)


def test_planner_stops_after_max_rounds():
    planned = plan_next_round(_state(), 4, PlannerBudget(max_rounds=3))
    assert planned.stop
    assert any("最大轮数" in r for r in planned.stop_reasons)


# ---------------- Finding status ----------------
def test_finding_status_derivation():
    assert derive_finding_status(gate_status="confirmed") == "confirmed"
    assert derive_finding_status(gate_status="not_vulnerable") == "false_positive"
    assert derive_finding_status(gate_status="likely") == "likely"
    assert derive_finding_status(gate_status="inconclusive", has_supporting=True, has_contradicting=False) == "needs_verification"
    assert derive_finding_status(verification_verdict="true_positive", gate_status="inconclusive") == "confirmed"
    assert derive_finding_status(total_evidence=0) == "inconclusive"


def test_apply_finding_status_sets_column(tmp_path):
    engine, Session = _make_db(tmp_path)
    s = Session()
    project, asset = _seed_project(s)
    v = Vulnerability(project_id=project.id, plugin_name="x", title="t", category="injection",
                      severity="high", url="http://e/api", parameter="id", method="GET",
                      evidence_status="likely", finding_status="inconclusive")
    s.add(v); s.commit()
    apply_finding_status(s, v)
    assert v.finding_status == "likely"
    s.close()


# ---------------- Reproduction ----------------
def test_sanitize_redacts_secrets():
    url = "http://e/api?token=abc123&id=1"
    assert "abc123" not in sanitize_url(url)
    assert "id=1" in sanitize_url(url)
    req = {"url": url, "headers": {"Authorization": "Bearer x", "X-Custom": "ok"}}
    out = sanitize_request(req)
    assert out["headers"]["Authorization"] == "[REDACTED]"
    assert out["headers"]["X-Custom"] == "ok"


def test_reproduction_build_and_integrity(tmp_path):
    engine, Session = _make_db(tmp_path)
    s = Session()
    project, asset = _seed_project(s)
    v = Vulnerability(project_id=project.id, scan_task_id=None, asset_id=asset.id, plugin_name="sql-injection",
                      title="SQLi", category="injection", severity="high", url="http://e/api?id=1",
                      parameter="id", method="GET", raw_data={"plugin_id": "sql-injection"})
    s.add(v); s.commit()
    from app.evidence.engine import record_from_finding
    record_from_finding(s, vulnerability_id=v.id, scan_task_id=None, asset_id=asset.id, source="sql-injection",
                        url="http://e/api?id=1", parameter="id", method="GET",
                        evidence_items=[{"request": {"method": "GET", "url": "http://e/api?id=1'",
                                                      "headers": {"Authorization": "Bearer secret"}},
                                         "response": {"status_code": 500, "headers": {}, "body": "SQL error"},
                                         "outcome": "response_received"}])
    pkg = build_reproduction_package(s, v)
    assert pkg.integrity_hash
    assert "secret" not in json.dumps(pkg.sanitized_request)
    # integrity hash is deterministic over the same payload
    assert pkg.integrity_hash == compute_integrity_hash({
        "vulnerability_id": v.id, "title": v.title, "evidence_ids": pkg.evidence_ids,
        "sanitized_request": pkg.sanitized_request, "sanitized_response": pkg.sanitized_response, "version": 1,
    })
    s.close()


# ---------------- Report ----------------
def test_report_five_sections(tmp_path):
    engine, Session = _make_db(tmp_path)
    s = Session()
    project, asset = _seed_project(s)
    report = generate_report(s, project.id, title="R", fmt="markdown")
    content = report.content
    assert "## 1. 执行摘要" in content
    assert "## 2. 攻击面" in content
    assert "## 3. 漏洞详情" in content
    assert "## 4. 证据时间线" in content
    assert "## 5. 复现" in content
    assert report.format == "markdown"
    s.close()


# ---------------- Scan engine integration ----------------
def test_scan_engine_records_endpoints_and_plans(vuln_server, tmp_path, monkeypatch):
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
    endpoints = list(s2.scalars(select(Endpoint).where(Endpoint.project_id == pid)).all())
    plans = list(s2.scalars(select(ResearchPlan).where(ResearchPlan.scan_task_id == tid)).all())
    vulns = list(s2.scalars(select(Vulnerability).where(Vulnerability.scan_task_id == tid)).all())
    s2.close()
    assert endpoints, "attack surface endpoints should be persisted"
    assert plans, "research plans should be recorded"
    assert any("SQL" in v.title for v in vulns), [v.title for v in vulns]
