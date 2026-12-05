"""PHASE 4 tests: verification replay, authorization check, reviewer agent."""
from app.agents.reviewer_agent import ReviewerAgent
from app.models.asset import Asset, AssetAuthorization
from app.models.evidence import EvidenceReview
from app.models.vulnerability import Evidence, VerificationRecord, Vulnerability
from app.verification.engine import (
    VERDICT_BLOCKED,
    VERDICT_CONFIRMED,
    verify_vulnerability,
)


def _make_authorized_asset(db, project_id=1, value="http://x/"):
    a = Asset(project_id=project_id, asset_type="url", value=value, name="x", source="manual")
    db.add(a)
    db.commit()
    db.refresh(a)
    db.add(AssetAuthorization(project_id=project_id, asset_id=a.id, status="authorized", authorized_by="t"))
    db.commit()
    return a


def _make_vuln_with_evidence(db, url, *, asset_id=None, raw_data=None):
    v = Vulnerability(
        project_id=1, asset_id=asset_id, plugin_name="sql-injection", title="SQL 注入",
        category="injection", severity="high", confidence=0.9, url=url, parameter="id",
        method="GET", description="SQL 注入", impact="数据泄露", remediation="参数化查询",
        raw_data=raw_data or {},
    )
    db.add(v)
    db.commit()
    db.refresh(v)
    db.add(Evidence(
        vulnerability_id=v.id, kind="http_response", source="sql-injection", url=url,
        parameter="id", request_data={"method": "GET", "url": url, "headers": {}, "body": ""},
        response_data={"status_code": 500, "body": "Database error: SQL syntax", "body_length": 30},
        observation={"facts": ["HTTP 500"], "limitations": [], "outcome": "response_received"},
    ))
    db.commit()
    return v


def test_verification_replay_confirms(vuln_server, db_session):
    asset = _make_authorized_asset(db_session, value=f"{vuln_server}/")
    url = f"{vuln_server}/sqli?id=1%27"
    v = _make_vuln_with_evidence(db_session, url, asset_id=asset.id, raw_data={"payload": "'", "param": "id"})
    rec = verify_vulnerability(db_session, v, recheck=True)
    assert rec.verdict == VERDICT_CONFIRMED
    # A validation evidence row must be recorded.
    assert any(e.kind == "validation_evidence" for e in db_session.query(Evidence).filter(Evidence.vulnerability_id == v.id))


def test_verification_blocked_when_not_authorized(vuln_server, db_session):
    url = f"{vuln_server}/sqli?id=1%27"
    v = _make_vuln_with_evidence(db_session, url, asset_id=None, raw_data={"payload": "'"})
    rec = verify_vulnerability(db_session, v, recheck=True)
    assert rec.verdict == VERDICT_BLOCKED
    assert rec.method == "authorization-check"


def test_verification_multi_round_history(db_session):
    asset = _make_authorized_asset(db_session)
    v = _make_vuln_with_evidence(db_session, "http://127.0.0.1:1/sqli?id=1%27", asset_id=asset.id, raw_data={"payload": "'"})
    rec1 = verify_vulnerability(db_session, v, recheck=True)
    rec2 = verify_vulnerability(db_session, v, recheck=False)
    assert rec1.raw_data["attempt"] == 1
    assert rec2.raw_data["attempt"] == 2
    assert len(db_session.query(VerificationRecord).filter(VerificationRecord.vulnerability_id == v.id).all()) == 2


def test_reviewer_agent_writes_independent_review(db_session):
    v = _make_vuln_with_evidence(db_session, "http://x/?id=1", raw_data={"payload": "'"})
    agent = ReviewerAgent(lambda: db_session)
    out = agent._run(db_session, {"vulnerability_ids": [v.id]})
    assert out["reviewed"] == 1
    reviews = list(db_session.query(EvidenceReview).filter(EvidenceReview.vulnerability_id == v.id))
    assert reviews and reviews[0].reviewer == "reviewer-agent"
