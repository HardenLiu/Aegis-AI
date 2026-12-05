"""PHASE 3 tests: evidence analyzer + evidence gate state machine."""
from app.evidence.analyzer import analyze_vulnerability, classify_evidence
from app.evidence.gate import compute_gate_status, gate_vulnerability
from app.models.enums import EvidenceClass, EvidenceKind, GateStatus
from app.models.evidence import EvidenceRelation, EvidenceReview
from app.models.vulnerability import Evidence, Vulnerability


def _make_vuln(db, *, confidence=0.7, category="injection", is_verified=False):
    v = Vulnerability(
        project_id=1, plugin_name="sql-injection", title="SQL 注入", category=category,
        severity="high", confidence=confidence, url="http://x/?id=1", parameter="id",
        method="GET", description="疑似 SQL 注入", impact="数据泄露", remediation="参数化查询",
        is_verified=is_verified,
    )
    db.add(v)
    db.commit()
    db.refresh(v)
    return v


def _add_evidence(db, vid, *, outcome="response_received", kind=EvidenceKind.HTTP_RESPONSE,
                  evidence_class=EvidenceClass.RAW, body_length=100):
    ev = Evidence(
        vulnerability_id=vid, kind=kind, source="sql-injection", url="http://x/?id=1",
        parameter="id", request_data={"method": "GET"}, response_data={"status_code": 200, "body_length": body_length},
        observation={"facts": ["HTTP 200"], "limitations": [], "outcome": outcome},
        evidence_class=evidence_class,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return ev


def test_compute_gate_status_no_evidence():
    assert compute_gate_status(has_supporting=False, has_contradicting=False, has_missing=False,
                               all_probes_failed=False, total_evidence=0, confidence=0.5, is_verified=False) == GateStatus.NOT_APPLICABLE


def test_compute_gate_status_blocked():
    assert compute_gate_status(has_supporting=False, has_contradicting=False, has_missing=False,
                               all_probes_failed=True, total_evidence=3, confidence=0.5, is_verified=False) == GateStatus.BLOCKED


def test_compute_gate_status_confirmed():
    assert compute_gate_status(has_supporting=True, has_contradicting=False, has_missing=False,
                               all_probes_failed=False, total_evidence=2, confidence=0.9, is_verified=False) == GateStatus.CONFIRMED


def test_compute_gate_status_not_vulnerable():
    assert compute_gate_status(has_supporting=False, has_contradicting=True, has_missing=False,
                               all_probes_failed=False, total_evidence=1, confidence=0.5, is_verified=False) == GateStatus.NOT_VULNERABLE


def test_compute_gate_status_likely_with_missing():
    assert compute_gate_status(has_supporting=True, has_contradicting=False, has_missing=True,
                               all_probes_failed=False, total_evidence=1, confidence=0.6, is_verified=False) == GateStatus.LIKELY


def test_classify_evidence_supports(db_session):
    v = _make_vuln(db_session)
    ev = _add_evidence(db_session, v.id)
    role, _ = classify_evidence(v, ev)
    assert role == "supports"


def test_classify_evidence_failed_is_neutral(db_session):
    v = _make_vuln(db_session)
    ev = _add_evidence(db_session, v.id, outcome="connection_error", body_length=0)
    role, reason = classify_evidence(v, ev)
    assert role == "neutral"
    assert "探测未收到有效响应" in reason


def test_classify_analysis_false_positive_contradicts(db_session):
    v = _make_vuln(db_session)
    ev = _add_evidence(db_session, v.id, kind=EvidenceKind.ANALYSIS_EVIDENCE, evidence_class=EvidenceClass.ANALYSIS)
    ev.observation = {"facts": [], "limitations": [], "outcome": "", "note": "判定为误报"}
    db_session.commit()
    role, _ = classify_evidence(v, ev)
    assert role == "contradicts"


def test_analyze_extracts_facts_and_missing(db_session):
    v = _make_vuln(db_session)
    _add_evidence(db_session, v.id)
    analysis = analyze_vulnerability(db_session, v)
    assert "HTTP 200" in analysis["facts"]
    assert analysis["supporting_evidence_ids"]
    assert analysis["inferences"]  # description/impact
    assert "http_exchange" not in analysis["missing_evidence"]  # an HTTP response was observed


def test_gate_vulnerability_writes_review_and_relation(db_session):
    v = _make_vuln(db_session, confidence=0.9)
    ev = _add_evidence(db_session, v.id)
    review = gate_vulnerability(db_session, v)

    assert review.decision == GateStatus.CONFIRMED
    assert review.supporting_evidence_ids == [ev.id]
    assert review.reviewer == "evidence-gate"

    v = db_session.get(Vulnerability, v.id)
    assert v.evidence_status == GateStatus.CONFIRMED

    rels = list(db_session.query(EvidenceRelation).filter(EvidenceRelation.vulnerability_id == v.id))
    assert any(r.evidence_id == ev.id and r.relation_type == "supports" for r in rels)

    reviews = list(db_session.query(EvidenceReview).filter(EvidenceReview.vulnerability_id == v.id))
    assert len(reviews) == 1


def test_gate_blocked_when_all_probes_fail(db_session):
    v = _make_vuln(db_session)
    _add_evidence(db_session, v.id, outcome="connection_error", body_length=0)
    review = gate_vulnerability(db_session, v)
    assert review.decision == GateStatus.BLOCKED
