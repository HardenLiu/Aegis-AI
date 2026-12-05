"""PHASE 3 对抗性测试：Evidence Gate 在缺失/矛盾/伪造/降级证据下的行为。

只补充回归测试与确定性逻辑修复，不重写 Evidence Engine。
"""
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
    db.add(v); db.commit(); db.refresh(v)
    return v


def _add_evidence(db, vid, *, outcome="response_received", kind=EvidenceKind.HTTP_RESPONSE,
                  evidence_class=EvidenceClass.RAW, body_length=100, note=""):
    ev = Evidence(
        vulnerability_id=vid, kind=kind, source="sql-injection", url="http://x/?id=1",
        parameter="id", request_data={"method": "GET"},
        response_data={"status_code": 200, "body_length": body_length},
        observation={"facts": ["HTTP 200"], "limitations": [], "outcome": outcome, "note": note},
        evidence_class=evidence_class,
    )
    db.add(ev); db.commit(); db.refresh(ev)
    return ev


def _gate_decision(db, v):
    return gate_vulnerability(db, v).decision


# 1. 无证据
def test_no_evidence_not_applicable(db_session):
    v = _make_vuln(db_session)
    assert _gate_decision(db_session, v) == GateStatus.NOT_APPLICABLE


# 2. 全部探测失败
def test_all_probes_failed_blocked(db_session):
    v = _make_vuln(db_session)
    _add_evidence(db_session, v.id, outcome="connection_error", body_length=0)
    assert _gate_decision(db_session, v) == GateStatus.BLOCKED


# 3. 仅反证、无支持
def test_contradict_only_not_vulnerable(db_session):
    v = _make_vuln(db_session)
    _add_evidence(db_session, v.id, kind=EvidenceKind.ANALYSIS_EVIDENCE,
                  evidence_class=EvidenceClass.ANALYSIS, note="判定为误报", body_length=0)
    assert _gate_decision(db_session, v) == GateStatus.NOT_VULNERABLE


# 4. 支持 + 高置信
def test_support_high_confidence_confirmed(db_session):
    v = _make_vuln(db_session, confidence=0.9)
    _add_evidence(db_session, v.id)
    assert _gate_decision(db_session, v) == GateStatus.CONFIRMED


# 5. 支持 + 缺失 + 中置信
def test_support_missing_medium_confidence_likely(db_session):
    v = _make_vuln(db_session, confidence=0.6, category="injection")
    _add_evidence(db_session, v.id, kind=EvidenceKind.HTTP_REQUEST, outcome="response_received")
    # 只有 HTTP_REQUEST 被视为一条 exchange 观测；缺失证据由 analyzer 判定
    assert _gate_decision(db_session, v) == GateStatus.LIKELY


# 6. 支持 + 反证并存 → 不确认
def test_support_and_contradict_inconclusive(db_session):
    v = _make_vuln(db_session, confidence=0.9)
    _add_evidence(db_session, v.id)
    _add_evidence(db_session, v.id, kind=EvidenceKind.ANALYSIS_EVIDENCE,
                  evidence_class=EvidenceClass.ANALYSIS, note="false positive", body_length=0)
    assert _gate_decision(db_session, v) == GateStatus.INCONCLUSIVE


# 7. 支持 + 低置信 + 无缺失 → 不确认
def test_support_low_confidence_inconclusive(db_session):
    v = _make_vuln(db_session, confidence=0.3, category="misconfiguration")
    _add_evidence(db_session, v.id)
    assert _gate_decision(db_session, v) == GateStatus.INCONCLUSIVE


# 8. 已人工验证但存在反证 → 仍不确认（反证优先）
def test_verified_but_contradict_still_inconclusive(db_session):
    v = _make_vuln(db_session, confidence=0.9, is_verified=True)
    _add_evidence(db_session, v.id)
    _add_evidence(db_session, v.id, kind=EvidenceKind.ANALYSIS_EVIDENCE,
                  evidence_class=EvidenceClass.ANALYSIS, note="判定为误报", body_length=0)
    assert _gate_decision(db_session, v) == GateStatus.INCONCLUSIVE


# 9. 空正文响应不支撑结论
def test_empty_body_not_supporting(db_session):
    v = _make_vuln(db_session, confidence=0.9)
    ev = _add_evidence(db_session, v.id, body_length=0)
    role, reason = classify_evidence(v, ev)
    assert role == "neutral"
    assert "正文为空" in reason
    assert _gate_decision(db_session, v) == GateStatus.INCONCLUSIVE


# 10. 分析证据非误报 → 中性（不支撑）
def test_analysis_non_fp_is_neutral(db_session):
    v = _make_vuln(db_session)
    ev = _add_evidence(db_session, v.id, kind=EvidenceKind.ANALYSIS_EVIDENCE,
                       evidence_class=EvidenceClass.ANALYSIS, note="疑似存在", body_length=0)
    role, _ = classify_evidence(v, ev)
    assert role == "neutral"


# 11. 工具输出证据 → 中性（不直接确认漏洞）
def test_tool_output_is_neutral(db_session):
    v = _make_vuln(db_session, confidence=0.9)
    ev = _add_evidence(db_session, v.id, kind=EvidenceKind.TOOL_OUTPUT, outcome="success", body_length=0)
    role, _ = classify_evidence(v, ev)
    assert role == "neutral"
    assert _gate_decision(db_session, v) == GateStatus.INCONCLUSIVE


# 12. 缺失证据类型被报告
def test_missing_evidence_reported(db_session):
    v = _make_vuln(db_session, category="injection")
    _add_evidence(db_session, v.id, kind=EvidenceKind.DNS_EVIDENCE, outcome="resolved", body_length=0)
    analysis = analyze_vulnerability(db_session, v)
    assert "http_exchange" in analysis["missing_evidence"]


# 13. gate 幂等：重复运行不产生重复 relation
def test_gate_idempotent_relations(db_session):
    v = _make_vuln(db_session, confidence=0.9)
    ev = _add_evidence(db_session, v.id)
    gate_vulnerability(db_session, v)
    gate_vulnerability(db_session, v)
    rels = list(db_session.query(EvidenceRelation).filter(
        EvidenceRelation.vulnerability_id == v.id, EvidenceRelation.evidence_id == ev.id,
        EvidenceRelation.relation_type == "supports"))
    assert len(rels) == 1


# 14. 仅分析证据（无原始探测）不应判 BLOCKED
def test_analysis_only_is_not_blocked(db_session):
    v = _make_vuln(db_session)
    _add_evidence(db_session, v.id, kind=EvidenceKind.ANALYSIS_EVIDENCE,
                  evidence_class=EvidenceClass.ANALYSIS, note="需人工复核", body_length=0)
    analysis = analyze_vulnerability(db_session, v)
    assert analysis["all_probes_failed"] is False
    assert _gate_decision(db_session, v) == GateStatus.INCONCLUSIVE


# 15. 直接状态机：反证优先于验证标志
def test_compute_status_contradict_beats_verified():
    assert compute_gate_status(has_supporting=True, has_contradicting=True, has_missing=False,
                               all_probes_failed=False, total_evidence=2, confidence=0.99,
                               is_verified=True) == GateStatus.INCONCLUSIVE


# 16. 直接状态机：低置信无缺失不确认
def test_compute_status_low_confidence_no_missing_inconclusive():
    assert compute_gate_status(has_supporting=True, has_contradicting=False, has_missing=False,
                               all_probes_failed=False, total_evidence=1, confidence=0.49,
                               is_verified=False) == GateStatus.INCONCLUSIVE


# 17. gate 持久化 review + 状态，支持/反证关系类型正确
def test_gate_persists_review_and_status(db_session):
    v = _make_vuln(db_session, confidence=0.9)
    ev = _add_evidence(db_session, v.id)
    gate_vulnerability(db_session, v)
    v = db_session.get(Vulnerability, v.id)
    assert v.evidence_status == GateStatus.CONFIRMED
    reviews = db_session.query(EvidenceReview).filter(EvidenceReview.vulnerability_id == v.id).all()
    assert len(reviews) >= 1
