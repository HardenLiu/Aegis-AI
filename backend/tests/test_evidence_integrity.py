"""PHASE 1 tests: evidence integrity, immutability, classification, relations."""
from app.evidence.engine import (
    record_evidence,
    record_evidence_revision,
    verify_integrity,
)
from app.evidence.integrity import (
    canonical_json_bytes,
    compute_all_hashes,
    sha256_hex,
)
from app.models.enums import EvidenceClass, EvidenceKind, RelationType
from app.models.evidence import EvidenceRelation, EvidenceReview
from app.models.vulnerability import Evidence


def _sample():
    return {
        "request_data": {"method": "POST", "url": "http://x/", "body": "<?xml ..."},
        "response_data": {"status_code": 404, "body": "not found"},
        "raw_data": {"elapsed_ms": 125},
        "observation": {"facts": ["HTTP 404"], "limitations": ["未确认请求进入解析器"]},
    }


def test_record_evidence_computes_hashes(db_session):
    s = _sample()
    ev = record_evidence(
        db_session,
        vulnerability_id=1, scan_task_id=1, asset_id=1,
        kind=EvidenceKind.HTTP_EXCHANGE, source="xxe", url="http://x/",
        request_data=s["request_data"], response_data=s["response_data"],
        raw_data=s["raw_data"], observation=s["observation"],
    )
    assert ev.request_hash and ev.response_hash and ev.content_hash
    assert ev.schema_version == "1.1"
    assert ev.revision == 1
    assert verify_integrity(ev)["valid"] is True


def test_verify_integrity_detects_tampering(db_session):
    s = _sample()
    ev = record_evidence(
        db_session, request_data=s["request_data"], response_data=s["response_data"],
        raw_data=s["raw_data"], observation=s["observation"],
    )
    ev.request_data = {**ev.request_data, "method": "GET"}  # simulate tamper
    result = verify_integrity(ev)
    assert result["valid"] is False
    assert result["request_hash_ok"] is False
    assert result["response_hash_ok"] is True


def test_revision_does_not_overwrite_original(db_session):
    s = _sample()
    ev = record_evidence(
        db_session, vulnerability_id=1, request_data=s["request_data"],
        response_data=s["response_data"], raw_data=s["raw_data"],
    )
    new = record_evidence_revision(db_session, ev.id, response_data={**s["response_data"], "status_code": 500})

    assert new.id != ev.id
    assert new.revision == 2
    assert new.supersedes_id == ev.id

    original = db_session.get(Evidence, ev.id)
    assert original.response_data["status_code"] == 404  # untouched
    assert original.revision == 1


def test_record_evidence_revision_missing_raises(db_session):
    try:
        record_evidence_revision(db_session, 99999)
    except ValueError as exc:
        assert "不存在" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_canonical_bytes_is_order_independent():
    assert canonical_json_bytes({"a": 1, "b": 2}) == canonical_json_bytes({"b": 2, "a": 1})
    # Unicode is preserved as UTF-8 (not \u escaped)
    assert "中文".encode("utf-8") in canonical_json_bytes({"k": "中文"})


def test_sha256_is_stable():
    assert sha256_hex({"a": 1}) == sha256_hex({"a": 1})
    assert sha256_hex({"a": 1}) != sha256_hex({"a": 2})


def test_evidence_class_distinguishes_raw_from_analysis(db_session):
    raw = record_evidence(db_session, kind=EvidenceKind.HTTP_RESPONSE, evidence_class=EvidenceClass.RAW)
    analysis = record_evidence(db_session, kind=EvidenceKind.ANALYSIS_EVIDENCE, evidence_class=EvidenceClass.ANALYSIS)
    assert raw.evidence_class == "raw"
    assert analysis.evidence_class == "analysis"
    assert raw.id != analysis.id


def test_evidence_relation_and_review_persist(db_session):
    ev = record_evidence(db_session, vulnerability_id=7, request_data={"method": "GET"})
    rel = EvidenceRelation(vulnerability_id=7, evidence_id=ev.id, relation_type=RelationType.SUPPORTS)
    db_session.add(rel)
    review = EvidenceReview(
        vulnerability_id=7, reviewer="reviewer-agent", decision="inconclusive",
        supporting_evidence_ids=[ev.id], contradicting_evidence_ids=[], missing_evidence=["未验证"],
        reasoning="证据不足", recommendation="补充验证", reviewer_version="1.1",
    )
    db_session.add(review)
    db_session.commit()

    assert rel.id is not None
    assert review.id is not None
    assert review.supporting_evidence_ids == [ev.id]


def test_compute_all_hashes_keys(db_session):
    h = compute_all_hashes({"m": "GET"}, {"s": 404}, {"e": 1}, {"f": []})
    assert set(h) == {"request_hash", "response_hash", "content_hash"}
    assert all(h.values())
