"""PHASE 7 tests: backfill legacy V1 evidence rows."""
from app.evidence.backfill import backfill_evidence
from app.evidence.integrity import compute_all_hashes
from app.models.vulnerability import Evidence


def test_backfill_legacy_evidence(db_session):
    # A V1-era row: no hashes, default level, empty observation.
    ev = Evidence(
        vulnerability_id=1, scan_task_id=1, asset_id=1, kind="http_response",
        source="sql-injection", url="http://x/?id=1", parameter="id",
        request_data={"method": "GET", "url": "http://x/?id=1"},
        response_data={"status_code": 500, "body": "error", "body_length": 5},
        raw_data={"payload": "'"},
        request_hash="", response_hash="", content_hash="",
        evidence_level="E0", evidence_class="raw", schema_version="1.1",
        observation={}, revision=1,
    )
    db_session.add(ev)
    db_session.commit()

    n = backfill_evidence(db_session)
    assert n == 1

    db_session.refresh(ev)
    assert ev.request_hash and ev.response_hash and ev.content_hash
    assert ev.evidence_level == "E2"
    assert ev.observation["outcome"] == "response_received"

    # Hashes must match a fresh canonical computation (integrity preserved).
    expected = compute_all_hashes(ev.request_data, ev.response_data, ev.raw_data, ev.observation)
    assert ev.request_hash == expected["request_hash"]
    assert ev.content_hash == expected["content_hash"]


def test_backfill_is_idempotent(db_session):
    ev = Evidence(
        vulnerability_id=1, kind="http_response", source="s", url="http://x/", parameter="p",
        request_data={}, response_data={}, raw_data={},
        request_hash="", response_hash="", content_hash="", evidence_level="E0",
        evidence_class="raw", schema_version="1.1", observation={}, revision=1,
    )
    db_session.add(ev)
    db_session.commit()

    assert backfill_evidence(db_session) == 1
    assert backfill_evidence(db_session) == 0  # second run: nothing left to do
