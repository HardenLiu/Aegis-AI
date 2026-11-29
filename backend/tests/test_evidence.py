from app.evidence.engine import record_evidence, record_from_finding
from app.models.enums import EvidenceKind


def test_record_evidence(db_session):
    ev = record_evidence(db_session, vulnerability_id=1, scan_task_id=1, asset_id=1, kind=EvidenceKind.HTTP_REQUEST,
                         source="test", url="http://x", parameter="id", request_data={"method": "GET"}, response_data={"status": 500})
    assert ev.id is not None
    assert ev.request_data["method"] == "GET"


def test_record_from_finding(db_session):
    evs = record_from_finding(db_session, vulnerability_id=1, scan_task_id=1, asset_id=1, source="sql-injection",
                              url="http://x", parameter="id", method="GET",
                              evidence_items=[{"request": {"method": "GET", "url": "http://x"}, "response": {"status_code": 500}}])
    assert len(evs) == 1
    assert evs[0].response_data["status_code"] == 500
