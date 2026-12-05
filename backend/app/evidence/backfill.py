"""Backfill V1 evidence rows to the V1.1 evidence-intelligence contract.

V1 rows predate the integrity/classification columns, so after the migration
they carry server defaults (empty hashes, ``evidence_level=E0``, ``observation={}``).
This routine upgrades them in place, *without* fabricating data: hashes are
computed from the already-stored payloads, the level is derived from the stored
response status, and ``observation`` is seeded from the stored outcome/status only.
"""
import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.evidence.integrity import compute_all_hashes
from app.models.vulnerability import Evidence

logger = logging.getLogger(__name__)


def _derive_level(evidence: Evidence) -> str:
    resp = evidence.response_data or {}
    if resp.get("status_code") is not None:
        return "E2"
    return "E1"


def _derive_outcome(evidence: Evidence) -> str:
    obs = evidence.observation or {}
    if obs.get("outcome"):
        return obs["outcome"]
    resp = evidence.response_data or {}
    return "response_received" if resp.get("status_code") is not None else "request_error"


def backfill_evidence(db: Session, *, batch_size: int = 500) -> int:
    """Upgrade legacy rows; return the number of rows touched."""
    touched = 0
    while True:
        rows = list(
            db.scalars(
                select(Evidence)
                .where((Evidence.content_hash == "") | (Evidence.request_hash == ""))
                .limit(batch_size)
            ).all()
        )
        if not rows:
            break
        for ev in rows:
            observation = dict(ev.observation or {})
            observation.setdefault("outcome", _derive_outcome(ev))
            if ev.evidence_level in ("", "E0"):
                ev.evidence_level = _derive_level(ev)
            if ev.evidence_class in ("", None):
                ev.evidence_class = "raw"
            if ev.schema_version in ("", None):
                ev.schema_version = "1.1"
            ev.observation = observation
            hashes = compute_all_hashes(ev.request_data, ev.response_data, ev.raw_data, observation)
            ev.request_hash = hashes["request_hash"]
            ev.response_hash = hashes["response_hash"]
            ev.content_hash = hashes["content_hash"]
            touched += 1
        db.commit()
        logger.info("backfilled %d evidence rows", touched)
    return touched
