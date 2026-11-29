"""Verification engine: re-confirm findings and compute confidence/verdict."""
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.ai import OOBEvent
from app.models.vulnerability import VerificationRecord, Vulnerability
from app.scanners.http_client import ScanHttpClient

logger = logging.getLogger(__name__)

VERDICT_CONFIRMED = "confirmed"
VERDICT_FALSE_POSITIVE = "false_positive"
VERDICT_UNVERIFIED = "unverified"


def check_oob(db: Session, token: str) -> bool:
    ev = db.scalar(select(OOBEvent).where(OOBEvent.token == token))
    return bool(ev)


def verify_vulnerability(
    db: Session,
    vulnerability: Vulnerability,
    *,
    recheck: bool = True,
) -> VerificationRecord:
    """Re-test the finding and produce a verification record.

    Verification is evidence-based: it re-issues the original request (when the
    raw_data contains a URL and optional payload) and compares the response
    against the original indicator captured in the finding's evidence.
    """
    raw = vulnerability.raw_data or {}
    verdict = VERDICT_UNVERIFIED
    confidence = vulnerability.confidence
    method = "evidence-review"
    notes = "仅依据已有证据进行复核，未重新发送请求。"

    # OOB confirmation (SSRF etc.)
    if raw.get("oob_token"):
        if check_oob(db, raw["oob_token"]):
            verdict = VERDICT_CONFIRMED
            confidence = max(confidence, 0.85)
            method = "oob-callback"
            notes = "收到带外回调，漏洞已确认。"
        else:
            verdict = VERDICT_UNVERIFIED
            notes = "未收到带外回调，无法确认 SSRF。"

    # Re-request based confirmation
    if recheck and raw.get("url"):
        http = ScanHttpClient(timeout=10.0)
        try:
            tx = http.get(raw["url"])
            indicator = raw.get("indicator")
            if indicator and indicator in tx.response_body:
                verdict = VERDICT_CONFIRMED
                confidence = max(confidence, 0.9)
                method = "re-request"
                notes = "重新请求后仍可复现相同特征，漏洞已确认。"
            elif tx.status_code is None:
                notes = "目标当前不可达，无法复核。"
            else:
                notes = "重新请求后未复现特征，可能为误报或已修复。"
        finally:
            http.close()

    record = VerificationRecord(
        vulnerability_id=vulnerability.id,
        verifier="verification-engine",
        verdict=verdict,
        confidence=confidence,
        method=method,
        notes=notes,
        raw_data={"raw": raw, "recheck": recheck},
    )
    db.add(record)
    vulnerability.is_verified = verdict == VERDICT_CONFIRMED
    if verdict == VERDICT_CONFIRMED:
        vulnerability.status = "confirmed"
        vulnerability.confidence = confidence
    db.commit()
    db.refresh(record)
    return record
