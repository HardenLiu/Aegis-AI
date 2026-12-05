"""Verification engine: re-confirm findings and compute confidence/verdict.

V1.1 additions:
- Replay the *original* request (method/headers/body) from stored evidence, not
  just a GET.
- Check asset authorization before any active re-request (refuse when absent).
- Persist the replay transaction as validation evidence.
- Produce a richer verdict (confirmed/false_positive/likely/inconclusive/blocked/
  unverified) and track the attempt number.
"""
import ipaddress
import logging
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.evidence.engine import record_evidence
from app.models.ai import OOBEvent
from app.models.asset import Asset
from app.models.enums import AssetType, EvidenceClass, EvidenceKind
from app.models.vulnerability import Evidence, VerificationRecord, Vulnerability
from app.scanners.http_client import ScanHttpClient

logger = logging.getLogger(__name__)

VERDICT_CONFIRMED = "confirmed"
VERDICT_FALSE_POSITIVE = "false_positive"
VERDICT_LIKELY = "likely"
VERDICT_INCONCLUSIVE = "inconclusive"
VERDICT_BLOCKED = "blocked"
VERDICT_UNVERIFIED = "unverified"

_OBSERVED = {"response_received", "redirect"}
_FAILED = {"timeout", "connection_error", "request_error"}


def check_oob(db: Session, token: str) -> bool:
    ev = db.scalar(select(OOBEvent).where(OOBEvent.token == token))
    return bool(ev)


def _next_attempt(db: Session, vulnerability_id: int) -> int:
    count = db.scalar(
        select(func.count()).select_from(VerificationRecord).where(VerificationRecord.vulnerability_id == vulnerability_id)
    ) or 0
    return count + 1


def _asset_authorized(db: Session, vulnerability: Vulnerability) -> bool:
    if vulnerability.asset_id is None:
        return False
    from app.services.asset import authorization_status

    return authorization_status(db, vulnerability.project_id, vulnerability.asset_id) == "authorized"


def _url_in_scope(url: str, asset: Asset) -> bool:
    """Return True only when ``url`` targets a host inside the authorized asset.

    SSRF guard: the replay URL comes from stored evidence (potentially
    attacker-influenced) and must be constrained to the asset's authorized
    value before any active re-request is sent.
    """
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    if not host:
        return False
    value = (asset.value or "").strip().lower()
    atype = asset.asset_type
    if atype == AssetType.IP:
        return host == value
    if atype == AssetType.CIDR:
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
    if atype == AssetType.DOMAIN:
        return host == value or host.endswith("." + value)
    if atype == AssetType.URL:
        try:
            asset_host = (urlparse(asset.value).hostname or "").lower()
        except ValueError:
            asset_host = ""
        return bool(asset_host) and host == asset_host
    # SUBDOMAIN / HOST
    return host == value


def _replay_from_evidence(db: Session, vulnerability: Vulnerability, asset: Asset | None) -> tuple[Any | None, str | None]:
    """Replay the first in-scope request from stored evidence.

    Returns ``(transaction, refusal_reason)``. When an out-of-scope URL is the
    only candidate, no request is sent and a refusal reason is returned instead.
    """
    evs = list(
        db.scalars(select(Evidence).where(Evidence.vulnerability_id == vulnerability.id).order_by(Evidence.id)).all()
    )
    out_of_scope_url = None
    for ev in evs:
        req = ev.request_data or {}
        url = req.get("url")
        if not url:
            continue
        if asset is not None and not _url_in_scope(url, asset):
            out_of_scope_url = out_of_scope_url or url
            continue
        method = (req.get("method") or "GET").upper()
        headers = {k: v for k, v in (req.get("headers") or {}).items() if k.lower() not in ("host", "content-length")}
        body = req.get("body", "")
        http = ScanHttpClient(timeout=10.0)
        try:
            if method == "GET":
                return http.get(url, headers=headers), None
            return http.request(method, url, headers=headers, data=body), None
        finally:
            http.close()
    if out_of_scope_url:
        return None, f"重放目标 {out_of_scope_url} 不在授权资产范围内，已阻止。"
    return None, None


def _record_verification_evidence(db: Session, vulnerability: Vulnerability, tx: Any) -> Evidence:
    data = tx.to_evidence()
    outcome = data.get("outcome")
    return record_evidence(
        db,
        vulnerability_id=vulnerability.id,
        scan_task_id=vulnerability.scan_task_id,
        asset_id=vulnerability.asset_id,
        kind=EvidenceKind.VALIDATION_EVIDENCE,
        source="verification",
        url=data["request"]["url"],
        parameter=vulnerability.parameter,
        request_data=data["request"],
        response_data=data["response"],
        raw_data={"outcome": outcome, "elapsed_ms": data.get("elapsed_ms")},
        observation={
            "facts": [f"验证重放 outcome={outcome}"],
            "limitations": [] if outcome in _OBSERVED else [f"验证重放未取得有效响应（{outcome}）"],
            "outcome": outcome,
        },
        evidence_level="E2" if outcome in _OBSERVED else "E1",
        evidence_class=EvidenceClass.RAW,
    )


def _interpret_replay(vulnerability: Vulnerability, tx: Any, raw: dict[str, Any]) -> tuple[str, str, str]:
    if tx.outcome in _FAILED:
        return VERDICT_BLOCKED, "re-request", f"重放请求失败（{tx.outcome}），目标当前不可达。"
    if tx.outcome not in _OBSERVED:
        return VERDICT_INCONCLUSIVE, "re-request", "重放未取得有效响应，无法确认。"

    indicator = raw.get("indicator")
    if indicator and indicator in tx.response_body:
        return VERDICT_CONFIRMED, "re-request", "重放后仍复现相同特征，漏洞已确认。"

    if _category_signature_present(vulnerability, raw, tx):
        return VERDICT_CONFIRMED, "re-request", "重放后仍触发漏洞特征，漏洞已确认。"

    if tx.status_code in (404, 403) and raw.get("payload"):
        return VERDICT_FALSE_POSITIVE, "re-request", "重放后目标返回 404/403，未复现特征，可能为误报或已修复。"

    return VERDICT_LIKELY, "re-request", "重放响应与原证据不完全一致，标记为 likely，需进一步确认。"


def _category_signature_present(vulnerability: Vulnerability, raw: dict[str, Any], tx: Any) -> bool:
    from app.scanners.plugins.common import has_command_error, has_sql_error

    body = tx.response_body or ""
    plugin = vulnerability.plugin_name
    if plugin == "sql-injection":
        return has_sql_error(body)
    if plugin == "command-injection":
        return has_command_error(body)
    if plugin == "xss":
        payload = raw.get("payload", "")
        return bool(payload) and payload in body
    if plugin == "ssti":
        return "49" in body
    if plugin == "path-traversal":
        return any(ind in body for ind in ("root:x:0:0", "[fonts]", "[extensions]"))
    if plugin == "xxe":
        return any(ind in body for ind in ("root:x:0:0", "daemon:x:", "bin:x:"))
    return False


def verify_vulnerability(
    db: Session,
    vulnerability: Vulnerability,
    *,
    recheck: bool = True,
) -> VerificationRecord:
    raw = vulnerability.raw_data or {}
    verdict = VERDICT_UNVERIFIED
    confidence = vulnerability.confidence
    method = "evidence-review"
    notes = "仅依据已有证据进行复核，未重新发送请求。"
    replay_tx = None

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

    # Active re-request based confirmation.
    if recheck:
        if not _asset_authorized(db, vulnerability):
            verdict = VERDICT_BLOCKED
            method = "authorization-check"
            notes = "目标资产未授权主动验证，已阻止重放请求。"
        else:
            asset = db.get(Asset, vulnerability.asset_id) if vulnerability.asset_id else None
            replay_tx, refusal = _replay_from_evidence(db, vulnerability, asset)
            if refusal:
                verdict = VERDICT_BLOCKED
                method = "scope-check"
                notes = refusal
            elif replay_tx is None:
                verdict = VERDICT_INCONCLUSIVE
                method = "evidence-review"
                notes = "未找到可重放的请求证据。"
            else:
                _record_verification_evidence(db, vulnerability, replay_tx)
                verdict, method, notes = _interpret_replay(vulnerability, replay_tx, raw)
                if verdict == VERDICT_CONFIRMED:
                    confidence = max(confidence, 0.9)
                elif verdict == VERDICT_FALSE_POSITIVE:
                    confidence = min(confidence, 0.3)

    attempt = _next_attempt(db, vulnerability.id)
    record = VerificationRecord(
        vulnerability_id=vulnerability.id,
        verifier="verification-engine",
        verdict=verdict,
        confidence=confidence,
        method=method,
        notes=notes,
        raw_data={"raw": raw, "recheck": recheck, "attempt": attempt,
                  "replay_outcome": replay_tx.outcome if replay_tx else None},
    )
    db.add(record)
    vulnerability.is_verified = verdict == VERDICT_CONFIRMED
    if verdict == VERDICT_CONFIRMED:
        vulnerability.status = "confirmed"
        vulnerability.confidence = confidence
    db.commit()
    db.refresh(record)
    return record
