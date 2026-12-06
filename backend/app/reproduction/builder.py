"""Reproduction package builder."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.evidence.analyzer import analyze_vulnerability
from app.models.enums import EvidenceClass
from app.models.reproduction import ReproductionPackage
from app.models.vulnerability import Evidence, Vulnerability
from app.reproduction.sanitize import sanitize_request, sanitize_response

_LEVEL_RANK = {"E4": 5, "E3": 4, "E2": 3, "E1": 2, "E0": 1}


def compute_integrity_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _pick_evidence(db: Session, vulnerability_id: int, analysis: dict[str, Any]) -> Evidence | None:
    raw = list(db.scalars(select(Evidence).where(
        Evidence.vulnerability_id == vulnerability_id, Evidence.evidence_class == EvidenceClass.RAW)).all())
    with_request = [e for e in raw if e.request_data]
    pool = with_request or raw
    if not pool:
        return None
    supporting = set(analysis.get("supporting_evidence_ids", []))
    pool.sort(key=lambda e: (e.id in supporting, _LEVEL_RANK.get(e.evidence_level, 0), -e.id), reverse=True)
    return pool[0]


def _strategy_id(vuln: Vulnerability) -> str:
    return (vuln.raw_data or {}).get("strategy", {}).get("id") or {
        "injection": "sqli-error-based",
        "xss": "xss-reflected",
        "ssrf": "ssrf-oob",
        "misconfiguration": "security-misconfiguration",
        "path-traversal": "path-traversal",
        "authorization": "idor",
    }.get(vuln.category, "unknown")


def _build_steps(vuln: Vulnerability, evidence: Evidence | None) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    steps.append({"step": 1, "action": "确认授权", "detail": "目标资产与任务必须在授权范围内。"})
    if evidence and evidence.request_data:
        req = evidence.request_data
        steps.append({"step": 2, "action": "重放请求",
                      "detail": f"{req.get('method', vuln.method)} {req.get('url', vuln.url)}"})
    else:
        steps.append({"step": 2, "action": "重放请求",
                      "detail": f"{vuln.method} {vuln.url} 参数 {vuln.parameter or '-'}"})
    steps.append({"step": 3, "action": "观察响应",
                  "detail": "对比基线响应，记录状态码/内容差异/时间差异。"})
    steps.append({"step": 4, "action": "判定", "detail": "按验证标准逐项比对，确认是否复现。"})
    steps.append({"step": 5, "action": "归档", "detail": "保存脱敏请求/响应与完整性哈希。"})
    return steps


def build_reproduction_package(db: Session, vulnerability: Vulnerability) -> ReproductionPackage:
    analysis = analyze_vulnerability(db, vulnerability)
    evidence = _pick_evidence(db, vulnerability.id, analysis)
    strategy_id = _strategy_id(vulnerability)

    sanitized_req = sanitize_request(evidence.request_data) if evidence else {}
    sanitized_resp = sanitize_response(evidence.response_data) if evidence else {}

    evidence_ids = sorted(set(analysis.get("supporting_evidence_ids", [])) | set(
        analysis.get("contradicting_evidence_ids", [])) | set(analysis.get("neutral_evidence_ids", [])))
    if evidence and evidence.id not in evidence_ids:
        evidence_ids.append(evidence.id)

    strategy_criteria = (vulnerability.raw_data or {}).get("strategy", {}).get("validation_criteria", {})
    validation_criteria = {
        "strategy_id": strategy_id,
        "evidence_requirements": (vulnerability.raw_data or {}).get("strategy", {}).get("evidence_requirements", []),
        "criteria": strategy_criteria,
        "observed_facts": list(analysis.get("facts", [])),
    }

    payload = {
        "vulnerability_id": vulnerability.id,
        "title": vulnerability.title,
        "evidence_ids": evidence_ids,
        "sanitized_request": sanitized_req,
        "sanitized_response": sanitized_resp,
        "version": 1,
    }
    integrity_hash = compute_integrity_hash(payload)

    existing = db.scalar(select(ReproductionPackage).where(
        ReproductionPackage.vulnerability_id == vulnerability.id).order_by(ReproductionPackage.id.desc()))
    if existing:
        existing.version += 1
        existing.sanitized_request = sanitized_req
        existing.sanitized_response = sanitized_resp
        existing.evidence_ids = evidence_ids
        existing.integrity_hash = integrity_hash
        existing.validation_criteria = validation_criteria
        existing.reproduction_steps = _build_steps(vulnerability, evidence)
        existing.observed_behavior = "; ".join(analysis.get("facts", [])[:5])
        existing.verification_result = "verified_reproduction" if vulnerability.is_verified else "not_replayed"
        db.commit()
        db.refresh(existing)
        return existing

    pkg = ReproductionPackage(
        vulnerability_id=vulnerability.id, project_id=vulnerability.project_id, version=1,
        title=vulnerability.title, description=vulnerability.description,
        prerequisites="目标资产与任务在授权范围内；遵守测试窗口、速率限制与停止条件。",
        reproduction_steps=_build_steps(vulnerability, evidence),
        sanitized_request=sanitized_req, sanitized_response=sanitized_resp,
        expected_behavior="基线响应（无漏洞触发）",
        observed_behavior="; ".join(analysis.get("facts", [])[:5]),
        validation_criteria=validation_criteria,
        evidence_ids=evidence_ids,
        execution_ids=[vulnerability.scan_task_id] if vulnerability.scan_task_id else [],
        verification_result="verified_reproduction" if vulnerability.is_verified else "not_replayed",
        integrity_hash=integrity_hash,
        limitations="; ".join(analysis.get("limitations", [])),
    )
    db.add(pkg)
    db.commit()
    db.refresh(pkg)
    return pkg
