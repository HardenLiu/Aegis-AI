from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.enums import Severity
from app.models.user import User
from app.models.vulnerability import Evidence, VerificationRecord, Vulnerability
from app.schemas.vulnerability import VulnerabilityOut, VulnerabilityUpdate
from app.services import audit

router = APIRouter(prefix="/vulnerabilities", tags=["漏洞"])


@router.get("")
def list_vulns(project_id: int | None = None, severity: str | None = None, status: str | None = None,
               page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100),
               search: str | None = None, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    stmt = select(Vulnerability)
    if project_id:
        stmt = stmt.where(Vulnerability.project_id == project_id)
    if severity:
        stmt = stmt.where(Vulnerability.severity == severity)
    if status:
        stmt = stmt.where(Vulnerability.status == status)
    if search:
        stmt = stmt.where(Vulnerability.title.ilike(f"%{search}%") | Vulnerability.url.ilike(f"%{search}%"))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    items = list(db.scalars(stmt.order_by(Vulnerability.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).all())
    return {"items": [VulnerabilityOut.model_validate(i) for i in items], "total": total, "page": page, "page_size": page_size}


@router.get("/{vuln_id}", response_model=VulnerabilityOut)
def get_vuln(vuln_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    v = db.get(Vulnerability, vuln_id)
    if not v:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="漏洞不存在")
    return v


@router.patch("/{vuln_id}", response_model=VulnerabilityOut)
def update_vuln(vuln_id: int, payload: VulnerabilityUpdate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    v = db.get(Vulnerability, vuln_id)
    if not v:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="漏洞不存在")
    for k, val in payload.model_dump(exclude_unset=True).items():
        setattr(v, k, val)
    db.commit()
    db.refresh(v)
    audit.log_audit(db, "vulnerability.update", "vulnerability", v.id, username=user.username, message=f"更新漏洞状态/信息 {v.title}")
    return v


@router.get("/{vuln_id}/evidence")
def vuln_evidence(vuln_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    from app.api.v1.endpoints.evidence import evidence_to_dict
    evs = list(db.scalars(select(Evidence).where(Evidence.vulnerability_id == vuln_id).order_by(Evidence.id)).all())
    return [evidence_to_dict(e) for e in evs]


@router.get("/{vuln_id}/reviews")
def vuln_reviews(vuln_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    from app.models.evidence import EvidenceReview
    revs = list(db.scalars(select(EvidenceReview).where(EvidenceReview.vulnerability_id == vuln_id).order_by(EvidenceReview.id.desc())).all())
    return [{"id": r.id, "reviewer": r.reviewer, "decision": r.decision, "reasoning": r.reasoning,
             "supporting_evidence_ids": r.supporting_evidence_ids, "contradicting_evidence_ids": r.contradicting_evidence_ids,
             "missing_evidence": r.missing_evidence, "recommendation": r.recommendation,
             "reviewer_version": r.reviewer_version, "created_at": r.created_at} for r in revs]


@router.get("/{vuln_id}/verifications")
def vuln_verifications(vuln_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    recs = list(db.scalars(select(VerificationRecord).where(VerificationRecord.vulnerability_id == vuln_id).order_by(VerificationRecord.id)).all())
    return [{"id": r.id, "verifier": r.verifier, "verdict": r.verdict, "confidence": r.confidence, "method": r.method, "notes": r.notes, "created_at": r.created_at} for r in recs]


@router.post("/{vuln_id}/verify")
def verify_now(vuln_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    from app.verification.engine import verify_vulnerability
    v = db.get(Vulnerability, vuln_id)
    if not v:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="漏洞不存在")
    rec = verify_vulnerability(db, v, recheck=True)
    audit.log_audit(db, "vulnerability.verify", "vulnerability", v.id, username=user.username, message=f"复核漏洞 verdict={rec.verdict}")
    return {"verdict": rec.verdict, "confidence": rec.confidence, "notes": rec.notes}


@router.post("/{vuln_id}/reproduction")
def build_reproduction(vuln_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    from app.reproduction.builder import build_reproduction_package
    v = db.get(Vulnerability, vuln_id)
    if not v:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="漏洞不存在")
    pkg = build_reproduction_package(db, v)
    audit.log_audit(db, "reproduction.build", "reproduction_package", pkg.id, username=user.username,
                    message=f"构建复现包 v{pkg.version} for vuln {vuln_id}")
    return {"id": pkg.id, "vulnerability_id": pkg.vulnerability_id, "version": pkg.version,
            "integrity_hash": pkg.integrity_hash, "verification_result": pkg.verification_result}


@router.get("/{vuln_id}/reproduction")
def get_reproduction(vuln_id: int, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    from sqlalchemy import select as _sel
    from app.models.reproduction import ReproductionPackage
    pkg = db.scalar(_sel(ReproductionPackage).where(ReproductionPackage.vulnerability_id == vuln_id)
                    .order_by(ReproductionPackage.id.desc()))
    if not pkg:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="尚无复现包")
    return {"id": pkg.id, "vulnerability_id": pkg.vulnerability_id, "version": pkg.version,
            "title": pkg.title, "reproduction_steps": pkg.reproduction_steps,
            "sanitized_request": pkg.sanitized_request, "sanitized_response": pkg.sanitized_response,
            "expected_behavior": pkg.expected_behavior, "observed_behavior": pkg.observed_behavior,
            "validation_criteria": pkg.validation_criteria, "evidence_ids": pkg.evidence_ids,
            "verification_result": pkg.verification_result, "integrity_hash": pkg.integrity_hash,
            "limitations": pkg.limitations}


@router.get("/{vuln_id}/reproduction/export")
def export_reproduction(vuln_id: int, fmt: str = Query("markdown", pattern="^(markdown|json)$"),
                        db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    from sqlalchemy import select as _sel
    from app.models.reproduction import ReproductionPackage
    from app.reproduction.export import render_json, render_markdown
    pkg = db.scalar(_sel(ReproductionPackage).where(ReproductionPackage.vulnerability_id == vuln_id)
                    .order_by(ReproductionPackage.id.desc()))
    if not pkg:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="尚无复现包")
    if fmt == "json":
        return render_json(pkg)
    return {"format": "markdown", "content": render_markdown(pkg)}
