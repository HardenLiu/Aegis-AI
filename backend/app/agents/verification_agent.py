"""Verification Agent: evidence review, confidence, archiving verification."""
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.base import BaseAgent
from app.models.vulnerability import Vulnerability
from app.verification.engine import verify_vulnerability


class VerificationAgent(BaseAgent):
    name = "verification-agent"
    role = "证据复核、漏洞置信度判断、验证结果归档"
    description = "漏洞验证"
    model_key = "verification-agent"

    def _run(self, db: Session, ctx: dict[str, Any]) -> dict[str, Any]:
        vuln_ids = ctx.get("vulnerability_ids", [])
        results: list[dict[str, Any]] = []
        for vid in vuln_ids:
            vuln = db.get(Vulnerability, vid)
            if not vuln:
                continue
            record = verify_vulnerability(db, vuln, recheck=ctx.get("recheck", True))
            results.append({
                "vulnerability_id": vid,
                "verdict": record.verdict,
                "confidence": record.confidence,
                "method": record.method,
                "notes": record.notes,
            })
        return {"verified": len([r for r in results if r["verdict"] == "confirmed"]),
                "total": len(results), "results": results}
