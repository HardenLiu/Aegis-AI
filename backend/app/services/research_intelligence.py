"""Research Intelligence (V1.3): coverage matrix, gaps, and recommendations.

Aggregates persisted endpoints + findings + coverage records to tell the
operator (and the Strategy Agent) which endpoint × plugin combinations remain
untested, and ranks next actions by exposed risk.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.attack_surface import Endpoint
from app.models.research import ResearchCoverage
from app.models.vulnerability import Vulnerability
from app.scanners.strategy_catalog import strategy_plugin_ids, strategies_for_mode


def record_coverage(
    db: Session,
    *,
    project_id: int,
    scan_task_id: int | None,
    endpoint_id: int | None,
    plugin_id: str,
    status: str = "tested",
    outcome: str = "clean",
    finding_count: int = 0,
    result_summary: dict[str, Any] | None = None,
    round_number: int = 1,
) -> ResearchCoverage:
    row = ResearchCoverage(
        project_id=project_id, scan_task_id=scan_task_id, endpoint_id=endpoint_id, plugin_id=plugin_id,
        status=status, outcome=outcome, finding_count=finding_count,
        result_summary=result_summary or {}, round_number=round_number,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _endpoint_params(endpoint: Endpoint) -> list[str]:
    return [p.get("name") for p in (endpoint.params or []) if p.get("name")]


def compute_intelligence(db: Session, project_id: int, mode: str = "deep") -> dict[str, Any]:
    """Compute coverage matrix, gaps and recommendations for a project."""
    endpoints = list(db.scalars(select(Endpoint).where(Endpoint.project_id == project_id)).all())
    coverage = list(db.scalars(select(ResearchCoverage).where(ResearchCoverage.project_id == project_id)).all())
    findings = list(db.scalars(select(Vulnerability).where(Vulnerability.project_id == project_id)).all())

    # All plugin ids considered relevant at this mode (best-effort; if no
    # endpoint params are known, use the full catalog).
    plugin_ids = strategy_plugin_ids(strategies_for_mode(mode)) or list(_KNOWN_PLUGINS)

    covered: set[tuple[int, str]] = {(c.endpoint_id, c.plugin_id) for c in coverage if c.endpoint_id is not None}
    finding_plugins: set[str] = {v.plugin_name for v in findings}

    gaps: list[dict[str, Any]] = []
    total_cells = 0
    covered_cells = 0
    for ep in endpoints:
        params = _endpoint_params(ep)
        applicable = plugin_ids if params else [p for p in plugin_ids if p in _PARAMLESS_PLUGINS]
        for pid in applicable:
            total_cells += 1
            if (ep.id, pid) in covered:
                covered_cells += 1
                continue
            gaps.append({
                "endpoint_id": ep.id, "url": ep.url, "plugin_id": pid,
                "priority": _priority(ep, pid, finding_plugins),
            })

    gaps.sort(key=lambda g: (-g["priority"], g["url"]))

    recommendations: list[dict[str, Any]] = []
    for g in gaps[:20]:
        recommendations.append({
            "action": "detect",
            "endpoint_id": g["endpoint_id"],
            "plugin_id": g["plugin_id"],
            "reason": f"端点 {g['url']} 尚未用 {g['plugin_id']} 检测",
            "priority": g["priority"],
        })

    finding_covered = sum(1 for f in findings if f.evidence_status != "unassessed")
    total_findings = len(findings)

    return {
        "summary": {
            "total_endpoints": len(endpoints),
            "parameterized_endpoints": sum(1 for e in endpoints if _endpoint_params(e)),
            "total_plugin_cells": total_cells,
            "covered_cells": covered_cells,
            "coverage_ratio": (covered_cells / total_cells) if total_cells else 0.0,
            "total_findings": total_findings,
            "findings_with_evidence": finding_covered,
            "distinct_plugins_used": len({c.plugin_id for c in coverage} | finding_plugins),
        },
        "gaps": gaps[:100],
        "recommendations": recommendations,
    }


_PARAMLESS_PLUGINS = {"known-cve", "security-misconfiguration", "exposed-service", "authentication"}
_KNOWN_PLUGINS = {
    "sql-injection", "command-injection", "ssrf", "xxe", "ssti", "xss",
    "path-traversal", "file-upload", "authentication", "authorization",
    "idor", "security-misconfiguration", "known-cve", "exposed-service", "api-security",
}


def _priority(endpoint: Endpoint, plugin_id: str, finding_plugins: set[str]) -> int:
    """Rank untested cells: parameterized endpoints + high-risk plugins first."""
    score = 0
    if _endpoint_params(endpoint):
        score += 2
    if endpoint.exploration_status == "detected":
        score += 1
    if plugin_id in finding_plugins:
        score += 1  # plugin already found issues elsewhere -> likely fruitful here too
    if plugin_id in ("sql-injection", "command-injection", "ssti", "ssrf", "xxe"):
        score += 2
    return score
