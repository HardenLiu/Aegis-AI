"""Report generation (HTML + markdown) with V1.2 5-section structure:
Executive Summary / Attack Surface / Findings / Evidence Timeline / Reproduction."""
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.attack_surface import Endpoint
from app.models.project import Project
from app.models.report import Report
from app.models.research import ResearchPlan
from app.models.vulnerability import Evidence, Vulnerability

SEVERITY_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}


def build_report_summary(db: Session, project_id: int, scan_task_id: int | None = None) -> dict[str, Any]:
    stmt = select(Vulnerability).where(Vulnerability.project_id == project_id)
    if scan_task_id:
        stmt = stmt.where(Vulnerability.scan_task_id == scan_task_id)
    vulns = list(db.scalars(stmt).all())
    by_severity: dict[str, int] = {}
    by_finding_status: dict[str, int] = {}
    for v in vulns:
        by_severity[v.severity] = by_severity.get(v.severity, 0) + 1
        by_finding_status[v.finding_status] = by_finding_status.get(v.finding_status, 0) + 1
    return {
        "total": len(vulns),
        "by_severity": by_severity,
        "by_finding_status": by_finding_status,
        "critical": by_severity.get("critical", 0),
        "high": by_severity.get("high", 0),
        "medium": by_severity.get("medium", 0),
        "low": by_severity.get("low", 0),
        "info": by_severity.get("info", 0),
        "vulns": [v.id for v in vulns],
    }


def _attack_surface_metrics(db: Session, project_id: int, scan_task_id: int | None) -> dict[str, Any]:
    stmt = select(Endpoint).where(Endpoint.project_id == project_id)
    if scan_task_id:
        stmt = stmt.where(Endpoint.scan_task_id == scan_task_id)
    endpoints = list(db.scalars(stmt).all())
    parameterized = sum(1 for e in endpoints if e.params)
    detected = sum(1 for e in endpoints if e.exploration_status == "detected")
    total_params = sum(len(e.params or []) for e in endpoints)
    coverage = (parameterized / len(endpoints)) if endpoints else 0.0
    return {
        "total_endpoints": len(endpoints),
        "parameterized_endpoints": parameterized,
        "detected_endpoints": detected,
        "total_parameters": total_params,
        "coverage_ratio": round(coverage, 4),
        "unexplored_endpoints": max(0, len(endpoints) - detected),
    }


def _evidence_timeline(db: Session, vulns: list[Vulnerability]) -> list[dict[str, Any]]:
    ids = [v.id for v in vulns]
    if not ids:
        return []
    evs = list(db.scalars(select(Evidence).where(Evidence.vulnerability_id.in_(ids))
                          .order_by(Evidence.created_at, Evidence.id)).all())
    out: list[dict[str, Any]] = []
    for ev in evs[:50]:
        out.append({
            "id": ev.id, "vulnerability_id": ev.vulnerability_id, "kind": ev.kind,
            "source": ev.source, "url": ev.url, "evidence_level": ev.evidence_level,
            "evidence_class": ev.evidence_class, "captured_at": ev.created_at.isoformat() if ev.created_at else "",
        })
    return out


def render_executive_summary_markdown(db: Session, project: Project, scan_task_id: int | None,
                                      summary: dict[str, Any], metrics: dict[str, Any]) -> str:
    lines = [
        f"# 执行摘要 — {project.name}",
        "",
        f"- 项目: {project.name} ({project.code})",
        f"- 生成时间: {datetime.now(timezone.utc).isoformat()}",
        "",
        "## 范围",
        f"- 端点总数: {metrics.get('total_endpoints', 0)}",
        f"- 已参数化端点: {metrics.get('parameterized_endpoints', 0)}",
        f"- 覆盖比(已参数化/总数): {metrics.get('coverage_ratio', 0.0):.0%}",
        "",
        "## Finding 汇总",
        f"- 总数: {summary['total']}",
    ]
    for sev, label in SEVERITY_LABEL.items():
        lines.append(f"- {label}: {summary['by_severity'].get(sev, 0)}")
    lines += ["", "## Finding 状态"]
    for status, n in summary.get("by_finding_status", {}).items():
        lines.append(f"- {status}: {n}")
    lines += ["", "## 限制说明", "- 推断关系与未验证发现不会被标记为 confirmed。"]
    return "\n".join(lines)


def render_full_report_markdown(db: Session, project: Project, scan_task_id: int | None,
                                summary: dict[str, Any], metrics: dict[str, Any], title: str) -> str:
    vulns = list(db.scalars(select(Vulnerability).where(Vulnerability.project_id == project.id)
                            .order_by(Vulnerability.severity.desc())).all())
    lines = [f"# {title}", "", f"- 项目: {project.name} ({project.code})",
             f"- 生成时间: {datetime.now(timezone.utc).isoformat()}", ""]
    lines += ["## 1. 执行摘要", "",
              f"- 端点总数: {metrics.get('total_endpoints', 0)}（已参数化 {metrics.get('parameterized_endpoints', 0)}，已检测 {metrics.get('detected_endpoints', 0)}）",
              f"- 覆盖比: {metrics.get('coverage_ratio', 0.0):.0%}",
              f"- Finding 总数: {summary['total']}", ""]
    for sev, label in SEVERITY_LABEL.items():
        lines.append(f"- {label}: {summary['by_severity'].get(sev, 0)}")
    lines += ["", "## 2. 攻击面", "", "| 方法 | URL | 参数 | 来源 | 状态 |", "|---|---|---|---|---|"]
    eps = list(db.scalars(select(Endpoint).where(Endpoint.project_id == project.id).limit(200)).all())
    for e in eps:
        lines.append(f"| {e.method} | {e.url} | {len(e.params or [])} | {e.source} | {e.exploration_status} |")
    lines += ["", "## 3. 漏洞详情", ""]
    for v in vulns:
        lines += [
            f"### [{SEVERITY_LABEL.get(v.severity, v.severity)}] {v.title}",
            "", f"- URL: {v.url}", f"- 参数: {v.parameter or '-'}", f"- 分类: {v.category}",
            f"- 插件: {v.plugin_name}", f"- 置信度: {v.confidence:.0%}",
            f"- Finding 判定: {v.finding_status}  证据门控: {v.evidence_status}",
            f"- CWE: {v.cwe_id or '-'}  CVE: {v.cve_id or '-'}", "",
            f"**描述**: {v.description or '无'}", "",
            f"**影响**: {v.impact or '无'}", "",
            f"**修复建议**: {v.remediation or '无'}", "",
        ]
    lines += ["", "## 4. 证据时间线", ""]
    for ev in _evidence_timeline(db, vulns):
        lines.append(f"- [{ev['evidence_class']}/{ev['evidence_level']}] {ev['kind']} #{ev['id']} — {ev['url'] or '-'}")
    lines += ["", "## 5. 复现", "",
              "- 每个 Finding 的复现包可经漏洞详情页导出（Markdown/JSON），含脱敏请求/响应与完整性哈希。",
              "- 未验证发现默认 `not_replayed`，不自动重放高风险请求。", ""]
    return "\n".join(lines)


def render_full_report_html(db: Session, project: Project, scan_task_id: int | None,
                            summary: dict[str, Any], metrics: dict[str, Any], title: str) -> str:
    vulns = list(db.scalars(select(Vulnerability).where(Vulnerability.project_id == project.id)
                            .order_by(Vulnerability.severity.desc())).all())
    rows = ""
    for v in vulns:
        rows += (f"<tr><td class='sev {v.severity}'>{SEVERITY_LABEL.get(v.severity, v.severity)}</td>"
                 f"<td>{v.title}</td><td>{v.url or '-'}</td><td>{v.parameter or '-'}</td>"
                 f"<td>{v.finding_status}</td><td>{v.confidence:.0%}</td><td>{v.cve_id or '-'}</td></tr>")
    timeline = "".join(
        f"<li>[{ev['evidence_class']}/{ev['evidence_level']}] {ev['kind']} #{ev['id']} — {ev['url'] or '-'}</li>"
        for ev in _evidence_timeline(db, vulns)
    )
    return f"""<!DOCTYPE html>
<html lang="zh"><head><meta charset="utf-8"><title>{title}</title>
<style>
body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e6edf3;padding:32px}}
h1{{color:#2dd4bf}} h2{{color:#34d399;margin-top:28px}} table{{border-collapse:collapse;width:100%;margin-top:12px}}
th,td{{border:1px solid #1f2937;padding:8px 12px;text-align:left;font-size:14px}}
th{{background:#111827;color:#9ca3af}} .sev{{font-weight:700}}
.critical{{color:#f87171}} .high{{color:#fb923c}} .medium{{color:#fbbf24}} .low{{color:#a3e635}} .info{{color:#60a5fa}}
.meta{{color:#9ca3af;font-size:13px}} li{{margin:4px 0}}
</style></head><body>
<h1>{title}</h1>
<p class="meta">项目: {project.name} ({project.code}) | 生成时间: {datetime.now(timezone.utc).isoformat()}</p>
<h2>1. 执行摘要</h2>
<p>端点 {metrics.get('total_endpoints', 0)} / 已参数化 {metrics.get('parameterized_endpoints', 0)} / 已检测 {metrics.get('detected_endpoints', 0)} · 覆盖比 {metrics.get('coverage_ratio', 0.0):.0%}</p>
<p>Finding 总数: <b>{summary['total']}</b> — 严重 {summary['by_severity'].get('critical',0)} / 高危 {summary['by_severity'].get('high',0)} / 中危 {summary['by_severity'].get('medium',0)} / 低危 {summary['by_severity'].get('low',0)} / 信息 {summary['by_severity'].get('info',0)}</p>
<h2>2. 攻击面</h2>
<p>端点 {metrics.get('total_endpoints', 0)} 个（见「漏洞详情」关联 URL）。</p>
<h2>3. 漏洞详情</h2>
<table><thead><tr><th>严重度</th><th>标题</th><th>URL</th><th>参数</th><th>判定</th><th>置信度</th><th>CVE</th></tr></thead>
<tbody>{rows}</tbody></table>
<h2>4. 证据时间线</h2><ul>{timeline}</ul>
<h2>5. 复现</h2><p>每个 Finding 可导出复现包（Markdown/JSON），含脱敏请求/响应与完整性哈希。</p>
</body></html>"""


def generate_report(
    db: Session,
    project_id: int,
    *,
    scan_task_id: int | None = None,
    title: str = "",
    fmt: str = "html",
    generated_by: str = "report-agent",
) -> Report:
    project = db.get(Project, project_id)
    if not project:
        raise ValueError("项目不存在")
    summary = build_report_summary(db, project_id, scan_task_id)
    metrics = _attack_surface_metrics(db, project_id, scan_task_id)
    title = title or f"{project.name} 安全评估报告"
    if fmt == "html":
        content = render_full_report_html(db, project, scan_task_id, summary, metrics, title)
    else:
        content = render_full_report_markdown(db, project, scan_task_id, summary, metrics, title)
    report = Report(
        project_id=project_id, scan_task_id=scan_task_id, title=title,
        report_type="full", format=fmt, status="completed", content=content,
        summary=summary, generated_by=generated_by,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report


def build_report_export(db: Session, report: Report, fmt: str) -> dict[str, Any]:
    """Return a stable export payload for a report (markdown/html/json)."""
    if fmt == "json":
        return {
            "id": report.id, "title": report.title, "format": report.format,
            "status": report.status, "summary": report.summary,
            "generated_by": report.generated_by,
            "content": report.content,
        }
    return {"id": report.id, "title": report.title, "format": fmt, "content": report.content}
