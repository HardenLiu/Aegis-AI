"""Report generation (HTML + markdown) with severity rollup."""
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.project import Project
from app.models.report import Report
from app.models.vulnerability import Vulnerability

SEVERITY_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}


def build_report_summary(db: Session, project_id: int, scan_task_id: int | None = None) -> dict[str, Any]:
    stmt = select(Vulnerability).where(Vulnerability.project_id == project_id)
    if scan_task_id:
        stmt = stmt.where(Vulnerability.scan_task_id == scan_task_id)
    vulns = list(db.scalars(stmt).all())
    by_severity: dict[str, int] = {}
    for v in vulns:
        by_severity[v.severity] = by_severity.get(v.severity, 0) + 1
    return {
        "total": len(vulns),
        "by_severity": by_severity,
        "critical": by_severity.get("critical", 0),
        "high": by_severity.get("high", 0),
        "medium": by_severity.get("medium", 0),
        "low": by_severity.get("low", 0),
        "info": by_severity.get("info", 0),
        "vulns": [v.id for v in vulns],
    }


def _render_markdown(project: Project, summary: dict[str, Any], vulns: list[Vulnerability], title: str) -> str:
    lines = [
        f"# {title}",
        "",
        f"- 项目: {project.name} ({project.code})",
        f"- 生成时间: {datetime.now(timezone.utc).isoformat()}",
        f"- 漏洞总数: {summary['total']}",
        "",
        "## 风险概览",
        "",
    ]
    for sev, label in SEVERITY_LABEL.items():
        lines.append(f"- {label}: {summary['by_severity'].get(sev, 0)}")
    lines += ["", "## 漏洞详情", ""]
    for v in vulns:
        lines += [
            f"### [{SEVERITY_LABEL.get(v.severity, v.severity)}] {v.title}",
            "",
            f"- URL: {v.url}",
            f"- 参数: {v.parameter or '-'}",
            f"- 分类: {v.category}",
            f"- 插件: {v.plugin_name}",
            f"- 置信度: {v.confidence:.0%}",
            f"- CWE: {v.cwe_id or '-'}  CVE: {v.cve_id or '-'}",
            "",
            f"**描述**: {v.description or '无'}",
            "",
            f"**影响**: {v.impact or '无'}",
            "",
            f"**修复建议**: {v.remediation or '无'}",
            "",
        ]
    return "\n".join(lines)


def _render_html(project: Project, summary: dict[str, Any], vulns: list[Vulnerability], title: str) -> str:
    rows = ""
    for v in vulns:
        rows += (
            f"<tr><td class='sev {v.severity}'>{SEVERITY_LABEL.get(v.severity, v.severity)}</td>"
            f"<td>{v.title}</td><td>{v.url or '-'}</td><td>{v.parameter or '-'}</td>"
            f"<td>{v.confidence:.0%}</td><td>{v.cve_id or '-'}</td></tr>"
        )
    return f"""<!DOCTYPE html>
<html lang="zh"><head><meta charset="utf-8"><title>{title}</title>
<style>
body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e6edf3;padding:32px}}
h1{{color:#2dd4bf}} h2{{color:#34d399;margin-top:28px}} table{{border-collapse:collapse;width:100%;margin-top:12px}}
th,td{{border:1px solid #1f2937;padding:8px 12px;text-align:left;font-size:14px}}
th{{background:#111827;color:#9ca3af}} .sev{{font-weight:700}}
.critical{{color:#f87171}} .high{{color:#fb923c}} .medium{{color:#fbbf24}} .low{{color:#a3e635}} .info{{color:#60a5fa}}
.meta{{color:#9ca3af;font-size:13px}}
</style></head><body>
<h1>{title}</h1>
<p class="meta">项目: {project.name} ({project.code}) | 生成时间: {datetime.now(timezone.utc).isoformat()}</p>
<h2>风险概览</h2>
<p>漏洞总数: <b>{summary['total']}</b> — 严重 {summary['by_severity'].get('critical',0)} / 高危 {summary['by_severity'].get('high',0)} / 中危 {summary['by_severity'].get('medium',0)} / 低危 {summary['by_severity'].get('low',0)} / 信息 {summary['by_severity'].get('info',0)}</p>
<h2>漏洞详情</h2>
<table><thead><tr><th>严重度</th><th>标题</th><th>URL</th><th>参数</th><th>置信度</th><th>CVE</th></tr></thead>
<tbody>{rows}</tbody></table>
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
    stmt = select(Vulnerability).where(Vulnerability.project_id == project_id)
    if scan_task_id:
        stmt = stmt.where(Vulnerability.scan_task_id == scan_task_id)
    vulns = list(db.scalars(stmt.order_by(Vulnerability.severity.desc(), Vulnerability.created_at.desc())).all())
    title = title or f"{project.name} 安全评估报告"
    content = _render_html(project, summary, vulns, title) if fmt == "html" else _render_markdown(project, summary, vulns, title)
    report = Report(
        project_id=project_id, scan_task_id=scan_task_id, title=title,
        report_type="full", format=fmt, status="completed", content=content,
        summary=summary, generated_by=generated_by,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report
