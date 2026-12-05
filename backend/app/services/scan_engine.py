"""Scan engine: orchestrates the full discovery -> detection -> analysis pipeline."""
import logging
import time
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.asset import Asset, AssetAuthorization
from app.models.enums import AssetType, TaskStatus
from app.models.scan import ScanPolicy, ScanResult, ScanTask
from app.models.vulnerability import Vulnerability
from app.services import discovery
from app.services.asset import authorization_status
from app.services.pubsub import pubsub
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    Finding,
    PluginContext,
    Target,
    available_plugins_for_mode,
    load_plugins,
)

logger = logging.getLogger(__name__)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _publish(task_id: int, event: str, data: dict[str, Any]) -> None:
    pubsub.publish(f"task:{task_id}", {"event": event, "task_id": task_id, **data})


def _refresh_task(db: Session, task_id: int) -> ScanTask:
    return db.get(ScanTask, task_id)


def _should_stop(db: Session, task: ScanTask) -> bool:
    db.refresh(task)
    if task.status == TaskStatus.CANCELLED:
        return True
    return False


def _wait_if_paused(db: Session, task: ScanTask) -> None:
    while True:
        db.refresh(task)
        if task.status == TaskStatus.CANCELLED:
            return
        if task.status != TaskStatus.PAUSED:
            return
        time.sleep(1.0)


def _update_progress(db: Session, task: ScanTask, progress: float, stage: str) -> None:
    task.progress = min(100.0, max(0.0, progress))
    db.commit()
    _publish(task.id, "progress", {"progress": task.progress, "stage": stage, "status": task.status})


def run_scan(scan_task_id: int) -> dict[str, Any]:
    load_plugins()
    db = SessionLocal()
    try:
        task = db.get(ScanTask, scan_task_id)
        if not task:
            return {"error": "task not found"}
        task.status = TaskStatus.RUNNING
        task.started_at = utcnow()
        db.commit()
        _publish(task.id, "started", {"status": task.status})

        policy = db.get(ScanPolicy, task.policy_id) if task.policy_id else None
        mode = task.mode

        assets = list(db.scalars(select(Asset).where(Asset.project_id == task.project_id)).all())
        if task.target_assets:
            target_ids = set(task.target_assets)
            assets = [a for a in assets if a.id in target_ids]

        # ---------------- Stage 1: Discovery ----------------
        _update_progress(db, task, 5, "discovery")
        discovered = _discover(db, task, assets)
        _update_progress(db, task, 35, "discovery-done")

        if _should_stop(db, task):
            task.status = TaskStatus.CANCELLED
            task.finished_at = utcnow()
            db.commit()
            return {"status": "cancelled"}

        # ---------------- Stage 2: Detection ----------------
        _wait_if_paused(db, task)
        if _should_stop(db, task):
            task.status = TaskStatus.CANCELLED
            task.finished_at = utcnow()
            db.commit()
            return {"status": "cancelled"}

        _update_progress(db, task, 40, "detection")
        findings = _detect(db, task, policy, mode, discovered)
        _update_progress(db, task, 70, "detection-done")

        # ---------------- Stage 3: AI analysis ----------------
        _update_progress(db, task, 75, "ai-analysis")
        analysis = _run_agents(db, task, findings, mode)
        _update_progress(db, task, 90, "ai-analysis-done")

        # ---------------- Stage 4: Verification ----------------
        _update_progress(db, task, 92, "verification")
        _verify_findings(db, task)

        # ---------------- Stage 4b: Evidence gate ----------------
        _update_progress(db, task, 94, "evidence-gate")
        _gate_findings(db, task)

        # ---------------- Stage 5: Report ----------------
        _update_progress(db, task, 96, "report")
        report_id = _generate_report(db, task)

        vuln_count = db.query(Vulnerability).filter(Vulnerability.scan_task_id == task.id).count()
        task.summary = {
            "assets_discovered": len(discovered),
            "vulnerabilities": vuln_count,
            "report_id": report_id,
            "analysis": analysis,
        }
        task.status = TaskStatus.COMPLETED
        task.progress = 100.0
        task.finished_at = utcnow()
        db.commit()
        _publish(task.id, "completed", {"status": task.status, "summary": task.summary})
        return {"status": "completed", "summary": task.summary}
    except Exception as exc:  # noqa: BLE001
        logger.exception("scan task %s failed", scan_task_id)
        task = db.get(ScanTask, scan_task_id)
        if task:
            task.status = TaskStatus.FAILED
            task.error_message = str(exc)
            task.finished_at = utcnow()
            db.commit()
            _publish(task.id, "failed", {"status": task.status, "error": str(exc)})
        return {"status": "failed", "error": str(exc)}
    finally:
        db.close()


def _discover(db: Session, task: ScanTask, assets: list[Asset]) -> list[dict[str, Any]]:
    discovered: list[dict[str, Any]] = []
    for asset in assets:
        auth = authorization_status(db, task.project_id, asset.id)
        attrs = dict(asset.attributes or {})
        if asset.asset_type in (AssetType.DOMAIN, AssetType.SUBDOMAIN):
            ips = discovery.resolve_dns(asset.value)
            if ips:
                attrs["ips"] = ips
            subs = discovery.discover_subdomains(asset.value) if asset.asset_type == AssetType.DOMAIN else []
            for sub in subs:
                _ensure_asset(db, task.project_id, AssetType.SUBDOMAIN, sub, source="discovery")
            discovered.append({"id": asset.id, "value": asset.value, "type": asset.asset_type, "ips": ips, "subdomains": subs})
            # port scan each IP
            for ip in ips:
                ports = discovery.scan_ports(ip)
                attrs.setdefault("open_ports", {})[ip] = ports
                for port in ports:
                    svc = discovery.detect_http_service(ip, port)
                    if svc:
                        _save_result(db, task, asset, "http-service", ip, svc, "discovery")
                        discovered.append({"id": asset.id, "type": "http", "url": svc["url"], "service": svc})
        elif asset.asset_type in (AssetType.IP, AssetType.HOST):
            ports = discovery.scan_ports(asset.value)
            attrs["open_ports"] = ports
            for port in ports:
                svc = discovery.detect_http_service(asset.value, port)
                if svc:
                    _save_result(db, task, asset, "http-service", asset.value, svc, "discovery")
                    discovered.append({"id": asset.id, "type": "http", "url": svc["url"], "service": svc})
        elif asset.asset_type == AssetType.URL:
            svc = discovery.detect_http_service_from_url(asset.value)
            if svc:
                _save_result(db, task, asset, "http-service", asset.value, svc, "discovery")
                discovered.append({"id": asset.id, "type": "http", "url": asset.value, "service": svc})
        asset.attributes = attrs
        asset.last_seen = utcnow()
        db.commit()
    return discovered


def _ensure_asset(db: Session, project_id: int, asset_type: str, value: str, source: str = "discovery") -> Asset | None:
    existing = db.scalar(select(Asset).where(Asset.project_id == project_id, Asset.asset_type == asset_type, Asset.value == value))
    if existing:
        existing.last_seen = utcnow()
        db.commit()
        return existing
    asset = Asset(project_id=project_id, asset_type=asset_type, value=value, name=value, source=source, first_seen=utcnow(), last_seen=utcnow())
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def _save_result(db: Session, task: ScanTask, asset: Asset, result_type: str, target: str, data: dict[str, Any], tool: str) -> None:
    db.add(ScanResult(scan_task_id=task.id, asset_id=asset.id, tool_name=tool, result_type=result_type, target=target, raw_data=data, normalized={}))
    db.commit()


def _detect(db: Session, task: ScanTask, policy: ScanPolicy | None, mode: str, discovered: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[Finding] = []
    http_targets: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    for d in discovered:
        url = d.get("url")
        if url and url not in seen_urls:
            seen_urls.add(url)
            http_targets.append(d)

    # Authorization check
    auth_map: dict[int, str] = {}
    for asset in db.scalars(select(Asset).where(Asset.project_id == task.project_id)).all():
        auth_map[asset.id] = authorization_status(db, task.project_id, asset.id)

    policy_conf = {
        "max_concurrency": policy.max_concurrency if policy else 10,
        "rate_limit_rps": policy.rate_limit_rps if policy else 5.0,
        "timeout_seconds": policy.timeout_seconds if policy else 300,
        "allow_destructive": policy.allow_destructive if policy else False,
    }
    oob_url = None
    from app.core.config import settings
    oob_url = settings.OOB_CALLBACK_BASE_URL

    for tgt in http_targets:
        asset_id = tgt.get("id")
        authorized = auth_map.get(asset_id) == "authorized"
        plugins = available_plugins_for_mode(mode, authorized)
        if policy and policy.enabled_plugins:
            plugins = [p for p in plugins if p.id in policy.enabled_plugins]
        svc = tgt.get("service") or {}
        url = tgt["url"]
        target = Target(url=url, host=svc.get("host", ""), port=svc.get("port", 0), scheme=svc.get("scheme", "http"), asset_id=asset_id)
        ctx = PluginContext(mode=mode, policy=policy_conf, oob_callback_url=oob_url)
        http = ScanHttpClient(timeout=min(policy_conf["timeout_seconds"], 15.0))
        try:
            for plugin_cls in plugins:
                plugin = plugin_cls()
                if not plugin.applicable(target):
                    continue
                try:
                    result = plugin.run(target, ctx, http)
                    for f in result:
                        f.asset_id = asset_id
                    findings.extend(result)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("plugin %s failed on %s: %s", plugin_cls.id, url, exc)
        finally:
            http.close()

    # Persist findings
    persisted = []
    for f in findings:
        v = Vulnerability(
            project_id=task.project_id, scan_task_id=task.id, asset_id=f.asset_id if hasattr(f, "asset_id") else None,
            plugin_name=f.plugin_name, title=f.title, category=f.category, severity=f.severity,
            confidence=f.confidence, url=f.url, parameter=f.parameter, method=f.method,
            description=f.description, impact=f.impact, remediation=f.remediation,
            cwe_id=f.cwe_id, cve_id=f.cve_id, raw_data={**f.raw_data, "plugin_id": f.plugin_id},
        )
        db.add(v)
        db.commit()
        db.refresh(v)
        from app.evidence.engine import record_from_finding
        evidence_rows = record_from_finding(db, vulnerability_id=v.id, scan_task_id=task.id, asset_id=getattr(f, "asset_id", None),
                            source=f.plugin_id, url=f.url, parameter=f.parameter, method=f.method, evidence_items=f.evidence)
        persisted.append({"ref": v.id, "plugin_id": f.plugin_id, "title": f.title, "severity": f.severity,
                          "confidence": f.confidence, "url": f.url, "parameter": f.parameter,
                          "evidence_ids": [ev.id for ev in evidence_rows]})
    return persisted


def _run_agents(db: Session, task: ScanTask, findings: list[dict[str, Any]], mode: str) -> dict[str, Any]:
    try:
        from app.agents.orchestrator import OrchestratorAgent
        orchestrator = OrchestratorAgent(SessionLocal)
        ctx = {
            "scan_task_id": task.id,
            "project_id": task.project_id,
            "mode": mode,
            "findings": findings,
        }
        steps = [
            {"name": "分析", "agent": "analysis-agent", "context": {}},
            {"name": "报告", "agent": "report-agent", "context": {}},
        ]
        if findings:
            vuln_ids = [f["ref"] for f in findings]
            steps.insert(1, {"name": "验证", "agent": "verification-agent", "context": {"vulnerability_ids": vuln_ids, "recheck": False}})
            steps.insert(2, {"name": "独立复核", "agent": "reviewer-agent", "context": {"vulnerability_ids": vuln_ids}})
        return orchestrator.execute({**ctx, "steps": steps})
    except Exception as exc:  # noqa: BLE001
        logger.warning("agent pipeline skipped: %s", exc)
        return {"error": str(exc)}


def _verify_findings(db: Session, task: ScanTask) -> None:
    from app.verification.engine import verify_vulnerability

    for v in db.scalars(select(Vulnerability).where(Vulnerability.scan_task_id == task.id)).all():
        try:
            verify_vulnerability(db, v, recheck=False)
        except Exception as exc:  # noqa: BLE001
            logger.warning("verify failed for %s: %s", v.id, exc)


def _gate_findings(db: Session, task: ScanTask) -> None:
    from app.evidence.gate import gate_vulnerability

    for v in db.scalars(select(Vulnerability).where(Vulnerability.scan_task_id == task.id)).all():
        try:
            gate_vulnerability(db, v)
        except Exception as exc:  # noqa: BLE001
            logger.warning("evidence gate failed for %s: %s", v.id, exc)


def _generate_report(db: Session, task: ScanTask) -> int | None:
    from app.services.report_service import generate_report

    try:
        report = generate_report(db, task.project_id, scan_task_id=task.id, generated_by="scan-engine")
        return report.id
    except Exception as exc:  # noqa: BLE001
        logger.warning("report generation failed: %s", exc)
        return None
