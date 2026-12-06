"""Scan engine: discovery -> attack surface -> research loop -> analysis -> report.

V1.2: detection is driven by the Detection Strategy Engine and operates on
*endpoints* (attack surface), not just asset URLs. A multi-round Research
Planner decides what to detect/verify next under explicit budgets and stop
conditions, and records every plan. Finding status is derived deterministically
from gate + verification.
"""
import logging
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlparse, urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.asset import Asset, AssetAuthorization
from app.models.attack_surface import Endpoint
from app.models.enums import AssetType, EndpointStatus, TaskStatus
from app.models.scan import ScanPolicy, ScanResult, ScanTask
from app.models.vulnerability import Vulnerability
from app.services import discovery
from app.services.asset import authorization_status
from app.services.attack_surface import (
    AttackSurfaceExplorer,
    DiscoveredEndpoint,
    ExploreOptions,
    origin,
    persist_endpoints,
)
from app.services.pubsub import pubsub
from app.services.research_planner import (
    BudgetTracker,
    PlannerBudget,
    aggregate_state,
    finalize_plan,
    plan_next_round,
    record_plan,
)
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import Finding, PluginContext, Target, get_plugin, load_plugins
from app.scanners.strategy_catalog import select_strategies, strategy_plugin_ids

logger = logging.getLogger(__name__)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _publish(task_id: int, event: str, data: dict[str, Any]) -> None:
    pubsub.publish(f"task:{task_id}", {"event": event, "task_id": task_id, **data})


def _should_stop(db: Session, task: ScanTask) -> bool:
    db.refresh(task)
    return task.status == TaskStatus.CANCELLED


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


def _budget_for_mode(mode: str, policy: ScanPolicy | None) -> PlannerBudget:
    default_rounds = {"passive": 1, "balanced": 2, "deep": 3, "research": 5}.get(mode, 1)
    budget_cfg = dict(policy.budget or {}) if policy else {}
    return PlannerBudget(
        max_rounds=int(budget_cfg.get("max_rounds", default_rounds)),
        time_budget_seconds=int(budget_cfg.get("time_seconds", policy.timeout_seconds if policy else 3600)),
        request_budget=int(budget_cfg["max_requests"]) if budget_cfg.get("max_requests") else None,
        rate_limit_rps=(policy.rate_limit_rps if policy else 5.0),
    )


def _explorer_options(mode: str) -> ExploreOptions:
    if mode == "passive":
        return ExploreOptions(max_pages=0, max_depth=0, probe_directories=False,
                              probe_api=False, parse_robots=False, parse_sitemap=False)
    if mode == "balanced":
        return ExploreOptions(max_pages=10, max_depth=1, probe_directories=False, probe_api=False)
    if mode == "deep":
        return ExploreOptions(max_pages=20, max_depth=2, probe_directories=True, probe_api=True)
    return ExploreOptions(max_pages=50, max_depth=3, probe_directories=True, probe_api=True)


def _authorized_map(db: Session, project_id: int) -> dict[int, bool]:
    m: dict[int, bool] = {}
    for a in db.scalars(select(Asset).where(Asset.project_id == project_id)).all():
        m[a.id] = authorization_status(db, project_id, a.id) == "authorized"
    return m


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
        _update_progress(db, task, 25, "discovery-done")

        if _should_stop(db, task):
            return _cancel(db, task)

        # ---------------- Stage 2: Attack surface exploration ----------------
        _update_progress(db, task, 28, "attack-surface")
        _explore_attack_surface(db, task, discovered, mode)
        _update_progress(db, task, 40, "attack-surface-done")

        # ---------------- Stage 3: Research loop (plan -> detect/verify) ----------------
        budget = _budget_for_mode(mode, policy)
        tracker = BudgetTracker(budget)
        all_findings = _research_loop(db, task, policy, mode, budget, tracker)

        # ---------------- Stage 4: AI analysis ----------------
        _update_progress(db, task, 88, "ai-analysis")
        analysis = _run_agents(db, task, all_findings, mode)

        # ---------------- Stage 5: Report ----------------
        _update_progress(db, task, 96, "report")
        report_id = _generate_report(db, task)

        # ---------------- Stage 6: Attack surface graph ----------------
        graph_counts = _build_graph(db, task.project_id)

        vuln_count = db.query(Vulnerability).filter(Vulnerability.scan_task_id == task.id).count()
        metrics = _endpoint_metrics(db, task.project_id)
        task.summary = {
            "assets_discovered": len(discovered),
            "endpoints": metrics,
            "vulnerabilities": vuln_count,
            "report_id": report_id,
            "analysis": analysis,
            "graph": graph_counts,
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


def _cancel(db: Session, task: ScanTask) -> dict[str, Any]:
    task.status = TaskStatus.CANCELLED
    task.finished_at = utcnow()
    db.commit()
    return {"status": "cancelled"}


def _research_loop(db: Session, task: ScanTask, policy: ScanPolicy | None, mode: str,
                   budget: PlannerBudget, tracker: BudgetTracker) -> list[dict[str, Any]]:
    all_findings: list[dict[str, Any]] = []
    round_no = 1
    auth_map = _authorized_map(db, task.project_id)
    while round_no <= budget.max_rounds:
        if _should_stop(db, task):
            return all_findings
        _wait_if_paused(db, task)
        if _should_stop(db, task):
            return all_findings

        _update_progress(db, task, min(40 + round_no * 8, 84), f"research-round-{round_no}")
        state = aggregate_state(db, task.project_id, task.id)
        planned = plan_next_round(state, round_no, budget)
        plan = record_plan(db, project_id=task.project_id, scan_task_id=task.id,
                           planned=planned, state=state, round_no=round_no, mode=mode)

        round_result: dict[str, Any] = {"detections": 0, "verified": 0, "stopped": False}
        if planned.stop:
            round_result["stopped"] = True
            round_result["stop_reasons"] = planned.stop_reasons
            finalize_plan(db, plan, result=round_result)
            break

        endpoints_by_id = {e["id"]: e for e in state["endpoints"]}
        for t in planned.tasks:
            if t.kind == "detect" and t.endpoint_id:
                ep = endpoints_by_id.get(t.endpoint_id)
                if ep:
                    found = _detect_endpoint(db, task, policy, mode, ep, auth_map, tracker)
                    all_findings.extend(found)
                    round_result["detections"] += len(found)
            elif t.kind == "verify" and t.vulnerability_id:
                if _verify_one(db, t.vulnerability_id):
                    round_result["verified"] += 1

        _postprocess_findings(db, task)

        exhausted = tracker.exhausted()
        if exhausted:
            round_result["stopped"] = True
            round_result["stop_reasons"] = exhausted
            finalize_plan(db, plan, result=round_result)
            break
        finalize_plan(db, plan, result=round_result)
        round_no += 1
    return all_findings


def _postprocess_findings(db: Session, task: ScanTask) -> None:
    from app.evidence.gate import gate_vulnerability
    from app.services.finding_status import apply_finding_status

    for v in db.scalars(select(Vulnerability).where(Vulnerability.scan_task_id == task.id)).all():
        try:
            gate_vulnerability(db, v)
            apply_finding_status(db, v)
        except Exception as exc:  # noqa: BLE001
            logger.warning("postprocess failed for vuln %s: %s", v.id, exc)


def _verify_one(db: Session, vulnerability_id: int) -> bool:
    from app.verification.engine import verify_vulnerability

    v = db.get(Vulnerability, vulnerability_id)
    if not v:
        return False
    try:
        verify_vulnerability(db, v, recheck=True)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("verify failed for %s: %s", vulnerability_id, exc)
        return False


def _detect_endpoint(db: Session, task: ScanTask, policy: ScanPolicy | None, mode: str,
                     ep: dict[str, Any], auth_map: dict[int, bool], tracker: BudgetTracker) -> list[dict[str, Any]]:
    asset_id = ep.get("asset_id")
    authorized = auth_map.get(asset_id, False) if asset_id is not None else False
    if not ep.get("in_scope", True):
        return []

    url = ep["url"]
    # V1.3 probe governance: exclusion rules gate active probing before strategy selection.
    from app.services.probe_governance import is_excluded
    excluded, excl_reason = is_excluded(url, (policy.exclusions if policy else None) or [])
    if excluded:
        logger.info("skip excluded endpoint %s: %s", url, excl_reason)
        return []

    policy_conf = {
        "max_concurrency": policy.max_concurrency if policy else 10,
        "rate_limit_rps": policy.rate_limit_rps if policy else 5.0,
        "timeout_seconds": policy.timeout_seconds if policy else 300,
        "allow_destructive": policy.allow_destructive if policy else False,
    }
    risk_gate = dict(policy.risk_gate or {}) if policy else {}
    from app.core.config import settings
    oob_url = settings.OOB_CALLBACK_BASE_URL

    strategies = select_strategies(mode, authorized, endpoint_params=ep.get("params"),
                                   has_oob=bool(oob_url), allow_destructive=policy_conf["allow_destructive"],
                                   max_risk_level=risk_gate.get("max_risk_level", "critical"))
    plugin_ids = strategy_plugin_ids(strategies)
    strategy_by_category = {s.category: s for s in strategies}

    parsed = urlparse(url)
    target = Target(
        url=url,
        host=parsed.hostname or "",
        port=parsed.port or (443 if parsed.scheme == "https" else 80),
        scheme=parsed.scheme or "http",
        asset_id=asset_id,
    )
    ctx = PluginContext(mode=mode, policy=policy_conf, oob_callback_url=oob_url)
    http = ScanHttpClient(timeout=min(policy_conf["timeout_seconds"], 15.0))
    findings: list[Finding] = []
    plugin_outcomes: dict[str, tuple[str, int]] = {}
    try:
        for plugin_id in plugin_ids:
            plugin_cls = get_plugin(plugin_id)
            if plugin_cls is None:
                continue
            if policy and policy.enabled_plugins and plugin_id not in policy.enabled_plugins:
                continue
            plugin = plugin_cls()
            if not plugin.applicable(target):
                plugin_outcomes[plugin_id] = ("skipped", 0)
                continue
            try:
                result = plugin.run(target, ctx, http)
                for f in result:
                    f.asset_id = asset_id
                    strat = strategy_by_category.get(f.category)
                    if strat:
                        f.raw_data.setdefault("strategy", {
                            "id": strat.id,
                            "evidence_requirements": list(strat.evidence_requirements),
                            "validation_criteria": strat.validation_criteria,
                        })
                findings.extend(result)
                plugin_outcomes[plugin_id] = ("finding" if result else "clean", len(result))
            except Exception as exc:  # noqa: BLE001
                logger.warning("plugin %s failed on %s: %s", plugin_cls.id, url, exc)
                plugin_outcomes[plugin_id] = ("error", 0)
    finally:
        http.close()

    # V1.3 Research Intelligence: record endpoint × plugin coverage.
    _record_coverage(db, task, ep.get("id"), plugin_outcomes)

    _mark_endpoint_detected(db, ep.get("id"))

    persisted = []
    for f in findings:
        v = Vulnerability(
            project_id=task.project_id, scan_task_id=task.id, asset_id=f.asset_id,
            plugin_name=f.plugin_name, title=f.title, category=f.category, severity=f.severity,
            confidence=f.confidence, url=f.url, parameter=f.parameter, method=f.method,
            description=f.description, impact=f.impact, remediation=f.remediation,
            cwe_id=f.cwe_id, cve_id=f.cve_id, raw_data={**f.raw_data, "plugin_id": f.plugin_id},
        )
        db.add(v)
        db.commit()
        db.refresh(v)
        from app.evidence.engine import record_from_finding
        evidence_rows = record_from_finding(db, vulnerability_id=v.id, scan_task_id=task.id,
                                            asset_id=f.asset_id, source=f.plugin_id, url=f.url,
                                            parameter=f.parameter, method=f.method, evidence_items=f.evidence)
        persisted.append({"ref": v.id, "plugin_id": f.plugin_id, "title": f.title, "severity": f.severity,
                          "confidence": f.confidence, "url": f.url, "parameter": f.parameter,
                          "category": f.category, "evidence_ids": [ev.id for ev in evidence_rows]})
    return persisted


def _mark_endpoint_detected(db: Session, endpoint_id: int | None) -> None:
    if not endpoint_id:
        return
    ep = db.get(Endpoint, endpoint_id)
    if ep and ep.exploration_status != EndpointStatus.DETECTED:
        ep.exploration_status = EndpointStatus.DETECTED
        db.commit()


def _record_coverage(db: Session, task: ScanTask, endpoint_id: int | None,
                     outcomes: dict[str, tuple[str, int]]) -> None:
    from app.services.research_intelligence import record_coverage

    for plugin_id, (outcome, count) in outcomes.items():
        try:
            record_coverage(
                db, project_id=task.project_id, scan_task_id=task.id, endpoint_id=endpoint_id,
                plugin_id=plugin_id, status="skipped" if outcome == "skipped" else "tested",
                outcome=outcome, finding_count=count,
                result_summary={"mode": task.mode},
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("coverage record failed for %s/%s: %s", endpoint_id, plugin_id, exc)


def _build_graph(db: Session, project_id: int) -> dict[str, int]:
    from app.services.attack_graph import build_project_graph

    try:
        return build_project_graph(db, project_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("graph build failed for project %s: %s", project_id, exc)
        return {"nodes": 0, "edges": 0}


def _explore_attack_surface(db: Session, task: ScanTask, discovered: list[dict[str, Any]], mode: str) -> list[dict[str, Any]]:
    options = _explorer_options(mode)
    explorer = AttackSurfaceExplorer(options)
    eps: list[DiscoveredEndpoint] = []
    seen_origins: set[str] = set()
    try:
        for d in discovered:
            url = d.get("url")
            if not url:
                continue
            asset_id = d.get("id")
            eps.append(DiscoveredEndpoint(
                url=url, method="GET", source="http-service", asset_id=asset_id,
                params=[{"name": k, "location": "query", "example_value": v}
                        for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)],
            ))
            base = origin(url)
            if base in seen_origins:
                continue
            seen_origins.add(base)
            for ep in explorer.explore(base):
                ep.asset_id = asset_id
                eps.append(ep)
    finally:
        explorer.close()

    persist_endpoints(db, project_id=task.project_id, scan_task_id=task.id, asset_id=None, endpoints=eps)
    rows = list(db.scalars(select(Endpoint).where(
        Endpoint.project_id == task.project_id, Endpoint.scan_task_id == task.id)).all())
    return [{"id": e.id, "url": e.url, "method": e.method, "params": e.params or [],
             "asset_id": e.asset_id, "in_scope": e.in_scope, "exploration_status": e.exploration_status}
            for e in rows]


def _endpoint_metrics(db: Session, project_id: int) -> dict[str, Any]:
    from app.services.attack_surface import attack_surface_metrics
    try:
        return attack_surface_metrics(db, project_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("endpoint metrics failed: %s", exc)
        return {}


def _scan_host_http(db: Session, task: ScanTask, asset: Asset, host: str,
                    discovered: list[dict[str, Any]], ip: str | None = None) -> list[int]:
    """Port-scan a host and detect HTTP(S) services on open ports.

    ``host`` is used to build service URLs (preserving the hostname for correct
    SNI/vhost behaviour); ``ip`` is the address actually scanned (defaults to
    ``host`` when it is already an IP).
    """
    scan_target = ip or host
    ports = discovery.scan_ports(scan_target)
    for port in ports:
        svc = discovery.detect_http_service(host, port)
        if svc:
            _save_result(db, task, asset, "http-service", host, svc, "discovery")
            discovered.append({"id": asset.id, "type": "http", "url": svc["url"], "service": svc})
    return ports


def _discover(db: Session, task: ScanTask, assets: list[Asset]) -> list[dict[str, Any]]:
    discovered: list[dict[str, Any]] = []
    for asset in assets:
        attrs = dict(asset.attributes or {})
        if asset.asset_type in (AssetType.DOMAIN, AssetType.SUBDOMAIN):
            ips = discovery.resolve_dns(asset.value)
            if ips:
                attrs["ips"] = ips
            subs = discovery.discover_subdomains(asset.value) if asset.asset_type == AssetType.DOMAIN else []
            discovered.append({"id": asset.id, "value": asset.value, "type": asset.asset_type, "ips": ips, "subdomains": subs})
            for ip in ips:
                ports = _scan_host_http(db, task, asset, ip, discovered)
                attrs.setdefault("open_ports", {})[ip] = ports
            # The apex domain often has no A/AAAA record while its subdomains
            # do (e.g. `jxnu.edu.cn` vs `www.jxnu.edu.cn`); scan those too so a
            # scan of a bare domain still produces real HTTP targets.
            for sub in subs:
                sub_asset = _ensure_asset(db, task.project_id, AssetType.SUBDOMAIN, sub, source="discovery")
                _inherit_authorization(db, task.project_id, asset, sub_asset)
                sub_ips = discovery.resolve_dns(sub)
                if sub_asset and sub_ips:
                    sub_attrs = dict(sub_asset.attributes or {})
                    sub_attrs["ips"] = sub_ips
                    sub_asset.attributes = sub_attrs
                    db.commit()
                for ip in sub_ips:
                    _scan_host_http(db, task, sub_asset or asset, sub, discovered, ip=ip)
        elif asset.asset_type in (AssetType.IP, AssetType.HOST):
            ports = _scan_host_http(db, task, asset, asset.value, discovered)
            attrs["open_ports"] = ports
        elif asset.asset_type == AssetType.URL:
            svc = discovery.detect_http_service_from_url(asset.value)
            if svc:
                _save_result(db, task, asset, "http-service", asset.value, svc, "discovery")
                discovered.append({"id": asset.id, "type": "http", "url": asset.value, "service": svc})
        asset.attributes = attrs
        asset.last_seen = utcnow()
        db.commit()
    logger.info("discovery produced %s HTTP target(s)", sum(1 for d in discovered if d.get("type") == "http"))
    return discovered


def _ensure_asset(db: Session, project_id: int, asset_type: str, value: str, source: str = "discovery") -> Asset | None:
    existing = db.scalar(select(Asset).where(Asset.project_id == project_id, Asset.asset_type == asset_type, Asset.value == value))
    if existing:
        existing.last_seen = utcnow()
        db.commit()
        return existing
    asset = Asset(project_id=project_id, asset_type=asset_type, value=value, name=value, source=source,
                  first_seen=utcnow(), last_seen=utcnow())
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


def _inherit_authorization(db: Session, project_id: int, parent: Asset, child: Asset | None) -> None:
    """Propagate an authorized domain's scope to a newly discovered subdomain.

    Authorizing a bare domain (e.g. ``jxnu.edu.cn``) is meant to cover its
    subdomains too, but discovery creates separate ``Asset`` rows with no
    ``AssetAuthorization``. Without this, active strategies are skipped on every
    discovered subdomain and only passive plugins run, which looks like a silent
    no-op. Inherit the parent's authorization once so active detection applies.
    """
    if child is None:
        return
    if authorization_status(db, project_id, parent.id) != "authorized":
        return
    existing = db.scalar(select(AssetAuthorization).where(
        AssetAuthorization.project_id == project_id,
        AssetAuthorization.asset_id == child.id,
    ))
    if existing:
        return
    db.add(AssetAuthorization(
        project_id=project_id, asset_id=child.id, status="authorized",
        authorized_by="discovery-inherited",
        authorization_scope=f"子域名，继承自 {parent.value}",
        start_date=utcnow(),
    ))
    db.commit()


def _save_result(db: Session, task: ScanTask, asset: Asset, result_type: str, target: str, data: dict[str, Any], tool: str) -> None:
    db.add(ScanResult(scan_task_id=task.id, asset_id=asset.id, tool_name=tool, result_type=result_type,
                      target=target, raw_data=data, normalized={}))
    db.commit()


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


def _generate_report(db: Session, task: ScanTask) -> int | None:
    from app.services.report_service import generate_report

    try:
        report = generate_report(db, task.project_id, scan_task_id=task.id, generated_by="scan-engine")
        return report.id
    except Exception as exc:  # noqa: BLE001
        logger.warning("report generation failed: %s", exc)
        return None
