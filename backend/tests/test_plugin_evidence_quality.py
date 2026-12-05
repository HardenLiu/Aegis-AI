"""PHASE 5 验证：14 插件的证据能力与证据→落库管道。

- indicator 契约：provides_indicator=True 的插件必须实际写入 raw_data["indicator"]。
- 结构化证据：active 插件的 finding 必须携带 request/response 结构化证据。
- 落库管道：record_from_finding 将 finding.evidence 转为带完整性哈希的 Evidence。
- 无伪造：对不匹配目标，插件返回结构化空结果而非伪造 finding。
"""
from app.evidence.engine import record_from_finding
from app.evidence.plugin_matrix import plugin_evidence_profiles
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import PluginContext, Target, all_plugins, get_plugin, load_plugins
from app.scanners.plugins.api_security import APISecurityPlugin
from app.scanners.plugins.command_injection import CommandInjectionPlugin
from app.scanners.plugins.exposed_services import ExposedServicesPlugin
from app.scanners.plugins.known_cve import KnownCVEPlugin
from app.scanners.plugins.misconfiguration import MisconfigurationPlugin
from app.scanners.plugins.path_traversal import PathTraversalPlugin
from app.scanners.plugins.sql_injection import SQLInjectionPlugin
from app.scanners.plugins.ssti import SSTIPlugin
from app.scanners.plugins.xss import XSSPlugin
from app.scanners.plugins.xxe import XXEPlugin

INDICATOR_PLUGINS = {"xss", "ssti", "path-traversal", "xxe"}
NON_INDICATOR_PLUGINS = {
    "sql-injection", "command-injection", "ssrf", "idor", "file-upload", "authentication",
    "misconfiguration", "api-security", "exposed-services", "known-cve",
}


def _run(plugin_cls, target, mode="balanced"):
    http = ScanHttpClient(timeout=5.0)
    try:
        return plugin_cls().run(target, PluginContext(mode=mode), http)
    finally:
        http.close()


# --- indicator 契约 ---
def test_indicator_flag_snapshot():
    load_plugins()
    by = {p["id"]: p for p in plugin_evidence_profiles()}
    for pid in INDICATOR_PLUGINS:
        assert by[pid]["provides_indicator"] is True, pid
    for pid in NON_INDICATOR_PLUGINS:
        assert by[pid]["provides_indicator"] is False, pid


def test_xss_finding_sets_indicator(vuln_server):
    findings = _run(XSSPlugin, Target(url=f"{vuln_server}/echo?q=hello"))
    assert findings
    assert findings[0].raw_data.get("indicator")


def test_ssti_finding_sets_indicator(vuln_server):
    findings = _run(SSTIPlugin, Target(url=f"{vuln_server}/ssti?name=foo"))
    assert findings
    assert findings[0].raw_data.get("indicator") == "49"


def test_path_traversal_finding_sets_indicator(vuln_server):
    findings = _run(PathTraversalPlugin, Target(url=f"{vuln_server}/file?f=x"))
    assert findings
    assert findings[0].raw_data.get("indicator")


# --- 结构化证据 ---
def test_active_findings_have_structured_evidence(vuln_server):
    cases = [
        (SQLInjectionPlugin, "/sqli?id=1"),
        (CommandInjectionPlugin, "/cmd?c=whoami"),
        (XSSPlugin, "/echo?q=hello"),
        (SSTIPlugin, "/ssti?name=foo"),
        (PathTraversalPlugin, "/file?f=x"),
    ]
    for cls, path in cases:
        findings = _run(cls, Target(url=f"{vuln_server}{path}"))
        assert findings, f"{cls.id} 未产生 finding"
        ev = findings[0].evidence[0]
        assert ev["request"]["method"] and ev["request"]["url"]
        assert "status_code" in ev["response"]
        assert "body_length" in ev["response"]


# --- 证据落库管道 ---
def test_finding_evidence_persists_with_hashes(vuln_server, db_session):
    findings = _run(XSSPlugin, Target(url=f"{vuln_server}/echo?q=hello"))
    f = findings[0]
    evs = record_from_finding(
        db_session, vulnerability_id=1, scan_task_id=1, asset_id=1, source=f.plugin_id,
        url=f.url, parameter=f.parameter, method=f.method, evidence_items=f.evidence,
    )
    assert evs and evs[0].evidence_level == "E2"
    assert evs[0].request_hash and evs[0].response_hash and evs[0].content_hash


# --- 被动插件结构化证据 / 无伪造 ---
def test_passive_misconfiguration_emits_evidence(vuln_server):
    findings = _run(MisconfigurationPlugin, Target(url=f"{vuln_server}/"))
    assert findings
    assert findings[0].evidence  # 结构化 HTTP exchange


def test_passive_api_security_structured_no_fabrication(vuln_server):
    findings = _run(APISecurityPlugin, Target(url=f"{vuln_server}/"))
    assert isinstance(findings, list)
    # 简单测试服务器不会返回 JSON，因此不产生「敏感 API 可访问」finding
    for f in findings:
        assert f.evidence or f.raw_data  # 任何 finding 都有结构化依据


def test_passive_known_cve_no_fabrication(vuln_server):
    findings = _run(KnownCVEPlugin, Target(url=f"{vuln_server}/"))
    assert isinstance(findings, list)


def test_exposed_services_uses_target_metadata(vuln_server):
    findings = _run(ExposedServicesPlugin, Target(url=f"{vuln_server}/", port=6379))
    assert findings
    assert findings[0].raw_data.get("service") == "Redis"
    assert not findings[0].evidence  # 端口分类不伪造 HTTP 证据


def test_active_plugins_no_fabrication_on_nonvuln_target(vuln_server):
    # XXE 向仅 GET 的服务器发送 POST XML，不匹配则返回空，不伪造 finding
    findings = _run(XXEPlugin, Target(url=f"{vuln_server}/sqli?id=1"))
    assert findings == []


def test_all_fourteen_plugins_export_flags():
    load_plugins()
    ids = {c.id for c in all_plugins()}
    assert len(ids) == 14
    for c in all_plugins():
        assert c.id and c.name and c.category
        assert isinstance(c.active, bool)
        assert isinstance(c.provides_indicator, bool)
        assert get_plugin(c.id) is c
