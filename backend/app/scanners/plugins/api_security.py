from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)
from app.scanners.plugins.common import is_catch_all

SENSITIVE_API_PATHS = ["/api/users", "/api/admin", "/api/config", "/actuator/env", "/actuator/heapdump", "/debug", "/trace"]


@register
class APISecurityPlugin(BaseVulnerabilityPlugin):
    id = "api-security"
    name = "API 安全检测"
    category = "api"
    severity = Severity.MEDIUM
    cwe_id = "CWE-200"
    description = "检测 API 未授权访问与敏感信息泄露"
    active = False
    min_mode_level = MODE_LEVEL["passive"]

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        base = target.origin
        base_tx = http.get(base)
        for path in SENSITIVE_API_PATHS:
            tx = http.get(base + path)
            ctype = tx.response_headers.get("content-type", "")
            if tx.status_code == 200 and ("json" in ctype or "xml" in ctype or len(tx.response_body) > 50):
                if is_catch_all(tx, base_tx):
                    continue
                findings.append(Finding(
                    plugin_id=self.id, plugin_name=self.name, title=f"敏感 API 端点可访问: {path}",
                    category=self.category, severity=Severity.HIGH, confidence=0.7,
                    url=tx.url, method=tx.method,
                    description="敏感 API 端点无需认证即可访问。",
                    impact="可能导致数据泄露或未授权操作。",
                    remediation="对 API 端点实施认证与授权，限制敏感端点暴露。",
                    cwe_id="CWE-306", evidence=[tx.to_evidence()],
                ))
        # version disclosure via headers
        tx = http.get(target.url)
        for h in ("x-powered-by", "x-aspnet-version", "x-runtime"):
            if h in tx.response_headers:
                findings.append(Finding(
                    plugin_id=self.id, plugin_name=self.name, title=f"技术版本泄露: {h}",
                    category=self.category, severity=Severity.INFO, confidence=0.6,
                    url=target.url, method=tx.method,
                    description=f"响应头 {h} 泄露了技术栈版本。",
                    impact="为攻击者提供指纹信息。",
                    remediation="移除版本信息响应头。",
                    cwe_id="CWE-200", evidence=[tx.to_evidence()],
                ))
        return findings
