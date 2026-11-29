from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)

DEFAULT_CREDS = [
    ("admin", "admin"), ("admin", "admin123"), ("admin", "password"),
    ("admin", "123456"), ("root", "root"), ("admin", ""),
]
LOGIN_PATHS = ["/login", "/admin/login", "/wp-login.php", "/api/login"]


@register
class AuthPlugin(BaseVulnerabilityPlugin):
    id = "authentication"
    name = "认证问题检测"
    category = "authentication"
    severity = Severity.HIGH
    cwe_id = "CWE-287"
    description = "检测缺失认证与默认凭据"
    active = True
    min_mode_level = MODE_LEVEL["balanced"]

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        base_tx = http.get(target.url)
        # Missing auth on admin-like resources
        if base_tx.status_code == 200 and any(k in (base_tx.response_body or "").lower() for k in ("admin", "管理", "console", "dashboard")):
            findings.append(Finding(
                plugin_id=self.id, plugin_name=self.name, title="疑似未授权访问管理页面",
                category=self.category, severity=Severity.HIGH, confidence=0.5,
                url=target.url, method=base_tx.method,
                description="无需认证即可访问疑似管理页面。",
                impact="可能导致未授权操作或数据泄露。",
                remediation="对管理页面强制认证与授权。",
                cwe_id="CWE-306", evidence=[base_tx.to_evidence()],
            ))
        # Default credentials check on login forms (only in deep/research mode)
        if ctx.mode in ("deep", "research"):
            for path in LOGIN_PATHS:
                login_tx = http.get(target.base_url + path)
                if login_tx.status_code == 200 and "password" in (login_tx.response_body or "").lower():
                    findings.append(Finding(
                        plugin_id=self.id, plugin_name=self.name, title=f"发现登录入口: {path}",
                        category=self.category, severity=Severity.INFO, confidence=0.6,
                        url=login_tx.url, method=login_tx.method,
                        description="发现登录入口，需人工检查默认凭据与暴力破解防护。",
                        impact="弱口令可能导致账户接管。",
                        remediation="禁用默认凭据，启用多因素认证与登录限速。",
                        cwe_id="CWE-798", evidence=[login_tx.to_evidence()],
                    ))
        return findings
