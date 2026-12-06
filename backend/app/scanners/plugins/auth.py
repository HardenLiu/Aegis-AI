from urllib.parse import urlparse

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
        # Missing auth on admin-like resources. Restrict to admin-like URL paths
        # rather than any page whose body happens to mention "admin"/"管理", which
        # turns a normal homepage into a false positive.
        path = urlparse(target.url).path.lower()
        admin_path = any(seg in path for seg in ("/admin", "/console", "/dashboard", "/manage", "/backend", "/system"))
        if base_tx.status_code == 200 and admin_path:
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
            origin = target.origin
            for login_path in LOGIN_PATHS:
                login_tx = http.get(origin + login_path)
                body = (login_tx.response_body or "").lower()
                has_password_field = 'type="password"' in body or 'name="password"' in body or 'name="passwd"' in body
                if login_tx.status_code == 200 and has_password_field:
                    findings.append(Finding(
                        plugin_id=self.id, plugin_name=self.name, title=f"发现登录入口: {login_path}",
                        category=self.category, severity=Severity.INFO, confidence=0.6,
                        url=login_tx.url, method=login_tx.method,
                        description="发现登录入口，需人工检查默认凭据与暴力破解防护。",
                        impact="弱口令可能导致账户接管。",
                        remediation="禁用默认凭据，启用多因素认证与登录限速。",
                        cwe_id="CWE-798", evidence=[login_tx.to_evidence()],
                    ))
        return findings
