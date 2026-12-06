from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)
from app.scanners.plugins.common import is_catch_all

SECURITY_HEADERS = ["x-frame-options", "x-content-type-options", "strict-transport-security", "content-security-policy", "x-xss-protection", "referrer-policy"]
SENSITIVE_FILES = [".git/config", ".env", "robots.txt", "server-status", "crossdomain.xml", "backup.zip", "config.php.bak"]


@register
class MisconfigurationPlugin(BaseVulnerabilityPlugin):
    id = "misconfiguration"
    name = "安全配置检测"
    category = "misconfiguration"
    severity = Severity.LOW
    cwe_id = "CWE-16"
    description = "检测安全头缺失、敏感文件暴露、目录列表等配置问题"
    active = False
    min_mode_level = MODE_LEVEL["passive"]

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        tx = http.get(target.url)
        if tx.status_code is None:
            return findings
        missing = [h for h in SECURITY_HEADERS if h not in {k.lower() for k in tx.response_headers}]
        if missing:
            findings.append(Finding(
                plugin_id=self.id, plugin_name=self.name, title="缺少安全响应头",
                category=self.category, severity=Severity.LOW, confidence=0.8,
                url=target.url, method=tx.method,
                description=f"响应缺少以下安全头: {', '.join(missing)}。",
                impact="可能增加点击劫持、MIME 嗅探等攻击面。",
                remediation="配置 Web 服务器返回安全响应头。",
                cwe_id=self.cwe_id, evidence=[tx.to_evidence()],
                raw_data={"missing_headers": missing},
            ))
        server = tx.response_headers.get("server", "")
        if server and any(c.isdigit() for c in server) and len(server) > 3:
            findings.append(Finding(
                plugin_id=self.id, plugin_name=self.name, title="服务器版本信息泄露",
                category=self.category, severity=Severity.INFO, confidence=0.7,
                url=target.url, method=tx.method,
                description=f"Server 头暴露了版本信息: {server}。",
                impact="为攻击者提供精确的指纹信息。",
                remediation="隐藏或模糊化 Server 响应头。",
                cwe_id="CWE-200", evidence=[tx.to_evidence()], raw_data={"server": server},
            ))
        # Directory listing heuristic
        body_lower = (tx.response_body or "").lower()
        if "index of /" in body_lower or "parent directory" in body_lower:
            findings.append(Finding(
                plugin_id=self.id, plugin_name=self.name, title="目录列表暴露",
                category=self.category, severity=Severity.MEDIUM, confidence=0.7,
                url=target.url, method=tx.method,
                description="目标启用了目录列表，可能泄露敏感文件。",
                impact="攻击者可浏览目录结构。",
                remediation="禁用 Web 服务器目录列表功能。",
                cwe_id="CWE-548", evidence=[tx.to_evidence()],
            ))
        # Sensitive files: probe the origin (not the endpoint path) and require a
        # distinct response — a catch-all that serves the homepage for every path
        # must not be reported as a leaked file.
        base = target.origin
        base_tx = http.get(base)
        for f in SENSITIVE_FILES:
            ftx = http.get(base + "/" + f)
            if ftx.status_code == 200 and len(ftx.response_body) < 200000:
                if is_catch_all(ftx, base_tx):
                    continue
                findings.append(Finding(
                    plugin_id=self.id, plugin_name=self.name, title=f"敏感文件暴露: /{f}",
                    category=self.category, severity=Severity.HIGH, confidence=0.8,
                    url=ftx.url, method=ftx.method,
                    description=f"可公开访问敏感文件 /{f}。",
                    impact="可能泄露源码、配置或凭据。",
                    remediation="限制敏感文件的访问权限。",
                    cwe_id="CWE-538", evidence=[ftx.to_evidence()],
                ))
        return findings
