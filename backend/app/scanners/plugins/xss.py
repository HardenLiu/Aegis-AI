from urllib.parse import quote

from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)
from app.scanners.plugins.common import baseline_params, replace_param

PAYLOAD = "<script>alert(1)</script>"
PAYLOADS = [PAYLOAD, '"><img src=x onerror=alert(1)>', "';alert(1);//"]


@register
class XSSPlugin(BaseVulnerabilityPlugin):
    id = "xss"
    name = "跨站脚本检测"
    category = "injection"
    severity = Severity.MEDIUM
    cwe_id = "CWE-79"
    description = "检测反射型跨站脚本（XSS）"
    active = True
    min_mode_level = MODE_LEVEL["balanced"]
    provides_indicator = True

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        for param, value in baseline_params(target.url):
            for payload in PAYLOADS:
                url = replace_param(target.url, param, payload)
                tx = http.get(url)
                # Reflected XSS: payload appears verbatim (unencoded) in response body.
                if payload in tx.response_body:
                    findings.append(self._make(tx, param, payload))
                    break
        return findings

    def _make(self, tx, param, payload) -> Finding:
        return Finding(
            plugin_id=self.id, plugin_name=self.name, title="反射型 XSS", category=self.category,
            severity=self.severity, confidence=0.85, url=tx.url, parameter=param, method=tx.method,
            description="用户输入未经过滤直接回显在响应中，存在反射型 XSS。",
            impact="攻击者可窃取 Cookie、会话令牌或执行任意前端代码。",
            remediation="对输出进行上下文相关的 HTML 实体编码，并启用 CSP。",
            cwe_id=self.cwe_id, evidence=[tx.to_evidence()], raw_data={"param": param, "payload": payload, "indicator": payload},
        )
