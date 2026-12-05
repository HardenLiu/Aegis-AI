from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)
from app.scanners.plugins.common import baseline_params, replace_param

PAYLOADS = [
    "../../../../etc/passwd",
    "..%2f..%2f..%2f..%2fetc%2fpasswd",
    "....//....//....//etc/passwd",
    "../../../../windows/win.ini",
]
INDICATORS = ["root:x:0:0", "[fonts]", "for 16-bit app support", "[extensions]"]


@register
class PathTraversalPlugin(BaseVulnerabilityPlugin):
    id = "path-traversal"
    name = "路径穿越检测"
    category = "injection"
    severity = Severity.HIGH
    cwe_id = "CWE-22"
    description = "检测目录/路径穿越"
    active = True
    min_mode_level = MODE_LEVEL["balanced"]
    provides_indicator = True

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        for param, value in baseline_params(target.url):
            for payload in PAYLOADS:
                url = replace_param(target.url, param, payload)
                tx = http.get(url)
                if any(ind in tx.response_body for ind in INDICATORS):
                    findings.append(self._make(tx, param, payload))
                    break
        return findings

    def _make(self, tx, param, payload) -> Finding:
        return Finding(
            plugin_id=self.id, plugin_name=self.name, title="路径穿越", category=self.category,
            severity=self.severity, confidence=0.9, url=tx.url, parameter=param, method=tx.method,
            description="通过 ../ 可读取服务器任意文件（如 /etc/passwd）。",
            impact="攻击者可读取敏感文件，甚至覆盖关键文件。",
            remediation="对文件路径进行规范化并限制在允许目录内，使用白名单。",
            cwe_id=self.cwe_id, evidence=[tx.to_evidence()], raw_data={"param": param, "payload": payload, "indicator": "root:x:0:0"},
        )
