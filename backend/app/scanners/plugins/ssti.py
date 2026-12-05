from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)
from app.scanners.plugins.common import baseline_params, replace_param

PAYLOADS = ["{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{{config}}", "{{7*'7'}}"]
MARKERS = ["49", "7777777"]


@register
class SSTIPlugin(BaseVulnerabilityPlugin):
    id = "ssti"
    name = "模板注入检测"
    category = "injection"
    severity = Severity.HIGH
    cwe_id = "CWE-1336"
    description = "检测服务端模板注入（SSTI）"
    active = True
    min_mode_level = MODE_LEVEL["balanced"]
    provides_indicator = True

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        for param, value in baseline_params(target.url):
            for payload in PAYLOADS:
                url = replace_param(target.url, param, payload)
                tx = http.get(url)
                if "49" in tx.response_body:
                    findings.append(self._make(tx, param, payload))
                    break
        return findings

    def _make(self, tx, param, payload) -> Finding:
        return Finding(
            plugin_id=self.id, plugin_name=self.name, title="服务端模板注入 (SSTI)", category=self.category,
            severity=self.severity, confidence=0.9, url=tx.url, parameter=param, method=tx.method,
            description="模板表达式被服务端求值（7*7 返回 49），存在 SSTI。",
            impact="攻击者可导致远程代码执行或信息泄露。",
            remediation="避免使用用户输入作为模板；使用沙箱模板引擎并禁止危险语法。",
            cwe_id=self.cwe_id, evidence=[tx.to_evidence()], raw_data={"param": param, "payload": payload, "indicator": "49"},
        )
