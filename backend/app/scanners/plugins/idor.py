from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)
from app.scanners.plugins.common import baseline_params, replace_param


@register
class IDORPlugin(BaseVulnerabilityPlugin):
    id = "idor"
    name = "越权/IDOR 检测"
    category = "authorization"
    severity = Severity.HIGH
    cwe_id = "CWE-639"
    description = "检测水平越权（IDOR）"
    active = True
    min_mode_level = MODE_LEVEL["deep"]

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        for param, value in baseline_params(target.url):
            if not value.isdigit():
                continue
            base_tx = http.get(target.url)
            alt = int(value) + 1
            alt_url = replace_param(target.url, param, str(alt))
            alt_tx = http.get(alt_url)
            # Heuristic: different numeric ID returns a different, valid-looking object
            if (alt_tx.status_code == base_tx.status_code == 200
                    and alt_tx.response_body != base_tx.response_body
                    and len(alt_tx.response_body) > 200
                    and "error" not in alt_tx.response_body.lower()):
                findings.append(Finding(
                    plugin_id=self.id, plugin_name=self.name, title="疑似水平越权 (IDOR)",
                    category=self.category, severity=self.severity, confidence=0.55,
                    url=alt_url, parameter=param, method=alt_tx.method,
                    description=f"修改对象 ID（{value}→{alt}）后仍返回有效资源，可能存在水平越权。",
                    impact="攻击者可访问或修改他人数据。",
                    remediation="服务端校验对象所有权，使用不可预测的资源标识。",
                    cwe_id=self.cwe_id, evidence=[base_tx.to_evidence(), alt_tx.to_evidence()],
                    raw_data={"param": param, "original": value, "mutated": str(alt)},
                ))
        return findings
