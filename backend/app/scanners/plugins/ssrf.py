import secrets

from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)
from app.scanners.plugins.common import baseline_params, replace_param

INTERNAL_TARGETS = [
    "http://127.0.0.1/", "http://127.0.0.1:80/", "http://[::1]/",
    "http://169.254.169.254/latest/meta-data/", "http://localhost/",
]
METADATA_INDICATORS = ["ami-id", "instance-id", "computeMetadata", "latest/meta-data"]


@register
class SSRFPlugin(BaseVulnerabilityPlugin):
    id = "ssrf"
    name = "SSRF 检测"
    category = "injection"
    severity = Severity.HIGH
    cwe_id = "CWE-918"
    description = "检测服务端请求伪造（SSRF）"
    active = True
    min_mode_level = MODE_LEVEL["deep"]

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        for param, value in baseline_params(target.url):
            if param.lower() not in ("url", "uri", "link", "target", "redirect", "next", "callback", "image", "file", "path"):
                continue
            for internal in INTERNAL_TARGETS:
                url = replace_param(target.url, param, internal)
                tx = http.get(url)
                if any(ind in tx.response_body for ind in METADATA_INDICATORS):
                    findings.append(self._make(tx, param, internal, "云元数据回显",
                        "目标请求了内部/元数据地址并回显了元数据，存在 SSRF。", 0.9))
                    break
                # If the endpoint returns an error that reveals internal fetch (e.g. connection refused)
                if tx.status_code in (500, 502, 504) and ("127.0.0.1" in tx.response_body or "169.254" in tx.response_body):
                    findings.append(self._make(tx, param, internal, "内部地址请求错误回显",
                        "目标尝试请求内部地址并回显连接错误，疑似 SSRF。", 0.6))
                    break
        if ctx.oob_callback_url:
            token = secrets.token_hex(8)
            for param, value in baseline_params(target.url):
                cb = f"{ctx.oob_callback_url}/{token}"
                tx = http.get(replace_param(target.url, param, cb))
                # OOB event is consumed later by the verification engine.
                findings.append(Finding(
                    plugin_id=self.id, plugin_name=self.name, title="SSRF 带外验证（待确认）",
                    category=self.category, severity=self.severity, confidence=0.3,
                    url=tx.url, parameter=param, method=tx.method,
                    description="已向目标注入带外回调地址，等待 OOB 服务器确认。",
                    impact="攻击者可能访问内网资源或云元数据。",
                    remediation="对出站请求目标做白名单校验，禁止访问内网地址。",
                    cwe_id=self.cwe_id, evidence=[tx.to_evidence()],
                    raw_data={"param": param, "oob_token": token, "callback": cb},
                ))
        return findings

    def _make(self, tx, param, payload, title, desc, conf) -> Finding:
        return Finding(
            plugin_id=self.id, plugin_name=self.name, title=title, category=self.category,
            severity=self.severity, confidence=conf, url=tx.url, parameter=param, method=tx.method,
            description=desc, impact="攻击者可能访问内网资源或云元数据。",
            remediation="对出站请求目标做白名单校验，禁止访问内网地址。",
            cwe_id=self.cwe_id, evidence=[tx.to_evidence()], raw_data={"param": param, "payload": payload},
        )
