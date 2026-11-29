from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)
from app.scanners.plugins.common import baseline_params, has_command_error, replace_param

TIME_PAYLOADS = ["; sleep 4", "| sleep 4", "& sleep 4", "` sleep 4 `", "$(sleep 4)"]


@register
class CommandInjectionPlugin(BaseVulnerabilityPlugin):
    id = "command-injection"
    name = "OS 命令注入检测"
    category = "injection"
    severity = Severity.CRITICAL
    cwe_id = "CWE-78"
    description = "检测操作系统命令注入（时间与错误特征）"
    active = True
    min_mode_level = MODE_LEVEL["balanced"]

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        for param, value in baseline_params(target.url):
            base_tx = http.get(target.url)
            base_ms = base_tx.elapsed_ms
            base_err = has_command_error(base_tx.response_body)
            for payload in TIME_PAYLOADS:
                url = replace_param(target.url, param, f"{value}{payload}")
                tx = http.get(url)
                if tx.elapsed_ms >= base_ms + 3000:
                    findings.append(self._make(tx, param, payload, "时间型命令注入",
                        "注入 sleep 命令后响应显著变慢，存在 OS 命令注入。", 0.9))
                    break
            err_url = replace_param(target.url, param, f"{value}; id")
            err_tx = http.get(err_url)
            if has_command_error(err_tx.response_body) and not base_err:
                findings.append(self._make(err_tx, param, "; id", "错误型命令注入",
                    "响应中回显命令执行错误特征，存在 OS 命令注入。", 0.8))
        return findings

    def _make(self, tx, param, payload, title, desc, conf) -> Finding:
        return Finding(
            plugin_id=self.id, plugin_name=self.name, title=title, category=self.category,
            severity=self.severity, confidence=conf, url=tx.url, parameter=param, method=tx.method,
            description=desc, impact="攻击者可在服务器上执行任意系统命令。",
            remediation="避免将用户输入拼接到系统命令；使用白名单与参数数组，禁用 shell。",
            cwe_id=self.cwe_id, evidence=[tx.to_evidence()],
            raw_data={"param": param, "payload": payload},
        )
