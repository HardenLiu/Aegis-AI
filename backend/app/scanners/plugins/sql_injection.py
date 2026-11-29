from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL,
    BaseVulnerabilityPlugin,
    Finding,
    PluginContext,
    Target,
    register,
)
from app.scanners.plugins.common import (
    baseline_params,
    extract_params,
    has_sql_error,
    replace_param,
)

ERROR_PAYLOADS = ["'", '"', "' OR '1'='1", "1' AND '1'='1", "' AND 1=1-- -", "1; SELECT 1"]
SLEEP_PAYLOADS = [
    ("MySQL", "' AND SLEEP(4)-- -"),
    ("PostgreSQL", "'; SELECT pg_sleep(4)-- -"),
    ("MSSQL", "'; WAITFOR DELAY '0:0:4'-- -"),
]


@register
class SQLInjectionPlugin(BaseVulnerabilityPlugin):
    id = "sql-injection"
    name = "SQL 注入检测"
    category = "injection"
    severity = Severity.HIGH
    cwe_id = "CWE-89"
    description = "检测基于错误、布尔与时间的 SQL 注入"
    active = True
    min_mode_level = MODE_LEVEL["balanced"]

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings: list[Finding] = []
        for param, value in baseline_params(target.url):
            findings.extend(self._error_based(target, ctx, http, param, value))
            if ctx.mode in ("deep", "research"):
                findings.extend(self._time_based(target, ctx, http, param, value))
                findings.extend(self._boolean_based(target, ctx, http, param, value))
        return findings

    def _error_based(self, target, ctx, http, param, value) -> list[Finding]:
        findings = []
        base_tx = http.get(target.url)
        base_has_error = has_sql_error(base_tx.response_body)
        for payload in ERROR_PAYLOADS:
            url = replace_param(target.url, param, payload)
            tx = http.get(url)
            if has_sql_error(tx.response_body) and not base_has_error:
                findings.append(self._make(tx, param, payload, "错误型 SQL 注入",
                    "目标在参数中回显 SQL 语法错误，存在错误型 SQL 注入。", 0.9))
                break
        return findings

    def _time_based(self, target, ctx, http, param, value) -> list[Finding]:
        findings = []
        base_tx = http.get(target.url)
        base_ms = base_tx.elapsed_ms
        for db, payload in SLEEP_PAYLOADS:
            url = replace_param(target.url, param, payload)
            tx = http.get(url)
            if tx.elapsed_ms >= base_ms + 3000:
                findings.append(self._make(tx, param, payload, f"时间盲注 ({db})",
                    "注入睡眠载荷后响应显著变慢，存在时间型盲注。", 0.85))
                break
        return findings

    def _boolean_based(self, target, ctx, http, param, value) -> list[Finding]:
        true_url = replace_param(target.url, param, f"{value}' AND '1'='1")
        false_url = replace_param(target.url, param, f"{value}' AND '1'='2")
        true_tx = http.get(true_url)
        false_tx = http.get(false_url)
        if abs(len(true_tx.response_body) - len(false_tx.response_body)) > 50 and true_tx.status_code == false_tx.status_code:
            return [self._make(true_tx, param, "AND '1'='1", "布尔型盲注",
                "真/假条件响应长度存在明显差异，存在布尔型盲注。", 0.75)]
        return []

    def _make(self, tx, param, payload, title, desc, conf) -> Finding:
        return Finding(
            plugin_id=self.id, plugin_name=self.name, title=title, category=self.category,
            severity=self.severity, confidence=conf, url=tx.url, parameter=param,
            method=tx.method, description=desc, impact="攻击者可读取、篡改或删除数据库数据。",
            remediation="使用参数化查询/预编译语句，并对输入进行严格校验。",
            cwe_id=self.cwe_id, evidence=[tx.to_evidence()],
            raw_data={"param": param, "payload": payload, "elapsed_ms": tx.elapsed_ms},
        )
