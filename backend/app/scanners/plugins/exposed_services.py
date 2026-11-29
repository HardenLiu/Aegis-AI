from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)

RISKY_SERVICES = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 3389: "RDP", 5900: "VNC",
}


@register
class ExposedServicesPlugin(BaseVulnerabilityPlugin):
    id = "exposed-services"
    name = "暴露服务检测"
    category = "exposed-services"
    severity = Severity.MEDIUM
    cwe_id = "CWE-200"
    description = "检测对公网暴露的高风险服务端口"
    active = False
    min_mode_level = MODE_LEVEL["passive"]

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        if target.port and target.port in RISKY_SERVICES:
            svc = RISKY_SERVICES[target.port]
            findings.append(Finding(
                plugin_id=self.id, plugin_name=self.name, title=f"暴露高风险服务: {svc} ({target.port})",
                category=self.category, severity=Severity.HIGH, confidence=0.8,
                url=target.url, method="TCP",
                description=f"目标暴露了 {svc} 服务（端口 {target.port}）。",
                impact="该服务可能存在弱口令或未授权访问风险。",
                remediation="限制访问来源 IP，启用认证并禁用公网暴露。",
                cwe_id=self.cwe_id, raw_data={"port": target.port, "service": svc},
            ))
        return findings
