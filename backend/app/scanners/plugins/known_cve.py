import re

from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)

# Minimal embedded version->CVE signature database (for demonstration of the
# signature engine; extend or replace with nuclei templates in production).
CVE_SIGNATURES = [
    {"product": "Apache", "pattern": r"Apache/([0-9.]+)", "cve": "CVE-2021-41773", "fixed": "2.4.49", "sev": Severity.CRITICAL},
    {"product": "nginx", "pattern": r"nginx/([0-9.]+)", "cve": "CVE-2021-23017", "fixed": "1.21.0", "sev": Severity.HIGH},
    {"product": "OpenSSL", "pattern": r"OpenSSL/([0-9.]+[a-z]?)", "cve": "CVE-2022-3786", "fixed": "3.0.7", "sev": Severity.HIGH},
    {"product": "PHP", "pattern": r"PHP/([0-9.]+)", "cve": "CVE-2024-4577", "fixed": "8.3.8", "sev": Severity.CRITICAL},
]


def _version_lt(v: str, fixed: str) -> bool:
    try:
        a = [int(x) for x in re.findall(r"\d+", v)][:4]
        b = [int(x) for x in re.findall(r"\d+", fixed)][:4]
    except Exception:
        return False
    while len(a) < len(b):
        a.append(0)
    while len(b) < len(a):
        b.append(0)
    return a < b


@register
class KnownCVEPlugin(BaseVulnerabilityPlugin):
    id = "known-cve"
    name = "已知 CVE 检测"
    category = "known-cve"
    severity = Severity.HIGH
    cwe_id = "CWE-937"
    description = "基于版本指纹匹配已知 CVE（内嵌签名库）"
    active = False
    min_mode_level = MODE_LEVEL["passive"]

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        tx = http.get(target.url)
        headers_text = "\n".join(f"{k}: {v}" for k, v in tx.response_headers.items())
        body = tx.response_body or ""
        text = headers_text + "\n" + body[:5000]
        for sig in CVE_SIGNATURES:
            m = re.search(sig["pattern"], text, re.IGNORECASE)
            if m and _version_lt(m.group(1), sig["fixed"]):
                findings.append(Finding(
                    plugin_id=self.id, plugin_name=self.name,
                    title=f"{sig['product']} {m.group(1)} 受 {sig['cve']} 影响",
                    category=self.category, severity=sig["sev"], confidence=0.7,
                    url=target.url, method=tx.method, cve_id=sig["cve"],
                    description=f"检测到 {sig['product']} 版本 {m.group(1)}（< {sig['fixed']}），匹配 {sig['cve']}。",
                    impact="存在已知可利用漏洞。",
                    remediation=f"升级 {sig['product']} 至 {sig['fixed']} 或更高版本。",
                    cwe_id=self.cwe_id, evidence=[tx.to_evidence()],
                    raw_data={"product": sig["product"], "version": m.group(1), "cve": sig["cve"]},
                ))
        return findings
