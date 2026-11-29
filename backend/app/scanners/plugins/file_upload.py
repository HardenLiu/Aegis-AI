from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient
from app.scanners.plugin_base import (
    MODE_LEVEL, BaseVulnerabilityPlugin, Finding, PluginContext, Target, register,
)

UPLOAD_PATHS = ["/upload", "/uploads", "/api/upload", "/file/upload", "/admin/upload"]


@register
class FileUploadPlugin(BaseVulnerabilityPlugin):
    id = "file-upload"
    name = "文件上传检测"
    category = "injection"
    severity = Severity.HIGH
    cwe_id = "CWE-434"
    description = "检测文件上传端点及未限制的文件上传"
    active = True
    min_mode_level = MODE_LEVEL["deep"]

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        findings = []
        for path in UPLOAD_PATHS:
            tx = http.get(target.base_url + path)
            if tx.status_code in (200, 405, 500):
                findings.append(Finding(
                    plugin_id=self.id, plugin_name=self.name, title=f"发现文件上传端点: {path}",
                    category=self.category, severity=Severity.INFO, confidence=0.6,
                    url=tx.url, method=tx.method,
                    description="发现文件上传入口，需进一步检查文件类型校验。",
                    impact="未限制的上传可导致 RCE 或存储型 XSS。",
                    remediation="校验文件类型与内容，存储于隔离目录并重命名。",
                    cwe_id=self.cwe_id, evidence=[tx.to_evidence()],
                ))
        return findings
