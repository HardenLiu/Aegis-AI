import time
from typing import Any

import httpx

from app.scanners.tools.base import BaseToolAdapter, ToolResult
from app.scanners.tools.registry import register


@register
class ZAPAdapter(BaseToolAdapter):
    name = "zap"
    display_name = "OWASP ZAP"
    category = "vulnerability"
    default_binary = "zap"
    description = "OWASP ZAP 主动扫描（REST API）"

    def _api_url(self, config: dict[str, Any] | None) -> str:
        cfg = config or {}
        return (cfg.get("extra_config") or {}).get("api_url", "http://127.0.0.1:8080")

    def check_installed(self, config: dict[str, Any] | None = None) -> bool:
        try:
            resp = httpx.get(f"{self._api_url(config)}/JSON/core/view/version/", timeout=5)
            return resp.status_code == 200
        except Exception:
            return False

    def detect_version(self, config: dict[str, Any] | None = None) -> tuple[bool, str]:
        try:
            resp = httpx.get(f"{self._api_url(config)}/JSON/core/view/version/", timeout=5)
            if resp.status_code == 200:
                return True, resp.json().get("version", "unknown")
        except Exception:
            pass
        return False, ""

    def build_command(self, args: dict[str, Any]) -> list[str]:
        return ["zap", str(args.get("target", ""))]

    def run(self, args: dict[str, Any], config: dict[str, Any] | None = None, timeout: int = 600) -> ToolResult:
        base = self._api_url(config)
        target = str(args.get("target", ""))
        if not self.check_installed(config):
            return ToolResult(tool_name=self.name, success=False,
                              error="OWASP ZAP 未运行或不可达。请先启动 ZAP（daemon 模式）并在配置中设置 api_url。")
        try:
            with httpx.Client(timeout=timeout) as client:
                # Spider then active scan
                spider = client.get(f"{base}/JSON/spider/action/scan/", params={"url": target}).json()
                scan_id = spider.get("scan")
                status = "0"
                while status != "100":
                    time.sleep(2)
                    st = client.get(f"{base}/JSON/spider/action/status/", params={"scanId": scan_id}).json()
                    status = str(st.get("status", "0"))
                ascan = client.get(f"{base}/JSON/ascan/action/scan/", params={"url": target}).json()
                ascan_id = ascan.get("scan")
                time.sleep(3)
                alerts = client.get(f"{base}/JSON/core/view/alerts/", params={"baseurl": target}).json().get("alerts", [])
        except Exception as exc:  # noqa: BLE001
            return ToolResult(tool_name=self.name, success=False, error=f"ZAP 扫描失败: {exc}")
        parsed = [{
            "name": a.get("alert"), "severity": a.get("risk"), "url": a.get("url"),
            "description": a.get("description"), "source": "zap",
        } for a in alerts]
        return ToolResult(tool_name=self.name, success=True, parsed=parsed,
                          stdout=f"ZAP alerts: {len(parsed)}")
