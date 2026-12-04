import os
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

    def _config(self, config: dict[str, Any] | None) -> dict[str, Any]:
        cfg = config or {}
        return cfg.get("extra_config") or cfg

    def _api_url(self, config: dict[str, Any] | None) -> str:
        return self._config(config).get("api_url") or os.getenv("ZAP_API_URL", "http://127.0.0.1:8080")

    def _api_key(self, config: dict[str, Any] | None) -> str | None:
        return self._config(config).get("api_key") or os.getenv("ZAP_API_KEY")

    def _request_params(self, config: dict[str, Any] | None, **params: Any) -> dict[str, Any]:
        api_key = self._api_key(config)
        return {**params, **({"apikey": api_key} if api_key else {})}

    def check_installed(self, config: dict[str, Any] | None = None) -> bool:
        try:
            resp = httpx.get(
                f"{self._api_url(config)}/JSON/core/view/version/",
                params=self._request_params(config),
                timeout=5,
                trust_env=False,
            )
            return resp.status_code == 200
        except Exception:
            return False

    def detect_version(self, config: dict[str, Any] | None = None) -> tuple[bool, str]:
        try:
            resp = httpx.get(
                f"{self._api_url(config)}/JSON/core/view/version/",
                params=self._request_params(config),
                timeout=5,
                trust_env=False,
            )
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
            deadline = time.monotonic() + timeout
            with httpx.Client(timeout=min(timeout, 30), trust_env=False) as client:
                spider = client.get(
                    f"{base}/JSON/spider/action/scan/",
                    params=self._request_params(config, url=target),
                )
                spider.raise_for_status()
                scan_id = spider.json().get("scan")
                if scan_id is None:
                    raise RuntimeError("ZAP did not return a spider scan ID")
                while True:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"ZAP scan exceeded {timeout}s")
                    time.sleep(min(2, max(0, deadline - time.monotonic())))
                    status = client.get(
                        f"{base}/JSON/spider/view/status/",
                        params=self._request_params(config, scanId=scan_id),
                    )
                    status.raise_for_status()
                    if str(status.json().get("status", "0")) == "100":
                        break

                ascan = client.get(
                    f"{base}/JSON/ascan/action/scan/",
                    params=self._request_params(config, url=target),
                )
                ascan.raise_for_status()
                ascan_id = ascan.json().get("scan")
                if ascan_id is None:
                    raise RuntimeError("ZAP did not return an active scan ID")
                while True:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"ZAP scan exceeded {timeout}s")
                    time.sleep(min(2, max(0, deadline - time.monotonic())))
                    status = client.get(
                        f"{base}/JSON/ascan/view/status/",
                        params=self._request_params(config, scanId=ascan_id),
                    )
                    status.raise_for_status()
                    if str(status.json().get("status", "0")) == "100":
                        break

                response = client.get(
                    f"{base}/JSON/core/view/alerts/",
                    params=self._request_params(config, baseurl=target),
                )
                response.raise_for_status()
                alerts = response.json().get("alerts", [])
        except Exception as exc:  # noqa: BLE001
            return ToolResult(tool_name=self.name, success=False, error=f"ZAP 扫描失败: {exc}")
        parsed = [{
            "name": a.get("alert"), "severity": a.get("risk"), "url": a.get("url"),
            "description": a.get("description"), "source": "zap",
        } for a in alerts]
        return ToolResult(tool_name=self.name, success=True, parsed=parsed,
                          stdout=f"ZAP alerts: {len(parsed)}")
