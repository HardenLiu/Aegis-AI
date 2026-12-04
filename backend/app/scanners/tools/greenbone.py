import shutil
from typing import Any

from app.scanners.tools.base import BaseToolAdapter, ToolResult
from app.scanners.tools.registry import register


@register
class GreenboneAdapter(BaseToolAdapter):
    name = "greenbone"
    display_name = "Greenbone"
    category = "vulnerability"
    default_binary = "gvm-cli"
    description = "Greenbone/GVM 漏洞扫描（通过 gvm-cli）"
    version_args = ("--version",)
    version_marker = "gvm-cli"

    def check_installed(self, config: dict[str, Any] | None = None) -> bool:
        return shutil.which("gvm-cli") is not None or shutil.which("gvm-script") is not None

    def detect_version(self, config: dict[str, Any] | None = None) -> tuple[bool, str]:
        # gvm-cli aborts when run as root, which is the normal case inside the
        # worker container, so presence of the entry point is the only signal.
        if not self.check_installed(config):
            return False, ""
        return True, "gvm-tools (客户端；服务端需单独部署)"

    def build_command(self, args: dict[str, Any]) -> list[str]:
        cmd = [self.default_binary]
        cfg = (args.get("config") or {}).get("extra_config", {})
        if cfg.get("gmp_username"):
            cmd += ["--gmp-username", cfg["gmp_username"]]
        if cfg.get("gmp_password"):
            cmd += ["--gmp-password", cfg["gmp_password"]]
        return cmd

    def run(self, args: dict[str, Any], config: dict[str, Any] | None = None, timeout: int = 3600) -> ToolResult:
        if not self.check_installed(config):
            return ToolResult(tool_name=self.name, success=False,
                              error="Greenbone/GVM 客户端（gvm-cli）未安装或不可用。请安装 GVM 并配置凭据。")
        # A full GVM scan requires a configured target/task; report not fully automated.
        return ToolResult(tool_name=self.name, success=False,
                          error="Greenbone 扫描需在 GVM 中预配置目标与任务，自动化执行需额外编排；请使用 gvm-cli 手动执行。")
