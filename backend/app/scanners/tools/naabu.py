import json
import os
import shutil
import subprocess
from typing import Any

from app.scanners.tools.base import BaseToolAdapter
from app.scanners.tools.registry import register


@register
class NaabuAdapter(BaseToolAdapter):
    name = "naabu"
    display_name = "Naabu"
    category = "port-scan"
    default_binary = "naabu"
    description = "快速端口扫描"
    version_args = ("-version",)
    version_marker = "Current Version"

    def build_command(self, args: dict[str, Any]) -> list[str]:
        cmd = [self.default_binary, "-host", str(args["host"]), "-silent"]
        if args.get("json", True):
            cmd.append("-json")
        if args.get("top_ports"):
            cmd += ["-top-ports", str(args["top_ports"])]
        return cmd

    def parse(self, stdout: str) -> list[dict[str, Any]]:
        out = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                out.append({"host": obj.get("host"), "port": obj.get("port"), "source": "naabu"})
            except json.JSONDecodeError:
                if ":" in line:
                    host, port = line.rsplit(":", 1)
                    out.append({"host": host, "port": port, "source": "naabu"})
        return out

    def environment_warnings(self, config: dict[str, Any] | None = None) -> list[str]:
        path = shutil.which(self.binary(config))
        if not path or os.geteuid() == 0:
            return []  # root may open raw sockets without file capabilities
        try:
            caps = subprocess.run(["getcap", path], capture_output=True, text=True, timeout=10)
        except Exception:  # noqa: BLE001
            return []
        if "cap_net_raw" not in (caps.stdout or ""):
            return [
                "naabu 缺少 cap_net_raw 能力且以非 root 运行，SYN 扫描会失败；"
                f"请执行 `setcap cap_net_raw+ep {path}` 或改用 connect 扫描。"
            ]
        return []
