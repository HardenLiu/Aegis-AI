import json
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
