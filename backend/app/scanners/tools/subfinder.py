from typing import Any

from app.scanners.tools.base import BaseToolAdapter, _load_json_or_lines
from app.scanners.tools.registry import register


@register
class SubfinderAdapter(BaseToolAdapter):
    name = "subfinder"
    display_name = "Subfinder"
    category = "discovery"
    default_binary = "subfinder"
    description = "被动子域名枚举"
    version_marker = "Current Version"

    def build_command(self, args: dict[str, Any]) -> list[str]:
        cmd = [self.default_binary, "-d", str(args["domain"])]
        if args.get("silent", True):
            cmd.append("-silent")
        if args.get("sources"):
            cmd += ["-sources", ",".join(args["sources"])]
        return cmd

    def parse(self, stdout: str) -> list[dict[str, Any]]:
        return [{"subdomain": l.strip(), "source": "subfinder"} for l in stdout.splitlines() if l.strip()]
