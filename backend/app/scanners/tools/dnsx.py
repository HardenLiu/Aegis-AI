import json
from typing import Any

from app.scanners.tools.base import BaseToolAdapter
from app.scanners.tools.registry import register


@register
class DNSxAdapter(BaseToolAdapter):
    name = "dnsx"
    display_name = "DNSx"
    category = "dns"
    default_binary = "dnsx"
    description = "DNS 解析与记录查询"
    version_marker = "Current Version"

    def build_command(self, args: dict[str, Any]) -> list[str]:
        cmd = [self.default_binary, "-silent", "-json"]
        if args.get("domain"):
            cmd += ["-d", str(args["domain"])]
        if args.get("a", True):
            cmd.append("-a")
        if args.get("aaaa"):
            cmd.append("-aaaa")
        if args.get("cname"):
            cmd.append("-cname")
        return cmd

    def parse(self, stdout: str) -> list[dict[str, Any]]:
        out = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                out.append({"host": obj.get("host"), "ip": obj.get("a") or obj.get("aaaa"), "cname": obj.get("cname"), "source": "dnsx"})
            except json.JSONDecodeError:
                out.append({"line": line, "source": "dnsx"})
        return out
