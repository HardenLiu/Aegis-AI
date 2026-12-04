import json
from typing import Any

from app.scanners.tools.base import BaseToolAdapter
from app.scanners.tools.registry import register


@register
class KatanaAdapter(BaseToolAdapter):
    name = "katana"
    display_name = "Katana"
    category = "crawl"
    default_binary = "katana"
    description = "页面与 API 爬取"
    version_marker = "Current version"

    def build_command(self, args: dict[str, Any]) -> list[str]:
        cmd = [self.default_binary, "-u", str(args["target"])]
        if args.get("json", True):
            cmd.append("-jsonl")
        if args.get("silent", True):
            cmd.append("-silent")
        if args.get("depth"):
            cmd += ["-d", str(args["depth"])]
        return cmd

    def parse(self, stdout: str) -> list[dict[str, Any]]:
        out = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                out.append({"url": obj.get("request", {}).get("endpoint") or obj.get("url"), "method": obj.get("request", {}).get("method"), "source": "katana"})
            except json.JSONDecodeError:
                out.append({"url": line, "source": "katana"})
        return out
