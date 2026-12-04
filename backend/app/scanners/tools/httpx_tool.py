import json
from typing import Any

from app.scanners.tools.base import BaseToolAdapter
from app.scanners.tools.registry import register


@register
class HttpxToolAdapter(BaseToolAdapter):
    name = "httpx"
    display_name = "httpx"
    category = "http"
    default_binary = "httpx"
    description = "HTTP 探测与指纹"
    version_marker = "Current Version"

    def build_command(self, args: dict[str, Any]) -> list[str]:
        cmd = [self.default_binary, "-u", str(args["target"]), "-silent"]
        if args.get("json", True):
            cmd.append("-json")
        if args.get("title", True):
            cmd.append("-title")
        if args.get("tech_detect", True):
            cmd.append("-tech-detect")
        if args.get("status_code", True):
            cmd.append("-status-code")
        return cmd

    def parse(self, stdout: str) -> list[dict[str, Any]]:
        out = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                out.append({"url": obj.get("url"), "status_code": obj.get("status_code"),
                            "title": obj.get("title"), "tech": obj.get("tech"), "source": "httpx"})
            except json.JSONDecodeError:
                out.append({"url": line, "source": "httpx"})
        return out
