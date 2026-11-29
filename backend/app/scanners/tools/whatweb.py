import json
from typing import Any

from app.scanners.tools.base import BaseToolAdapter
from app.scanners.tools.registry import register


@register
class WhatWebAdapter(BaseToolAdapter):
    name = "whatweb"
    display_name = "WhatWeb"
    category = "fingerprint"
    default_binary = "whatweb"
    description = "Web 指纹识别"

    def build_command(self, args: dict[str, Any]) -> list[str]:
        cmd = [self.default_binary, str(args["target"])]
        if args.get("json", True):
            cmd += ["--log-json", "/dev/stdout"]
        if args.get("aggression", 1):
            cmd += ["-a", str(args["aggression"])]
        return cmd

    def parse(self, stdout: str) -> list[dict[str, Any]]:
        out = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                for target, info in obj.items():
                    out.append({"target": target, "plugins": info.get("plugins", {}), "source": "whatweb"})
            except json.JSONDecodeError:
                out.append({"line": line, "source": "whatweb"})
        return out
