import json
from typing import Any

from app.scanners.tools.base import BaseToolAdapter
from app.scanners.tools.registry import register


@register
class NucleiAdapter(BaseToolAdapter):
    name = "nuclei"
    display_name = "Nuclei"
    category = "vulnerability"
    default_binary = "nuclei"
    description = "模板化漏洞扫描"
    version_args = ("-version",)

    def build_command(self, args: dict[str, Any]) -> list[str]:
        cmd = [self.default_binary, "-u", str(args["target"]), "-silent", "-jsonl"]
        if args.get("severity"):
            cmd += ["-severity", args["severity"]]
        if args.get("tags"):
            cmd += ["-tags", args["tags"]]
        return cmd

    def parse(self, stdout: str) -> list[dict[str, Any]]:
        out = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                info = obj.get("info", {})
                out.append({
                    "template_id": obj.get("template-id"),
                    "name": info.get("name"),
                    "severity": info.get("severity"),
                    "matched": obj.get("matched-at"),
                    "source": "nuclei",
                })
            except json.JSONDecodeError:
                out.append({"line": line, "source": "nuclei"})
        return out
