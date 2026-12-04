from typing import Any

from app.scanners.tools.base import BaseToolAdapter
from app.scanners.tools.registry import register


@register
class AmassAdapter(BaseToolAdapter):
    name = "amass"
    display_name = "Amass"
    category = "discovery"
    default_binary = "amass"
    description = "主动/被动子域名枚举"
    version_args = ("-version",)
    # amass -version prints a bare version string ("v5.1.3") on stderr, so it is
    # validated by the generic version-number check instead of a product marker.

    def build_command(self, args: dict[str, Any]) -> list[str]:
        cmd = [self.default_binary, "enum", "-d", str(args["domain"]), "-nocolor"]
        if not args.get("passive", True):
            cmd.append("-active")
        return cmd

    def parse(self, stdout: str) -> list[dict[str, Any]]:
        subs = []
        for l in stdout.splitlines():
            l = l.strip()
            if not l or l.startswith(("[", "OWASP", "amass")):
                continue
            if l.count(".") >= 1:
                subs.append({"subdomain": l, "source": "amass"})
        return subs
