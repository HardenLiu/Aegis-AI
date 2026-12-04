"""Unified tool adapter interface."""
import json
import logging
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

_VERSION_RE = re.compile(r"\d+\.\d+")


class ToolNotInstalledError(Exception):
    pass


class ToolTimeoutError(Exception):
    pass


@dataclass
class ToolResult:
    tool_name: str = ""
    command: str = ""
    success: bool = False
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    parsed: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""
    duration_ms: int = 0


class BaseToolAdapter:
    name: str = "base"
    display_name: str = "Base"
    category: str = "generic"
    default_binary: str = ""
    description: str = ""
    version_args: tuple[str, ...] = ("-version",)
    # Product name expected in version output. Guards against an unrelated
    # program occupying the same command name (e.g. the Python ``httpx`` client
    # console script shadowing the ProjectDiscovery httpx scanner). Tools whose
    # banner is just a bare version string leave this empty and are validated
    # by requiring a version-like number instead.
    version_marker: str = ""

    def binary(self, config: dict[str, Any] | None = None) -> str:
        cfg = config or {}
        return cfg.get("binary_path") or self.default_binary

    def check_installed(self, config: dict[str, Any] | None = None) -> bool:
        return shutil.which(self.binary(config)) is not None

    def version_command(self) -> list[str]:
        return [self.default_binary, *self.version_args]

    def run_command(self, args: dict[str, Any], config: dict[str, Any] | None = None) -> list[str]:
        binary = self.binary(config)
        command = self.build_command(args)
        if command:
            command[0] = binary
        return command

    def detect_version(self, config: dict[str, Any] | None = None) -> tuple[bool, str]:
        """Return ``(installed, version)``.

        A binary on PATH is not proof of a working scanner: it may exit non-zero
        or be a different program entirely, so the version command must succeed
        and (when ``version_marker`` is set) mention the expected product.
        """
        binary = self.binary(config)
        if not shutil.which(binary):
            return False, ""
        command = self.version_command()
        command[0] = binary
        try:
            proc = subprocess.run(command, capture_output=True, text=True, timeout=15)
        except Exception:  # noqa: BLE001
            return False, ""
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        if proc.returncode != 0:
            logger.warning("tool %s version check exited %s: %s", self.name, proc.returncode, out[:200])
            return False, out[:200]
        if self.version_marker:
            if self.version_marker.lower() not in out.lower():
                logger.warning("tool %s binary %s is not %s: %s",
                               self.name, binary, self.display_name, out[:200])
                return False, out[:200]
        elif not _VERSION_RE.search(out):
            logger.warning("tool %s version output has no version number: %s", self.name, out[:200])
            return False, out[:200]
        # ProjectDiscovery tools print a multi-line ASCII logo before the
        # version line, so the first line is unusable as a version string.
        for line in out.splitlines():
            if _VERSION_RE.search(line):
                return True, line.strip()[:512]
        return True, out.splitlines()[0][:512] if out else "unknown"

    def build_command(self, args: dict[str, Any]) -> list[str]:
        return [self.default_binary]

    def environment_warnings(self, config: dict[str, Any] | None = None) -> list[str]:
        """Extra checks that a runnable binary alone does not guarantee.

        A tool can be installed yet unable to produce results (missing nuclei
        templates, no raw-socket capability for a SYN port scan). Those must be
        reported, otherwise an empty scan looks like "no vulnerabilities".
        """
        return []

    def parse(self, stdout: str) -> list[dict[str, Any]]:
        return []

    def run(self, args: dict[str, Any], config: dict[str, Any] | None = None, timeout: int = 300) -> ToolResult:
        import time

        binary = self.binary(config)
        if not shutil.which(binary):
            return ToolResult(
                tool_name=self.name, command="", success=False,
                error=f"工具 {self.display_name} 未安装或不可用（未找到二进制 {binary}）",
            )
        cmd = self.run_command(args, config)
        if config and config.get("default_args"):
            extra = [str(a) for a in config["default_args"]]
            cmd = [cmd[0], *extra, *cmd[1:]]
        command = " ".join(cmd)
        logger.info("running tool %s: %s", self.name, command)
        start = time.monotonic()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            stdout, stderr = proc.stdout or "", proc.stderr or ""
            exit_code = proc.returncode
            success = proc.returncode == 0
        except subprocess.TimeoutExpired:
            return ToolResult(tool_name=self.name, command=command, success=False,
                              error=f"工具 {self.display_name} 执行超时（>{timeout}s）",
                              duration_ms=int((time.monotonic() - start) * 1000))
        except Exception as exc:  # noqa: BLE001
            return ToolResult(tool_name=self.name, command=command, success=False,
                              error=f"工具执行失败: {exc}",
                              duration_ms=int((time.monotonic() - start) * 1000))
        parsed: list[dict[str, Any]] = []
        if success:
            try:
                parsed = self.parse(stdout)
            except Exception as exc:  # noqa: BLE001
                logger.warning("parse failed for %s: %s", self.name, exc)
        return ToolResult(
            tool_name=self.name, command=command, success=success, exit_code=exit_code,
            stdout=stdout, stderr=stderr, parsed=parsed,
            error="" if success else (stderr[:500] or f"exit code {exit_code}"),
            duration_ms=int((time.monotonic() - start) * 1000),
        )


def _load_json_or_lines(stdout: str) -> list[dict[str, Any]]:
    out = []
    # Try JSON lines first
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                out.append(obj)
                continue
        except json.JSONDecodeError:
            pass
        out.append({"line": line})
    # Try whole-output JSON
    if not out or all("line" in o for o in out):
        try:
            obj = json.loads(stdout)
            if isinstance(obj, list):
                return [o for o in obj if isinstance(o, dict)]
            if isinstance(obj, dict):
                return [obj]
        except json.JSONDecodeError:
            pass
    return out
