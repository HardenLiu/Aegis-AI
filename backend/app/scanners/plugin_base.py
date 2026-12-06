"""Extensible vulnerability plugin framework."""
import importlib
import pkgutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from app.models.enums import Severity
from app.scanners.http_client import ScanHttpClient

MODE_LEVEL = {"passive": 0, "balanced": 1, "deep": 2, "research": 3}


@dataclass
class Target:
    url: str = ""
    host: str = ""
    port: int = 0
    scheme: str = "http"
    asset_id: int | None = None

    @property
    def base_url(self) -> str:
        return self.url.rstrip("/")

    @property
    def origin(self) -> str:
        netloc = self.host or ""
        default_port = (self.scheme == "http" and self.port == 80) or (self.scheme == "https" and self.port == 443)
        if self.port and not default_port:
            netloc = f"{netloc}:{self.port}"
        return f"{self.scheme}://{netloc}"

    def to_dict(self) -> dict[str, Any]:
        return {"url": self.url, "host": self.host, "port": self.port, "scheme": self.scheme}


@dataclass
class Finding:
    plugin_id: str
    plugin_name: str
    title: str
    category: str
    severity: str = Severity.MEDIUM
    confidence: float = 0.5
    url: str = ""
    parameter: str = ""
    method: str = "GET"
    description: str = ""
    impact: str = ""
    remediation: str = ""
    cwe_id: str = ""
    cve_id: str = ""
    evidence: list[dict[str, Any]] = field(default_factory=list)
    raw_data: dict[str, Any] = field(default_factory=dict)
    asset_id: int | None = None


@dataclass
class PluginContext:
    mode: str = "balanced"
    policy: dict[str, Any] = field(default_factory=dict)
    oob_callback_url: str | None = None


class BaseVulnerabilityPlugin(ABC):
    id: str = "base"
    name: str = "Base"
    category: str = "generic"
    severity: str = Severity.MEDIUM
    cwe_id: str = ""
    description: str = ""
    active: bool = False
    min_mode_level: int = MODE_LEVEL["passive"]
    # V1.1 evidence capability flags.
    captures_baseline: bool = False
    provides_indicator: bool = False

    def applicable(self, target: Target) -> bool:
        return bool(target.url)

    def run(self, target: Target, ctx: PluginContext, http: ScanHttpClient) -> list[Finding]:
        return []


_PLUGIN_REGISTRY: dict[str, type[BaseVulnerabilityPlugin]] = {}


def register(cls: type[BaseVulnerabilityPlugin]) -> type[BaseVulnerabilityPlugin]:
    _PLUGIN_REGISTRY[cls.id] = cls
    return cls


def get_plugin(plugin_id: str) -> type[BaseVulnerabilityPlugin] | None:
    return _PLUGIN_REGISTRY.get(plugin_id)


def all_plugins() -> list[type[BaseVulnerabilityPlugin]]:
    return list(_PLUGIN_REGISTRY.values())


def available_plugins_for_mode(mode: str, authorized: bool) -> list[type[BaseVulnerabilityPlugin]]:
    level = MODE_LEVEL.get(mode, 1)
    out = []
    for cls in all_plugins():
        if cls.min_mode_level > level:
            continue
        if cls.active and not authorized:
            continue
        out.append(cls)
    return out


def load_plugins() -> None:
    import app.scanners.plugins as pkg

    for mod in pkgutil.iter_modules(pkg.__path__):
        importlib.import_module(f"app.scanners.plugins.{mod.name}")
