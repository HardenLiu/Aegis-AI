"""Tool adapter registry."""
from app.scanners.tools.base import BaseToolAdapter


_REGISTRY: dict[str, type[BaseToolAdapter]] = {}


def register(cls: type[BaseToolAdapter]) -> type[BaseToolAdapter]:
    _REGISTRY[cls.name] = cls
    return cls


def get_adapter(name: str) -> type[BaseToolAdapter] | None:
    return _REGISTRY.get(name)


def all_adapters() -> list[type[BaseToolAdapter]]:
    return sorted(_REGISTRY.values(), key=lambda c: c.name)


def load_tools() -> None:
    import importlib
    import pkgutil

    import app.scanners.tools as pkg

    for mod in pkgutil.iter_modules(pkg.__path__):
        if mod.name in ("base", "registry"):
            continue
        importlib.import_module(f"app.scanners.tools.{mod.name}")
