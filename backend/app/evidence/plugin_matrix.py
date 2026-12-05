"""Plugin evidence capability matrix.

The matrix is derived from the registered plugin classes, so it cannot drift
from the code. Each profile states whether a plugin captures a baseline response
(useful for differential/contradiction analysis) and whether it records a stable
``indicator`` in ``raw_data`` (useful for verification replay confirmation).
"""
from app.scanners.plugin_base import MODE_LEVEL, all_plugins, load_plugins


def _mode_label(level: int) -> str:
    for name, lvl in MODE_LEVEL.items():
        if lvl == level:
            return name
    return "passive"


def plugin_evidence_profiles() -> list[dict]:
    load_plugins()
    return [
        {
            "id": cls.id,
            "name": cls.name,
            "category": cls.category,
            "severity": cls.severity,
            "active": cls.active,
            "min_mode": _mode_label(cls.min_mode_level),
            "captures_baseline": cls.captures_baseline,
            "provides_indicator": cls.provides_indicator,
        }
        for cls in sorted(all_plugins(), key=lambda c: c.id)
    ]


def get_plugin_profile(plugin_id: str) -> dict | None:
    for p in plugin_evidence_profiles():
        if p["id"] == plugin_id:
            return p
    return None
