"""Probe governance (V1.3): authorization scope, exclusion rules, budget, risk gates.

Every active probe must pass four checks before it runs:

1. Authorization scope — the target asset is explicitly authorized and in-scope.
2. Exclusion rules — the URL does not match any host/path/param/suffix/regex rule.
3. Risk gate — the detection's risk level is at or below the policy ceiling.
4. Budget — the round/request budget has not been exhausted.

This module is deliberately free of DB dependencies so it can be unit-tested
in isolation; the scan engine feeds it policy configuration + per-probe facts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlparse

RISK_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

EXCLUSION_TYPES = ("host", "path", "param", "suffix", "regex")


@dataclass
class ProbeDecision:
    allowed: bool
    reason: str
    risk_level: str = "low"


def is_excluded(url: str, exclusions: list[dict] | None) -> tuple[bool, str]:
    """Return (excluded, reason) for a URL against exclusion rules."""
    if not exclusions:
        return False, ""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    params = {k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)}

    for rule in exclusions:
        t = rule.get("type")
        value = (rule.get("value") or "").strip()
        if not value:
            continue
        if t == "host":
            if host == value.lower() or host.endswith("." + value.lower()):
                return True, f"命中主机排除规则：{value}"
        elif t == "path":
            if path == value or path.startswith(value.rstrip("/") + "/") or path.startswith(value):
                return True, f"命中路径排除规则：{value}"
        elif t == "param":
            if value in params:
                return True, f"命中参数排除规则：{value}"
        elif t == "suffix":
            if path.endswith(value):
                return True, f"命中后缀排除规则：{value}"
        elif t == "regex":
            try:
                if re.search(value, url):
                    return True, f"命中正则排除规则：{value}"
            except re.error:
                continue
    return False, ""


def risk_gate_allows(risk_level: str, risk_gate: dict | None) -> tuple[bool, str]:
    """Return (allowed, reason) for a detection's risk level against the gate."""
    gate = risk_gate or {}
    ceiling = gate.get("max_risk_level", "critical")
    if RISK_RANK.get(risk_level, 1) > RISK_RANK.get(ceiling, 4):
        return False, f"风险等级 {risk_level} 超过门禁上限 {ceiling}"
    return True, ""


def authorize_probe(
    *,
    authorized: bool,
    in_scope: bool,
    url: str,
    risk_level: str,
    exclusions: list[dict] | None = None,
    risk_gate: dict | None = None,
) -> ProbeDecision:
    """Gate a single active probe. Returns a decision with a human-readable reason."""
    if not in_scope:
        return ProbeDecision(False, "目标超出授权范围", risk_level)
    if not authorized:
        return ProbeDecision(False, "资产未获授权，禁止主动探测", risk_level)
    excluded, reason = is_excluded(url, exclusions)
    if excluded:
        return ProbeDecision(False, reason, risk_level)
    allowed, reason = risk_gate_allows(risk_level, risk_gate)
    if not allowed:
        return ProbeDecision(False, reason, risk_level)
    return ProbeDecision(True, "通过治理检查", risk_level)
