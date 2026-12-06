"""Detection Strategy Engine (V1.2).

Detection strategies are context-driven abstractions that sit above plugins.
A strategy declares its required input, risk level, side effects, authorization
requirement, evidence requirements, validation criteria and failure conditions,
and maps to one or more concrete plugins. The scan engine selects strategies
(not plugins) based on endpoint context + mode + authorization + risk gate.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

MODE_LEVEL = {"passive": 0, "balanced": 1, "deep": 2, "research": 3}


@dataclass(frozen=True)
class DetectionStrategy:
    id: str
    category: str
    name: str
    description: str
    required_inputs: tuple[str, ...] = ()
    risk_level: str = "low"           # low | medium | high
    risk_description: str = ""
    authorization_required: bool = True
    mode_level: int = 1               # minimum mode level (passive=0 .. research=3)
    side_effects: tuple[str, ...] = ()
    stop_conditions: tuple[str, ...] = ()
    evidence_requirements: tuple[str, ...] = ()
    validation_criteria: dict[str, Any] = field(default_factory=dict)
    failure_conditions: tuple[str, ...] = ()
    plugin_ids: tuple[str, ...] = ()
    input_mutations: tuple[str, ...] = ()


STRATEGIES: tuple[DetectionStrategy, ...] = (
    DetectionStrategy(
        id="sqli-error-based",
        category="injection",
        name="SQL 注入（错误回显）",
        description="基于错误回显的 SQL 注入检测（非破坏性）。",
        required_inputs=("parameter",),
        risk_level="low",
        risk_description="发送带引号/类型转换载荷，触发数据库错误回显。",
        authorization_required=True,
        mode_level=1,
        side_effects=("可能触发目标错误日志",),
        stop_conditions=("目标返回 429/503 或连接被拒时停止",),
        evidence_requirements=("请求/响应", "数据库错误特征", "基线对比"),
        validation_criteria={"must_contain_error": True, "differs_from_baseline": True},
        failure_conditions=("无错误回显", "响应与基线一致", "WAF 拦截"),
        plugin_ids=("sql-injection",),
        input_mutations=("'", '"', "') OR ('1'='1"),
    ),
    DetectionStrategy(
        id="sqli-boolean-based",
        category="injection",
        name="SQL 注入（布尔盲注）",
        description="布尔盲注，对比真假条件响应差异。",
        required_inputs=("parameter",),
        risk_level="low",
        authorization_required=True,
        mode_level=2,
        side_effects=("多次条件请求",),
        stop_conditions=("响应差异不可区分时放弃",),
        evidence_requirements=("真假条件响应差异",),
        validation_criteria={"boolean_differential": True},
        failure_conditions=("无差异",),
        plugin_ids=("sql-injection",),
        input_mutations=(" AND 1=1", " AND 1=2"),
    ),
    DetectionStrategy(
        id="sqli-time-based",
        category="injection",
        name="SQL 注入（时间盲注）",
        description="时间盲注，检测延迟差异（仅在 DEEP/RESEARCH 下）。",
        required_inputs=("parameter",),
        risk_level="low",
        authorization_required=True,
        mode_level=2,
        side_effects=("引入可测量的时间延迟",),
        stop_conditions=("超出测试窗口或延迟不可控时停止",),
        evidence_requirements=("时间差异",),
        validation_criteria={"timing_differential": True},
        failure_conditions=("无延迟差异",),
        plugin_ids=("sql-injection",),
        input_mutations=("' AND SLEEP(3)--",),
    ),
    DetectionStrategy(
        id="command-injection",
        category="injection",
        name="OS 命令注入",
        description="命令注入检测（使用无害回显载荷）。",
        required_inputs=("parameter",),
        risk_level="medium",
        risk_description="发送命令分隔符 + 无害回显载荷。",
        authorization_required=True,
        mode_level=1,
        side_effects=("在目标上执行无害命令",),
        stop_conditions=("检测到明显服务影响时立即停止",),
        evidence_requirements=("命令回显", "基线对比"),
        validation_criteria={"command_output_observed": True},
        failure_conditions=("无回显",),
        plugin_ids=("command-injection",),
        input_mutations=("; id", "| id", "`id`"),
    ),
    DetectionStrategy(
        id="ssrf-oob",
        category="ssrf",
        name="SSRF（带外验证）",
        description="SSRF 检测，优先使用受控 OOB 回调。",
        required_inputs=("parameter", "callback_url"),
        risk_level="medium",
        authorization_required=True,
        mode_level=1,
        side_effects=("目标向受控回调地址发起请求",),
        stop_conditions=("无 OOB 回调能力时仅做回显分析",),
        evidence_requirements=("OOB 回调记录", "回显差异"),
        validation_criteria={"oob_callback_received": True},
        failure_conditions=("无回调",),
        plugin_ids=("ssrf",),
        input_mutations=("http://127.0.0.1", "http://<callback>"),
    ),
    DetectionStrategy(
        id="xss-reflected",
        category="xss",
        name="反射型 XSS",
        description="反射型 XSS 检测。",
        required_inputs=("parameter",),
        risk_level="low",
        authorization_required=True,
        mode_level=1,
        side_effects=(),
        evidence_requirements=("反射上下文",),
        validation_criteria={"reflection_observed": True},
        failure_conditions=("无反射",),
        plugin_ids=("xss",),
        input_mutations=("<script>", "\"><img src=x>"),
    ),
    DetectionStrategy(
        id="ssti",
        category="injection",
        name="服务端模板注入（SSTI）",
        description="SSTI 检测。",
        required_inputs=("parameter",),
        risk_level="medium",
        authorization_required=True,
        mode_level=1,
        side_effects=(),
        evidence_requirements=("模板求值特征",),
        validation_criteria={"template_evaluation_observed": True},
        failure_conditions=("无求值",),
        plugin_ids=("ssti",),
        input_mutations=("{{7*7}}", "${7*7}"),
    ),
    DetectionStrategy(
        id="xxe",
        category="injection",
        name="XML 外部实体（XXE）",
        description="XXE 检测（仅对 XML 接口）。",
        required_inputs=("xml_body",),
        risk_level="medium",
        authorization_required=True,
        mode_level=1,
        side_effects=(),
        evidence_requirements=("实体展开特征",),
        validation_criteria={"entity_expansion_observed": True},
        failure_conditions=("无展开",),
        plugin_ids=("xxe",),
    ),
    DetectionStrategy(
        id="path-traversal",
        category="path-traversal",
        name="路径穿越",
        description="路径穿越检测（只读无害文件）。",
        required_inputs=("path_parameter",),
        risk_level="low",
        authorization_required=True,
        mode_level=1,
        side_effects=(),
        evidence_requirements=("文件内容回显",),
        validation_criteria={"file_content_observed": True},
        failure_conditions=("无回显",),
        plugin_ids=("path-traversal",),
        input_mutations=("../../etc/passwd",),
    ),
    DetectionStrategy(
        id="idor",
        category="authorization",
        name="不安全的直接对象引用（IDOR）",
        description="IDOR 检测（相邻资源对象访问）。",
        required_inputs=("resource_parameter",),
        risk_level="medium",
        authorization_required=True,
        mode_level=1,
        side_effects=("读取相邻对象",),
        stop_conditions=("不跨租户/不读取他人数据",),
        evidence_requirements=("对象差异",),
        validation_criteria={"cross_object_access": True},
        failure_conditions=("无差异",),
        plugin_ids=("idor",),
    ),
    DetectionStrategy(
        id="security-misconfiguration",
        category="misconfiguration",
        name="安全配置错误",
        description="敏感文件/头缺失/错误页信息泄露。",
        required_inputs=(),
        risk_level="low",
        authorization_required=True,
        mode_level=1,
        side_effects=(),
        evidence_requirements=("配置特征",),
        validation_criteria={"misconfig_marker_observed": True},
        failure_conditions=("无特征",),
        plugin_ids=("misconfiguration",),
    ),
    DetectionStrategy(
        id="exposed-services",
        category="exposed-services",
        name="暴露服务",
        description="暴露的管理/调试接口识别（被动）。",
        required_inputs=(),
        risk_level="low",
        authorization_required=False,
        mode_level=0,
        side_effects=(),
        evidence_requirements=("服务特征",),
        validation_criteria={"exposure_marker_observed": True},
        failure_conditions=("无特征",),
        plugin_ids=("exposed-services",),
    ),
    DetectionStrategy(
        id="api-security",
        category="api",
        name="API 安全",
        description="API 未授权访问/版本泄露。",
        required_inputs=(),
        risk_level="low",
        authorization_required=True,
        mode_level=1,
        side_effects=(),
        evidence_requirements=("API 特征",),
        validation_criteria={"api_misconfig_observed": True},
        failure_conditions=("无特征",),
        plugin_ids=("api-security",),
    ),
    DetectionStrategy(
        id="known-cve",
        category="known-cve",
        name="已知 CVE",
        description="基于指纹的已知 CVE 匹配（被动）。",
        required_inputs=("technology_fingerprint",),
        risk_level="low",
        authorization_required=False,
        mode_level=0,
        side_effects=(),
        evidence_requirements=("指纹匹配",),
        validation_criteria={"fingerprint_matched": True},
        failure_conditions=("无匹配",),
        plugin_ids=("known-cve",),
    ),
    DetectionStrategy(
        id="file-upload",
        category="file-upload",
        name="文件上传",
        description="文件上传检测（仅 RESEARCH + 允许破坏性）。",
        required_inputs=("upload_form",),
        risk_level="high",
        risk_description="上传无害标记文件验证。",
        authorization_required=True,
        mode_level=3,
        side_effects=("写入临时文件",),
        stop_conditions=("仅上传无害标记文件，不植入持久化程序",),
        evidence_requirements=("上传回显",),
        validation_criteria={"upload_accepted": True},
        failure_conditions=("无上传接口",),
        plugin_ids=("file-upload",),
    ),
    DetectionStrategy(
        id="auth-issues",
        category="authentication",
        name="认证问题",
        description="认证绕过/弱会话检测。",
        required_inputs=(),
        risk_level="medium",
        authorization_required=True,
        mode_level=1,
        side_effects=(),
        evidence_requirements=("认证差异",),
        validation_criteria={"auth_bypass_observed": True},
        failure_conditions=("无差异",),
        plugin_ids=("authentication",),
    ),
)


_STRATEGY_MAP: dict[str, DetectionStrategy] = {s.id: s for s in STRATEGIES}
_CATEGORY_MAP: dict[str, list[DetectionStrategy]] = {}
for _s in STRATEGIES:
    _CATEGORY_MAP.setdefault(_s.category, []).append(_s)


def get_strategy(strategy_id: str) -> DetectionStrategy | None:
    return _STRATEGY_MAP.get(strategy_id)


def strategies_for_category(category: str) -> list[DetectionStrategy]:
    return list(_CATEGORY_MAP.get(category, []))


def strategies_for_mode(mode: str) -> list[DetectionStrategy]:
    level = MODE_LEVEL.get(mode, 1)
    return [s for s in STRATEGIES if s.mode_level <= level]


def strategy_plugin_ids(strategies: list[DetectionStrategy]) -> list[str]:
    """Flatten strategy -> plugin ids, preserving order and de-duplicating."""
    seen: set[str] = set()
    out: list[str] = []
    for s in strategies:
        for pid in s.plugin_ids:
            if pid not in seen:
                seen.add(pid)
                out.append(pid)
    return out


def select_strategies(
    mode: str,
    authorized: bool,
    endpoint_params: list[dict[str, Any]] | None = None,
    has_oob: bool = False,
    allow_destructive: bool = False,
    max_risk_level: str = "critical",
) -> list[DetectionStrategy]:
    """Select applicable strategies for an endpoint given mode + authorization + context.

    Ordering: highest risk first (within a mode level), then category grouping.
    Strategies whose risk level exceeds ``max_risk_level`` (risk gate) are dropped.
    """
    level = MODE_LEVEL.get(mode, 1)
    endpoint_params = endpoint_params or []
    risk_rank = {"high": 3, "medium": 2, "low": 1}
    ceiling = risk_rank.get(max_risk_level, 4)

    selected: list[DetectionStrategy] = []
    for s in STRATEGIES:
        if s.mode_level > level:
            continue
        if s.authorization_required and not authorized:
            continue
        if risk_rank.get(s.risk_level, 1) > ceiling:
            continue
        if s.id == "file-upload" and not allow_destructive:
            continue
        selected.append(s)
    selected.sort(key=lambda s: (-risk_rank.get(s.risk_level, 0), s.category))
    return selected
