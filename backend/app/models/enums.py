"""String constants used for status fields across the domain."""


class UserRole:
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class ProjectStatus:
    ACTIVE = "active"
    ARCHIVED = "archived"


class AssetType:
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    CIDR = "cidr"
    URL = "url"
    HOST = "host"


class AuthStatus:
    PENDING = "pending"
    AUTHORIZED = "authorized"
    EXPIRED = "expired"
    REVOKED = "revoked"


class TaskStatus:
    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanMode:
    PASSIVE = "passive"
    BALANCED = "balanced"
    DEEP = "deep"
    RESEARCH = "research"


class Severity:
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnStatus:
    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    FIXED = "fixed"
    ACCEPTED = "accepted"


class EvidenceKind:
    HTTP_REQUEST = "http_request"
    HTTP_RESPONSE = "http_response"
    HTTP_EXCHANGE = "http_exchange"
    TOOL_OUTPUT = "tool_output"
    OOB = "oob"
    NOTE = "note"
    DNS_EVIDENCE = "dns_evidence"
    TLS_EVIDENCE = "tls_evidence"
    LOG_EVIDENCE = "log_evidence"
    SCREENSHOT = "screenshot"
    FILE_EVIDENCE = "file_evidence"
    CODE_EVIDENCE = "code_evidence"
    VALIDATION_EVIDENCE = "validation_evidence"
    ANALYSIS_EVIDENCE = "analysis_evidence"


class EvidenceClass:
    """原始证据 vs 分析性证据。

    原始证据（raw）来自真实请求/响应/工具输出；分析性证据（analysis）是 AI
    或规则引擎生成的解释，二者不得混同，AI 文本不能伪装成原始证据。
    """

    RAW = "raw"
    ANALYSIS = "analysis"


class EvidenceLevel:
    E0 = "E0"
    E1 = "E1"
    E2 = "E2"
    E3 = "E3"
    E4 = "E4"


class GateStatus:
    """证据门控的最终判定状态，区别于业务漏洞状态（VulnStatus）。"""

    CONFIRMED = "confirmed"
    LIKELY = "likely"
    INCONCLUSIVE = "inconclusive"
    NOT_VULNERABLE = "not_vulnerable"
    BLOCKED = "blocked"
    NOT_APPLICABLE = "not_applicable"


class RelationType:
    """证据与漏洞结论之间的关联类型。"""

    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"
    DERIVES_FROM = "derives_from"


class AgentRunStatus:
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class EndpointStatus:
    """攻击面端点探索状态（渐进：发现 -> 探测 -> 参数化 -> 已检测）。"""

    DISCOVERED = "discovered"
    PROBED = "probed"
    PARAMETERIZED = "parameterized"
    DETECTED = "detected"


class FindingStatus:
    """V1.2 用户可见的发现判定，区别于证据门控 GateStatus 与业务状态 VulnStatus。

    由 gate + verification + reviewer 确定性推导，不允许 AI 自行决定。
    """

    CONFIRMED = "confirmed"
    LIKELY = "likely"
    NEEDS_VERIFICATION = "needs_verification"
    INCONCLUSIVE = "inconclusive"
    FALSE_POSITIVE = "false_positive"
    NOT_REPRODUCED = "not_reproduced"


SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
