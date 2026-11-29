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
    TOOL_OUTPUT = "tool_output"
    OOB = "oob"
    NOTE = "note"


class AgentRunStatus:
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
