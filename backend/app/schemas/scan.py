from datetime import datetime
from typing import Any
import ipaddress
import re
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_HOSTNAME = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")


def classify_target(raw: str) -> tuple[str, str]:
    """Map a user-typed target to (asset_type, normalized_value).

    Operators type what they know -- ``example.com``, ``10.0.0.5``,
    ``10.0.0.0/24`` or a full URL -- so the type is inferred instead of being
    demanded up front. Anything that is not a valid IP/CIDR/URL must be a
    hostname, otherwise it is rejected rather than silently scanned as junk.
    """
    value = raw.strip()
    if not value:
        raise ValueError("目标不能为空")
    if "://" in value:
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"无效的 URL: {value}")
        return "url", value
    if any(c in value for c in " \t/?#"):
        if "/" in value:
            try:
                return "cidr", str(ipaddress.ip_network(value, strict=False))
            except ValueError:
                pass
        raise ValueError(f"无效的目标: {value}")
    try:
        return "ip", str(ipaddress.ip_address(value))
    except ValueError:
        pass
    host = value.lower().rstrip(".")
    if not _HOSTNAME.match(host) or not _HOST_LABEL.match(host.split(".")[0]):
        raise ValueError(f"无效的域名或 IP: {value}")
    return "domain", host


class ScanPolicyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    mode: str = "balanced"
    enabled_plugins: list[str] = []
    max_concurrency: int = 10
    rate_limit_rps: float = 5.0
    timeout_seconds: int = 300
    allow_destructive: bool = False
    stop_on_critical: bool = False
    description: str = ""


class ScanPolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    mode: str
    enabled_plugins: list[str]
    max_concurrency: int
    rate_limit_rps: float
    timeout_seconds: int
    allow_destructive: bool
    stop_on_critical: bool
    description: str


class TargetAuthorization(BaseModel):
    """Explicit, attested permission to actively test the targets in this task.

    Active plugins are refused for assets with no authorization record, so this
    must stay an opt-in affirmation rather than a default. The attestation is
    stored per asset and audited, which keeps the authorization trail intact.
    """

    confirmed: bool = False
    authorized_by: str = Field(default="", max_length=128)
    scope: str = Field(default="", max_length=512)
    notes: str = ""


class ScanTaskCreate(BaseModel):
    project_id: int
    name: str = ""
    mode: str = "balanced"
    policy_id: int | None = None
    target_assets: list[int] = []
    # Free-typed targets (domain / IP / CIDR / URL). They are persisted as
    # project assets on creation so discovery, authorization checks and results
    # all key off a real asset row -- a bare string has no id to attribute
    # findings or evidence to.
    targets: list[str] = []
    authorization: TargetAuthorization = TargetAuthorization()
    plugins: list[str] | None = None

    @field_validator("targets")
    @classmethod
    def _validate_targets(cls, v: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in v:
            _, value = classify_target(raw)
            if value not in cleaned:
                cleaned.append(value)
        return cleaned


class ScanTaskOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    policy_id: int | None
    name: str
    mode: str
    status: str
    target_assets: list[Any]
    progress: float
    started_at: datetime | None
    finished_at: datetime | None
    created_by: int
    error_message: str
    summary: dict[str, Any]
    created_at: datetime
    updated_at: datetime
