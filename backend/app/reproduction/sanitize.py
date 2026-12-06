"""Redaction helpers for reproduction packages."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

SENSITIVE_HEADERS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "proxy-authorization", "x-csrf-token", "x-xsrf-token",
}
SENSITIVE_PARAMS = {
    "password", "passwd", "secret", "token", "api_key", "apikey", "api-key",
    "auth", "authorization", "session", "sessionid", "jwt", "credential",
    "access_token", "refresh_token", "client_secret", "private_key",
}
SENSITIVE_KEYS = SENSITIVE_PARAMS | {"cookie", "set-cookie", "ssn", "card", "cvv"}

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"\b(?:\+?\d[\d\- ().]{7,})\b")


def _redact_text(text: str) -> str:
    text = _EMAIL_RE.sub("[EMAIL]", text)
    text = _PHONE_RE.sub("[PHONE]", text)
    return text


def sanitize_headers(headers: dict[str, Any] | None) -> dict[str, Any]:
    if not headers:
        return {}
    out: dict[str, Any] = {}
    for k, v in headers.items():
        if str(k).lower() in SENSITIVE_HEADERS:
            out[k] = REDACTED
        else:
            out[k] = v
    return out


def sanitize_url(url: str) -> str:
    parts = urlsplit(url)
    pairs = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if k.lower() in SENSITIVE_PARAMS:
            pairs.append((k, REDACTED))
        else:
            pairs.append((k, v))
    query = urlencode(pairs)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def sanitize_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_KEYS:
                out[k] = REDACTED
            else:
                out[k] = sanitize_json(v)
        return out
    if isinstance(obj, list):
        return [sanitize_json(x) for x in obj]
    if isinstance(obj, str):
        return _redact_text(obj)
    return obj


def sanitize_request(request: dict[str, Any] | None) -> dict[str, Any]:
    if not request:
        return {}
    out: dict[str, Any] = {}
    if "url" in request:
        out["url"] = sanitize_url(str(request["url"]))
    if "headers" in request:
        out["headers"] = sanitize_headers(request.get("headers"))
    if "body" in request:
        out["body"] = sanitize_json(request.get("body"))
    for k, v in request.items():
        if k not in ("url", "headers", "body"):
            out[k] = sanitize_json(v)
    return out


def sanitize_response(response: dict[str, Any] | None) -> dict[str, Any]:
    if not response:
        return {}
    out: dict[str, Any] = {}
    if "headers" in response:
        out["headers"] = sanitize_headers(response.get("headers"))
    if "body" in response:
        body = response.get("body")
        out["body"] = _redact_text(body) if isinstance(body, str) else sanitize_json(body)
    for k, v in response.items():
        if k not in ("headers", "body"):
            out[k] = sanitize_json(v)
    return out
