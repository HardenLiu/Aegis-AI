"""HTTP probe client that captures full request/response for evidence."""
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.core.config import settings


# Transport outcome classification. The task requires that "no response" is
# never conflated with an HTTP status code, so every transaction carries an
# explicit outcome rather than only a status_code.
OUTCOME_RESPONSE_RECEIVED = "response_received"
OUTCOME_REDIRECT = "redirect"
OUTCOME_PARSE_ERROR = "parse_error"
OUTCOME_TIMEOUT = "timeout"
OUTCOME_CONNECTION_ERROR = "connection_error"
OUTCOME_REQUEST_ERROR = "request_error"

_HTTPS_REDIRECT_CODES = {301, 302, 303, 307, 308}


@dataclass
class HttpTransaction:
    method: str
    url: str
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    status_code: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    elapsed_ms: int = 0
    error: str = ""
    # V1.1: full evidence context.
    response_url: str = ""
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    outcome: str = OUTCOME_REQUEST_ERROR
    content_type: str = ""
    encoding: str = ""
    content_length: int = 0

    @property
    def body_was_truncated(self) -> bool:
        return len(self.response_body) > settings.EVIDENCE_MAX_BODY_CHARS

    def to_evidence(self, max_body_chars: int | None = None) -> dict[str, Any]:
        cap = max_body_chars if max_body_chars is not None else settings.EVIDENCE_MAX_BODY_CHARS
        resp_truncated = len(self.response_body) > cap
        req_truncated = len(self.request_body) > cap
        return {
            "request": {
                "method": self.method,
                "url": self.url,
                "headers": self.request_headers,
                "body": self.request_body[:cap],
                "body_truncated": req_truncated,
            },
            "response": {
                "status_code": self.status_code,
                "headers": self.response_headers,
                "body": self.response_body[:cap],
                "body_truncated": resp_truncated,
                "body_length": len(self.response_body),
                "content_type": self.content_type,
                "encoding": self.encoding,
                "content_length": self.content_length,
                "url": self.response_url,
            },
            "elapsed_ms": self.elapsed_ms,
            "error": self.error,
            "outcome": self.outcome,
            "redirect_chain": self.redirect_chain,
        }


class ScanHttpClient:
    def __init__(self, timeout: float = 10.0, verify: bool = False):
        self.timeout = timeout
        self.client = httpx.Client(timeout=timeout, verify=verify, follow_redirects=False)

    def close(self) -> None:
        self.client.close()

    def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        data: str | None = None,
        json: Any = None,
    ) -> HttpTransaction:
        tx = HttpTransaction(method=method.upper(), url=url, request_headers=dict(headers or {}))
        if params:
            tx.url = url + ("&" if "?" in url else "?") + "&".join(f"{k}={v}" for k, v in params.items())
        if data is not None:
            tx.request_body = str(data)
        if json is not None:
            import json as _json
            tx.request_body = _json.dumps(json)
        start = time.monotonic()
        try:
            resp = self.client.request(method, url, params=params, headers=headers, data=data, json=json)
            tx.status_code = resp.status_code
            tx.response_headers = dict(resp.headers)
            tx.response_url = str(resp.url)
            tx.content_type = resp.headers.get("content-type", "")
            tx.encoding = (getattr(resp, "encoding", None) or "") or ""
            tx.content_length = len(resp.content)
            try:
                tx.response_body = resp.text
                tx.outcome = OUTCOME_RESPONSE_RECEIVED
            except Exception as exc:  # noqa: BLE001
                # Decode failure is distinct from a transport failure.
                tx.response_body = resp.content.decode("utf-8", errors="replace")
                tx.outcome = OUTCOME_PARSE_ERROR
                tx.error = f"响应解码失败: {exc}"
            if tx.status_code in _HTTPS_REDIRECT_CODES:
                tx.outcome = OUTCOME_REDIRECT
                tx.redirect_chain = [{
                    "status_code": tx.status_code,
                    "url": tx.response_url,
                    "location": tx.response_headers.get("location", ""),
                    "followed": False,
                }]
        except httpx.TimeoutException as exc:
            tx.outcome = OUTCOME_TIMEOUT
            tx.error = str(exc)
        except httpx.ConnectError as exc:
            tx.outcome = OUTCOME_CONNECTION_ERROR
            tx.error = str(exc)
        except Exception as exc:  # noqa: BLE001
            tx.outcome = OUTCOME_REQUEST_ERROR
            tx.error = str(exc)
        tx.elapsed_ms = int((time.monotonic() - start) * 1000)
        return tx

    def get(self, url: str, **kw: Any) -> HttpTransaction:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw: Any) -> HttpTransaction:
        return self.request("POST", url, **kw)
