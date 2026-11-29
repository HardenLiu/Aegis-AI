"""HTTP probe client that captures full request/response for evidence."""
import time
from dataclasses import dataclass, field
from typing import Any

import httpx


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

    def to_evidence(self) -> dict[str, Any]:
        return {
            "request": {
                "method": self.method,
                "url": self.url,
                "headers": self.request_headers,
                "body": self.request_body[:10000],
            },
            "response": {
                "status_code": self.status_code,
                "headers": self.response_headers,
                "body": self.response_body[:10000],
            },
            "elapsed_ms": self.elapsed_ms,
            "error": self.error,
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
            tx.response_body = resp.text
        except Exception as exc:  # noqa: BLE001
            tx.error = str(exc)
        tx.elapsed_ms = int((time.monotonic() - start) * 1000)
        return tx

    def get(self, url: str, **kw: Any) -> HttpTransaction:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw: Any) -> HttpTransaction:
        return self.request("POST", url, **kw)
