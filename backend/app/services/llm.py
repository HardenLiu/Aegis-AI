import json
import logging
import re
import time
from typing import Any, Optional

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)


class LLMError(Exception):
    pass


class LLMUsage:
    def __init__(self, prompt_tokens: int = 0, completion_tokens: int = 0, total_tokens: int = 0):
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.total_tokens = total_tokens


class LLMResult:
    def __init__(self, text: str, usage: LLMUsage, model: str, raw: dict[str, Any] | None = None):
        self.text = text
        self.usage = usage
        self.model = model
        self.raw = raw or {}


def _approx_tokens(text: str) -> int:
    # Rough heuristic: ~4 chars per token for CJK/English mixed.
    return max(1, len(text) // 4)


class LLMClient:
    """OpenAI-compatible chat completions client with retry and token accounting."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout: int | None = None,
        max_retries: int | None = None,
    ):
        self.base_url = (base_url or settings.OPENAI_BASE_URL).rstrip("/")
        self.api_key = api_key or settings.OPENAI_API_KEY or ""
        self.model = model or settings.DEFAULT_MODEL
        self.timeout = timeout or settings.LLM_TIMEOUT_SECONDS
        self.max_retries = max_retries if max_retries is not None else settings.LLM_MAX_RETRIES

    def _endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        if self.base_url.endswith("/v1"):
            return self.base_url + "/chat/completions"
        return self.base_url + "/v1/chat/completions"

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}

    def complete(
        self,
        messages: list[dict[str, str]],
        temperature: float = 0.2,
        max_tokens: int | None = None,
        response_format: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> LLMResult:
        attempts = self.max_retries + 1
        last_exc: LLMError | None = None
        for attempt in range(attempts):
            try:
                return self._complete_once(messages, temperature, max_tokens, response_format, **kwargs)
            except LLMError as exc:
                last_exc = exc
                logger.warning("LLM call attempt %d/%d failed: %s", attempt + 1, attempts, exc)
                if attempt < attempts - 1:
                    time.sleep(min(2 ** attempt, 10))
        assert last_exc is not None
        raise last_exc

    def _complete_once(
        self,
        messages: list[dict[str, str]],
        temperature: float = 0.2,
        max_tokens: int | None = None,
        response_format: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> LLMResult:
        if not self.api_key:
            raise LLMError("未配置 API Key，无法调用模型")

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
        }
        if max_tokens:
            payload["max_tokens"] = max_tokens
        if response_format:
            payload["response_format"] = response_format
        payload.update(kwargs)

        start = time.monotonic()
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(self._endpoint(), headers=self._headers(), json=payload)
        except httpx.HTTPError as exc:
            raise LLMError(f"网络错误: {exc}") from exc

        if resp.status_code >= 400:
            body = resp.text[:500]
            raise LLMError(f"模型接口返回 {resp.status_code}: {body}")

        data = resp.json()
        try:
            text = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError) as exc:
            raise LLMError(f"响应结构异常: {data}") from exc

        usage_raw = data.get("usage") or {}
        usage = LLMUsage(
            prompt_tokens=usage_raw.get("prompt_tokens", _approx_tokens(str(messages))),
            completion_tokens=usage_raw.get("completion_tokens", _approx_tokens(text)),
            total_tokens=usage_raw.get("total_tokens", _approx_tokens(str(messages) + text)),
        )
        logger.info("LLM call model=%s tokens=%s took=%.2fs", self.model, usage.total_tokens, time.monotonic() - start)
        return LLMResult(text=text, usage=usage, model=self.model, raw=data)

    def complete_json(
        self,
        messages: list[dict[str, str]],
        temperature: float = 0.0,
        **kwargs: Any,
    ) -> tuple[dict[str, Any], LLMResult]:
        result = self.complete(messages, temperature=temperature, **kwargs)
        parsed = extract_json(result.text)
        if parsed is None:
            raise LLMError("无法从模型输出中解析 JSON")
        return parsed, result


def extract_json(text: str) -> Optional[dict[str, Any]]:
    """Best-effort extraction of a JSON object from free-form model output."""
    if not text:
        return None
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass
    # Find first { and last }
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return None
    candidate = stripped[start : end + 1]
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        pass
    # fallback: try extracting fenced json block
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            return None
    return None


def build_messages(system: str, user: str) -> list[dict[str, str]]:
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]
