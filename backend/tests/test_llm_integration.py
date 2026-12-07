"""PHASE 6：LLM 客户端与 Reviewer Agent 的模型集成验证。

注意：这里用「本地 OpenAI 兼容 HTTP 端点」验证真实代码路径（HTTP 往返、
响应解析、JSON 抽取、重试、token 记账），并非伪造真实模型结果。真实
DeepSeek/OpenAI 调用因缺少 API Key 标记为 NOT VERIFIED（见 PHASE 报告）。
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.agents.reviewer_agent import ReviewerAgent
from app.evidence.gate import gate_vulnerability
from app.models.ai import ModelConfig
from app.models.vulnerability import Evidence, Vulnerability
from app.services.llm import LLMClient, LLMError, extract_json


class _OpenAICompatHandler(BaseHTTPRequestHandler):
    # class-level mutable state, set by the fixture
    responses = []  # list of (status_code, body_dict)
    requests_seen = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.requests_seen.append({"path": self.path, "body": body.decode("utf-8", "replace")})
        if self.responses:
            status, payload = self.responses.pop(0)
        else:
            status, payload = 200, {
                "choices": [{"message": {"content": '{"opinion": "证据充分，建议确认", "confidence": 0.9}'}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            }
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture()
def openai_server():
    _OpenAICompatHandler.responses = []
    _OpenAICompatHandler.requests_seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _OpenAICompatHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    yield base
    srv.shutdown()


def _client(base, **kw):
    return LLMClient(base_url=base, api_key="test-key", model="test-model", max_retries=2, **kw)


# --- extract_json ---
def test_extract_json_plain():
    assert extract_json('{"a": 1}') == {"a": 1}


def test_extract_json_fenced():
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}


def test_extract_json_surrounded_text():
    assert extract_json('前缀 {"a": 1} 后缀') == {"a": 1}


def test_extract_json_invalid_returns_none():
    assert extract_json("not json at all") is None


# --- LLMClient 成功 + token 记账 ---
def test_llm_complete_success_and_usage(openai_server):
    _OpenAICompatHandler.responses = [(200, {
        "choices": [{"message": {"content": "OK"}}],
        "usage": {"prompt_tokens": 11, "completion_tokens": 2, "total_tokens": 13},
    })]
    result = _client(openai_server).complete([{"role": "user", "content": "hi"}])
    assert result.text == "OK"
    assert result.usage.prompt_tokens == 11
    assert result.usage.total_tokens == 13
    assert _OpenAICompatHandler.requests_seen[0]["path"] == "/v1/chat/completions"


def test_llm_complete_json(openai_server):
    parsed, result = _client(openai_server).complete_json([{"role": "user", "content": "x"}])
    assert parsed["opinion"]
    assert result.usage.total_tokens == 15


# --- 重试：500 两次后成功 ---
def test_llm_retry_on_5xx(openai_server):
    _OpenAICompatHandler.responses = [
        (500, {"error": "temporary"}),
        (500, {"error": "temporary"}),
        (200, {"choices": [{"message": {"content": "recovered"}}], "usage": {"total_tokens": 1}}),
    ]
    result = _client(openai_server).complete([{"role": "user", "content": "hi"}])
    assert result.text == "recovered"
    assert len(_OpenAICompatHandler.requests_seen) == 3


def test_llm_max_retries_zero_is_single_attempt(openai_server):
    """max_retries=0 must mean a single attempt (fail-fast for scan agents)."""
    _OpenAICompatHandler.responses = [(500, {"error": "boom"})]
    client = LLMClient(base_url=openai_server, api_key="test-key", model="test-model", max_retries=0)
    with pytest.raises(LLMError):
        client.complete([{"role": "user", "content": "hi"}])
    assert len(_OpenAICompatHandler.requests_seen) == 1


# --- 错误处理 ---
def test_llm_missing_api_key_raises():
    with pytest.raises(LLMError):
        LLMClient(base_url="http://x", api_key="", model="m").complete([{"role": "user", "content": "x"}])


def test_llm_4xx_raises(openai_server):
    _OpenAICompatHandler.responses = [(400, {"error": "bad request"})] * 5
    with pytest.raises(LLMError):
        _client(openai_server).complete([{"role": "user", "content": "x"}])


# --- Reviewer Agent：确定性决策 + 可选 LLM 意见 ---
def _make_vuln(db, confidence=0.9):
    v = Vulnerability(
        project_id=1, plugin_name="sql-injection", title="SQL 注入", category="injection",
        severity="high", confidence=confidence, url="http://x/?id=1", parameter="id",
        method="GET", description="疑似", impact="泄露", remediation="参数化",
    )
    db.add(v); db.commit(); db.refresh(v)
    db.add(Evidence(
        vulnerability_id=v.id, kind="http_response", source="sql-injection", url="http://x/?id=1",
        parameter="id", request_data={"method": "GET", "url": "http://x/?id=1"},
        response_data={"status_code": 500, "body": "SQL syntax error", "body_length": 18},
        observation={"facts": ["HTTP 500"], "limitations": [], "outcome": "response_received"},
    ))
    db.commit()
    return v


def test_reviewer_deterministic_without_llm(db_session):
    v = _make_vuln(db_session)
    agent = ReviewerAgent(lambda: db_session)
    review = agent._review(db_session, v)
    assert review.decision == "confirmed"  # deterministic gate
    assert "LLM 复核意见" not in review.reasoning  # no model configured -> no LLM note


def test_reviewer_batches_llm_opinion(db_session, openai_server):
    db_session.add(ModelConfig(
        name="reviewer-agent", provider="openai-compatible", base_url=openai_server,
        api_key="test-key", model_name="test-model", enabled=True, is_default=False,
    ))
    db_session.commit()
    v = _make_vuln(db_session)
    agent = ReviewerAgent(lambda: db_session)
    out = agent._run(db_session, {"vulnerability_ids": [v.id]})
    assert out["reviewed"] == 1
    assert out["results"][0]["decision"] == "confirmed"  # decision remains deterministic
    assert out["llm_opinion"].get("opinion")  # real HTTP round-trip returned batched opinion
    assert len(_OpenAICompatHandler.requests_seen) == 1  # one LLM call for the whole run


def test_reviewer_llm_failure_falls_back(db_session, openai_server):
    _OpenAICompatHandler.responses = [(500, {"error": "down"})] * 5
    db_session.add(ModelConfig(
        name="reviewer-agent", provider="openai-compatible", base_url=openai_server,
        api_key="test-key", model_name="test-model", enabled=True,
    ))
    db_session.commit()
    v = _make_vuln(db_session)
    agent = ReviewerAgent(lambda: db_session)
    out = agent._run(db_session, {"vulnerability_ids": [v.id]})
    # LLM 失败不应翻转确定性结论，也不应抛异常
    assert out["reviewed"] == 1
    assert out["results"][0]["decision"] == "confirmed"
    assert out["llm_opinion"] == {}
