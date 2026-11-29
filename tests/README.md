# 测试说明

单元/集成测试位于 `backend/tests/`，使用 pytest：

```bash
cd backend
pip install pytest pytest-asyncio
DATABASE_URL=sqlite:///./test.db python -m pytest tests/ -q
```

覆盖范围：

- 认证与 JWT（`test_security.py`）
- 发现原语（`test_discovery.py`）
- 漏洞插件（SQL 注入、命令注入、XSS、SSTI、路径穿越）（`test_plugins.py`）
- 扫描引擎端到端流水线（`test_scan_engine.py`）
- 证据引擎（`test_evidence.py`）
- 多 Agent 规则逻辑（`test_agents.py`）
- 知识库检索（`test_knowledge.py`）

另提供端到端 API 冒烟测试 `tests/smoke_api.py`。
