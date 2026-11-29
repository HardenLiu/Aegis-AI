from app.agents.analysis_agent import AnalysisAgent
from app.agents.strategy_agent import StrategyAgent
from app.core.database import SessionLocal


def test_analysis_agent_deterministic(db_session):
    agent = AnalysisAgent(lambda: db_session)
    out = agent._run(db_session, {"findings": [
        {"ref": 1, "plugin_id": "sql-injection", "title": "SQL注入", "severity": "high", "confidence": 0.9, "url": "http://x", "parameter": "id"},
        {"ref": 2, "plugin_id": "sql-injection", "title": "SQL注入重复", "severity": "high", "confidence": 0.9, "url": "http://x", "parameter": "id"},
    ]})
    assert out["total"] == 2
    assert out["analyses"][1]["is_duplicate"] is True


def test_strategy_agent(db_session):
    agent = StrategyAgent(lambda: db_session)
    out = agent._run(db_session, {"mode": "balanced", "assets": [{"id": 1, "value": "http://x", "asset_type": "url", "attributes": {}}]})
    assert "sql-injection" in out["available_plugins"]
