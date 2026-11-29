from app.models.knowledge import KnowledgeItem
from app.services import knowledge


def test_embedding_and_search(db_session):
    knowledge.create_knowledge(db_session, title="SQL注入", content="使用参数化查询防止SQL注入攻击", category="remediation")
    knowledge.create_knowledge(db_session, title="XSS", content="对输出进行HTML编码防止跨站脚本", category="remediation")
    results = knowledge.search_knowledge(db_session, "SQL注入 参数化查询", top_k=2)
    assert results[0][0].title == "SQL注入"
    assert results[0][1] > 0
