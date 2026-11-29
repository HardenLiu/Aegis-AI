"""Knowledge base with cosine-similarity semantic search (portable)."""
import math
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.knowledge import KnowledgeItem


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0 or nb == 0:
        return 0.0
    return dot / (na * nb)


def simple_embed(text: str, dim: int = 128) -> list[float]:
    """Deterministic bag-of-hashed-tokens embedding (no external model required)."""
    import hashlib

    vec = [0.0] * dim
    tokens = [t for t in text.lower().split() if t]
    for tok in tokens:
        h = int(hashlib.md5(tok.encode()).hexdigest(), 16)
        idx = h % dim
        vec[idx] += 1.0
    norm = math.sqrt(sum(x * x for x in vec)) or 1.0
    return [x / norm for x in vec]


def create_knowledge(db: Session, *, title: str, content: str, category: str = "general", tags: list[str] | None = None, source: str = "manual") -> KnowledgeItem:
    item = KnowledgeItem(
        title=title, content=content, category=category, tags=tags or [],
        source=source, embedding=simple_embed(title + " " + content),
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return item


def search_knowledge(db: Session, query: str, top_k: int = 5) -> list[tuple[KnowledgeItem, float]]:
    q = simple_embed(query)
    items = list(db.scalars(select(KnowledgeItem)).all())
    scored = [(it, _cosine(q, it.embedding or [])) for it in items]
    scored.sort(key=lambda x: x[1], reverse=True)
    return scored[:top_k]
