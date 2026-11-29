from typing import Any

from sqlalchemy import JSON, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class KnowledgeItem(Base, TimestampMixin):
    __tablename__ = "knowledge_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(64), default="general", nullable=False)
    tags: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    source: Mapped[str] = mapped_column(String(128), default="manual", nullable=False)
    embedding: Mapped[Any] = mapped_column(JSON, default=None, nullable=True)
    meta: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
