"""V1.1 evidence relations and independent reviews.

These capture the *relationship* between a vulnerability conclusion and its raw
evidence (supporting / contradicting) as well as an independent reviewer's
decision. The original evidence itself stays immutable; only the interpretation
is versioned here.
"""
from typing import Any

from sqlalchemy import JSON, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class EvidenceRelation(Base, TimestampMixin):
    __tablename__ = "evidence_relations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_id: Mapped[int] = mapped_column(
        ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True
    )
    relation_type: Mapped[str] = mapped_column(String(32), default="supports", nullable=False)
    note: Mapped[str] = mapped_column(String(512), default="", nullable=False)


class EvidenceReview(Base, TimestampMixin):
    __tablename__ = "evidence_reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    reviewer: Mapped[str] = mapped_column(String(64), default="reviewer", nullable=False)
    decision: Mapped[str] = mapped_column(String(32), default="inconclusive", nullable=False)
    reasoning: Mapped[str] = mapped_column(Text, default="", nullable=False)
    supporting_evidence_ids: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    contradicting_evidence_ids: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    missing_evidence: Mapped[Any] = mapped_column(JSON, default=list, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reviewer_version: Mapped[str] = mapped_column(String(16), default="1.1", nullable=False)
