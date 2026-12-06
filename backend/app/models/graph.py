"""Attack surface graph models (V1.3).

A project's attack surface is materialized as a graph of typed nodes (asset,
endpoint, parameter, finding, service, technology) and typed edges (has_endpoint,
exposes_parameter, produced_finding, runs_service, fingerprint, references).
"""
from typing import Any

from sqlalchemy import JSON, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class GraphNode(Base, TimestampMixin):
    __tablename__ = "graph_nodes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    node_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(512), nullable=False)
    ref_id: Mapped[int | None] = mapped_column(Integer, nullable=True)  # asset/endpoint/vuln id
    attributes: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)


class GraphEdge(Base, TimestampMixin):
    __tablename__ = "graph_edges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    source_node_id: Mapped[int] = mapped_column(ForeignKey("graph_nodes.id", ondelete="CASCADE"), nullable=False, index=True)
    target_node_id: Mapped[int] = mapped_column(ForeignKey("graph_nodes.id", ondelete="CASCADE"), nullable=False, index=True)
    edge_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    attributes: Mapped[Any] = mapped_column(JSON, default=dict, nullable=False)
