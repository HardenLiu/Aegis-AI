"""Attack surface graph builder (V1.3).

Materializes a project's attack surface as a typed node/edge graph:
    asset ──has_endpoint──▶ endpoint ──exposes_parameter──▶ parameter
    endpoint ──produced_finding──▶ finding ──affected_parameter──▶ parameter
    finding ──references──▶ asset

The graph is rebuilt idempotently from the source tables, so it is always a
faithful view of persisted findings rather than a hand-authored sketch.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.attack_surface import Endpoint
from app.models.graph import GraphEdge, GraphNode
from app.models.vulnerability import Vulnerability
from app.services.attack_surface import endpoint_dedup_key


def _node_key(node_type: str, ref_id: int | None, label: str) -> tuple[str, int | None, str]:
    return (node_type, ref_id, label)


_LABEL_MAX = 500


def _label(text: str) -> str:
    # graph_nodes.label is VARCHAR(512); endpoint URLs may be up to 1024 chars,
    # so `"{method} {url}"` can exceed it and PostgreSQL rejects the insert.
    return text if len(text) <= _LABEL_MAX else text[:_LABEL_MAX - 1] + "…"


def build_project_graph(db: Session, project_id: int) -> dict[str, int]:
    """Rebuild the graph for a project. Returns {'nodes': n, 'edges': m}."""
    db.execute(delete(GraphEdge).where(GraphEdge.project_id == project_id))
    db.execute(delete(GraphNode).where(GraphNode.project_id == project_id))

    assets = list(db.scalars(select(Asset).where(Asset.project_id == project_id)).all())
    endpoints = list(db.scalars(select(Endpoint).where(Endpoint.project_id == project_id)).all())
    findings = list(db.scalars(select(Vulnerability).where(Vulnerability.project_id == project_id)).all())

    nodes: dict[tuple, GraphNode] = {}

    def node(node_type: str, label: str, ref_id: int | None = None, attributes: dict[str, Any] | None = None) -> GraphNode:
        key = _node_key(node_type, ref_id, label)
        if key not in nodes:
            n = GraphNode(project_id=project_id, node_type=node_type, label=label,
                          ref_id=ref_id, attributes=attributes or {})
            db.add(n)
            db.flush()
            nodes[key] = n
        return nodes[key]

    edges: list[tuple[GraphNode, GraphNode, str, dict[str, Any]]] = []

    def edge(src: GraphNode, dst: GraphNode, edge_type: str, attributes: dict[str, Any] | None = None) -> None:
        edges.append((src, dst, edge_type, attributes or {}))

    # Asset nodes.
    asset_node: dict[int, GraphNode] = {}
    for a in assets:
        asset_node[a.id] = node("asset", _label(a.value or a.name or str(a.id)), a.id,
                                {"asset_type": a.asset_type, "source": a.source})

    # Endpoint + parameter nodes, and endpoint -> asset edges.
    endpoint_by_dedup: dict[str, GraphNode] = {}
    param_by_endpoint: dict[tuple[int, str], GraphNode] = {}
    for e in endpoints:
        en = node("endpoint", _label(f"{e.method} {e.url}"), e.id,
                  {"method": e.method, "path": e.path, "exploration_status": e.exploration_status})
        endpoint_by_dedup[e.dedup_key] = en
        if e.asset_id and e.asset_id in asset_node:
            edge(asset_node[e.asset_id], en, "has_endpoint", {})
        for p in e.params or []:
            name = p.get("name") or ""
            if not name:
                continue
            pn = node("parameter", _label(name), None, {"location": p.get("location", "")})
            edge(en, pn, "exposes_parameter", {})
            param_by_endpoint[(e.id, name)] = pn

    # Finding nodes + edges.
    for v in findings:
        fn = node("finding", _label(v.title), v.id,
                  {"severity": v.severity, "finding_status": v.finding_status,
                   "confidence": v.confidence, "url": v.url, "parameter": v.parameter})
        dk = endpoint_dedup_key(v.method or "GET", v.url)
        en = endpoint_by_dedup.get(dk)
        if en:
            edge(en, fn, "produced_finding", {"severity": v.severity})
        if v.asset_id and v.asset_id in asset_node:
            edge(fn, asset_node[v.asset_id], "references", {})
        # Link finding -> parameter node on its endpoint (if the endpoint is known).
        if en and v.parameter:
            pn = param_by_endpoint.get((en.ref_id, v.parameter)) if en.ref_id else None
            if pn:
                edge(fn, pn, "affected_parameter", {})

    for src, dst, edge_type, attrs in edges:
        db.add(GraphEdge(project_id=project_id, source_node_id=src.id, target_node_id=dst.id,
                         edge_type=edge_type, attributes=attrs))
    db.commit()
    return {"nodes": len(nodes), "edges": len(edges)}


def get_graph(db: Session, project_id: int) -> dict[str, Any]:
    """Return an ECharts-ready graph ({nodes: [...], edges: [...]})."""
    nodes = list(db.scalars(select(GraphNode).where(GraphNode.project_id == project_id).order_by(GraphNode.id)).all())
    edges = list(db.scalars(select(GraphEdge).where(GraphEdge.project_id == project_id).order_by(GraphEdge.id)).all())
    id_to_index = {n.id: i for i, n in enumerate(nodes)}

    def category(node_type: str) -> int:
        return {"asset": 0, "endpoint": 1, "parameter": 2, "finding": 3}.get(node_type, 4)

    return {
        "nodes": [
            {"id": n.id, "name": n.label, "category": category(n.node_type),
             "node_type": n.node_type, "value": n.ref_id, "symbolSize": 30 if n.node_type == "finding" else 22,
             "attributes": n.attributes}
            for n in nodes
        ],
        "edges": [
            {"source": id_to_index[e.source_node_id], "target": id_to_index[e.target_node_id],
             "edge_type": e.edge_type, "attributes": e.attributes}
            for e in edges
            if e.source_node_id in id_to_index and e.target_node_id in id_to_index
        ],
        "categories": [
            {"name": "资产"}, {"name": "端点"}, {"name": "参数"}, {"name": "发现"}
        ],
    }
