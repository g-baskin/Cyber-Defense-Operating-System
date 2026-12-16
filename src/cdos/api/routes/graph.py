"""ENG-040 /api/v1/graph/neighbors: bounded, audited security-graph reads.

The graph service authorizes and audits the read; RLS scopes rows to the principal's tenant, so
a start node of another tenant answers exactly like an absent one (404). Only allowlisted,
bounded parameters are accepted: depth 1-3, one optional edge type, a direction and caps.
"""

from collections.abc import Callable
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict

from cdos.api.routes.common import (
    ERROR_RESPONSES,
    RouteContext,
    audit_unavailable,
    denied,
    not_found,
    operation_failed,
)
from cdos.audit.service import AuditedAuthorizationDenied, AuditedOperationFailed, AuditUnavailable
from cdos.domain.identity import PrincipalContext
from cdos.graph.models import (
    MAX_DEPTH,
    MAX_EDGES,
    MAX_NODES,
    Direction,
    Edge,
    EdgeType,
    NeighborQuery,
    Node,
    NodeType,
    ProvenanceKind,
    Subgraph,
)
from cdos.graph.traversal import GraphNotFound

GRAPH_FILTERS = ("node_id", "depth", "edge_type", "direction", "max_nodes", "max_edges")


class GraphNodeView(BaseModel):
    model_config = ConfigDict(frozen=True)

    node_id: UUID
    node_type: NodeType
    key: str
    label: str
    attributes: dict[str, str | int | float | bool | None]
    provenance_kind: ProvenanceKind
    provenance_ref: str

    @classmethod
    def of(cls, node: Node) -> "GraphNodeView":
        return cls(
            node_id=node.node_id,
            node_type=node.node_type,
            key=node.key,
            label=node.label,
            attributes=node.attributes,
            provenance_kind=node.provenance.kind,
            provenance_ref=node.provenance.ref,
        )


class GraphEdgeView(BaseModel):
    model_config = ConfigDict(frozen=True)

    edge_id: UUID
    edge_type: EdgeType
    from_node_id: UUID
    to_node_id: UUID
    provenance_kind: ProvenanceKind
    provenance_ref: str

    @classmethod
    def of(cls, edge: Edge) -> "GraphEdgeView":
        return cls(
            edge_id=edge.edge_id,
            edge_type=edge.edge_type,
            from_node_id=edge.from_node_id,
            to_node_id=edge.to_node_id,
            provenance_kind=edge.provenance.kind,
            provenance_ref=edge.provenance.ref,
        )


class NeighborsView(BaseModel):
    """``truncated`` means a cap stopped expansion: the view is partial, never complete."""

    model_config = ConfigDict(frozen=True)

    start: UUID
    depth: int
    truncated: bool
    nodes: list[GraphNodeView]
    edges: list[GraphEdgeView]

    @classmethod
    def of(cls, graph: Subgraph) -> "NeighborsView":
        return cls(
            start=graph.start,
            depth=graph.depth,
            truncated=graph.truncated,
            nodes=[GraphNodeView.of(node) for node in graph.nodes],
            edges=[GraphEdgeView.of(edge) for edge in graph.edges],
        )


def _call[T](principal: PrincipalContext, call: Callable[[], T]) -> T:
    try:
        return call()
    except GraphNotFound:
        raise not_found(principal.request_id) from None
    except AuditedAuthorizationDenied:
        raise denied(principal.request_id) from None
    except AuditUnavailable:
        raise audit_unavailable(principal.request_id) from None
    except AuditedOperationFailed:
        raise operation_failed(principal.request_id) from None


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/graph", tags=["graph"], responses=ERROR_RESPONSES)

    @router.get(
        "/neighbors", response_model=NeighborsView, summary="Bounded neighbors of one graph node"
    )
    def graph_neighbors(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard(*GRAPH_FILTERS))],
        node_id: UUID,
        depth: Annotated[int, Query(ge=1, le=MAX_DEPTH)] = 1,
        edge_type: EdgeType | None = None,
        direction: Direction = Direction.BOTH,
        max_nodes: Annotated[int, Query(ge=1, le=MAX_NODES)] = 100,
        max_edges: Annotated[int, Query(ge=1, le=MAX_EDGES)] = 200,
    ) -> NeighborsView:
        graph = ctx.require(ctx.services.graph, principal)
        query = NeighborQuery(
            start=node_id,
            depth=depth,
            edge_types=frozenset({edge_type}) if edge_type else None,
            direction=direction,
            max_nodes=max_nodes,
            max_edges=max_edges,
        )
        return NeighborsView.of(_call(principal, lambda: graph.neighbors(principal, query)))

    return router
