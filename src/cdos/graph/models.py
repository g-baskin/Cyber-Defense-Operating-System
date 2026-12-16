"""ENG-040 security context graph: typed nodes, a closed edge vocabulary and provenance.

Every node and edge belongs to exactly one tenant and carries provenance: an inventory source
record, an evidence (content) digest or a catalog/feed revision. An edge without provenance, with
an endpoint type outside its rule, or with an endpoint in another tenant is rejected here and
again by the database trigger. Edges state relationships only; ``relevant_to`` a technique or a
control is never a detection, protection or compliance claim.

Trace: ENG-040; KNOW-002, TEL-015 (synthetic portion); S01, S07, S09.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Any
from uuid import UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

GRAPH_NAMESPACE = UUID("e0400000-0040-4040-8040-000000000040")
MAX_DEPTH = 3
MAX_NODES = 200
MAX_EDGES = 400
MAX_PATHS = 10
MAX_ATTRIBUTE_BYTES = 4096


class NodeType(StrEnum):
    ASSET = "asset"
    IDENTITY = "identity"
    SOURCE = "source"
    FINDING = "finding"
    OWNER = "owner"
    TECHNIQUE = "technique"
    CONTROL = "control"
    INDICATOR = "indicator"
    INDICATOR_MATCH = "indicator_match"


class EdgeType(StrEnum):
    OWNS = "owns"
    CONCERNS = "concerns"
    OBSERVES = "observes"
    APPEARS_IN = "appears_in"
    RELEVANT_TO_TECHNIQUE = "relevant_to_technique"
    RELATES_TO_CONTROL = "relates_to_control"
    MATCHES_INDICATOR = "matches_indicator"
    OBSERVED_IN = "observed_in"


class ProvenanceKind(StrEnum):
    SOURCE_RECORD = "source_record"
    EVIDENCE_DIGEST = "evidence_digest"
    CATALOG_REVISION = "catalog_revision"


# (from type, to type) pairs allowed per edge type. Mirrored by the migration's trigger.
EDGE_RULES: Mapping[EdgeType, frozenset[tuple[NodeType, NodeType]]] = MappingProxyType(
    {
        EdgeType.OWNS: frozenset(
            {(NodeType.OWNER, NodeType.SOURCE), (NodeType.OWNER, NodeType.ASSET)}
        ),
        EdgeType.CONCERNS: frozenset(
            {(NodeType.FINDING, NodeType.SOURCE), (NodeType.FINDING, NodeType.ASSET)}
        ),
        EdgeType.OBSERVES: frozenset({(NodeType.SOURCE, NodeType.ASSET)}),
        EdgeType.APPEARS_IN: frozenset({(NodeType.IDENTITY, NodeType.SOURCE)}),
        EdgeType.RELEVANT_TO_TECHNIQUE: frozenset({(NodeType.SOURCE, NodeType.TECHNIQUE)}),
        EdgeType.RELATES_TO_CONTROL: frozenset(
            {(NodeType.SOURCE, NodeType.CONTROL), (NodeType.FINDING, NodeType.CONTROL)}
        ),
        EdgeType.MATCHES_INDICATOR: frozenset({(NodeType.INDICATOR_MATCH, NodeType.INDICATOR)}),
        EdgeType.OBSERVED_IN: frozenset({(NodeType.INDICATOR_MATCH, NodeType.SOURCE)}),
    }
)

_REF_PATTERNS: Mapping[ProvenanceKind, re.Pattern[str]] = MappingProxyType(
    {
        ProvenanceKind.SOURCE_RECORD: re.compile(
            r"^inventory:(source|owner):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-"
            r"[0-9a-f]{12}(:v[1-9][0-9]{0,8})?$"
        ),
        ProvenanceKind.EVIDENCE_DIGEST: re.compile(r"^sha256:[0-9a-f]{64}$"),
        ProvenanceKind.CATALOG_REVISION: re.compile(
            r"^[a-z0-9][a-z0-9._-]{1,80}@[0-9][0-9a-z.-]{0,30}#r[1-9][0-9]{0,5}:[0-9a-f]{16,64}$"
        ),
    }
)

NodeKey = Annotated[
    str,
    StringConstraints(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@/+()-]*$"),
]
Label = Annotated[
    str, StringConstraints(min_length=1, max_length=120, pattern=r"^[^<>`\x00-\x1f]+$")
]


class GraphError(ValueError):
    """Fixed, input-free rejection reason."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Provenance(_Frozen):
    kind: ProvenanceKind
    ref: str = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def _shape(self) -> Provenance:
        if not _REF_PATTERNS[self.kind].fullmatch(self.ref):
            raise ValueError("provenance reference does not match its kind")
        return self


def node_id_for(tenant_id: UUID, node_type: NodeType, key: str) -> UUID:
    return uuid5(GRAPH_NAMESPACE, f"node:{tenant_id}:{node_type.value}:{key}")


def edge_id_for(tenant_id: UUID, edge_type: EdgeType, from_id: UUID, to_id: UUID) -> UUID:
    return uuid5(GRAPH_NAMESPACE, f"edge:{tenant_id}:{edge_type.value}:{from_id}:{to_id}")


class Node(_Frozen):
    tenant_id: UUID
    node_id: UUID
    node_type: NodeType
    key: NodeKey
    label: Label
    attributes: dict[str, str | int | float | bool | None] = Field(
        default_factory=dict, max_length=16
    )
    provenance: Provenance

    @model_validator(mode="after")
    def _identity(self) -> Node:
        if self.node_id != node_id_for(self.tenant_id, self.node_type, self.key):
            raise ValueError("node ID must be derived from tenant, type and key")
        if len(repr(self.attributes).encode()) > MAX_ATTRIBUTE_BYTES:
            raise ValueError("node attributes exceed the bound")
        return self

    @classmethod
    def build(
        cls,
        tenant_id: UUID,
        node_type: NodeType,
        key: str,
        label: str,
        provenance: Provenance,
        **attributes: Any,
    ) -> Node:
        return cls(
            tenant_id=tenant_id,
            node_id=node_id_for(tenant_id, node_type, key),
            node_type=node_type,
            key=key,
            label=label,
            attributes=attributes,
            provenance=provenance,
        )


class Edge(_Frozen):
    tenant_id: UUID
    edge_id: UUID
    edge_type: EdgeType
    from_node_id: UUID
    to_node_id: UUID
    provenance: Provenance

    @model_validator(mode="after")
    def _identity(self) -> Edge:
        if self.from_node_id == self.to_node_id:
            raise ValueError("self-loops are not allowed")
        expected = edge_id_for(self.tenant_id, self.edge_type, self.from_node_id, self.to_node_id)
        if self.edge_id != expected:
            raise ValueError("edge ID must be derived from its endpoints")
        return self


def connect(edge_type: EdgeType, source: Node, target: Node, provenance: Provenance) -> Edge:
    """Build an edge after checking tenant scope and the endpoint-type rule."""
    if source.tenant_id != target.tenant_id:
        raise GraphError("cross_tenant_edge")
    if (source.node_type, target.node_type) not in EDGE_RULES[edge_type]:
        raise GraphError("endpoint_type_not_allowed")
    return Edge(
        tenant_id=source.tenant_id,
        edge_id=edge_id_for(source.tenant_id, edge_type, source.node_id, target.node_id),
        edge_type=edge_type,
        from_node_id=source.node_id,
        to_node_id=target.node_id,
        provenance=provenance,
    )


class GraphBatch(_Frozen):
    """Nodes and edges for one tenant; every edge endpoint must be in the batch or stored."""

    tenant_id: UUID
    nodes: tuple[Node, ...] = Field(default=(), max_length=5000)
    edges: tuple[Edge, ...] = Field(default=(), max_length=10000)

    @model_validator(mode="after")
    def _scoped(self) -> GraphBatch:
        if any(n.tenant_id != self.tenant_id for n in self.nodes) or any(
            e.tenant_id != self.tenant_id for e in self.edges
        ):
            raise ValueError("batch items must share the batch tenant")
        return self


class Direction(StrEnum):
    OUT = "out"
    IN = "in"
    BOTH = "both"


class NeighborQuery(_Frozen):
    """Bounded traversal from one node. There is no free-form query language."""

    start: UUID
    depth: int = Field(default=1, ge=1, le=MAX_DEPTH)
    edge_types: frozenset[EdgeType] | None = None
    direction: Direction = Direction.BOTH
    max_nodes: int = Field(default=100, ge=1, le=MAX_NODES)
    max_edges: int = Field(default=200, ge=1, le=MAX_EDGES)


class PathQuery(_Frozen):
    start: UUID
    end: UUID
    max_depth: int = Field(default=MAX_DEPTH, ge=1, le=MAX_DEPTH)
    edge_types: frozenset[EdgeType] | None = None
    max_paths: int = Field(default=5, ge=1, le=MAX_PATHS)
    max_nodes: int = Field(default=100, ge=1, le=MAX_NODES)


class Subgraph(_Frozen):
    start: UUID
    depth: int
    nodes: tuple[Node, ...]
    edges: tuple[Edge, ...]
    truncated: bool
    """True when a node/edge cap stopped expansion: the result is partial, not complete."""


class PathResult(_Frozen):
    start: UUID
    end: UUID
    paths: tuple[tuple[UUID, ...], ...]
    """Each path is an alternating node/edge ID sequence starting and ending at a node."""
    truncated: bool
