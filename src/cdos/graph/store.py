"""Graph persistence: PostgreSQL (forced RLS, endpoint trigger) and an in-memory reader.

Writes are append-only and idempotent: IDs derive from content, so re-deriving the same
relationship inserts nothing. Reads run under a transaction-local tenant context; another
tenant's rows are invisible, so their IDs behave exactly like absent ones.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import Column, DateTime, MetaData, String, Table, or_, select
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.sql.elements import ColumnElement

from cdos.graph.models import Direction, Edge, EdgeType, GraphBatch, Node, Provenance
from cdos.persistence.database import tenant_transaction

metadata = MetaData()

graph_node = Table(
    "graph_node",
    metadata,
    Column("tenant_id", PgUUID(as_uuid=True), primary_key=True),
    Column("node_id", PgUUID(as_uuid=True), primary_key=True),
    Column("node_type", String(30), nullable=False),
    Column("node_key", String(200), nullable=False),
    Column("label", String(120), nullable=False),
    Column("attributes", JSONB, nullable=False),
    Column("provenance_kind", String(30), nullable=False),
    Column("provenance_ref", String(200), nullable=False),
    Column("recorded_at", DateTime(timezone=True), nullable=False),
)

graph_edge = Table(
    "graph_edge",
    metadata,
    Column("tenant_id", PgUUID(as_uuid=True), primary_key=True),
    Column("edge_id", PgUUID(as_uuid=True), primary_key=True),
    Column("edge_type", String(40), nullable=False),
    Column("from_node_id", PgUUID(as_uuid=True), nullable=False),
    Column("to_node_id", PgUUID(as_uuid=True), nullable=False),
    Column("provenance_kind", String(30), nullable=False),
    Column("provenance_ref", String(200), nullable=False),
    Column("recorded_at", DateTime(timezone=True), nullable=False),
)


def _node(row: Any) -> Node:
    return Node(
        tenant_id=row.tenant_id,
        node_id=row.node_id,
        node_type=row.node_type,
        key=row.node_key,
        label=row.label,
        attributes=row.attributes,
        provenance=Provenance(kind=row.provenance_kind, ref=row.provenance_ref),
    )


def _edge(row: Any) -> Edge:
    return Edge(
        tenant_id=row.tenant_id,
        edge_id=row.edge_id,
        edge_type=row.edge_type,
        from_node_id=row.from_node_id,
        to_node_id=row.to_node_id,
        provenance=Provenance(kind=row.provenance_kind, ref=row.provenance_ref),
    )


def write_batch(connection: Connection, batch: GraphBatch, at: datetime) -> tuple[int, int]:
    """Insert inside the caller's tenant transaction; returns (new nodes, new edges)."""
    added_nodes = added_edges = 0
    for node in batch.nodes:
        result = connection.execute(
            insert(graph_node)
            .values(
                tenant_id=node.tenant_id,
                node_id=node.node_id,
                node_type=node.node_type.value,
                node_key=node.key,
                label=node.label,
                attributes=node.attributes,
                provenance_kind=node.provenance.kind.value,
                provenance_ref=node.provenance.ref,
                recorded_at=at,
            )
            .on_conflict_do_nothing(index_elements=["tenant_id", "node_id"])
            .returning(graph_node.c.node_id)
        )
        added_nodes += len(result.fetchall())
    for edge in batch.edges:
        result = connection.execute(
            insert(graph_edge)
            .values(
                tenant_id=edge.tenant_id,
                edge_id=edge.edge_id,
                edge_type=edge.edge_type.value,
                from_node_id=edge.from_node_id,
                to_node_id=edge.to_node_id,
                provenance_kind=edge.provenance.kind.value,
                provenance_ref=edge.provenance.ref,
                recorded_at=at,
            )
            .on_conflict_do_nothing(index_elements=["tenant_id", "edge_id"])
            .returning(graph_edge.c.edge_id)
        )
        added_edges += len(result.fetchall())
    return added_nodes, added_edges


class PostgresGraphStore:
    """Runtime-role reads under forced RLS; the explicit tenant filter is defence in depth."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def nodes(self, tenant_id: UUID, node_ids: Sequence[UUID]) -> tuple[Node, ...]:
        if not node_ids:
            return ()
        with tenant_transaction(self._engine, tenant_id) as connection:
            rows = connection.execute(
                select(graph_node)
                .where(graph_node.c.tenant_id == tenant_id)
                .where(graph_node.c.node_id.in_(list(node_ids)))
                .order_by(graph_node.c.node_id)
            )
            return tuple(_node(row) for row in rows)

    def edges_touching(
        self,
        tenant_id: UUID,
        node_ids: Sequence[UUID],
        *,
        edge_types: frozenset[EdgeType] | None,
        direction: Direction,
        limit: int,
    ) -> tuple[Edge, ...]:
        if not node_ids:
            return ()
        ids = list(node_ids)
        touching: ColumnElement[bool]
        if direction is Direction.OUT:
            touching = graph_edge.c.from_node_id.in_(ids)
        elif direction is Direction.IN:
            touching = graph_edge.c.to_node_id.in_(ids)
        else:
            touching = or_(graph_edge.c.from_node_id.in_(ids), graph_edge.c.to_node_id.in_(ids))
        statement = (
            select(graph_edge)
            .where(graph_edge.c.tenant_id == tenant_id)
            .where(touching)
            .order_by(graph_edge.c.edge_id)
            .limit(limit)
        )
        if edge_types is not None:
            statement = statement.where(
                graph_edge.c.edge_type.in_(sorted(t.value for t in edge_types))
            )
        with tenant_transaction(self._engine, tenant_id) as connection:
            return tuple(_edge(row) for row in connection.execute(statement))


class InMemoryGraphStore:
    """Same reader contract over validated batches (unit tests and offline evaluation)."""

    def __init__(self, batches: Iterable[GraphBatch] = ()) -> None:
        self._nodes: dict[tuple[UUID, UUID], Node] = {}
        self._edges: dict[tuple[UUID, UUID], Edge] = {}
        for batch in batches:
            self.add(batch)

    def add(self, batch: GraphBatch) -> None:
        for node in batch.nodes:
            self._nodes.setdefault((node.tenant_id, node.node_id), node)
        for edge in batch.edges:
            for endpoint in (edge.from_node_id, edge.to_node_id):
                if (edge.tenant_id, endpoint) not in self._nodes:
                    raise ValueError("edge endpoint missing in the edge tenant")
            self._edges.setdefault((edge.tenant_id, edge.edge_id), edge)

    def nodes(self, tenant_id: UUID, node_ids: Sequence[UUID]) -> tuple[Node, ...]:
        wanted = set(node_ids)
        return tuple(
            node
            for (tenant, node_id), node in sorted(self._nodes.items(), key=lambda i: str(i[0][1]))
            if tenant == tenant_id and node_id in wanted
        )

    def edges_touching(
        self,
        tenant_id: UUID,
        node_ids: Sequence[UUID],
        *,
        edge_types: frozenset[EdgeType] | None,
        direction: Direction,
        limit: int,
    ) -> tuple[Edge, ...]:
        wanted = set(node_ids)
        selected: list[Edge] = []
        for (tenant, _), edge in sorted(self._edges.items(), key=lambda i: str(i[0][1])):
            if tenant != tenant_id or (edge_types is not None and edge.edge_type not in edge_types):
                continue
            out, inbound = edge.from_node_id in wanted, edge.to_node_id in wanted
            if (
                (direction is Direction.OUT and out)
                or (direction is Direction.IN and inbound)
                or (direction is Direction.BOTH and (out or inbound))
            ):
                selected.append(edge)
                if len(selected) >= limit:
                    break
        return tuple(selected)
