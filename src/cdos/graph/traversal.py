"""Bounded neighbor and path traversal over any ``GraphReader`` (ENG-040).

Depth is at most 3 and node/edge counts are capped. Reaching a cap stops expansion and sets
``truncated``; a truncated result is partial and never proves that a relationship is absent.
Ordering is by ID, so the same stored graph and query give the same result.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol
from uuid import UUID

from cdos.graph.models import (
    Direction,
    Edge,
    EdgeType,
    NeighborQuery,
    Node,
    PathQuery,
    PathResult,
    Subgraph,
)


class GraphNotFound(LookupError):
    """The start node is absent in the caller's tenant (another tenant's node looks the same)."""


class GraphReader(Protocol):
    def nodes(self, tenant_id: UUID, node_ids: Sequence[UUID]) -> tuple[Node, ...]: ...

    def edges_touching(
        self,
        tenant_id: UUID,
        node_ids: Sequence[UUID],
        *,
        edge_types: frozenset[EdgeType] | None,
        direction: Direction,
        limit: int,
    ) -> tuple[Edge, ...]:
        """At most ``limit`` edges incident to ``node_ids``, ordered by edge ID."""
        ...


def _other(edge: Edge, node: UUID) -> UUID:
    return edge.to_node_id if edge.from_node_id == node else edge.from_node_id


def neighbors(reader: GraphReader, tenant_id: UUID, query: NeighborQuery) -> Subgraph:
    found = reader.nodes(tenant_id, [query.start])
    if not found:
        raise GraphNotFound()
    nodes: dict[UUID, Node] = {query.start: found[0]}
    edges: dict[UUID, Edge] = {}
    frontier = [query.start]
    truncated = False
    reached = 0
    for level in range(1, query.depth + 1):
        if not frontier:
            break
        fetched = reader.edges_touching(
            tenant_id,
            frontier,
            edge_types=query.edge_types,
            direction=query.direction,
            limit=query.max_edges + 1,
        )
        if len(fetched) > query.max_edges:
            truncated = True
        frontier_set = set(frontier)
        new_nodes: list[UUID] = []
        for edge in fetched:
            if edge.edge_id in edges:
                continue
            if len(edges) >= query.max_edges:
                truncated = True
                break
            anchor = edge.from_node_id if edge.from_node_id in frontier_set else edge.to_node_id
            other = _other(edge, anchor)
            if other not in nodes and other not in new_nodes:
                if len(nodes) + len(new_nodes) >= query.max_nodes:
                    truncated = True
                    continue
                new_nodes.append(other)
            edges[edge.edge_id] = edge
        for node in reader.nodes(tenant_id, new_nodes):
            nodes[node.node_id] = node
        # An edge whose far endpoint was not loaded (cap or concurrent change) is dropped.
        edges = {
            k: e for k, e in edges.items() if e.from_node_id in nodes and e.to_node_id in nodes
        }
        frontier = sorted(node for node in new_nodes if node in nodes)
        reached = level if new_nodes else reached
        if truncated:
            break
    return Subgraph(
        start=query.start,
        depth=reached,
        nodes=tuple(sorted(nodes.values(), key=lambda n: str(n.node_id))),
        edges=tuple(sorted(edges.values(), key=lambda e: str(e.edge_id))),
        truncated=truncated,
    )


def paths(reader: GraphReader, tenant_id: UUID, query: PathQuery) -> PathResult:
    """Simple paths up to ``max_depth`` hops, shortest first, at most ``max_paths``.

    ``max_nodes`` is a cumulative budget of distinct nodes visited across the whole search
    (start included). ``truncated`` is set whenever a cap stops expansion while work remains:
    the path cap with unexplored frontier paths, the node budget, the fetched-edge bound or the
    frontier bound. A truncated result is partial and never proves that no other path exists.
    """
    if not reader.nodes(tenant_id, [query.start]) or not reader.nodes(tenant_id, [query.end]):
        raise GraphNotFound()
    found: list[tuple[UUID, ...]] = []
    partial: list[tuple[UUID, ...]] = [(query.start,)]
    visited: set[UUID] = {query.start}
    truncated = False
    for _ in range(query.max_depth):
        if not partial:
            break
        if len(found) >= query.max_paths:
            truncated = True  # frontier paths remain unexplored
            break
        tips = sorted({path[-1] for path in partial})
        fetched = reader.edges_touching(
            tenant_id,
            tips,
            edge_types=query.edge_types,
            direction=Direction.BOTH,
            limit=query.max_nodes * 2 + 1,
        )
        if len(fetched) > query.max_nodes * 2:
            truncated = True
        by_node: dict[UUID, list[Edge]] = {}
        for edge in fetched:
            by_node.setdefault(edge.from_node_id, []).append(edge)
            by_node.setdefault(edge.to_node_id, []).append(edge)
        extended: list[tuple[UUID, ...]] = []
        for path in partial:
            on_path = set(path[0::2])
            for edge in by_node.get(path[-1], []):
                other = _other(edge, path[-1])
                if other in on_path:
                    continue
                if other not in visited:
                    if len(visited) >= query.max_nodes:
                        truncated = True  # node budget exhausted
                        continue
                    visited.add(other)
                candidate = (*path, edge.edge_id, other)
                if other == query.end:
                    if len(found) < query.max_paths:
                        found.append(candidate)
                    else:
                        truncated = True
                elif len(extended) < query.max_nodes:
                    extended.append(candidate)
                else:
                    truncated = True
        partial = extended
    return PathResult(start=query.start, end=query.end, paths=tuple(found), truncated=truncated)
