"""ENG-040 security context graph unit tests (no database).

Acceptance: cross-tenant edge denied; provenance required; traversal bounded. Also the closed
edge vocabulary, endpoint rules, migration drift and derivation from existing records.
Trace: KNOW-002, TEL-015 (synthetic portion); S01, S07, S09.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from health_support import normalize, promoted, source
from pydantic import ValidationError

from cdos.compliance.mapping import load_candidate_mapping
from cdos.detection.usecases import load_candidate_library
from cdos.graph import (
    EDGE_RULES,
    MAX_DEPTH,
    EdgeType,
    GraphBatch,
    GraphError,
    GraphNotFound,
    InMemoryGraphStore,
    NeighborQuery,
    Node,
    NodeType,
    PathQuery,
    Provenance,
    ProvenanceKind,
    build_graph,
    connect,
    neighbors,
    paths,
)
from cdos.graph.models import Direction, Edge, edge_id_for
from cdos.inventory.models import OwnerStatus

ROOT = Path(__file__).resolve().parents[1]
TA = UUID("00000000-0000-4000-8000-00000000000a")
TB = UUID("00000000-0000-4000-8000-00000000000b")
DIGEST = "sha256:" + "ab" * 32
EVIDENCE = Provenance(kind=ProvenanceKind.EVIDENCE_DIGEST, ref=DIGEST)


def node(tenant: UUID, node_type: NodeType, key: str) -> Node:
    return Node.build(tenant, node_type, key, key, EVIDENCE)


def _migration() -> Any:
    path = ROOT / "migrations/versions/20261216_0014_security_graph.py"
    spec = importlib.util.spec_from_file_location("graph_migration_0014", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# -- vocabulary and drift -------------------------------------------------------------------


def test_migration_mirrors_the_closed_vocabulary_and_edge_rules() -> None:
    migration = _migration()
    assert set(migration.NODE_TYPES) == {t.value for t in NodeType}
    assert set(migration.EDGE_TYPES) == {t.value for t in EdgeType}
    model_rules = {
        (edge.value, a.value, b.value) for edge, pairs in EDGE_RULES.items() for a, b in pairs
    }
    assert set(migration.EDGE_RULES) == model_rules
    assert len(migration.EDGE_RULES) == len(model_rules)
    assert set(EDGE_RULES) == set(EdgeType)  # every edge type has a rule


def test_unknown_edge_type_is_rejected() -> None:
    a, b = node(TA, NodeType.OWNER, "o-1"), node(TA, NodeType.SOURCE, "s-1")
    with pytest.raises(ValidationError):
        Edge(
            tenant_id=TA,
            edge_id=uuid4(),
            edge_type="controls_everything",  # type: ignore[arg-type]
            from_node_id=a.node_id,
            to_node_id=b.node_id,
            provenance=EVIDENCE,
        )


# -- provenance required --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "ref"),
    [
        (ProvenanceKind.EVIDENCE_DIGEST, "ab" * 32),  # missing sha256: prefix
        (ProvenanceKind.EVIDENCE_DIGEST, "sha256:xyz"),
        (ProvenanceKind.SOURCE_RECORD, "inventory:source:not-a-uuid"),
        (ProvenanceKind.SOURCE_RECORD, "https://example.test/record"),
        (ProvenanceKind.CATALOG_REVISION, "uc-net-service-scan@1.0.0"),  # no revision/digest
        (ProvenanceKind.CATALOG_REVISION, "../etc@1#r1:" + "a" * 16),
        (ProvenanceKind.CATALOG_REVISION, ""),
    ],
)
def test_malformed_provenance_is_rejected(kind: ProvenanceKind, ref: str) -> None:
    with pytest.raises(ValidationError):
        Provenance(kind=kind, ref=ref)


def test_node_and_edge_without_provenance_are_rejected() -> None:
    owner, src = node(TA, NodeType.OWNER, "o-1"), node(TA, NodeType.SOURCE, "s-1")
    data = owner.model_dump()
    data.pop("provenance")
    with pytest.raises(ValidationError):
        Node.model_validate(data)
    edge = connect(EdgeType.OWNS, owner, src, EVIDENCE).model_dump()
    edge.pop("provenance")
    with pytest.raises(ValidationError):
        Edge.model_validate(edge)
    with pytest.raises(ValidationError):
        Edge.model_validate({**edge, "provenance": None})


# -- tenant scope and endpoint rules ---------------------------------------------------------


def test_cross_tenant_edge_is_denied() -> None:
    with pytest.raises(GraphError) as error:
        connect(
            EdgeType.OWNS,
            node(TA, NodeType.OWNER, "o-1"),
            node(TB, NodeType.SOURCE, "s-1"),
            EVIDENCE,
        )
    assert error.value.reason == "cross_tenant_edge"
    # A hand-built edge naming a node of another tenant is rejected by the batch/store.
    owner, foreign = node(TA, NodeType.OWNER, "o-1"), node(TB, NodeType.SOURCE, "s-1")
    edge = Edge(
        tenant_id=TA,
        edge_id=edge_id_for(TA, EdgeType.OWNS, owner.node_id, foreign.node_id),
        edge_type=EdgeType.OWNS,
        from_node_id=owner.node_id,
        to_node_id=foreign.node_id,
        provenance=EVIDENCE,
    )
    with pytest.raises(ValueError):
        InMemoryGraphStore(
            [GraphBatch(tenant_id=TA, nodes=(owner,)), GraphBatch(tenant_id=TB, nodes=(foreign,))]
        ).add(GraphBatch(tenant_id=TA, edges=(edge,)))
    with pytest.raises(ValidationError):
        GraphBatch(tenant_id=TA, nodes=(owner, foreign))


@pytest.mark.parametrize(
    ("edge_type", "from_type", "to_type"),
    [
        (EdgeType.OWNS, NodeType.SOURCE, NodeType.OWNER),  # reversed
        (EdgeType.CONCERNS, NodeType.SOURCE, NodeType.FINDING),
        (EdgeType.RELEVANT_TO_TECHNIQUE, NodeType.FINDING, NodeType.TECHNIQUE),
        (EdgeType.MATCHES_INDICATOR, NodeType.SOURCE, NodeType.INDICATOR),
    ],
)
def test_endpoint_type_rules_are_enforced(
    edge_type: EdgeType, from_type: NodeType, to_type: NodeType
) -> None:
    with pytest.raises(GraphError) as error:
        connect(edge_type, node(TA, from_type, "x-1"), node(TA, to_type, "y-1"), EVIDENCE)
    assert error.value.reason == "endpoint_type_not_allowed"


def test_ids_are_content_derived_and_loops_rejected() -> None:
    owner = node(TA, NodeType.OWNER, "o-1")
    with pytest.raises(ValidationError):
        Node.model_validate({**owner.model_dump(), "node_id": uuid4()})
    with pytest.raises(ValidationError):
        Edge(
            tenant_id=TA,
            edge_id=edge_id_for(TA, EdgeType.OWNS, owner.node_id, owner.node_id),
            edge_type=EdgeType.OWNS,
            from_node_id=owner.node_id,
            to_node_id=owner.node_id,
            provenance=EVIDENCE,
        )
    assert node(TA, NodeType.OWNER, "o-1").node_id != node(TB, NodeType.OWNER, "o-1").node_id


# -- bounded traversal ----------------------------------------------------------------------


def chain_store() -> tuple[InMemoryGraphStore, dict[str, Node]]:
    """identity -appears_in-> source <-owns- owner -owns-> asset <-concerns- finding."""
    n = {
        "identity": node(TA, NodeType.IDENTITY, "user-1"),
        "source": node(TA, NodeType.SOURCE, "s-1"),
        "owner": node(TA, NodeType.OWNER, "o-1"),
        "asset": node(TA, NodeType.ASSET, "host-1"),
        "finding": node(TA, NodeType.FINDING, "f-1"),
    }
    edges = (
        connect(EdgeType.APPEARS_IN, n["identity"], n["source"], EVIDENCE),
        connect(EdgeType.OWNS, n["owner"], n["source"], EVIDENCE),
        connect(EdgeType.OWNS, n["owner"], n["asset"], EVIDENCE),
        connect(EdgeType.CONCERNS, n["finding"], n["asset"], EVIDENCE),
    )
    other = node(TB, NodeType.SOURCE, "s-1")
    store = InMemoryGraphStore(
        [
            GraphBatch(tenant_id=TA, nodes=tuple(n.values()), edges=edges),
            GraphBatch(tenant_id=TB, nodes=(other,)),
        ]
    )
    n["other"] = other
    return store, n


def test_depth_is_capped_at_three() -> None:
    with pytest.raises(ValidationError):
        NeighborQuery(start=uuid4(), depth=MAX_DEPTH + 1)
    with pytest.raises(ValidationError):
        PathQuery(start=uuid4(), end=uuid4(), max_depth=4)
    for field in ({"max_nodes": 201}, {"max_edges": 401}, {"max_nodes": 0}):
        with pytest.raises(ValidationError):
            NeighborQuery(start=uuid4(), **field)


def test_neighbors_respect_depth_and_direction() -> None:
    store, n = chain_store()
    keys = {v.node_id: k for k, v in n.items()}

    def reach(depth: int, direction: Direction = Direction.BOTH) -> set[str]:
        query = NeighborQuery(start=n["identity"].node_id, depth=depth, direction=direction)
        result = neighbors(store, TA, query)
        assert not result.truncated
        return {keys[x.node_id] for x in result.nodes}

    assert reach(1) == {"identity", "source"}
    assert reach(2) == {"identity", "source", "owner"}
    assert reach(3) == {"identity", "source", "owner", "asset"}  # finding is 4 hops away
    assert reach(3, Direction.OUT) == {"identity", "source"}


def test_node_and_edge_caps_truncate() -> None:
    owner = node(TA, NodeType.OWNER, "o-hub")
    sources = [node(TA, NodeType.SOURCE, f"s-{i:02d}") for i in range(30)]
    store = InMemoryGraphStore(
        [
            GraphBatch(
                tenant_id=TA,
                nodes=(owner, *sources),
                edges=tuple(connect(EdgeType.OWNS, owner, s, EVIDENCE) for s in sources),
            )
        ]
    )
    by_nodes = neighbors(store, TA, NeighborQuery(start=owner.node_id, max_nodes=5))
    assert by_nodes.truncated and len(by_nodes.nodes) == 5 and len(by_nodes.edges) == 4
    by_edges = neighbors(store, TA, NeighborQuery(start=owner.node_id, max_edges=7))
    assert by_edges.truncated and len(by_edges.edges) == 7
    full = neighbors(store, TA, NeighborQuery(start=owner.node_id))
    assert not full.truncated and len(full.nodes) == 31
    # Deterministic: same store and query, same answer.
    assert neighbors(store, TA, NeighborQuery(start=owner.node_id, max_nodes=5)) == by_nodes


def test_paths_are_bounded_and_tenant_scoped() -> None:
    store, n = chain_store()
    found = paths(store, TA, PathQuery(start=n["identity"].node_id, end=n["asset"].node_id))
    assert len(found.paths) == 1 and len(found.paths[0]) == 7  # 4 nodes + 3 edges
    beyond = paths(store, TA, PathQuery(start=n["identity"].node_id, end=n["finding"].node_id))
    assert beyond.paths == ()  # 4 hops: outside the bound, not proof of no relationship
    with pytest.raises(GraphNotFound):
        neighbors(store, TA, NeighborQuery(start=n["other"].node_id))
    with pytest.raises(GraphNotFound):
        neighbors(store, TB, NeighborQuery(start=n["identity"].node_id))
    with pytest.raises(GraphNotFound):
        paths(store, TA, PathQuery(start=n["identity"].node_id, end=n["other"].node_id))


# -- derivation from existing records -------------------------------------------------------


def test_builder_derives_typed_edges_with_provenance() -> None:
    catalog, profile, mapping = promoted()
    owned = source(tenant=TA).model_copy(
        update={"owner_status": OwnerStatus.ASSIGNED, "owner_id": uuid4()}
    )
    records = json.loads((ROOT / "fixtures/records/f01/tenant-a-v1.json").read_text())
    events = normalize(records, mapping, catalog)
    observations = [(owned.source_id, e) for e in events]
    strict = build_graph(
        TA,
        sources=[owned],
        catalog=catalog,
        use_cases=load_candidate_library(),
        control_mapping=load_candidate_mapping(),
        observations=observations,
    )
    types = {e.edge_type for e in strict.edges}
    # Candidate use cases and mappings are not used unless explicitly allowed.
    assert types == {EdgeType.OWNS, EdgeType.OBSERVES}
    assert not any(n.node_type in (NodeType.TECHNIQUE, NodeType.CONTROL) for n in strict.nodes)
    loose = build_graph(
        TA,
        sources=[owned],
        catalog=catalog,
        use_cases=load_candidate_library(),
        control_mapping=load_candidate_mapping(),
        observations=observations,
        allow_candidates=True,
    )
    techniques = {n.key for n in loose.nodes if n.node_type is NodeType.TECHNIQUE}
    assert "T1046" in techniques and "T1110.004" not in techniques  # network family only
    assert all(
        n.attributes.get("review_status") == "candidate"
        for n in loose.nodes
        if n.node_type in (NodeType.TECHNIQUE, NodeType.CONTROL)
    )
    assert {EdgeType.RELEVANT_TO_TECHNIQUE, EdgeType.RELATES_TO_CONTROL} <= {
        e.edge_type for e in loose.edges
    }
    accepted = sum(1 for e in events if e.status == "accepted")
    assets = [n for n in loose.nodes if n.node_type is NodeType.ASSET]
    assert accepted and assets and len(assets) <= accepted
    for item in (*loose.nodes, *loose.edges):
        assert item.tenant_id == TA and item.provenance.ref
    assert build_graph(TA, sources=[owned], observations=observations) == build_graph(
        TA, sources=[owned], observations=list(reversed(observations))
    )
    with pytest.raises(ValueError):
        build_graph(TB, sources=[owned])


def test_path_cap_with_remaining_frontier_reports_truncation() -> None:
    """source -observes-> asset, plus source <-owns- owner -owns-> asset (Codex P2 example)."""
    src, asset, owner = (
        node(TA, NodeType.SOURCE, "s-cap"),
        node(TA, NodeType.ASSET, "a-cap"),
        node(TA, NodeType.OWNER, "o-cap"),
    )
    store = InMemoryGraphStore(
        [
            GraphBatch(
                tenant_id=TA,
                nodes=(src, asset, owner),
                edges=(
                    connect(EdgeType.OBSERVES, src, asset, EVIDENCE),
                    connect(EdgeType.OWNS, owner, src, EVIDENCE),
                    connect(EdgeType.OWNS, owner, asset, EVIDENCE),
                ),
            )
        ]
    )
    query = PathQuery(start=src.node_id, end=asset.node_id, max_paths=1, max_depth=3)
    capped = paths(store, TA, query)
    assert len(capped.paths) == 1 and len(capped.paths[0]) == 3  # the 1-hop path
    assert capped.truncated  # the owns->owns path was left unexplored
    both = paths(store, TA, query.model_copy(update={"max_paths": 2}))
    assert [len(p) for p in both.paths] == [3, 5] and not both.truncated


def test_path_node_budget_is_cumulative_and_reports_truncation() -> None:
    store, n = chain_store()
    query = PathQuery(start=n["identity"].node_id, end=n["asset"].node_id, max_nodes=1)
    starved = paths(store, TA, query)
    assert starved.paths == () and starved.truncated  # budget stopped expansion
    tight = paths(store, TA, query.model_copy(update={"max_nodes": 3}))
    assert tight.paths == () and tight.truncated  # asset would be the 4th distinct node
    exact = paths(store, TA, query.model_copy(update={"max_nodes": 4}))
    assert len(exact.paths) == 1 and not exact.truncated
    lone = neighbors(store, TA, NeighborQuery(start=n["identity"].node_id, max_nodes=1))
    assert len(lone.nodes) == 1 and lone.truncated
