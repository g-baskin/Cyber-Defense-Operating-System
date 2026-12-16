"""ENG-040 PostgreSQL integration: derived graph, RLS, endpoint/tenant trigger, append-only.

The two-tenant data comes from the ENG-016 vertical slice (real inventory, jobs, evidence and
findings services). Trace: KNOW-002, TEL-015 (synthetic portion); S01, S04, S07, S09.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.rows import dict_row
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from cdos.api.app import create_app
from cdos.api.routes import packaged_knowledge
from cdos.audit.service import AuditedAuthorizationDenied, AuditPhase, AuditRecord, AuditService
from cdos.compliance.mapping import load_candidate_mapping
from cdos.detection.usecases import load_candidate_library
from cdos.graph import (
    EdgeType,
    GraphBatch,
    GraphNotFound,
    GraphService,
    NeighborQuery,
    Node,
    NodeType,
    PathQuery,
    Provenance,
    ProvenanceKind,
    build_graph,
    connect,
    node_id_for,
)
from cdos.persistence.database import tenant_transaction
from cdos.settings import Settings

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TABLES = (
    "graph_edge, graph_node, finding_status_event, finding, evidence_record, job_run, "
    "source_owner_history, source_instance, source_owner, audit_event"
)
EVIDENCE = Provenance(kind=ProvenanceKind.EVIDENCE_DIGEST, ref="sha256:" + "cd" * 32)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


def _load_demo() -> Any:
    name = "cdos_eng016_demo_vertical_slice"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts/demo_vertical_slice.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


demo = _load_demo()
TA, TB = demo.TENANTS["A"], demo.TENANTS["B"]


def truncate() -> None:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(f"TRUNCATE {TABLES}")


def admin_rows(query: str, *params: Any) -> list[dict[str, Any]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute(query, params).fetchall())  # type: ignore[arg-type]


def count(table: str, tenant: UUID | None = None) -> int:
    query = f"SELECT count(*) AS n FROM {table}"  # noqa: S608 - fixed table names only
    if tenant is None:
        return int(admin_rows(query)[0]["n"])
    return int(admin_rows(query + " WHERE tenant_id = %s", tenant)[0]["n"])


class OutcomeFails:
    def __init__(self, inner: Any) -> None:
        self.inner = inner

    def append(self, record: AuditRecord) -> None:
        if record.phase is AuditPhase.OUTCOME:
            raise RuntimeError("synthetic audit outage")
        self.inner.append(record)


@pytest.fixture
def run() -> Iterator[Any]:
    assert RUNTIME_URL and AUDIT_URL
    truncate()
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=4, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=2, max_overflow=0)
    yield demo.VerticalSlice(runtime, audit).run()
    runtime.dispose()
    audit.dispose()
    truncate()


def service(world: Any, appender: Any = None) -> GraphService:
    return GraphService(
        world.runtime,
        audit=AuditService(appender or world.appender, clock=world.clock),
        validator=world.ids.provider,
        clock=world.clock,
    )


def batch_for(run: Any, key: str) -> GraphBatch:
    world = run.slice
    runs = world.sources[key]
    return build_graph(
        demo.TENANTS[key],
        sources=[r.record for r in runs],
        owner_labels=world.owners[key],
        findings=run.outputs[key]["findings"],
        catalog=world.catalog,
        use_cases=load_candidate_library(),
        control_mapping=load_candidate_mapping(),
        observations=[(r.record.source_id, e) for r in runs for e in r.events],
        allow_candidates=True,
    )


def test_derived_graph_is_recorded_once_read_bounded_and_tenant_scoped(run: Any) -> None:
    """Acceptance: provenance on every row; cross-tenant reads look absent; audited."""
    world, graph = run.slice, service(run.slice)
    batches = {key: batch_for(run, key) for key in ("A", "B")}
    for key, batch in batches.items():
        added = graph.record(world.p(f"{key.lower()}.admin"), batch)
        assert added == (len(batch.nodes), len(batch.edges))
        assert graph.record(world.p(f"{key.lower()}.admin"), batch) == (0, 0)  # idempotent
    types = {e.edge_type for e in batches["A"].edges}
    assert {EdgeType.OWNS, EdgeType.CONCERNS, EdgeType.OBSERVES} <= types
    assert EdgeType.RELEVANT_TO_TECHNIQUE in types and EdgeType.RELATES_TO_CONTROL in types
    rows = admin_rows("SELECT provenance_kind, provenance_ref FROM graph_edge")
    assert rows and all(r["provenance_kind"] and r["provenance_ref"] for r in rows)

    edge01 = world.sources["A"][0].record.source_id
    start = node_id_for(TA, NodeType.SOURCE, str(edge01))
    near = graph.neighbors(world.p("a.analyst"), NeighborQuery(start=start, depth=1))
    near_types = {n.node_type for n in near.nodes}
    assert {NodeType.SOURCE, NodeType.OWNER, NodeType.FINDING, NodeType.ASSET} <= near_types
    assert all(n.tenant_id == TA for n in near.nodes)

    def refused(principal: Any, node: UUID) -> str:
        with pytest.raises(GraphNotFound) as error:
            graph.neighbors(principal, NeighborQuery(start=node))
        return type(error.value).__name__

    b_analyst = world.p("b.analyst")
    assert refused(b_analyst, start) == refused(b_analyst, uuid4())
    with tenant_transaction(world.runtime, TB) as connection:
        tenants = connection.scalars(text("SELECT DISTINCT tenant_id FROM graph_node")).all()
        assert tenants == [TB]
        assert (
            connection.scalar(
                text("SELECT count(*) FROM graph_edge WHERE from_node_id = :n OR to_node_id = :n"),
                {"n": start},
            )
            == 0
        )
    audited = admin_rows(
        "SELECT operation, result FROM audit_event WHERE resource_type = 'security_graph'"
    )
    assert {"operation": "create", "result": "succeeded"} in audited
    assert {"operation": "read", "result": "succeeded"} in audited
    # Analysts read but cannot record; a batch for another tenant is refused.
    with pytest.raises(AuditedAuthorizationDenied):
        graph.record(world.p("a.analyst"), batches["A"])
    with pytest.raises(GraphNotFound):
        graph.record(world.p("a.admin"), batches["B"])


def test_trigger_rejects_cross_tenant_and_disallowed_edges(run: Any) -> None:
    """Acceptance: cross-tenant edge denied at the database, also for a privileged writer."""
    world, graph = run.slice, service(run.slice)
    a_owner = Node.build(TA, NodeType.OWNER, "o-trigger", "o-trigger", EVIDENCE)
    a_source = Node.build(TA, NodeType.SOURCE, "s-trigger", "s-trigger", EVIDENCE)
    b_source = Node.build(TB, NodeType.SOURCE, "s-trigger", "s-trigger", EVIDENCE)
    graph.record(world.p("a.admin"), GraphBatch(tenant_id=TA, nodes=(a_owner, a_source)))
    graph.record(world.p("b.admin"), GraphBatch(tenant_id=TB, nodes=(b_source,)))
    insert = "INSERT INTO graph_edge VALUES (%s, %s, %s, %s, %s, 'evidence_digest', %s, now())"
    digest = EVIDENCE.ref
    cases = [
        ((TA, uuid4(), "owns", a_owner.node_id, b_source.node_id, digest), "23503"),
        ((TB, uuid4(), "owns", a_owner.node_id, b_source.node_id, digest), "23503"),
        ((TA, uuid4(), "owns", a_source.node_id, a_owner.node_id, digest), "23514"),
        (
            (TA, uuid4(), "relevant_to_technique", a_owner.node_id, a_source.node_id, digest),
            "23514",
        ),
    ]
    assert ADMIN_URL is not None
    for values, code in cases:
        with psycopg.connect(ADMIN_URL) as connection, pytest.raises(psycopg.Error) as error:
            connection.execute(insert, values)
        assert error.value.sqlstate == code
    # The runtime role in tenant A's context gets the same refusal.
    with pytest.raises(DBAPIError) as runtime_error:
        with tenant_transaction(world.runtime, TA) as connection:
            connection.execute(
                text(
                    "INSERT INTO graph_edge VALUES (:t, :e, 'owns', :f, :to, "
                    "'evidence_digest', :p, now())"
                ),
                {"t": TA, "e": uuid4(), "f": a_owner.node_id, "to": b_source.node_id, "p": digest},
            )
    assert getattr(runtime_error.value.orig, "sqlstate", None) == "23503"
    # Provenance is required and shape-checked by the schema as well.
    bad = [
        (TA, uuid4(), "owns", a_owner.node_id, a_source.node_id, None),
        (TA, uuid4(), "owns", a_owner.node_id, a_source.node_id, "sha256:short"),
    ]
    for values in bad:
        with psycopg.connect(ADMIN_URL) as connection, pytest.raises(psycopg.Error) as error:
            connection.execute(insert, values)
        assert error.value.sqlstate in {"23502", "23514"}
    assert count("graph_edge") == 0


def test_graph_rows_are_append_only(run: Any) -> None:
    world, graph = run.slice, service(run.slice)
    graph.record(world.p("a.admin"), batch_for(run, "A"))
    for statement in ("UPDATE graph_node SET label = 'x'", "DELETE FROM graph_edge"):
        with pytest.raises(DBAPIError):
            with tenant_transaction(world.runtime, TA) as connection:
                connection.execute(text(statement))
        assert ADMIN_URL is not None
        with psycopg.connect(ADMIN_URL) as connection, pytest.raises(psycopg.Error) as error:
            connection.execute(statement)
        assert error.value.sqlstate == "42501"


def test_traversal_is_bounded_and_truncation_is_reported(run: Any) -> None:
    world, graph = run.slice, service(run.slice)
    hub = Node.build(TA, NodeType.OWNER, "o-hub", "o-hub", EVIDENCE)
    sources = [
        Node.build(TA, NodeType.SOURCE, f"s-{i:02d}", f"s-{i:02d}", EVIDENCE) for i in range(40)
    ]
    edges = tuple(connect(EdgeType.OWNS, hub, s, EVIDENCE) for s in sources)
    graph.record(world.p("a.admin"), GraphBatch(tenant_id=TA, nodes=(hub, *sources), edges=edges))
    analyst = world.p("a.analyst")
    capped = graph.neighbors(analyst, NeighborQuery(start=hub.node_id, max_nodes=10))
    assert capped.truncated and len(capped.nodes) == 10
    edge_capped = graph.neighbors(analyst, NeighborQuery(start=hub.node_id, max_edges=5))
    assert edge_capped.truncated and len(edge_capped.edges) == 5
    full = graph.neighbors(analyst, NeighborQuery(start=hub.node_id, depth=3))
    assert not full.truncated and len(full.nodes) == 41
    found = graph.paths(analyst, PathQuery(start=sources[0].node_id, end=sources[1].node_id))
    assert len(found.paths) == 1 and len(found.paths[0]) == 5


def test_audit_failure_rolls_back_the_graph_write(run: Any) -> None:
    """S04c: no graph rows persist when the success outcome cannot be audited."""
    world = run.slice
    broken = service(world, appender=OutcomeFails(world.appender))
    with pytest.raises(Exception):  # noqa: B017 - refusal type is the audit layer's; rows asserted
        broken.record(world.p("a.admin"), batch_for(run, "A"))
    assert count("graph_node") == 0 and count("graph_edge") == 0


def test_neighbors_api_is_audited_bounded_and_cross_tenant_404(run: Any) -> None:
    """GET /api/v1/graph/neighbors: own tenant 200; other tenant identical to absent (404)."""
    world, graph = run.slice, service(run.slice)
    for key in ("A", "B"):
        graph.record(world.p(f"{key.lower()}.admin"), batch_for(run, key))
    app = create_app(
        Settings(),
        identity_provider=world.ids.provider,
        audit_service=AuditService(world.appender, clock=world.clock),
        clock=world.clock,
        workspace=replace(packaged_knowledge(), graph=graph),
    )
    client = TestClient(app)

    def get(key: str | None, query: str) -> Any:
        headers = {"Authorization": f"Bearer {world.ids.credential(key)}"} if key else {}
        return client.get(f"/api/v1/graph/neighbors?{query}", headers=headers)

    a_source = node_id_for(TA, NodeType.SOURCE, str(world.sources["A"][0].record.source_id))
    own = get("a.analyst", f"node_id={a_source}&depth=2")
    assert own.status_code == 200
    body = own.json()
    assert body["start"] == str(a_source) and body["truncated"] is False
    assert body["nodes"] and all(n["provenance_ref"] for n in body["nodes"])
    assert "tenant_id" not in own.text
    capped = get("a.analyst", f"node_id={a_source}&depth=3&max_nodes=2").json()
    assert capped["truncated"] is True and len(capped["nodes"]) == 2
    only_owns = get("a.analyst", f"node_id={a_source}&edge_type=owns").json()
    assert {e["edge_type"] for e in only_owns["edges"]} == {"owns"}

    foreign = get("b.analyst", f"node_id={a_source}")
    absent = get("b.analyst", f"node_id={uuid4()}")
    assert foreign.status_code == absent.status_code == 404
    strip = [dict(r.json()["error"], request_id=None) for r in (foreign, absent)]
    assert strip[0] == strip[1] and str(a_source) not in foreign.text

    for query in (
        f"node_id={a_source}&depth=4",
        f"node_id={a_source}&max_nodes=201",
        f"node_id={a_source}&edge_type=controls_everything",
        f"node_id={a_source}&cypher=MATCH",
        f"node_id={a_source}&edge_type=owns&edge_type=observes",
    ):
        assert get("a.analyst", query).status_code == 422, query
    assert get(None, f"node_id={a_source}").status_code == 401
    assert client.post(f"/api/v1/graph/neighbors?node_id={a_source}").status_code == 405
    reads = admin_rows(
        "SELECT result FROM audit_event WHERE resource_type = 'security_graph' "
        "AND operation = 'read' AND tenant_id = %s",
        TA,
    )
    assert {"result": "succeeded"} in reads
