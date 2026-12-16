"""ENG-016b: collection feeds normalization through a sealed batch (PostgreSQL, synthetic).

The two-tenant demo wiring runs end to end: each succeeded fixture query job seals its rows
as a ``collection_batch`` evidence record in the transaction that finishes the job, the
normalizer loads it by job, evidence ID and digest, and health cites the batch and the
normalized output. Each test names the V/S IDs it exercises; passing is scoped evidence.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from datetime import timedelta
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg.rows import dict_row
from sqlalchemy import create_engine, insert, text
from sqlalchemy.engine import Engine

from cdos.adapters.fixture import FIXTURE_CAPABILITY
from cdos.collection.batch import BatchSource
from cdos.collection.consume import BatchRef, BatchRejected, load_batch
from cdos.connectors.results import (
    PartialReason,
    QueryResult,
    QueryScope,
    QueryState,
    SampleRow,
    SourceTimes,
)
from cdos.evidence.models import seal_unredacted
from cdos.evidence.service import EvidenceDenied
from cdos.jobs.models import JobStatus, QueryResultSummary
from cdos.jobs.service import JobDenied
from cdos.persistence.database import tenant_transaction
from cdos.persistence.schema import evidence_record

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TABLES = (
    "finding_status_event, finding, evidence_record, job_run, source_owner_history, "
    "source_instance, source_owner, audit_event"
)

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


@pytest.fixture
def engines() -> Any:
    assert RUNTIME_URL and AUDIT_URL
    truncate()
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=4, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=2, max_overflow=0)
    yield runtime, audit
    runtime.dispose()
    audit.dispose()
    truncate()


@pytest.fixture
def full(engines: tuple[Engine, Engine]) -> Any:
    return demo.VerticalSlice(*engines).run()


def run_of(full: Any, tenant: str, name: str) -> Any:
    return next(r for r in full.slice.sources[tenant] if r.plan.display_name == name)


def test_two_tenant_chain_collects_seals_normalizes_and_cites(full: Any) -> None:
    """V04, V05, V10, S01, S07: job rows -> sealed batch -> normalized -> cited by health."""
    for tenant, tenant_id in (("A", TA), ("B", TB)):
        run = run_of(full, tenant, "edge-fw-01")
        assert run.job.status is JobStatus.SUCCEEDED
        assert run.batch == BatchRef.from_job(run.job)
        (row,) = admin_rows(
            "SELECT kind, classification, job_id, tenant_id, content_digest, content "
            "FROM evidence_record WHERE evidence_id = %s",
            run.batch.evidence_id,
        )
        assert row["kind"] == "collection_batch" and row["classification"] == "internal"
        assert (row["job_id"], row["tenant_id"]) == (run.job.job_id, tenant_id)
        assert row["content_digest"] == run.job.batch_digest == run.normalized.batch_digest
        assert row["content"]["tenant_id"] == str(tenant_id)
        assert len(row["content"]["rows"]) == run.job.result_summary.returned_count
        assert len(run.events) == len(run.normalized.batch.rows)
        refs = {ref for axis in run.assessment.axes for ref in axis.evidence_refs}
        assert run.normalized.result_ref in refs
        assert run.normalized.normalized_digest in run.normalized.result_ref
        sealed = admin_rows(
            "SELECT count(*) AS n FROM audit_event WHERE resource_id = %s "
            "AND reason = 'collection_batch_sealed' AND phase = 'outcome'",
            run.job.job_id,
        )
        assert sealed[0]["n"] == 1
    summary = full.summary()
    for tenant in ("A", "B"):
        source = summary["tenants"][tenant]["sources"][0]
        assert source["normalization"]["input"] == "collection_batch"
        assert source["health"]["axes"]["observed"] == "yes"


def test_partial_job_gives_a_partial_batch_and_partial_health(full: Any) -> None:
    """V04, S07c: a partial result stays partial through the batch and into health."""
    run = run_of(full, "A", "edge-fw-01")
    assert run.job.result_summary.state.value == "partial"
    batch = run.normalized.batch
    assert batch.state == "partial" and batch.partial_reasons and batch.matched_count is None
    assert run.normalized.result.state.value == "partial"
    assert run.assessment.observed.result_state == "partial"
    assert any("Partial result" in item for item in run.assessment.limitations)
    complete = run_of(full, "B", "edge-fw-01").normalized.batch
    assert complete.state == "complete" and complete.matched_count == len(complete.rows)


def test_failed_job_has_no_batch_and_health_stays_unknown(full: Any) -> None:
    """V07, S09a: a throttled job seals nothing; health is unknown, never absent."""
    run = run_of(full, "A", "edge-fw-02")
    assert run.job.status is JobStatus.FAILED
    assert run.job.batch_evidence_id is None and run.batch is None and run.normalized is None
    batches = admin_rows(
        "SELECT count(*) AS n FROM evidence_record WHERE kind = 'collection_batch' AND job_id = %s",
        run.job.job_id,
    )
    assert batches[0]["n"] == 0
    axes = {axis.name.value: axis.state.value for axis in run.assessment.axes}
    assert axes["observed"] == "unknown" and axes["adequate"] == "unknown"


def test_tampered_batch_is_detected_by_seal_and_by_reference_digest(full: Any) -> None:
    """S07d, S04b: out-of-band edits fail the seal; a consistent re-seal fails the ref digest."""
    world = full.slice
    run = run_of(full, "A", "edge-fw-01")
    ref = run.batch
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute("SET session_replication_role = replica")
        connection.execute(
            "UPDATE evidence_record SET content = jsonb_set(content, '{rows,0,f0}', '\"x\"') "
            "WHERE evidence_id = %s",
            (ref.evidence_id,),
        )
    with pytest.raises(EvidenceDenied):
        load_batch(world.evidence, world.p("a.analyst"), ref)
    denied = admin_rows(
        "SELECT reason FROM audit_event WHERE resource_id = %s AND result = 'denied'",
        ref.evidence_id,
    )
    assert {"reason": "integrity_mismatch"} in denied
    # A privileged actor rewrites content and both digests consistently (a full re-seal).
    forged_batch = run.normalized.batch.model_copy(
        update={"rows": run.normalized.batch.rows[1:], "returned_count": 0}
    )
    forged = seal_unredacted(
        forged_batch.draft(ref.job_id),
        tenant_id=TA,
        evidence_id=ref.evidence_id,
        sealed_by=uuid4(),
        sealed_at=demo.REFERENCE_TIME,
    )
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute("SET session_replication_role = replica")
        connection.execute(
            "UPDATE evidence_record SET content = %s, content_digest = %s, record_digest = %s, "
            "sealed_by = %s WHERE evidence_id = %s",
            (
                psycopg.types.json.Jsonb(forged.content),
                forged.content_digest,
                forged.record_digest,
                forged.sealed_by,
                ref.evidence_id,
            ),
        )
    with pytest.raises(BatchRejected) as caught:
        load_batch(world.evidence, world.p("a.analyst"), ref)
    assert caught.value.reason == "digest_mismatch"


def test_cross_tenant_batch_reference_reads_as_missing(full: Any) -> None:
    """S01b, S02c, S12: tenant B cannot load tenant A's batch, even with the exact ref."""
    world = full.slice
    ref_a = run_of(full, "A", "edge-fw-01").batch
    with pytest.raises(EvidenceDenied):
        load_batch(world.evidence, world.p("b.analyst"), ref_a)
    with pytest.raises(EvidenceDenied):
        load_batch(
            world.evidence, world.p("b.analyst"), ref_a.model_copy(update={"job_id": uuid4()})
        )
    denied = admin_rows(
        "SELECT reason, tenant_id FROM audit_event WHERE resource_id = %s AND result = 'denied'",
        ref_a.evidence_id,
    )
    assert denied and all(d["tenant_id"] == TB for d in denied)
    assert {d["reason"] for d in denied} == {"evidence_not_found"}
    # Tenant A's own reference to tenant B's evidence ID is equally absent.
    ref_b = run_of(full, "B", "edge-fw-01").batch
    with pytest.raises(EvidenceDenied):
        load_batch(world.evidence, world.p("a.analyst"), ref_b)


def test_batches_are_job_sealed_only_one_per_job_and_immutable(full: Any) -> None:
    """S04, S07: the generic seal refuses batches; storage keeps one immutable batch per job."""
    world = full.slice
    run = run_of(full, "A", "edge-fw-01")
    with pytest.raises(EvidenceDenied):
        world.evidence.seal(world.p("a.admin"), run.normalized.batch.draft(run.job.job_id))
    reasons = admin_rows(
        "SELECT reason FROM audit_event WHERE result = 'denied' AND reason = %s",
        "collection_batch_job_only",
    )
    assert reasons
    duplicate = seal_unredacted(
        run.normalized.batch.draft(run.job.job_id),
        tenant_id=TA,
        evidence_id=uuid4(),
        sealed_by=uuid4(),
        sealed_at=demo.REFERENCE_TIME,
    )
    row = {
        key: value.value if isinstance(value, Enum) else value
        for key, value in duplicate.model_dump(exclude={"redactions"}).items()
    }
    with pytest.raises(Exception):  # noqa: B017 - unique index on (tenant_id, job_id)
        with tenant_transaction(world.runtime, TA) as connection:
            connection.execute(insert(evidence_record).values(**row, redactions=[]))
    with pytest.raises(Exception):  # noqa: B017 - the job's batch reference is immutable
        with tenant_transaction(world.runtime, TA) as connection:
            connection.execute(
                text("UPDATE job_run SET batch_digest = :d WHERE job_id = :j"),
                {"d": "0" * 64, "j": run.job.job_id},
            )


def _running_lease(world: Any, key: str) -> Any:
    run = world.sources["A"][0]
    world.jobs.submit(world.p("a.analyst"), world.submission(str(run.record.source_id), key))
    lease = world.jobs.lease(world.p("a.worker"), worker_id=uuid4())
    return world.jobs.start(world.p("a.worker"), lease)


def _wide_result(lease: Any, **overrides: Any) -> QueryResult:
    """100 granted rows of ~240 bytes: within the job budget, over the 16 KB batch cap."""
    rows = tuple(
        SampleRow(
            values={
                "time": f"2026-01-15T12:{i // 60:02d}:{i % 60:02d}.000Z",
                "src_endpoint.ip": "192.0.2.10",
                "observer.name": f"{i:03d}" + "z" * 227,
            }
        )
        for i in range(100)
    )
    values: dict[str, Any] = {
        "query_ref": "eng016b-wide",
        "state": QueryState.COMPLETE,
        "scope": QueryScope.from_spec(lease.parameters.query),
        "rows": rows,
        "matched_count": len(rows),
        "retrieved_at": demo.REFERENCE_TIME,
    }
    return QueryResult(**(values | overrides))


def _denied(world: Any, lease: Any, summary: Any, result: QueryResult) -> str:
    with pytest.raises(JobDenied) as caught:
        world.jobs.record_query_result(
            world.p("a.worker"),
            lease,
            summary,
            collection=BatchSource(result=result, capability=FIXTURE_CAPABILITY),
        )
    return str(caught.value.reason)


def test_job_service_derives_and_binds_the_batch_itself(engines: tuple[Engine, Engine]) -> None:
    """S07, S09 (CodeRabbit #49): substituted rows in a truncated batch, a wrong retrieval
    time or a wrong source-time bound are audited denials with nothing stored; the honest
    result (both source times absent) seals a truncated, partial batch of its own rows."""
    world = demo.VerticalSlice(*engines)
    world.require_fresh()
    world.onboard()
    lease = _running_lease(world, "eng016b-bind-01")
    honest = _wide_result(lease)
    summary = QueryResultSummary.from_result(honest)
    replaced = honest.model_copy(
        update={"rows": (SampleRow(values={"time": "2026-01-15T12:00:00.000Z"}), *honest.rows[1:])}
    )
    assert _denied(world, lease, summary, replaced) == "collection_batch_invalid"
    later = summary.model_copy(update={"retrieved_at": demo.REFERENCE_TIME + timedelta(seconds=1)})
    assert _denied(world, lease, later, honest) == "collection_batch_invalid"
    timed = honest.model_copy(
        update={
            "source_times": SourceTimes(
                earliest_event_at=demo.START, latest_event_at=demo.START + timedelta(minutes=1)
            )
        }
    )
    shifted = QueryResultSummary.from_result(timed).model_copy(
        update={"latest_event_at": demo.START + timedelta(minutes=2)}
    )
    assert _denied(world, lease, shifted, timed) == "collection_batch_invalid"
    counts = admin_rows(
        "SELECT (SELECT count(*) FROM evidence_record) AS evidence, "
        "(SELECT count(*) FROM job_run WHERE status = 'succeeded') AS succeeded"
    )
    assert counts == [{"evidence": 0, "succeeded": 0}]
    denials = admin_rows(
        "SELECT count(*) AS n FROM audit_event WHERE reason = 'collection_batch_invalid'"
    )
    assert denials[0]["n"] == 3
    job = world.jobs.record_query_result(
        world.p("a.worker"),
        lease,
        summary,
        collection=BatchSource(result=honest, capability=FIXTURE_CAPABILITY),
    )
    ref = BatchRef.from_job(job)
    assert ref is not None
    batch = load_batch(world.evidence, world.p("a.analyst"), ref)
    assert batch.truncated and batch.state == "partial"
    assert batch.partial_reasons == (PartialReason.BYTE_LIMIT,)
    assert batch.rows == honest.rows[: len(batch.rows)] and len(batch.rows) < 100
    assert batch.retrieved_at == summary.retrieved_at and batch.source_times is None
    # Storage: a batch reference always carries its digest (CHECK, even with triggers off).
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute("SET session_replication_role = replica")
        with pytest.raises(psycopg.errors.CheckViolation):
            connection.execute(
                "UPDATE job_run SET batch_digest = NULL WHERE job_id = %s", (job.job_id,)
            )


def test_chain_replays_deterministically(engines: tuple[Engine, Engine]) -> None:
    """V10: two fresh runs give identical batch and normalized digests; IDs differ."""

    def digests() -> tuple[list[tuple[str, str]], list[UUID]]:
        run = demo.VerticalSlice(*engines).run()
        pairs, ids = [], []
        for runs in run.slice.sources.values():
            for source in runs:
                if source.normalized is not None:
                    pairs.append(
                        (source.normalized.batch_digest, source.normalized.normalized_digest)
                    )
                    ids.append(source.batch.evidence_id)
        return pairs, ids

    first, first_ids = digests()
    truncate()
    second, second_ids = digests()
    assert first == second and len(first) == 2
    assert set(first_ids).isdisjoint(second_ids)
