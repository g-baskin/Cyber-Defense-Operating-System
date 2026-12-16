"""ENG-016b collection batch: bounded encoding, explicit bridge and verified consumption.

Unit level (no database): the batch round-trips through ENG-008 content with a stable digest,
oversized results become partial batches (never complete), the adapter-to-harness bridge maps
each field explicitly, and a batch reference is refused on any kind, tenant, job or digest
mismatch. Database sealing, the job hand-off and tamper detection are in
``tests/integration/test_collection_batch_eng016b.py``.
Trace: ENG-016b; V04, V05, V10; S01, S05, S07.
"""

from __future__ import annotations

import importlib.util
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest

from cdos.adapters.fixture import FIXTURE_CAPABILITY, FixtureCatalog
from cdos.collection.batch import (
    MAX_BATCH_ROWS,
    BatchContractError,
    CollectionBatch,
)
from cdos.collection.bridge import FIELD_MAP, to_native
from cdos.collection.consume import (
    BatchRef,
    BatchRejected,
    normalize_batch,
    verify_batch_record,
)
from cdos.connectors.capabilities import QueryOperation
from cdos.connectors.query import QueryBudget, TimeInterval
from cdos.connectors.results import (
    PartialReason,
    QueryResult,
    QueryScope,
    QueryState,
    SampleRow,
)
from cdos.evidence.models import (
    MAX_CONTENT_BYTES,
    EvidenceKind,
    canonical_json,
    seal_unredacted,
    sha256_hex,
    verify_integrity,
)

ROOT = Path(__file__).resolve().parents[1]
TENANT_A = UUID("00000000-0000-4000-8000-00000000000a")
TENANT_B = UUID("00000000-0000-4000-8000-00000000000b")
SOURCE = "00000000-0000-4000-8000-0000000016b1"
START = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
END = datetime(2026, 1, 15, 12, 30, tzinfo=UTC)
FIELDS = tuple(sorted(FIELD_MAP))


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


def sample_rows(fixture_id: str = "network-sample-tenant-a-v1") -> list[dict[str, Any]]:
    catalog = FixtureCatalog()
    dataset = catalog.get(fixture_id)
    assert dataset is not None
    return [{k: v for k, v in r.items() if k in FIELD_MAP} for r in catalog.records(dataset)]


def result(
    rows: list[dict[str, Any]],
    *,
    state: QueryState = QueryState.COMPLETE,
    reasons: frozenset[PartialReason] = frozenset(),
    fields: tuple[str, ...] = FIELDS,
    max_rows: int = 100,
) -> QueryResult:
    return QueryResult(
        query_ref="unit-query",
        state=state,
        scope=QueryScope(
            source_id=SOURCE,
            operation=QueryOperation.SAMPLE,
            interval=TimeInterval(start=START, end=END),
            fields=fields,
            budget=QueryBudget(max_rows=max_rows, max_bytes=2 * 1024 * 1024, deadline_seconds=5),
        ),
        partial_reasons=reasons,
        rows=tuple(SampleRow(values=row) for row in rows),
        matched_count=len(rows) if state is QueryState.COMPLETE else None,
        retrieved_at=END,
    )


def batch_of(res: QueryResult, tenant: UUID = TENANT_A) -> CollectionBatch:
    return CollectionBatch.from_result(res, tenant_id=tenant, capability=FIXTURE_CAPABILITY)


def sealed(batch: CollectionBatch, job_id: UUID, tenant: UUID = TENANT_A) -> Any:
    return seal_unredacted(
        batch.draft(job_id),
        tenant_id=tenant,
        evidence_id=uuid4(),
        sealed_by=uuid4(),
        sealed_at=END,
    )


def test_batch_round_trips_with_a_stable_digest_and_no_raw_keys() -> None:
    rows = sample_rows()[:8]
    batch = batch_of(result(rows))
    content = batch.content()
    assert content["state"] == "complete" and content["truncated"] is False
    assert content["fields"] == list(FIELDS) and len(content["rows"]) == 8
    assert all(key.startswith("f") for row in content["rows"] for key in row)
    assert CollectionBatch.from_content(content) == batch
    assert sha256_hex(CollectionBatch.from_content(content).content()) == sha256_hex(content)
    assert sha256_hex(batch_of(result(rows)).content()) == sha256_hex(content)
    draft = batch.draft(uuid4())
    assert draft.kind is EvidenceKind.COLLECTION_BATCH
    assert draft.classification.value == "internal" and draft.mapping_version == "none"
    assert batch.to_result("collection-batch:x").rows == batch.rows


def test_missing_values_stay_absent_and_nulls_and_floats_survive() -> None:
    rows: list[dict[str, Any]] = [
        {"time": "2026-01-15T12:00:00.000Z", "disposition": None},
        {"time": "2026-01-15T12:01:00.000Z", "traffic.bytes_in": 1.5},
    ]
    batch = batch_of(result(rows))
    back = CollectionBatch.from_content(batch.content())
    assert back.rows[0].values == {"time": "2026-01-15T12:00:00.000Z", "disposition": None}
    assert back.rows[1].values["traffic.bytes_in"] == 1.5
    assert "src_endpoint.ip" not in back.rows[0].values


def test_oversized_results_become_partial_batches_never_complete() -> None:
    wide = [
        {"time": f"2026-01-15T12:{i // 60:02d}:{i % 60:02d}.000Z", "observer.name": "x" * 250}
        for i in range(150)
    ]
    batch = batch_of(result(wide, max_rows=1000))
    assert batch.truncated and batch.state == "partial"
    assert PartialReason.BYTE_LIMIT in batch.partial_reasons
    assert len(canonical_json(batch.content())) <= MAX_CONTENT_BYTES
    assert batch.returned_count == 150 and len(batch.rows) < 150
    many = [{"time": f"2026-01-15T12:{i // 60:02d}:{i % 60:02d}.000Z"} for i in range(150)]
    capped = batch_of(result(many, max_rows=1000))
    assert capped.truncated and len(capped.rows) == MAX_BATCH_ROWS
    assert capped.partial_reasons == (PartialReason.ROW_LIMIT,)
    assert capped.to_result("q").state is QueryState.PARTIAL


def test_partial_results_stay_partial() -> None:
    rows = sample_rows()[:5]
    res = result(rows, state=QueryState.PARTIAL, reasons=frozenset({PartialReason.SOURCE_PARTIAL}))
    batch = batch_of(res)
    assert batch.state == "partial" and not batch.truncated
    assert batch.matched_count is None
    assert batch.to_result("q").state is QueryState.PARTIAL


def test_no_data_and_non_sample_results_have_no_batch() -> None:
    unavailable = QueryResult(
        query_ref="q",
        state=QueryState.UNAVAILABLE,
        reason="throttled",
        scope=result([]).scope,
    )
    with pytest.raises(BatchContractError):
        batch_of(unavailable)
    scope = result([]).scope
    assert scope is not None
    metadata = QueryResult(
        query_ref="q",
        state=QueryState.COMPLETE,
        scope=scope.model_copy(update={"operation": QueryOperation.METADATA}),
        retrieved_at=END,
    )
    with pytest.raises(BatchContractError):
        batch_of(metadata)


def test_bridge_maps_each_field_explicitly_without_inventing_values() -> None:
    batch = batch_of(result(sample_rows()[:2]))
    natives = to_native(batch)
    first, row = natives[0], batch.rows[0].values
    assert first["record_id"] == "row-" + sha256_hex(dict(row))[:24]
    assert first["event_time"] == row["time"]
    assert first["src"]["ip"] == row["src_endpoint.ip"]
    assert first["dst"]["port"] == row["dst_endpoint.port"]
    assert first["action"] == row["disposition"]
    assert first["observer"]["observer_id"] == row["observer.name"]
    assert "receipt_time" not in first and "nat" not in first


def test_batch_reference_is_refused_on_any_mismatch() -> None:
    job = uuid4()
    batch = batch_of(result(sample_rows()[:4]))
    record = sealed(batch, job)
    assert verify_integrity(record)
    ref = BatchRef(job_id=job, evidence_id=record.evidence_id, content_digest=record.content_digest)
    assert verify_batch_record(record, ref, TENANT_A) == batch
    cases = {
        "tenant_mismatch": (record, ref, TENANT_B),
        "job_mismatch": (record, ref.model_copy(update={"job_id": uuid4()}), TENANT_A),
        "digest_mismatch": (record, ref.model_copy(update={"content_digest": "0" * 64}), TENANT_A),
        "not_a_collection_batch": (
            record.model_copy(update={"kind": EvidenceKind.ASSESSMENT_OUTPUT}),
            ref,
            TENANT_A,
        ),
    }
    for reason, (rec, bref, tenant) in cases.items():
        with pytest.raises(BatchRejected) as caught:
            verify_batch_record(rec, bref, tenant)
        assert caught.value.reason == reason
    # A batch whose content names another tenant is refused even inside this tenant's record.
    foreign = sealed(batch_of(result(sample_rows()[:4]), TENANT_B), job)
    foreign_ref = ref.model_copy(
        update={"evidence_id": foreign.evidence_id, "content_digest": foreign.content_digest}
    )
    with pytest.raises(BatchRejected) as caught:
        verify_batch_record(
            foreign.model_copy(update={"tenant_id": TENANT_A}), foreign_ref, TENANT_A
        )
    assert caught.value.reason == "tenant_mismatch"


def test_normalization_is_one_event_per_row_deterministic_and_cites_both_digests() -> None:
    demo = _load_demo()
    catalog, _, mapping = demo.demo_catalog()
    batch = batch_of(result(sample_rows()[:6]))
    record = sealed(batch, uuid4())
    ref = BatchRef(
        job_id=record.job_id, evidence_id=record.evidence_id, content_digest=record.content_digest
    )

    def run() -> Any:
        return normalize_batch(
            batch,
            ref,
            catalog=catalog,
            mapping_id=demo.MAPPING_ID,
            mapping_revision=mapping.revision,
            product_version="1",
            edition="standard",
        )

    first, second = run(), run()
    assert len(first.events) == len(batch.rows) == 6
    assert first.normalized_digest == second.normalized_digest
    assert first.result_ref == (
        f"collection-batch:{record.content_digest}:normalized:{first.normalized_digest}"
    )
    assert any(event.status == "accepted" for event in first.events)


def test_marking_a_batch_partial_never_pushes_it_over_the_cap() -> None:
    """Codex #49 P2: rows that fit before the partial markers are given back if needed."""
    for width in range(150, 257):
        rows = [
            {"time": f"2026-01-15T12:{i // 60:02d}:{i % 60:02d}.000Z", "observer.name": "y" * width}
            for i in range(120)
        ]
        batch = batch_of(result(rows, max_rows=1000))
        assert batch.truncated and batch.state == "partial"
        assert len(canonical_json(batch.content())) <= MAX_CONTENT_BYTES


def test_identical_source_rows_stay_duplicates_after_bridging() -> None:
    """Codex #49 P2: content-derived record IDs keep repeated rows detectable as duplicates."""
    from cdos.health.quality import event_digest

    demo = _load_demo()
    catalog, _, mapping = demo.demo_catalog()
    row = sample_rows()[0]
    other = sample_rows()[1]
    batch = batch_of(result([row, dict(row), other]))
    natives = to_native(batch)
    assert natives[0]["record_id"] == natives[1]["record_id"] != natives[2]["record_id"]
    record = sealed(batch, uuid4())
    ref = BatchRef(
        job_id=record.job_id, evidence_id=record.evidence_id, content_digest=record.content_digest
    )
    events = normalize_batch(
        batch,
        ref,
        catalog=catalog,
        mapping_id=demo.MAPPING_ID,
        mapping_revision=mapping.revision,
        product_version="1",
        edition="standard",
    ).events
    accepted = [e for e in events if e.status == "accepted"]
    assert len(accepted) == 3
    assert len({event_digest(e) for e in accepted}) == 2


def test_admission_measures_the_final_partial_envelope() -> None:
    """CodeRabbit #49: a near-limit prefix yields the largest partial batch that fits."""
    widths = [230] * 65 + [82] + [230] * 4
    rows = [
        {"time": f"2026-01-15T12:{i // 60:02d}:{i % 60:02d}.000Z", "observer.name": "y" * w}
        for i, w in enumerate(widths)
    ]
    batch = batch_of(result(rows, max_rows=1000))
    assert batch.state == "partial" and batch.truncated
    assert batch.partial_reasons == (PartialReason.BYTE_LIMIT,)
    assert len(canonical_json(batch.content())) <= MAX_CONTENT_BYTES
    kept = len(batch.rows)
    assert 0 < kept < len(rows)
    assert [r.values for r in batch.rows] == rows[:kept]
    one_more = batch.model_copy(
        update={"rows": tuple(SampleRow(values=r) for r in rows[: kept + 1])}
    )
    assert len(canonical_json(one_more.content())) > MAX_CONTENT_BYTES
