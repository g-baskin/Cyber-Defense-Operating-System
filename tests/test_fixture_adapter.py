"""ENG-012 fixture adapter tests: F06 states, execution caps, filter semantics, isolation.

Trace: V04, S02a, S06a/S06d, S09a, F06. Synthetic packaged fixtures only; no network.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from itertools import count
from typing import Any

import pytest
from pydantic import ValidationError

from cdos.adapters.fixture import (
    FIXTURE_CAPABILITY,
    TENANT_A,
    TENANT_B,
    FixtureAdapter,
    FixtureBinding,
    FixtureBindingSet,
    FixtureCatalog,
    FixtureDataset,
)
from cdos.connectors.authorization import AuthorizedQuery
from cdos.connectors.capabilities import ConnectorCapability, SourceFormat, SourceRegistration
from cdos.connectors.limits import P1_MAX_RESULT_BYTES, QueryLimits
from cdos.connectors.query import parse_query_spec
from cdos.connectors.results import (
    PartialReason,
    QueryResult,
    QueryState,
    ResultWarning,
    verify_result,
)
from cdos.jobs.models import QueryResultSummary

NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
DAY = {"start": "2026-01-15T00:00:00Z", "end": "2026-01-16T00:00:00Z"}
BULK_DAY = {"start": "2026-01-16T00:00:00Z", "end": "2026-01-17T00:00:00Z"}
BINDINGS = {
    (TENANT_A, "src-a"): "network-sample-tenant-a-v1",
    (TENANT_B, "src-b"): "network-sample-tenant-b-v1",
    (TENANT_A, "src-cross"): "network-sample-tenant-b-v1",
    (TENANT_A, "src-unknown"): "network-sample-tenant-z-v9",
    (TENANT_A, "src-bulk"): "network-bulk-tenant-a-v1",
    (TENANT_A, "src-throttled"): "fault-throttled-tenant-a-v1",
    (TENANT_A, "src-unavailable"): "fault-unavailable-tenant-a-v1",
    (TENANT_A, "src-timeout"): "fault-timeout-tenant-a-v1",
    (TENANT_A, "src-error"): "fault-source-error-tenant-a-v1",
    (TENANT_A, "src-page"): "fault-partial-page-tenant-a-v1",
    (TENANT_A, "src-slow"): "fault-slow-tenant-a-v1",
}
BINDING_SET = FixtureBindingSet(
    FixtureBinding(tenant_id=t, source_id=s, fixture_id=f) for (t, s), f in BINDINGS.items()
)


def query(
    source: str = "src-a",
    *,
    tenant: str = TENANT_A,
    source_tenant: str | None = None,
    capability: ConnectorCapability = FIXTURE_CAPABILITY,
    **spec: Any,
) -> AuthorizedQuery:
    raw: dict[str, Any] = {
        "source_id": source,
        "operation": "sample",
        "interval": DAY,
        "fields": ["time", "dst_endpoint.port"],
        "budget": {"max_rows": 1000, "max_bytes": P1_MAX_RESULT_BYTES, "deadline_seconds": 5},
    }
    raw.update(spec)
    return AuthorizedQuery(
        query_ref="query-ref-1",
        decision_id="decision-1",
        grant_id="grant-1",
        tenant_id=tenant,
        actor_id="actor-1",
        membership_version=1,
        policy_version="p1-evaluation-v1",
        source=SourceRegistration(
            tenant_id=source_tenant or tenant,
            source_id=source,
            connector_id=capability.connector_id,
            source_format=SourceFormat.JSON,
            profile_ref=capability.profile_ref,
        ),
        capability=capability,
        spec=parse_query_spec(raw),
        authorized_at=NOW,
    )


def adapter(**kwargs: Any) -> FixtureAdapter:
    kwargs.setdefault("bindings", BINDING_SET)
    kwargs.setdefault("clock", lambda: NOW)
    return FixtureAdapter(**kwargs)


def run(q: AuthorizedQuery, **kwargs: Any) -> QueryResult:
    a = adapter(**{k: v for k, v in kwargs.items() if k in {"clock", "catalog", "capability"}})
    extra = {k: v for k, v in kwargs.items() if k in {"cancel", "deadline_at"}}
    return verify_result(q, a.execute(q, **extra))


def pred(field: str, operator: str, value: Any = None, values: Any = ()) -> dict[str, Any]:
    node: dict[str, Any] = {"kind": "predicate", "field": field, "operator": operator}
    if operator == "in":
        node["values"] = list(values)
    elif operator != "exists":
        node["value"] = value
    return node


def count_of(filter_node: dict[str, Any]) -> int:
    """Matches among records with a valid source time (lower bound when partial)."""
    result = run(query(operation="aggregate", fields=[], group_by=[], filter=filter_node))
    if result.state is QueryState.PARTIAL:
        assert result.partial_reasons == {PartialReason.SOURCE_PARTIAL}
        assert result.matched_count is None and not result.supports_no_matches
    else:
        assert result.state is QueryState.COMPLETE
    return sum(bucket.count for bucket in result.buckets)


# ------------------------------------------------------------------ catalog boundary (S02a)


def test_catalog_is_enumerated_and_bindings_reject_paths_and_urls() -> None:
    catalog = FixtureCatalog()
    assert "network-sample-tenant-a-v1" in catalog.fixture_ids
    assert catalog.get("../fixtures/records/f01/tenant-a-v1.json") is None
    for bad in ("../etc/passwd", "/var/data/x", "http://example.test/x", "a.json", "A", ""):
        with pytest.raises(ValidationError):
            FixtureBinding(tenant_id=TENANT_A, source_id="s", fixture_id=bad)
    with pytest.raises(ValueError):
        FixtureCatalog([FixtureDataset("x", TENANT_A, "1")])


def test_query_spec_cannot_carry_path_or_destination() -> None:
    for key in ("path", "url", "fixture_id", "tenant_id", "query"):
        with pytest.raises(Exception):  # noqa: B017 - stable QueryContractError
            query(**{key: "../x"})


# ------------------------------------------------------------------ F06 states


def test_metadata_complete_reports_source_times_without_count() -> None:
    result = run(
        query(
            operation="metadata",
            fields=[],
            budget={"max_rows": 0, "max_bytes": 64, "deadline_seconds": 1},
        )
    )
    assert result.state is QueryState.COMPLETE and result.matched_count is None
    assert not result.supports_no_matches
    assert result.source_times is not None
    assert result.source_times.earliest_event_at == datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
    assert result.source_times.latest_event_at == datetime(2026, 1, 15, 12, 57, 30, tzinfo=UTC)
    assert ResultWarning.SOURCE_TIME_INCOMPLETE in result.warnings


def test_complete_nonempty_sample_returns_only_authorized_fields() -> None:
    result = run(query(filter=pred("disposition", "eq", "denied")))
    assert result.state is QueryState.COMPLETE and result.matched_count == 8 == len(result.rows)
    assert all(set(row.values) == {"time", "dst_endpoint.port"} for row in result.rows)
    assert {row.values["dst_endpoint.port"] for row in result.rows} == {22, 3389}
    assert not result.supports_no_matches


def test_only_complete_zero_supports_no_matches() -> None:
    result = run(query(filter=pred("dst_endpoint.port", "eq", 9999)))
    assert result.state is QueryState.COMPLETE and result.matched_count == 0
    assert result.supports_no_matches
    assert QueryResultSummary.from_result(result).supports_no_matches


@pytest.mark.parametrize(
    ("source", "state", "reason"),
    [
        ("src-throttled", QueryState.UNAVAILABLE, "throttled"),
        ("src-unavailable", QueryState.UNAVAILABLE, "source_unavailable"),
        ("src-timeout", QueryState.FAILED, "source_timeout"),
        ("src-error", QueryState.FAILED, "source_error"),
        ("src-cross", QueryState.DENIED, "fixture_not_authorized"),
        ("src-unbound", QueryState.DENIED, "source_not_bound"),
        ("src-unknown", QueryState.INVALID, "fixture_unknown"),
    ],
)
def test_non_data_states_never_imply_absence(source: str, state: QueryState, reason: str) -> None:
    result = run(query(source, filter=pred("dst_endpoint.port", "eq", 9999)))
    assert (result.state, result.reason) == (state, reason)
    assert result.matched_count is None and not result.rows and not result.supports_no_matches
    summary = QueryResultSummary.from_result(result)
    assert summary.state is state and summary.matched_count is None


def test_partial_page_has_unknown_count() -> None:
    result = run(query("src-page", filter=pred("dst_endpoint.port", "eq", 9999)))
    assert result.state is QueryState.PARTIAL
    assert result.partial_reasons == {PartialReason.PAGE_UNAVAILABLE}
    assert result.matched_count is None and not result.supports_no_matches
    assert ResultWarning.MATCH_COUNT_UNKNOWN in result.warnings


def test_cancelled_before_and_during_scan() -> None:
    assert run(query(), cancel=lambda: True).state is QueryState.CANCELLED
    calls = count()
    result = run(query(), cancel=lambda: next(calls) >= 5)
    assert (result.state, result.reason, result.rows) == (
        QueryState.CANCELLED,
        "cancel_requested",
        (),
    )


def test_tenant_and_capability_mismatch_are_denied_or_invalid() -> None:
    assert run(query(source_tenant=TENANT_B)).reason == "tenant_mismatch"
    other = FIXTURE_CAPABILITY.model_copy(update={"capability_version": "2.0.0"})
    result = run(query(capability=other))
    assert (result.state, result.reason) == (QueryState.INVALID, "capability_mismatch")


def test_cross_tenant_fixture_access_is_denied_for_tenant_b() -> None:
    assert run(query("src-a", tenant=TENANT_B)).reason == "source_not_bound"
    result = run(query("src-b", tenant=TENANT_B))
    assert result.state is QueryState.COMPLETE and result.matched_count == 12


# ------------------------------------------------------------------ bounds at execution (S09a)


def test_time_window_is_half_open_and_enforced() -> None:
    window = {"start": "2026-01-15T12:00:00Z", "end": "2026-01-15T12:30:00Z"}
    result = run(query(interval=window, fields=["time"]))
    # 12 in range plus one record with no source time whose membership is unknown.
    assert result.state is QueryState.PARTIAL and len(result.rows) == 11
    assert result.partial_reasons == {PartialReason.SOURCE_PARTIAL}
    assert result.matched_count is None
    assert max(str(row.values["time"]) for row in result.rows) < "2026-01-15T12:30"
    assert ResultWarning.SOURCE_TIME_INCOMPLETE in result.warnings
    february = {"start": "2026-02-01T00:00:00Z", "end": "2026-02-02T00:00:00Z"}
    # The undated record could belong to any window, so an unfiltered query is not absence.
    unknown = run(query(interval=february))
    assert unknown.state is QueryState.PARTIAL and not unknown.rows
    assert not unknown.supports_no_matches
    dated_only = run(query(interval=february, filter=pred("time", "exists")))
    assert dated_only.state is QueryState.COMPLETE and dated_only.supports_no_matches


def test_row_cap_1000_is_enforced_and_population_not_claimed() -> None:
    result = run(query("src-bulk", interval=BULK_DAY, fields=["time"]))
    assert result.state is QueryState.PARTIAL and len(result.rows) == 1000
    assert result.partial_reasons == {PartialReason.ROW_LIMIT}
    assert result.matched_count == 1500
    assert ResultWarning.SAMPLE_NOT_POPULATION in result.warnings


def test_capability_limit_tighter_than_budget_is_enforced() -> None:
    tight = FIXTURE_CAPABILITY.model_copy(update={"limits": QueryLimits(max_sample_rows=5)})
    result = run(query(capability=tight), capability=tight)
    assert len(result.rows) == 5
    assert result.partial_reasons == {PartialReason.ROW_LIMIT, PartialReason.SOURCE_PARTIAL}


def test_byte_cap_2mib_is_enforced() -> None:
    fields = ["time"] + [f"detail.f{i}" for i in range(10)]
    result = run(query("src-bulk", interval=BULK_DAY, fields=fields))
    assert result.state is QueryState.PARTIAL
    assert result.partial_reasons == {PartialReason.BYTE_LIMIT}
    assert 0 < len(result.rows) < 1000
    assert result.returned_bytes <= P1_MAX_RESULT_BYTES
    small = run(query(budget={"max_rows": 100, "max_bytes": 200, "deadline_seconds": 5}))
    assert small.partial_reasons == {PartialReason.BYTE_LIMIT, PartialReason.SOURCE_PARTIAL}
    assert small.returned_bytes <= 200


def test_deadline_from_injected_clock_yields_partial_unknown_count() -> None:
    result = run(query("src-slow"))
    assert result.state is QueryState.PARTIAL
    assert result.partial_reasons == {PartialReason.DEADLINE}
    assert len(result.rows) == 5 and result.matched_count is None

    def ticking() -> Iterator[datetime]:
        for step in count():
            yield NOW + timedelta(seconds=2 * step)

    ticks = ticking()
    stepped = run(query(), clock=lambda: next(ticks))
    assert stepped.partial_reasons == {PartialReason.DEADLINE}
    expired = run(query(filter=pred("dst_endpoint.port", "eq", 9999)), deadline_at=NOW)
    assert expired.state is QueryState.PARTIAL and not expired.rows
    assert not expired.supports_no_matches


def test_aggregate_buckets_are_sorted_and_capped() -> None:
    result = run(
        query("src-b", tenant=TENANT_B, operation="aggregate", fields=[], group_by=["disposition"])
    )
    assert [(b.group, b.count) for b in result.buckets] == [(("allowed",), 8), (("denied",), 4)]
    assert result.state is QueryState.COMPLETE and result.matched_count == 12
    capped = run(
        query(
            "src-b",
            tenant=TENANT_B,
            operation="aggregate",
            fields=[],
            group_by=["disposition"],
            budget={"max_rows": 1, "max_bytes": 1024, "deadline_seconds": 5},
        )
    )
    assert capped.state is QueryState.PARTIAL and capped.matched_count == 12
    assert [b.count for b in capped.buckets] == [8]


# ------------------------------------------------------------------ filter semantics


@pytest.mark.parametrize(
    ("node", "expected"),
    [
        (pred("traffic.bytes_in", "exists"), 22),
        (pred("traffic.bytes_in", "ne", 0), 15),  # absent field satisfies no predicate
        ({"kind": "not", "child": pred("traffic.bytes_in", "eq", 0)}, 16),  # absent -> not
        (pred("dst_endpoint.port", "eq", "443"), 0),  # no cross-type coercion
        (pred("dst_endpoint.port", "eq", True), 0),
        (pred("dst_endpoint.port", "in", values=[22, 3389]), 8),
        (pred("traffic.bytes_out", "gt", 2000), 4),
        (pred("traffic.bytes_out", "gte", 2000), 5),
        (pred("src_endpoint.ip", "lt", "192.0.2.11"), 3),
        (pred("observer.name", "exists"), 22),  # explicit null is not present
        (
            {
                "kind": "and",
                "children": [
                    pred("connection_info.protocol_name", "eq", "udp"),
                    pred("observer.name", "eq", "fw-edge-02"),
                ],
            },
            3,
        ),
        (
            {
                "kind": "or",
                "children": [
                    pred("disposition", "eq", "denied"),
                    pred("connection_info.protocol_name", "eq", "udp"),
                ],
            },
            11,
        ),
    ],
)
def test_filter_semantics(node: dict[str, Any], expected: int) -> None:
    assert count_of(node) == expected


# ------------------------------------------------------------------ integrity and determinism


def test_tampered_or_mismatched_packaged_fixture_fails_closed() -> None:
    bad = FixtureCatalog(
        [
            FixtureDataset(
                "network-sample-tenant-a-v1",
                TENANT_A,
                "1",
                "network-sample-tenant-a-v1.json",
                "0" * 64,
            )
        ]
    )
    result = run(query(), catalog=bad)
    assert (result.state, result.reason) == (QueryState.FAILED, "fixture_integrity")


def test_results_and_summaries_are_deterministic() -> None:
    q = query(fields=["time", "src_endpoint.ip", "observer.name"])
    first, second = run(q), run(q)
    assert first == second
    one, two = QueryResultSummary.from_result(first), QueryResultSummary.from_result(second)
    assert one == two and one.returned_count == 23
    dumped = one.model_dump_json()
    assert "192.0.2" not in dumped and "fw-edge" not in dumped


# ------------------------------------------------------------------ unknown source time (PR #15)


def test_record_without_source_time_never_yields_verified_absence() -> None:
    """Record a-7 (src port 50007) has no source time: its window membership is unknown."""
    no_time = pred("src_endpoint.port", "eq", 50007)
    for operation, extra in (
        ("sample", {"fields": ["time", "src_endpoint.port"]}),
        ("aggregate", {"fields": [], "group_by": []}),
        ("aggregate", {"fields": [], "group_by": ["disposition"]}),
    ):
        result = run(query(operation=operation, filter=no_time, **extra))
        assert result.state is QueryState.PARTIAL, operation
        assert result.partial_reasons == {PartialReason.SOURCE_PARTIAL}
        assert result.matched_count is None and not result.supports_no_matches
        assert not result.rows and not result.buckets
        assert {ResultWarning.SOURCE_TIME_INCOMPLETE, ResultWarning.MATCH_COUNT_UNKNOWN} <= (
            result.warnings
        )
        summary = QueryResultSummary.from_result(result)
        assert summary.state is QueryState.PARTIAL and not summary.supports_no_matches


def test_unknown_time_makes_aggregate_partial_with_lower_bound_buckets() -> None:
    result = run(query(operation="aggregate", fields=[], group_by=["disposition"]))
    assert result.state is QueryState.PARTIAL
    assert result.partial_reasons == {PartialReason.SOURCE_PARTIAL}
    assert result.matched_count is None
    assert [(b.group, b.count) for b in result.buckets] == [(("allowed",), 15), (("denied",), 8)]


def test_unknown_time_record_excluded_by_filter_keeps_complete_zero() -> None:
    """A record whose fields rule it out cannot be a match whatever its time."""
    result = run(query(filter=pred("dst_endpoint.port", "eq", 9999)))
    assert result.state is QueryState.COMPLETE and result.supports_no_matches
