"""ENG-012 local fixture adapter over an enumerated, packaged synthetic network sample.

Trust boundary: callers name a source; the server-side binding set maps (tenant, source) to a
fixture ID from a closed in-code catalog. There is no path, URL, host or query string input,
no file system access outside the packaged resources named here and no network access.

Execution enforces the authorized time window, field allowlist, row cap (P1 1,000), byte cap
(P1 2 MiB) and a deadline read from an injected clock, and returns an explicit state:
complete, partial, denied, unavailable, invalid, cancelled or failed. Only a complete
sample/aggregate result with a known zero count supports "no matches in this scope". A record
without a valid source time that satisfies the filter makes window membership unknown, so the
result is partial (``source_partial``) with an unknown count, never complete.

Trace: ENG-012; V04, S02a, S06a/S06d, S09a, F06.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from functools import cache
from importlib import resources
from types import MappingProxyType
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from cdos.connectors.authorization import AuthorizedQuery
from cdos.connectors.capabilities import (
    ConnectorCapability,
    FieldName,
    Identifier,
    QueryOperation,
    SourceFormat,
    VersionRef,
)
from cdos.connectors.limits import P1_MAX_RESULT_BYTES, P1_MAX_SAMPLE_ROWS
from cdos.connectors.query import (
    Conjunction,
    FilterNode,
    FilterOperator,
    Negation,
    Predicate,
    Scalar,
)
from cdos.connectors.results import (
    AggregateBucket,
    PageInfo,
    PartialReason,
    QueryResult,
    QueryScope,
    QueryState,
    ResultWarning,
    SampleRow,
    SourceTimes,
    not_executed,
)

FIXTURE_CONNECTOR_ID = "cdos-fixture-network"
TIME_FIELD = "time"
_DETAIL_FIELDS = tuple(f"detail.f{index}" for index in range(10))
_NETWORK_FIELDS = (
    TIME_FIELD,
    "src_endpoint.ip",
    "src_endpoint.port",
    "dst_endpoint.ip",
    "dst_endpoint.port",
    "connection_info.protocol_name",
    "disposition",
    "traffic.bytes_out",
    "traffic.bytes_in",
    "observer.name",
)

FIXTURE_CAPABILITY = ConnectorCapability(
    connector_id=FIXTURE_CONNECTOR_ID,
    capability_version="1.0.0",
    operations=frozenset(QueryOperation),
    formats=frozenset({SourceFormat.JSON}),
    fields=frozenset(_NETWORK_FIELDS + _DETAIL_FIELDS),
    filterable_fields=frozenset(_NETWORK_FIELDS),
    groupable_fields=frozenset(
        {
            "src_endpoint.ip",
            "dst_endpoint.ip",
            "dst_endpoint.port",
            "connection_info.protocol_name",
            "disposition",
            "observer.name",
        }
    ),
    # Candidate profile/schema references; ENG-013 owns the reviewed OCSF mapping.
    profile_ref=VersionRef(artifact_id="network-traffic", version="1"),
    schema_ref=VersionRef(artifact_id="ocsf", version="1.10.0"),
)


class FixtureFault(StrEnum):
    """Deterministic F06 fault injection, declared per enumerated fixture."""

    NONE = "none"
    THROTTLED = "throttled"
    UNAVAILABLE = "unavailable"
    TIMEOUT = "timeout"
    SOURCE_ERROR = "source_error"
    PARTIAL_PAGE = "partial_page"
    SLOW = "slow"


class FixtureReason(StrEnum):
    """Stable non-data reason codes. Never echo caller input or internal detail."""

    SOURCE_NOT_BOUND = "source_not_bound"
    FIXTURE_NOT_AUTHORIZED = "fixture_not_authorized"
    TENANT_MISMATCH = "tenant_mismatch"
    FIXTURE_UNKNOWN = "fixture_unknown"
    CAPABILITY_MISMATCH = "capability_mismatch"
    FIELD_NOT_SUPPORTED = "field_not_supported"
    THROTTLED = "throttled"
    SOURCE_UNAVAILABLE = "source_unavailable"
    SOURCE_TIMEOUT = "source_timeout"
    SOURCE_ERROR = "source_error"
    FIXTURE_INTEGRITY = "fixture_integrity"
    RESULT_CONTRACT = "result_contract"
    CANCEL_REQUESTED = "cancel_requested"


@dataclass(frozen=True)
class FixtureDataset:
    """Closed catalog entry. ``resource`` is a constant packaged file name, never input."""

    fixture_id: str
    tenant_id: str
    version: str
    resource: str | None = None
    sha256: str | None = None
    generator: str | None = None
    fault: FixtureFault = FixtureFault.NONE
    page_size: int = 0
    record_cost_ms: int = 0


TENANT_A = "00000000-0000-4000-8000-00000000000a"
TENANT_B = "00000000-0000-4000-8000-00000000000b"
_SAMPLE_A = "network-sample-tenant-a-v1.json"
_SAMPLE_A_SHA = "f201f1ef3cae560ef6bb8c4c6ce9ccfe9035b37561df29bb2ee95fbb9e7d34c7"
_SAMPLE_B = "network-sample-tenant-b-v1.json"
_SAMPLE_B_SHA = "1cb3adcf5cac010423eb6a182dbf1e1d897d3facb40afa7ca561ab46b5a654bd"


def _fault(
    fixture_id: str, fault: FixtureFault, *, page_size: int = 0, record_cost_ms: int = 0
) -> FixtureDataset:
    """Fault-injection fixture over the tenant A sample (deterministic F06 scenarios)."""
    return FixtureDataset(
        fixture_id=fixture_id,
        tenant_id=TENANT_A,
        version="1",
        resource=_SAMPLE_A,
        sha256=_SAMPLE_A_SHA,
        fault=fault,
        page_size=page_size,
        record_cost_ms=record_cost_ms,
    )


PREAPPROVED_DATASETS: tuple[FixtureDataset, ...] = (
    FixtureDataset("network-sample-tenant-a-v1", TENANT_A, "1", _SAMPLE_A, _SAMPLE_A_SHA),
    FixtureDataset("network-sample-tenant-b-v1", TENANT_B, "1", _SAMPLE_B, _SAMPLE_B_SHA),
    FixtureDataset("network-bulk-tenant-a-v1", TENANT_A, "1", generator="bulk"),
    _fault("fault-throttled-tenant-a-v1", FixtureFault.THROTTLED),
    _fault("fault-unavailable-tenant-a-v1", FixtureFault.UNAVAILABLE),
    _fault("fault-timeout-tenant-a-v1", FixtureFault.TIMEOUT),
    _fault("fault-source-error-tenant-a-v1", FixtureFault.SOURCE_ERROR),
    _fault("fault-partial-page-tenant-a-v1", FixtureFault.PARTIAL_PAGE, page_size=10),
    _fault("fault-slow-tenant-a-v1", FixtureFault.SLOW, record_cost_ms=1000),
)

Record = Mapping[str, Scalar | None]
_RECORD: TypeAdapter[dict[FieldName, Scalar | None]] = TypeAdapter(dict[FieldName, Scalar | None])
_BULK_RECORDS = 1_500


class FixtureIntegrityError(Exception):
    def __init__(self) -> None:
        super().__init__("Packaged fixture failed integrity verification.")


class FixtureCatalog:
    """Enumerated, immutable fixture registry keyed only by fixture ID."""

    def __init__(self, datasets: Iterable[FixtureDataset] = PREAPPROVED_DATASETS) -> None:
        entries: dict[str, FixtureDataset] = {}
        for dataset in datasets:
            if dataset.fixture_id in entries:
                raise ValueError("duplicate fixture id")
            if (dataset.resource is None) == (dataset.generator is None):
                raise ValueError("fixture needs exactly one packaged resource or generator")
            entries[dataset.fixture_id] = dataset
        self._entries: Mapping[str, FixtureDataset] = MappingProxyType(entries)

    def get(self, fixture_id: str) -> FixtureDataset | None:
        return self._entries.get(fixture_id)

    @property
    def fixture_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._entries))

    def records(self, dataset: FixtureDataset) -> tuple[Record, ...]:
        if dataset.generator == "bulk":
            return _bulk_records()
        if dataset.resource is None or dataset.sha256 is None:
            raise FixtureIntegrityError()
        return _packaged_records(dataset.resource, dataset.sha256, dataset.tenant_id)


@cache
def _packaged_records(resource: str, sha256: str, tenant_id: str) -> tuple[Record, ...]:
    data = resources.files("cdos.adapters").joinpath("fixture_data", resource).read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise FixtureIntegrityError()
    document = json.loads(data)
    if (
        document.get("contains_real_data") is not False
        or document.get("fixture_id") != resource.removesuffix(".json")
        or document.get("tenant_id") != tenant_id
    ):
        raise FixtureIntegrityError()
    try:
        records = tuple(
            MappingProxyType(_RECORD.validate_python(item)) for item in document["records"]
        )
    except (ValidationError, KeyError, TypeError):
        raise FixtureIntegrityError() from None
    if any(not frozenset(record) <= FIXTURE_CAPABILITY.fields for record in records):
        raise FixtureIntegrityError()
    return records


@cache
def _bulk_records() -> tuple[Record, ...]:
    """Deterministic generated sample for cap tests: 1,500 rows with ten 230-char fields."""
    base = datetime.fromisoformat("2026-01-16T00:00:00+00:00")
    records: list[Record] = []
    for index in range(_BULK_RECORDS):
        record: dict[str, Scalar | None] = {
            TIME_FIELD: (base + timedelta(seconds=index)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "src_endpoint.ip": f"192.0.2.{index % 200 + 1}",
            "dst_endpoint.port": (443, 80, 53)[index % 3],
            "disposition": "allowed",
        }
        for position, name in enumerate(_DETAIL_FIELDS):
            record[name] = (f"{index:05d}-{position}-" + "x" * 230)[:230]
        records.append(MappingProxyType(record))
    return tuple(records)


class FixtureBinding(BaseModel):
    """Server-configured binding from a tenant source to an enumerated fixture ID."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=200)
    source_id: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9_-]+$")
    fixture_id: Identifier


class FixtureBindingSet:
    def __init__(self, bindings: Iterable[FixtureBinding]) -> None:
        entries: dict[tuple[str, str], str] = {}
        for binding in bindings:
            key = (binding.tenant_id, binding.source_id)
            if key in entries:
                raise ValueError("duplicate fixture binding")
            entries[key] = binding.fixture_id
        self._entries: Mapping[tuple[str, str], str] = MappingProxyType(entries)

    def lookup(self, tenant_id: str, source_id: str) -> str | None:
        return self._entries.get((tenant_id, source_id))


# ----------------------------------------------------------------- filter semantics


def _kind(value: object) -> str | None:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "text"
    return None


def _equal(left: object, right: object) -> bool:
    return _kind(left) is not None and _kind(left) == _kind(right) and left == right


def _ordered(left: object, right: object, operator: FilterOperator) -> bool:
    kind = _kind(left)
    if kind not in {"number", "text"} or kind != _kind(right):
        return False
    a: Any = left
    b: Any = right
    if operator is FilterOperator.GT:
        return bool(a > b)
    if operator is FilterOperator.GTE:
        return bool(a >= b)
    if operator is FilterOperator.LT:
        return bool(a < b)
    return bool(a <= b)


def _predicate(predicate: Predicate, record: Record) -> bool:
    """Absent or null fields satisfy no predicate except through ``not``."""
    value = record.get(predicate.field)
    if predicate.operator is FilterOperator.EXISTS:
        return value is not None
    if value is None:
        return False
    if predicate.operator is FilterOperator.EQ:
        return _equal(value, predicate.value)
    if predicate.operator is FilterOperator.NE:
        return not _equal(value, predicate.value)
    if predicate.operator is FilterOperator.IN:
        return any(_equal(value, item) for item in predicate.values)
    return _ordered(value, predicate.value, predicate.operator)


def matches(node: FilterNode | None, record: Record) -> bool:
    """Evaluate the validated, depth-bounded filter AST against one in-memory record."""
    if node is None:
        return True
    if isinstance(node, Predicate):
        return _predicate(node, record)
    if isinstance(node, Negation):
        return not matches(node.child, record)
    if isinstance(node, Conjunction):
        if node.kind == "and":
            return all(matches(child, record) for child in node.children)
        return any(matches(child, record) for child in node.children)
    return False


def _event_time(record: Record) -> datetime | None:
    value = record.get(TIME_FIELD)
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.utcoffset() != timedelta(0):
        return None
    return parsed


def _encoded(value: object) -> int:
    text = json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return len(text.encode("utf-8"))


_EMPTY_PAYLOAD_BYTES = _encoded({"rows": [], "buckets": []})


# ----------------------------------------------------------------- adapter


@dataclass
class _Scan:
    in_window: int = 0
    matched: int = 0
    earliest: datetime | None = None
    latest: datetime | None = None
    time_incomplete: bool = False
    # Records with no valid source time that satisfy the filter: window membership unknown.
    unknown_time_matches: int = 0
    field_absent: bool = False
    deadline: bool = False
    page_unavailable: bool = False
    row_limit: bool = False
    byte_limit: bool = False
    bytes_used: int = _EMPTY_PAYLOAD_BYTES


class FixtureAdapter:
    """Read-only :class:`~cdos.connectors.results.ReadOnlyConnector` over packaged fixtures."""

    def __init__(
        self,
        *,
        bindings: FixtureBindingSet,
        clock: Callable[[], datetime],
        catalog: FixtureCatalog | None = None,
        capability: ConnectorCapability = FIXTURE_CAPABILITY,
    ) -> None:
        self._bindings = bindings
        self._clock = clock
        self._catalog = catalog or FixtureCatalog()
        self._capability = capability

    @property
    def capability(self) -> ConnectorCapability:
        return self._capability

    def execute(
        self,
        query: AuthorizedQuery,
        *,
        cancel: Callable[[], bool] | None = None,
        deadline_at: datetime | None = None,
    ) -> QueryResult:
        scope = QueryScope.from_spec(query.spec)

        def stop(state: QueryState, reason: FixtureReason) -> QueryResult:
            return not_executed(
                query_ref=query.query_ref, state=state, reason=reason.value, scope=scope
            )

        if cancel is not None and cancel():
            return stop(QueryState.CANCELLED, FixtureReason.CANCEL_REQUESTED)
        if (
            query.capability != self._capability
            or query.source.connector_id != self._capability.connector_id
            or query.source.source_id != query.spec.source_id
        ):
            return stop(QueryState.INVALID, FixtureReason.CAPABILITY_MISMATCH)
        if query.source.tenant_id != query.tenant_id:
            return stop(QueryState.DENIED, FixtureReason.TENANT_MISMATCH)
        fixture_id = self._bindings.lookup(query.tenant_id, query.spec.source_id)
        if fixture_id is None:
            return stop(QueryState.DENIED, FixtureReason.SOURCE_NOT_BOUND)
        dataset = self._catalog.get(fixture_id)
        if dataset is None:
            return stop(QueryState.INVALID, FixtureReason.FIXTURE_UNKNOWN)
        if dataset.tenant_id != query.tenant_id:
            return stop(QueryState.DENIED, FixtureReason.FIXTURE_NOT_AUTHORIZED)
        spec = query.spec
        capability = self._capability
        if not (
            frozenset(spec.fields) <= capability.fields
            and spec.stats().fields <= capability.filterable_fields
            and frozenset(spec.group_by) <= capability.groupable_fields
            and spec.operation in capability.operations
        ):
            return stop(QueryState.INVALID, FixtureReason.FIELD_NOT_SUPPORTED)
        fault_states = {
            FixtureFault.THROTTLED: (QueryState.UNAVAILABLE, FixtureReason.THROTTLED),
            FixtureFault.UNAVAILABLE: (QueryState.UNAVAILABLE, FixtureReason.SOURCE_UNAVAILABLE),
            FixtureFault.TIMEOUT: (QueryState.FAILED, FixtureReason.SOURCE_TIMEOUT),
            FixtureFault.SOURCE_ERROR: (QueryState.FAILED, FixtureReason.SOURCE_ERROR),
        }
        if dataset.fault in fault_states:
            return stop(*fault_states[dataset.fault])
        try:
            records = self._catalog.records(dataset)
        except FixtureIntegrityError:
            return stop(QueryState.FAILED, FixtureReason.FIXTURE_INTEGRITY)
        try:
            return self._scan(query, scope, dataset, records, cancel, deadline_at)
        except ValidationError:
            return stop(QueryState.FAILED, FixtureReason.RESULT_CONTRACT)

    def _scan(
        self,
        query: AuthorizedQuery,
        scope: QueryScope,
        dataset: FixtureDataset,
        records: Sequence[Record],
        cancel: Callable[[], bool] | None,
        deadline_at: datetime | None,
    ) -> QueryResult:
        spec = query.spec
        limits = self._capability.limits
        row_cap = min(spec.budget.max_rows, limits.max_sample_rows, P1_MAX_SAMPLE_ROWS)
        byte_cap = min(spec.budget.max_bytes, limits.max_result_bytes, P1_MAX_RESULT_BYTES)
        started = self._clock()
        deadline = started + timedelta(
            seconds=min(spec.budget.deadline_seconds, limits.deadline_seconds)
        )
        if deadline_at is not None:
            deadline = min(deadline, deadline_at)
        scan = _Scan()
        rows: list[SampleRow] = []
        counts: dict[tuple[Scalar | None, ...], int] = {}
        for index, record in enumerate(records):
            if dataset.fault is FixtureFault.PARTIAL_PAGE and index >= dataset.page_size:
                scan.page_unavailable = True
                break
            if cancel is not None and cancel():
                return not_executed(
                    query_ref=query.query_ref,
                    state=QueryState.CANCELLED,
                    reason=FixtureReason.CANCEL_REQUESTED.value,
                    scope=scope,
                )
            simulated = timedelta(milliseconds=dataset.record_cost_ms * index)
            if self._clock() + simulated >= deadline:
                scan.deadline = True
                break
            event_time = _event_time(record)
            if event_time is None:
                scan.time_incomplete = True
                if spec.operation is not QueryOperation.METADATA and matches(spec.filter, record):
                    scan.unknown_time_matches += 1
                continue
            if not spec.interval.start <= event_time < spec.interval.end:
                continue
            scan.in_window += 1
            if scan.earliest is None or event_time < scan.earliest:
                scan.earliest = event_time
            if scan.latest is None or event_time > scan.latest:
                scan.latest = event_time
            if spec.operation is QueryOperation.METADATA or not matches(spec.filter, record):
                continue
            scan.matched += 1
            if spec.operation is QueryOperation.SAMPLE:
                self._add_row(scan, rows, record, spec.fields, row_cap, byte_cap)
            else:
                if any(name not in record for name in spec.group_by):
                    scan.field_absent = True
                group = tuple(record.get(name) for name in spec.group_by)
                counts[group] = counts.get(group, 0) + 1
        buckets = self._buckets(scan, counts, row_cap, byte_cap)
        return self._result(query, scope, scan, rows, buckets)

    @staticmethod
    def _add_row(
        scan: _Scan,
        rows: list[SampleRow],
        record: Record,
        fields: tuple[str, ...],
        row_cap: int,
        byte_cap: int,
    ) -> None:
        if scan.row_limit or scan.byte_limit:
            return
        if len(rows) >= row_cap:
            scan.row_limit = True
            return
        if any(name not in record for name in fields):
            scan.field_absent = True
        values = {name: record.get(name) for name in fields}
        added = _encoded(values) + (1 if rows else 0)
        if scan.bytes_used + added > byte_cap:
            scan.byte_limit = True
            return
        scan.bytes_used += added
        rows.append(SampleRow(values=values))

    @staticmethod
    def _buckets(
        scan: _Scan,
        counts: Mapping[tuple[Scalar | None, ...], int],
        row_cap: int,
        byte_cap: int,
    ) -> list[AggregateBucket]:
        ordered = sorted(
            counts.items(), key=lambda item: (-item[1], json.dumps(list(item[0]), sort_keys=True))
        )
        buckets: list[AggregateBucket] = []
        for group, count in ordered:
            if len(buckets) >= row_cap:
                scan.row_limit = True
                break
            added = _encoded([list(group), count]) + (1 if buckets else 0)
            if scan.bytes_used + added > byte_cap:
                scan.byte_limit = True
                break
            scan.bytes_used += added
            buckets.append(AggregateBucket(group=group, count=count))
        return buckets

    def _result(
        self,
        query: AuthorizedQuery,
        scope: QueryScope,
        scan: _Scan,
        rows: list[SampleRow],
        buckets: list[AggregateBucket],
    ) -> QueryResult:
        operation = query.spec.operation
        reasons: set[PartialReason] = set()
        if scan.row_limit:
            reasons.add(PartialReason.ROW_LIMIT)
        if scan.byte_limit:
            reasons.add(PartialReason.BYTE_LIMIT)
        if scan.deadline:
            reasons.add(PartialReason.DEADLINE)
        if scan.page_unavailable:
            reasons.add(PartialReason.PAGE_UNAVAILABLE)
        warnings: set[ResultWarning] = set()
        if scan.time_incomplete:
            warnings.add(ResultWarning.SOURCE_TIME_INCOMPLETE)
        if scan.field_absent:
            warnings.add(ResultWarning.FIELD_ABSENT_IN_SOURCE)
        if scan.unknown_time_matches:
            # A matching record may or may not lie in the window: never claim verified
            # absence or an exact count (the ENG-006 contract forbids complete-unknown).
            reasons.add(PartialReason.SOURCE_PARTIAL)
        count_known = not (scan.deadline or scan.page_unavailable or scan.unknown_time_matches)
        matched: int | None = None
        if operation is not QueryOperation.METADATA:
            if count_known:
                matched = scan.matched
            else:
                warnings.add(ResultWarning.MATCH_COUNT_UNKNOWN)
            if operation is QueryOperation.SAMPLE and reasons:
                warnings.add(ResultWarning.SAMPLE_NOT_POPULATION)
        times = None
        if scan.earliest is not None or scan.time_incomplete:
            times = SourceTimes(earliest_event_at=scan.earliest, latest_event_at=scan.latest)
        return QueryResult(
            query_ref=query.query_ref,
            state=QueryState.PARTIAL if reasons else QueryState.COMPLETE,
            scope=scope,
            partial_reasons=frozenset(reasons),
            rows=tuple(rows),
            buckets=tuple(buckets),
            matched_count=matched,
            page=PageInfo(),
            warnings=frozenset(warnings),
            retrieved_at=self._clock(),
            source_times=times,
        )
