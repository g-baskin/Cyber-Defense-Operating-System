"""Typed query result contract with explicit completion and coverage semantics.

Only a ``complete`` sample or aggregate result with a known zero match count, bound to an
authorized scope and window, supports the narrow "no matches in this scope" statement.
Partial, denied, unavailable, invalid, cancelled and failed results never imply absence.
"""

from __future__ import annotations

import json
from datetime import timedelta
from enum import StrEnum
from typing import Protocol, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictInt, model_validator

from cdos.connectors.authorization import AuthorizedQuery
from cdos.connectors.capabilities import FieldName, QueryOperation
from cdos.connectors.limits import P1_MAX_SAMPLE_ROWS
from cdos.connectors.query import QueryBudget, QuerySpec, Scalar, TimeInterval


class QueryState(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    DENIED = "denied"
    UNAVAILABLE = "unavailable"
    INVALID = "invalid"
    CANCELLED = "cancelled"
    FAILED = "failed"


DATA_STATES = frozenset({QueryState.COMPLETE, QueryState.PARTIAL})


class PartialReason(StrEnum):
    ROW_LIMIT = "row_limit"
    BYTE_LIMIT = "byte_limit"
    DEADLINE = "deadline"
    BUDGET_EXHAUSTED = "budget_exhausted"
    SOURCE_PARTIAL = "source_partial"
    PAGE_UNAVAILABLE = "page_unavailable"


class ResultWarning(StrEnum):
    SAMPLE_NOT_POPULATION = "sample_not_population"
    MATCH_COUNT_UNKNOWN = "match_count_unknown"
    SOURCE_TIME_INCOMPLETE = "source_time_incomplete"
    FIELD_ABSENT_IN_SOURCE = "field_absent_in_source"


class ResultContractError(Exception):
    def __init__(self) -> None:
        super().__init__("Connector result does not match the authorized query.")


class QueryScope(BaseModel):
    """The exact authorized scope a result describes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_id: str = Field(min_length=1, max_length=200)
    operation: QueryOperation
    interval: TimeInterval
    fields: tuple[FieldName, ...] = ()
    group_by: tuple[FieldName, ...] = ()
    budget: QueryBudget

    @classmethod
    def from_spec(cls, spec: QuerySpec) -> QueryScope:
        return cls(
            source_id=spec.source_id,
            operation=spec.operation,
            interval=spec.interval,
            fields=spec.fields,
            group_by=spec.group_by,
            budget=spec.budget,
        )


class SampleRow(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    values: dict[FieldName, Scalar | None]


class AggregateBucket(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    group: tuple[Scalar | None, ...] = ()
    count: StrictInt = Field(ge=0)


class PageInfo(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    has_more: bool = False
    cursor: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,128}$")

    @model_validator(mode="after")
    def _cursor(self) -> Self:
        if self.has_more != (self.cursor is not None):
            raise ValueError("cursor is required exactly when more pages exist")
        return self


def _require_utc(value: AwareDatetime | None) -> None:
    if value is not None and value.utcoffset() != timedelta(0):
        raise ValueError("result timestamps must use UTC")


class SourceTimes(BaseModel):
    """Source-reported timestamps, kept separate from CDOS retrieval time."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    earliest_event_at: AwareDatetime | None = None
    latest_event_at: AwareDatetime | None = None
    latest_indexed_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        for value in (self.earliest_event_at, self.latest_event_at, self.latest_indexed_at):
            _require_utc(value)
        if (
            self.earliest_event_at is not None
            and self.latest_event_at is not None
            and self.earliest_event_at > self.latest_event_at
        ):
            raise ValueError("source event times are reversed")
        return self


class QueryResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    query_ref: str = Field(min_length=1, max_length=200)
    state: QueryState
    scope: QueryScope | None = None
    reason: str | None = Field(default=None, pattern=r"^[a-z_]{1,40}$")
    partial_reasons: frozenset[PartialReason] = Field(default_factory=frozenset)
    rows: tuple[SampleRow, ...] = Field(default=(), max_length=P1_MAX_SAMPLE_ROWS)
    buckets: tuple[AggregateBucket, ...] = Field(default=(), max_length=P1_MAX_SAMPLE_ROWS)
    matched_count: StrictInt | None = Field(default=None, ge=0)
    page: PageInfo = PageInfo()
    warnings: frozenset[ResultWarning] = Field(default_factory=frozenset)
    retrieved_at: AwareDatetime | None = None
    source_times: SourceTimes | None = None

    @property
    def returned_count(self) -> int:
        return len(self.rows) + len(self.buckets)

    @property
    def returned_bytes(self) -> int:
        payload = {
            "rows": [row.values for row in self.rows],
            "buckets": [[list(bucket.group), bucket.count] for bucket in self.buckets],
        }
        encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False)
        return len(encoded.encode("utf-8"))

    @property
    def supports_no_matches(self) -> bool:
        """True only for a complete, authorized, known-zero result in this exact scope."""
        return (
            self.state is QueryState.COMPLETE
            and self.scope is not None
            and self.scope.operation is not QueryOperation.METADATA
            and self.matched_count == 0
        )

    @model_validator(mode="after")
    def _state_semantics(self) -> Self:
        _require_utc(self.retrieved_at)
        if self.state in DATA_STATES:
            self._validate_data_state()
        else:
            self._validate_non_data_state()
        return self

    def _validate_non_data_state(self) -> None:
        if self.reason is None:
            raise ValueError("non-data states require a stable reason code")
        if (
            self.rows
            or self.buckets
            or self.matched_count is not None
            or self.partial_reasons
            or self.page.has_more
            or self.source_times is not None
        ):
            raise ValueError("non-data states carry no rows, counts or source times")
        if self.scope is None and self.state not in {QueryState.DENIED, QueryState.INVALID}:
            raise ValueError("only denied or invalid results may omit the scope")

    def _validate_data_state(self) -> None:
        scope = self.scope
        if scope is None or self.retrieved_at is None:
            raise ValueError("data states require scope and retrieval time")
        if self.reason is not None:
            raise ValueError("data states use partial reasons, not a denial reason")
        operation = scope.operation
        if operation is not QueryOperation.SAMPLE and self.rows:
            raise ValueError("rows are only valid for sample operations")
        if operation is not QueryOperation.AGGREGATE and self.buckets:
            raise ValueError("buckets are only valid for aggregate operations")
        if operation is QueryOperation.METADATA and self.matched_count is not None:
            raise ValueError("metadata results carry no match count")
        allowed = frozenset(scope.fields)
        if any(not frozenset(row.values) <= allowed for row in self.rows):
            raise ValueError("row contains a field outside the authorized field list")
        if any(len(bucket.group) != len(scope.group_by) for bucket in self.buckets):
            raise ValueError("bucket group does not match the authorized grouping")
        if self.returned_count > scope.budget.max_rows:
            raise ValueError("returned rows exceed the authorized budget")
        if self.returned_bytes > scope.budget.max_bytes:
            raise ValueError("returned bytes exceed the authorized budget")
        if self.state is QueryState.COMPLETE:
            self._validate_complete(operation)
        elif not self.partial_reasons:
            raise ValueError("partial results require at least one partial reason")
        elif self.matched_count is not None and self.matched_count < self._observed_matches():
            raise ValueError("match count is below returned results")

    def _observed_matches(self) -> int:
        return len(self.rows) + sum(bucket.count for bucket in self.buckets)

    def _validate_complete(self, operation: QueryOperation) -> None:
        if self.partial_reasons or self.page.has_more:
            raise ValueError("complete results cannot be truncated or paged")
        if operation is QueryOperation.METADATA:
            return
        if self.matched_count is None:
            raise ValueError("complete data results require a known match count")
        if self.matched_count != self._observed_matches():
            raise ValueError("complete result counts must equal returned matches")


def verify_result(query: AuthorizedQuery, result: QueryResult) -> QueryResult:
    """Reject a result that is not bound to the exact authorized query and scope."""
    if result.query_ref != query.query_ref:
        raise ResultContractError()
    if result.scope is None or result.scope != QueryScope.from_spec(query.spec):
        raise ResultContractError()
    return result


def not_executed(
    *, query_ref: str, state: QueryState, reason: str, scope: QueryScope | None = None
) -> QueryResult:
    """Build a denied/invalid/unavailable/cancelled/failed result with no data."""
    if state in DATA_STATES:
        raise ValueError("not_executed cannot build a data state")
    return QueryResult(query_ref=query_ref, state=state, reason=reason, scope=scope)


class ReadOnlyConnector(Protocol):
    """Interface for later adapter packages (ENG-012+). No implementation exists in ENG-006.

    Implementations must recheck authorization at execution, enforce the budget and return a
    result accepted by :func:`verify_result`.
    """

    def execute(self, query: AuthorizedQuery) -> QueryResult: ...
