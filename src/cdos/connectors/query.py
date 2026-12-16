"""Caller-supplied query specification: typed, bounded and free of execution surface.

A ``QuerySpec`` carries no tenant, principal, path, destination or query string. Identity and
tenant come only from the server-derived principal during authorization.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StringConstraints,
    ValidationError,
    model_validator,
)
from pydantic.types import FiniteFloat
from pydantic_core import PydanticCustomError

from cdos.connectors.capabilities import FieldName, QueryOperation
from cdos.connectors.limits import (
    MAX_GROUP_BY_FIELDS,
    MAX_IN_VALUES,
    MAX_STRING_VALUE_LENGTH,
    P1_MAX_DEADLINE_SECONDS,
    P1_MAX_FIELDS,
    P1_MAX_FILTER_DEPTH,
    P1_MAX_INTERVAL,
    P1_MAX_PREDICATES,
    P1_MAX_RESULT_BYTES,
    P1_MAX_SAMPLE_ROWS,
)

_MAX_FILTER_NODES = P1_MAX_PREDICATES * P1_MAX_FILTER_DEPTH

BoundedText = Annotated[str, StringConstraints(max_length=MAX_STRING_VALUE_LENGTH)]
Scalar = StrictBool | StrictInt | FiniteFloat | BoundedText


class QueryContractErrorCode(StrEnum):
    INVALID_REQUEST = "invalid_request"
    UNSUPPORTED_PARAMETER = "unsupported_parameter"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    OPERATION_SHAPE_INVALID = "operation_shape_invalid"
    INTERVAL_INVALID = "interval_invalid"
    INTERVAL_NOT_UTC = "interval_not_utc"
    INTERVAL_TOO_LONG = "interval_too_long"
    TOO_MANY_FIELDS = "too_many_fields"
    DUPLICATE_FIELD = "duplicate_field"
    FILTER_INVALID = "filter_invalid"
    FILTER_TOO_DEEP = "filter_too_deep"
    TOO_MANY_PREDICATES = "too_many_predicates"
    BUDGET_INVALID = "budget_invalid"


_SAFE_MESSAGE = "The query request is invalid."


class QueryContractError(Exception):
    """Stable, minimized validation failure. Never echoes caller input."""

    def __init__(self, code: QueryContractErrorCode) -> None:
        self.code = code
        self.safe_message = _SAFE_MESSAGE
        super().__init__(_SAFE_MESSAGE)


def _fail(code: QueryContractErrorCode) -> PydanticCustomError:
    return PydanticCustomError(code.value, _SAFE_MESSAGE)


class FilterOperator(StrEnum):
    EQ = "eq"
    NE = "ne"
    IN = "in"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    EXISTS = "exists"


_ORDERING = frozenset(
    {FilterOperator.GT, FilterOperator.GTE, FilterOperator.LT, FilterOperator.LTE}
)


class Predicate(BaseModel):
    """Single field comparison. Values are inert data, never expressions or templates."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["predicate"] = "predicate"
    field: FieldName
    operator: FilterOperator
    value: Scalar | None = None
    values: tuple[Scalar, ...] = Field(default=(), max_length=MAX_IN_VALUES)

    @model_validator(mode="after")
    def _operator_shape(self) -> Self:
        if self.operator is FilterOperator.EXISTS:
            valid = self.value is None and not self.values
        elif self.operator is FilterOperator.IN:
            valid = self.value is None and len(self.values) >= 1
        elif self.operator in _ORDERING:
            valid = self.value is not None and not isinstance(self.value, bool) and not self.values
        else:
            valid = self.value is not None and not self.values
        if not valid:
            raise _fail(QueryContractErrorCode.FILTER_INVALID)
        return self


class Conjunction(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["and", "or"]
    children: tuple[FilterNode, ...] = Field(min_length=1, max_length=P1_MAX_PREDICATES)


class Negation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["not"]
    child: FilterNode


FilterNode = Annotated[Predicate | Conjunction | Negation, Field(discriminator="kind")]
Conjunction.model_rebuild()
Negation.model_rebuild()


def _get(node: object, key: str) -> object:
    if isinstance(node, Mapping):
        return node.get(key)
    return getattr(node, key, None)


def _walk(root: object) -> Iterator[tuple[object, int]]:
    """Iterative, bounded traversal of raw or typed filter nodes (no recursion)."""
    stack: list[tuple[object, int]] = [(root, 1)]
    visited = 0
    while stack:
        node, depth = stack.pop()
        visited += 1
        if depth > P1_MAX_FILTER_DEPTH:
            raise _fail(QueryContractErrorCode.FILTER_TOO_DEEP)
        if visited > _MAX_FILTER_NODES:
            raise _fail(QueryContractErrorCode.TOO_MANY_PREDICATES)
        yield node, depth
        children = _get(node, "children")
        if isinstance(children, (list, tuple)):
            if len(children) > P1_MAX_PREDICATES:
                raise _fail(QueryContractErrorCode.TOO_MANY_PREDICATES)
            stack.extend((child, depth + 1) for child in children)
        child = _get(node, "child")
        if child is not None:
            stack.append((child, depth + 1))


class FilterStats(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    depth: int
    predicates: int
    fields: frozenset[str]


def filter_stats(root: FilterNode | Mapping[str, Any]) -> FilterStats:
    depth = 0
    predicates = 0
    fields: set[str] = set()
    for node, level in _walk(root):
        depth = max(depth, level)
        if _get(node, "kind") == "predicate":
            predicates += 1
            if predicates > P1_MAX_PREDICATES:
                raise _fail(QueryContractErrorCode.TOO_MANY_PREDICATES)
            field = _get(node, "field")
            if isinstance(field, str):
                fields.add(field)
    return FilterStats(depth=depth, predicates=predicates, fields=frozenset(fields))


def _is_utc(value: datetime) -> bool:
    return value.utcoffset() == timedelta(0)


class TimeInterval(BaseModel):
    """Explicit half-open UTC interval [start, end); no open-ended or all-time queries."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    start: AwareDatetime
    end: AwareDatetime

    @model_validator(mode="after")
    def _bounded(self) -> Self:
        if not _is_utc(self.start) or not _is_utc(self.end):
            raise _fail(QueryContractErrorCode.INTERVAL_NOT_UTC)
        if self.end <= self.start:
            raise _fail(QueryContractErrorCode.INTERVAL_INVALID)
        if self.end - self.start > P1_MAX_INTERVAL:
            raise _fail(QueryContractErrorCode.INTERVAL_TOO_LONG)
        return self

    @property
    def duration(self) -> timedelta:
        return self.end - self.start


class QueryBudget(BaseModel):
    """Requested execution budget; enforcement during execution belongs to later packages."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_rows: StrictInt = Field(ge=0, le=P1_MAX_SAMPLE_ROWS)
    max_bytes: StrictInt = Field(ge=1, le=P1_MAX_RESULT_BYTES)
    deadline_seconds: StrictInt = Field(ge=1, le=P1_MAX_DEADLINE_SECONDS)


class QuerySpec(BaseModel):
    """Untrusted caller request. Unknown keys (query, path, url, command, tenant) are rejected."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_id: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9_-]+$")
    operation: QueryOperation
    interval: TimeInterval
    fields: tuple[FieldName, ...] = ()
    filter: FilterNode | None = None
    group_by: tuple[FieldName, ...] = Field(default=(), max_length=MAX_GROUP_BY_FIELDS)
    budget: QueryBudget

    @model_validator(mode="before")
    @classmethod
    def _bound_raw_input(cls, data: Any) -> Any:
        if isinstance(data, Mapping):
            fields = data.get("fields")
            if isinstance(fields, (list, tuple)) and len(fields) > P1_MAX_FIELDS:
                raise _fail(QueryContractErrorCode.TOO_MANY_FIELDS)
            raw_filter = data.get("filter")
            if raw_filter is not None:
                filter_stats(raw_filter)
        return data

    @model_validator(mode="after")
    def _shape(self) -> Self:
        if len(self.fields) > P1_MAX_FIELDS:
            raise _fail(QueryContractErrorCode.TOO_MANY_FIELDS)
        if len(set(self.fields)) != len(self.fields) or len(set(self.group_by)) != len(
            self.group_by
        ):
            raise _fail(QueryContractErrorCode.DUPLICATE_FIELD)
        if self.filter is not None:
            filter_stats(self.filter)
        if self.operation is QueryOperation.METADATA:
            valid = not self.fields and self.filter is None and not self.group_by
            valid = valid and self.budget.max_rows == 0
        elif self.operation is QueryOperation.SAMPLE:
            valid = bool(self.fields) and not self.group_by and self.budget.max_rows >= 1
        else:
            valid = not self.fields and self.budget.max_rows >= 1
        if not valid:
            raise _fail(QueryContractErrorCode.OPERATION_SHAPE_INVALID)
        return self

    def stats(self) -> FilterStats:
        if self.filter is None:
            return FilterStats(depth=0, predicates=0, fields=frozenset())
        return filter_stats(self.filter)

    def referenced_fields(self) -> frozenset[str]:
        return frozenset(self.fields) | frozenset(self.group_by) | self.stats().fields


_CODES = {code.value: code for code in QueryContractErrorCode}


def _code_for(error: ValidationError) -> QueryContractErrorCode:
    for detail in error.errors():
        kind = detail["type"]
        if kind in _CODES:
            return _CODES[kind]
    first = error.errors()[0]
    location = first["loc"]
    if first["type"] == "extra_forbidden":
        return QueryContractErrorCode.UNSUPPORTED_PARAMETER
    if location and location[0] == "operation":
        return QueryContractErrorCode.UNSUPPORTED_OPERATION
    if location and location[0] == "budget":
        return QueryContractErrorCode.BUDGET_INVALID
    if location and location[0] == "interval":
        return QueryContractErrorCode.INTERVAL_INVALID
    if location and location[0] == "filter":
        return QueryContractErrorCode.FILTER_INVALID
    return QueryContractErrorCode.INVALID_REQUEST


def parse_query_spec(raw: object) -> QuerySpec:
    """Validate untrusted input into a ``QuerySpec`` or raise a stable ``QueryContractError``."""
    if not isinstance(raw, Mapping):
        raise QueryContractError(QueryContractErrorCode.INVALID_REQUEST)
    try:
        return QuerySpec.model_validate(raw)
    except ValidationError as error:
        raise QueryContractError(_code_for(error)) from None
    except RecursionError:
        raise QueryContractError(QueryContractErrorCode.FILTER_TOO_DEEP) from None
