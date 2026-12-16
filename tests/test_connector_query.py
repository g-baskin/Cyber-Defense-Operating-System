"""ENG-006 contract tests for capability definitions and query specifications (synthetic)."""

from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from cdos.connectors.capabilities import (
    CapabilityRegistry,
    ConnectorCapability,
    QueryOperation,
    SourceFormat,
    SourceInventory,
    SourceRegistration,
    UnsupportedCapability,
    VersionRef,
)
from cdos.connectors.limits import P1_LIMITS, QueryLimits
from cdos.connectors.query import (
    QueryContractError,
    QueryContractErrorCode,
    parse_query_spec,
)

START = datetime(2026, 12, 1, tzinfo=UTC)
SENTINEL = "synthetic-sensitive-sentinel"


def capability(**overrides: Any) -> ConnectorCapability:
    values: dict[str, Any] = {
        "connector_id": "synthetic-network",
        "capability_version": "1.0.0",
        "operations": frozenset({QueryOperation.METADATA, QueryOperation.SAMPLE}),
        "formats": frozenset({SourceFormat.JSON}),
        "fields": frozenset({"time", "src_endpoint.ip", "dst_endpoint.port"}),
        "filterable_fields": frozenset({"src_endpoint.ip", "dst_endpoint.port"}),
        "profile_ref": VersionRef(artifact_id="network-traffic", version="1"),
        "schema_ref": VersionRef(artifact_id="ocsf", version="1.10.0"),
    }
    values.update(overrides)
    return ConnectorCapability(**values)


def raw_spec(**overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "source_id": "source-a",
        "operation": "sample",
        "interval": {"start": START.isoformat(), "end": (START + timedelta(days=1)).isoformat()},
        "fields": ["time", "src_endpoint.ip"],
        "filter": {
            "kind": "predicate",
            "field": "dst_endpoint.port",
            "operator": "eq",
            "value": 53,
        },
        "budget": {"max_rows": 100, "max_bytes": 65536, "deadline_seconds": 5},
    }
    values.update(overrides)
    return values


def error_code(raw: object) -> QueryContractErrorCode:
    with pytest.raises(QueryContractError) as caught:
        parse_query_spec(raw)
    assert SENTINEL not in str(caught.value)
    assert caught.value.safe_message == "The query request is invalid."
    return caught.value.code


def nested(depth: int) -> dict[str, Any]:
    node: dict[str, Any] = {"kind": "predicate", "field": "src_endpoint.ip", "operator": "exists"}
    for _ in range(depth - 1):
        node = {"kind": "not", "child": node}
    return node


def predicates(count: int) -> dict[str, Any]:
    return {
        "kind": "and",
        "children": [
            {"kind": "predicate", "field": "dst_endpoint.port", "operator": "eq", "value": port}
            for port in range(count)
        ],
    }


def test_valid_sample_spec_is_immutable_and_reports_referenced_fields() -> None:
    spec = parse_query_spec(raw_spec())
    assert spec.operation is QueryOperation.SAMPLE
    assert spec.referenced_fields() == {"time", "src_endpoint.ip", "dst_endpoint.port"}
    with pytest.raises(ValidationError):
        spec.source_id = "source-b"  # type: ignore[misc]


@pytest.mark.parametrize(
    ("interval", "code"),
    [
        ({"start": START.isoformat(), "end": START.isoformat()}, "interval_invalid"),
        (
            {"start": (START + timedelta(days=1)).isoformat(), "end": START.isoformat()},
            "interval_invalid",
        ),
        (
            {
                "start": START.isoformat(),
                "end": (START + timedelta(days=31, seconds=1)).isoformat(),
            },
            "interval_too_long",
        ),
        (
            {
                "start": START.astimezone(timezone(timedelta(hours=2))).isoformat(),
                "end": (START + timedelta(hours=1)).isoformat(),
            },
            "interval_not_utc",
        ),
        ({"start": "2026-12-01T00:00:00", "end": "2026-12-02T00:00:00"}, "interval_invalid"),
        ({"start": START.isoformat()}, "interval_invalid"),
    ],
)
def test_invalid_reversed_naive_and_oversized_intervals_are_rejected(
    interval: dict[str, str], code: str
) -> None:
    assert error_code(raw_spec(interval=interval)) == code


def test_interval_at_exact_cap_is_accepted() -> None:
    interval = {"start": START.isoformat(), "end": (START + timedelta(days=31)).isoformat()}
    assert parse_query_spec(raw_spec(interval=interval)).interval.duration == timedelta(days=31)


def test_field_count_cap_and_duplicates() -> None:
    fifty = [f"field_{index}" for index in range(50)]
    assert len(parse_query_spec(raw_spec(fields=fifty)).fields) == 50
    assert error_code(raw_spec(fields=[*fifty, "field_50"])) == "too_many_fields"
    assert error_code(raw_spec(fields=["time", "time"])) == "duplicate_field"


def test_filter_depth_and_predicate_caps() -> None:
    assert parse_query_spec(raw_spec(filter=nested(4))).stats().depth == 4
    assert error_code(raw_spec(filter=nested(5))) == "filter_too_deep"
    assert parse_query_spec(raw_spec(filter=predicates(19))).stats().predicates == 19
    assert error_code(raw_spec(filter=predicates(21))) == "too_many_predicates"
    wide = {"kind": "or", "children": [predicates(11), predicates(11)]}
    assert error_code(raw_spec(filter=wide)) == "too_many_predicates"


def test_pathologically_deep_filter_is_rejected_without_recursion() -> None:
    assert error_code(raw_spec(filter=nested(10_000))) == "filter_too_deep"


@pytest.mark.parametrize(
    "node",
    [
        {"kind": "predicate", "field": "src_endpoint.ip", "operator": "eq"},
        {"kind": "predicate", "field": "src_endpoint.ip", "operator": "exists", "value": "x"},
        {"kind": "predicate", "field": "src_endpoint.ip", "operator": "in", "values": []},
        {"kind": "predicate", "field": "dst_endpoint.port", "operator": "gt", "value": True},
        {"kind": "predicate", "field": "dst_endpoint.port", "operator": "regex", "value": ".*"},
        {"kind": "predicate", "field": "a; DROP TABLE x", "operator": "eq", "value": 1},
        {"kind": "predicate", "field": "../etc/passwd", "operator": "eq", "value": 1},
        {"kind": "predicate", "field": "port", "operator": "eq", "value": "x" * 257},
        {"kind": "predicate", "field": "port", "operator": "eq", "value": float("nan")},
        {"kind": "predicate", "field": "port", "operator": "eq", "value": {"$gt": 1}},
        {"kind": "and", "children": []},
        {"kind": "xor", "children": []},
        {"kind": "raw", "query": SENTINEL},
    ],
)
def test_malformed_or_unsupported_filter_nodes_are_rejected(node: dict[str, Any]) -> None:
    assert error_code(raw_spec(filter=node)) in {
        "filter_invalid",
        "unsupported_parameter",
        "invalid_request",
    }


@pytest.mark.parametrize(
    "extra",
    ["query", "path", "url", "command", "template", "module", "tenant_id", "principal"],
)
def test_arbitrary_execution_surfaces_and_caller_authority_are_rejected(extra: str) -> None:
    assert error_code(raw_spec(**{extra: SENTINEL})) == "unsupported_parameter"


@pytest.mark.parametrize("operation", ["raw", "write", "delete", "search", "SAMPLE", ""])
def test_unknown_operations_are_rejected(operation: str) -> None:
    assert error_code(raw_spec(operation=operation)) == "unsupported_operation"


@pytest.mark.parametrize(
    "budget",
    [
        {"max_rows": 1001, "max_bytes": 1, "deadline_seconds": 1},
        {"max_rows": 1, "max_bytes": 2 * 1024 * 1024 + 1, "deadline_seconds": 1},
        {"max_rows": 1, "max_bytes": 1, "deadline_seconds": 11},
        {"max_rows": -1, "max_bytes": 1, "deadline_seconds": 1},
        {"max_rows": "10", "max_bytes": 1, "deadline_seconds": 1},
        {"max_rows": 1, "max_bytes": 1},
    ],
)
def test_budget_above_p1_ceilings_or_malformed_is_rejected(budget: dict[str, Any]) -> None:
    assert error_code(raw_spec(budget=budget)) == "budget_invalid"


def test_operation_shapes() -> None:
    metadata = raw_spec(
        operation="metadata",
        fields=[],
        filter=None,
        budget={"max_rows": 0, "max_bytes": 4096, "deadline_seconds": 1},
    )
    assert parse_query_spec(metadata).operation is QueryOperation.METADATA
    assert error_code({**metadata, "fields": ["time"]}) == "operation_shape_invalid"
    assert error_code(raw_spec(fields=[])) == "operation_shape_invalid"
    assert error_code(raw_spec(group_by=["time"])) == "operation_shape_invalid"
    aggregate = raw_spec(operation="aggregate", fields=[], group_by=["dst_endpoint.port"])
    assert parse_query_spec(aggregate).group_by == ("dst_endpoint.port",)
    assert error_code(raw_spec(source_id="../source")) == "invalid_request"
    assert error_code(["not", "a", "mapping"]) == "invalid_request"


def test_capability_definitions_are_bounded_and_consistent() -> None:
    assert capability().limits == P1_LIMITS
    assert capability().read_only is True
    with pytest.raises(ValidationError):
        capability(read_only=False)
    with pytest.raises(ValidationError):
        capability(filterable_fields=frozenset({"undeclared"}))
    with pytest.raises(ValidationError):
        capability(operations=frozenset({QueryOperation.AGGREGATE}))
    with pytest.raises(ValidationError):
        capability(operations=frozenset({"write"}))
    with pytest.raises(ValidationError):
        capability(connector_id="../../plugins/evil")
    with pytest.raises(ValidationError):
        QueryLimits(max_interval=timedelta(days=32))
    with pytest.raises(ValidationError):
        QueryLimits(max_sample_rows=1001)
    assert QueryLimits(max_fields=10).max_fields == 10


def test_registry_rejects_unknown_connector_and_unsupported_operation() -> None:
    registry = CapabilityRegistry((capability(),))
    assert registry.require("synthetic-network", "sample").connector_id == "synthetic-network"
    for connector_id, operation in (
        ("unknown", "sample"),
        ("synthetic-network", "aggregate"),
        ("synthetic-network", "write"),
    ):
        with pytest.raises(UnsupportedCapability) as caught:
            registry.require(connector_id, operation)
        assert connector_id not in str(caught.value)
    with pytest.raises(ValueError):
        CapabilityRegistry((capability(), capability()))


def test_inventory_rejects_unsupported_registrations_and_isolates_tenants() -> None:
    registry = CapabilityRegistry((capability(),))
    registration = SourceRegistration(
        tenant_id="tenant-a",
        source_id="source-a",
        connector_id="synthetic-network",
        source_format=SourceFormat.JSON,
        profile_ref=VersionRef(artifact_id="network-traffic", version="1"),
    )
    inventory = SourceInventory((registration,), registry)
    assert inventory.lookup("tenant-a", "source-a") == registration
    assert inventory.lookup("tenant-b", "source-a") is None
    for invalid in (
        registration.model_copy(update={"connector_id": "unknown"}),
        registration.model_copy(update={"source_format": SourceFormat.CSV}),
        registration.model_copy(
            update={"profile_ref": VersionRef(artifact_id="network-traffic", version="2")}
        ),
    ):
        with pytest.raises(UnsupportedCapability):
            SourceInventory((invalid,), registry)
