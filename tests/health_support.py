"""Shared ENG-014 test builders (synthetic only)."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

from cdos.catalog import (
    Catalog,
    MappingVersion,
    ProfileVersion,
    load_approved_catalog,
    promote,
    seal,
)
from cdos.connectors.capabilities import QueryOperation
from cdos.connectors.query import QueryBudget, TimeInterval
from cdos.connectors.results import PartialReason, QueryResult, QueryScope, QueryState, SampleRow
from cdos.health import HealthWindow
from cdos.inventory.models import (
    Eligibility,
    EligibilityReason,
    Origin,
    OwnerStatus,
    Resolution,
    SourceRecord,
)
from cdos.normalize import NormalizedEvent, normalize_records

ROOT = Path(__file__).resolve().parents[1]
PROFILE_ID = "cdos-harness.network-traffic"
PROFILE_REVISION = 2  # r1 candidate promoted to approved r2 in tests
MAPPING_ID = "cdos-harness.network-traffic.ocsf-network-activity"
TENANT = UUID("00000000-0000-4000-8000-00000000000a")
OTHER_TENANT = UUID("00000000-0000-4000-8000-00000000000b")
START = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
END = datetime(2026, 1, 15, 12, 30, tzinfo=UTC)
WINDOW = HealthWindow(start=START, end=END, reference_time=END)
RETRIEVED = END


def promoted() -> tuple[Catalog, ProfileVersion, MappingVersion]:
    _, catalog = load_approved_catalog()
    reviewer, day = "maintainer:schema-reviewer", date(2026, 12, 16)
    profile = promote(catalog.get("profile", PROFILE_ID, 1), reviewer, day)  # type: ignore[type-var]
    catalog = catalog.with_record(profile)
    mapping = catalog.get("mapping", MAPPING_ID, 1)
    assert isinstance(mapping, MappingVersion)
    repinned = seal(
        mapping.model_copy(
            update={"revision": 2, "supersedes": 1, "profile_revision": profile.revision}
        )
    )
    final = promote(repinned, reviewer, day)
    catalog = catalog.with_record(repinned).with_record(final)
    assert isinstance(profile, ProfileVersion)
    return catalog, profile, final


def source(
    source_id: str = "00000000-0000-4000-8000-0000000000f5",
    *,
    tenant: UUID = TENANT,
    eligibility: Eligibility = Eligibility.ELIGIBLE,
    reason: EligibilityReason = EligibilityReason.IN_AUTHORIZED_SCOPE,
    resolution: Resolution = Resolution.RESOLVED,
) -> SourceRecord:
    return SourceRecord(
        tenant_id=tenant,
        source_id=UUID(source_id),
        display_name="synthetic edge f05",
        connector_id="fixture-network",
        capability_version="1",
        profile_id=PROFILE_ID,
        profile_revision=PROFILE_REVISION,
        environment="synthetic",
        source_format="json",
        origin=Origin.DECLARED,
        eligibility=eligibility,
        eligibility_reason=reason,
        owner_status=OwnerStatus.UNASSIGNED,
        resolution=resolution,
        row_version=1,
        created_at=START,
        updated_at=START,
    )


def scope(source_id: str, operation: QueryOperation = QueryOperation.SAMPLE) -> QueryScope:
    return QueryScope(
        source_id=source_id,
        operation=operation,
        interval=TimeInterval(start=START, end=END),
        fields=("time",),
        budget=QueryBudget(max_rows=1000, max_bytes=2 * 1024 * 1024, deadline_seconds=10),
    )


def result(
    record: SourceRecord,
    state: QueryState,
    rows: int = 0,
    *,
    matched: int | None = None,
    operation: QueryOperation = QueryOperation.SAMPLE,
) -> QueryResult:
    sid = str(record.source_id)
    if state in (QueryState.COMPLETE, QueryState.PARTIAL):
        return QueryResult(
            query_ref="query-f05",
            state=state,
            scope=scope(sid, operation),
            rows=tuple(SampleRow(values={"time": f"r{i}"}) for i in range(rows)),
            matched_count=(rows if state is QueryState.COMPLETE else matched)
            if operation is not QueryOperation.METADATA
            else None,
            partial_reasons=frozenset({PartialReason.ROW_LIMIT})
            if state is QueryState.PARTIAL
            else frozenset(),
            retrieved_at=RETRIEVED,
        )
    return QueryResult(
        query_ref="query-f05", state=state, reason=f"synthetic_{state.value}", scope=scope(sid)
    )


def normalize(
    records: list[Any], mapping: MappingVersion, catalog: Catalog
) -> tuple[NormalizedEvent, ...]:
    return normalize_records(
        records,
        catalog=catalog,
        mapping_id=MAPPING_ID,
        mapping_revision=mapping.revision,
        product_version="1",
        edition="standard",
    )


def f05_records() -> list[Any]:
    return list(json.loads((ROOT / "fixtures/records/f05/time-quality-v1.json").read_text()))


def f05_expected() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(
        (ROOT / "fixtures/expected/f05/time-quality-v1.json").read_text()
    )
    return data


def clean_records(count: int, *, spacing: timedelta = timedelta(minutes=1)) -> list[Any]:
    return [
        {
            "record_id": f"clean-{i:04d}",
            "event_time": (START + spacing * (i + 1)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "receipt_time": (START + spacing * (i + 1) + timedelta(seconds=1)).strftime(
                "%Y-%m-%dT%H:%M:%S.000Z"
            ),
            "observer": {"observer_id": "fw-edge-05.tenant-a.example"},
            "src": {"ip": "192.0.2.60", "port": 50100 + i},
            "dst": {"ip": "198.51.100.60", "port": 443},
            "protocol": "tcp",
            "action": "allowed",
        }
        for i in range(count)
    ]
