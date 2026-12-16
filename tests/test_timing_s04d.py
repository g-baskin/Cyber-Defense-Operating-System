"""S04d: event, ingest (receipt) and query times stay UTC, separate and honest under clock skew.

Covers the fixture adapter's source-time parsing, the query (retrieval) time from the injected
clock, receipt-before-event skew counting and freshness when a source reports a time outside the
assessed window (skewed or future clock). Audit time normalization and decision/outcome
correlation are covered by tests/test_audit.py. Synthetic only. Trace: S04d, REG-04; ENG-006,
ENG-014, ENG-021.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from health_support import (
    END,
    START,
    WINDOW,
    clean_records,
    normalize,
    result,
    scope,
    source,
)
from pydantic import ValidationError
from test_health import CATALOG, MAPPING, NO, UNKNOWN, assess, periodic_profile

from cdos.adapters.fixture import _event_time
from cdos.connectors.capabilities import QueryOperation
from cdos.connectors.results import QueryResult, QueryState, SourceTimes
from cdos.health import CadenceDeclaration, HealthWindow

CADENCE = CadenceDeclaration(expected_interval=timedelta(minutes=10))


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2026-01-15T12:01:00.000Z", datetime(2026, 1, 15, 12, 1, tzinfo=UTC)),
        ("2026-01-15T12:01:00+00:00", datetime(2026, 1, 15, 12, 1, tzinfo=UTC)),
        # A future source time still parses; window filtering, not parsing, decides relevance.
        ("2099-01-01T00:00:00Z", datetime(2099, 1, 1, tzinfo=UTC)),
        # Non-UTC offsets and naive times are not silently converted or assumed UTC.
        ("2026-01-15T14:01:00+02:00", None),
        ("2026-01-15T12:01:00", None),
        ("not-a-time", None),
        (1768478460, None),
        (None, None),
    ],
)
def test_fixture_source_time_must_be_explicit_utc(raw: Any, expected: datetime | None) -> None:
    parsed = _event_time({"time": raw})
    assert parsed == expected
    if parsed is not None:
        assert parsed.utcoffset() == timedelta(0)


def test_query_time_is_separate_from_source_times_and_must_be_utc() -> None:
    record = source()
    times = SourceTimes(earliest_event_at=START, latest_event_at=START + timedelta(minutes=5))
    retrieved = END + timedelta(minutes=7)
    query = QueryResult(
        query_ref="query-s04d",
        state=QueryState.COMPLETE,
        scope=scope(str(record.source_id), QueryOperation.METADATA),
        retrieved_at=retrieved,
        source_times=times,
    )
    assert query.retrieved_at == retrieved and query.source_times == times
    eastern = timezone(timedelta(hours=-5))
    with pytest.raises(ValidationError):
        SourceTimes(latest_event_at=START.astimezone(eastern))
    with pytest.raises(ValidationError):
        SourceTimes(earliest_event_at=END, latest_event_at=START)


def test_health_window_rejects_non_utc_and_reference_before_end() -> None:
    plus_two = timezone(timedelta(hours=2))
    with pytest.raises(ValidationError):
        HealthWindow(start=START.astimezone(plus_two), end=END, reference_time=END)
    with pytest.raises(ValidationError):
        HealthWindow(start=START, end=END, reference_time=END - timedelta(seconds=1))


def test_receipt_before_event_is_counted_as_skew_not_hidden() -> None:
    records = clean_records(4)
    for row in records[:2]:  # receipt stamped 30 s before the event: a skewed source clock
        event = datetime.fromisoformat(row["event_time"])
        row["receipt_time"] = (event - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    record = source()
    metrics = assess(
        source=record,
        result=result(record, QueryState.COMPLETE, 4),
        events=normalize(records, MAPPING, CATALOG),
    ).observed
    assert metrics is not None
    assert metrics.time_quality.receipt_before_event == 2
    assert metrics.time_quality.late == 0
    assert metrics.first_seen is not None and metrics.first_seen.utcoffset() == timedelta(0)


def metadata_result(latest: datetime) -> QueryResult:
    record = source()
    return QueryResult(
        query_ref="query-s04d",
        state=QueryState.COMPLETE,
        scope=scope(str(record.source_id), QueryOperation.METADATA),
        retrieved_at=END,
        source_times=SourceTimes(earliest_event_at=min(START, latest), latest_event_at=latest),
    )


@pytest.mark.parametrize(
    "latest",
    [
        END + timedelta(minutes=1),  # after the window, before nothing: skewed clock
        END + timedelta(days=365),  # far-future source clock
        START - timedelta(minutes=1),  # before the window
        END,  # the window is half-open
    ],
)
def test_source_time_outside_the_window_never_proves_freshness(latest: datetime) -> None:
    metrics = assess(
        result=metadata_result(latest), profile=periodic_profile(), cadence=CADENCE
    ).observed
    assert metrics is not None and metrics.last_seen == latest
    assert (metrics.time_quality.stale, metrics.time_quality.stale_reason) == (
        UNKNOWN,
        "last_seen_outside_window",
    )


def test_source_time_inside_the_window_still_measures_freshness() -> None:
    latest = END - timedelta(minutes=1)
    metrics = assess(
        result=metadata_result(latest), profile=periodic_profile(), cadence=CADENCE
    ).observed
    assert metrics is not None
    assert (metrics.time_quality.stale, metrics.time_quality.stale_reason) == (
        NO,
        "last_seen_within_cadence",
    )
    assert WINDOW.reference_time - latest < CADENCE.expected_interval  # type: ignore[operator]
