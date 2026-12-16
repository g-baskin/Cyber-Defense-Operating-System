"""ENG-014 telemetry health evaluator unit tests (synthetic only, no database).

Trace: V04, V07, V08, S07c, S11a; fixtures F05 (time quality) and F06 (query states).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
from health_support import (
    OTHER_TENANT,
    TENANT,
    WINDOW,
    clean_records,
    f05_expected,
    f05_records,
    normalize,
    promoted,
    result,
    source,
)

from cdos.catalog import ReviewStatus
from cdos.catalog.models import Cadence
from cdos.connectors.capabilities import QueryOperation
from cdos.connectors.results import QueryState
from cdos.health import (
    AxisName,
    AxisReason,
    AxisState,
    CadenceDeclaration,
    HealthAssessment,
    HealthInputError,
    HealthWindow,
    Ratio,
    TestEvidence,
    assess_source_health,
    assessment_content,
    assessment_digest,
    assessment_draft,
    compute_coverage,
)
from cdos.inventory.models import Eligibility, EligibilityReason, Resolution

CATALOG, PROFILE, MAPPING = promoted()
YES, NO, UNKNOWN, NA = AxisState.YES, AxisState.NO, AxisState.UNKNOWN, AxisState.NOT_APPLICABLE
F06_NON_DATA = (
    QueryState.DENIED,
    QueryState.UNAVAILABLE,
    QueryState.INVALID,
    QueryState.CANCELLED,
    QueryState.FAILED,
)


def assess(**overrides: Any) -> HealthAssessment:
    record = overrides.pop("source", None) or source()
    values: dict[str, Any] = {
        "source": record,
        "window": WINDOW,
        "profile": PROFILE,
        "profile_status": ReviewStatus.APPROVED,
        "profile_lookup_complete": True,
        "mapping": MAPPING,
        "binding_present": True,
        "result": None,
        "result_ref": "evidence:query-f05",
    }
    values.update(overrides)
    return assess_source_health(**values)


def clean(count: int = 5, **overrides: Any) -> HealthAssessment:
    record = source()
    events = normalize(clean_records(count), MAPPING, CATALOG)
    return assess(
        source=record, result=result(record, QueryState.COMPLETE, count), events=events, **overrides
    )


def state(assessment: HealthAssessment, axis: AxisName) -> tuple[AxisState, AxisReason]:
    item = assessment.axis(axis)
    return item.state, item.reason


# -- axes ---------------------------------------------------------------------------------------


def test_seven_independent_axes_in_fixed_order() -> None:
    assessment = clean(test_evidence=TestEvidence(evidence_ref="evidence:test-1", passed=True))
    assert [a.name for a in assessment.axes] == list(AxisName)
    assert all(a.state is YES for a in assessment.axes)
    assert assessment.axis(AxisName.TESTED).evidence_refs == ("evidence:test-1",)
    assert assessment.axis(AxisName.OBSERVED).evidence_refs == ("evidence:query-f05",)
    assert not hasattr(assessment, "healthy")


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({}, (YES, AxisReason.PROFILE_APPROVED)),
        ({"profile": None}, (NO, AxisReason.PROFILE_NOT_FOUND)),
        (
            {"profile": None, "profile_lookup_complete": False},
            (UNKNOWN, AxisReason.PROFILE_LOOKUP_INCOMPLETE),
        ),
        ({"profile_status": ReviewStatus.CANDIDATE}, (UNKNOWN, AxisReason.PROFILE_NOT_APPROVED)),
        ({"profile_status": ReviewStatus.RETIRED}, (UNKNOWN, AxisReason.PROFILE_NOT_APPROVED)),
    ],
)
def test_documented_axis(overrides: dict[str, Any], expected: tuple[AxisState, AxisReason]) -> None:
    assert state(assess(**overrides), AxisName.DOCUMENTED) == expected


def test_applicable_axis_and_not_applicable_propagation() -> None:
    assert state(assess(), AxisName.APPLICABLE) == (YES, AxisReason.IN_AUTHORIZED_SCOPE)
    unknown = source(
        eligibility=Eligibility.UNKNOWN,
        reason=EligibilityReason.IDENTITY_UNRESOLVED,
        resolution=Resolution.AMBIGUOUS,
    )
    assert state(assess(source=unknown), AxisName.APPLICABLE) == (
        UNKNOWN,
        AxisReason.ELIGIBILITY_UNKNOWN,
    )
    assert state(assess(source=unknown), AxisName.CONFIGURED) == (
        UNKNOWN,
        AxisReason.IDENTITY_UNRESOLVED,
    )
    out = source(eligibility=Eligibility.INELIGIBLE, reason=EligibilityReason.OUT_OF_SCOPE)
    na = assess(source=out, result=result(out, QueryState.COMPLETE, 0))
    assert state(na, AxisName.APPLICABLE) == (NO, AxisReason.OUT_OF_SCOPE)
    for axis in (AxisName.ACCESSIBLE, AxisName.OBSERVED, AxisName.ADEQUATE, AxisName.TESTED):
        assert state(na, axis) == (NA, AxisReason.SOURCE_NOT_APPLICABLE)
    assert na.observed is None
    not_fit = source(
        eligibility=Eligibility.INELIGIBLE, reason=EligibilityReason.PROFILE_NOT_APPLICABLE
    )
    assert state(assess(source=not_fit), AxisName.APPLICABLE) == (
        NO,
        AxisReason.PROFILE_NOT_APPLICABLE,
    )


@pytest.mark.parametrize(
    ("binding", "expected"),
    [
        (True, (YES, AxisReason.BINDING_PRESENT)),
        (False, (NO, AxisReason.BINDING_ABSENT)),
        (None, (UNKNOWN, AxisReason.BINDING_UNKNOWN)),
    ],
)
def test_configured_axis(binding: bool | None, expected: tuple[AxisState, AxisReason]) -> None:
    assert state(assess(binding_present=binding), AxisName.CONFIGURED) == expected


def test_tested_axis_requires_executed_test_evidence() -> None:
    assert state(assess(), AxisName.TESTED) == (UNKNOWN, AxisReason.NO_TEST_EVIDENCE)
    failed = TestEvidence(evidence_ref="evidence:test-2", passed=False)
    assert state(assess(test_evidence=failed), AxisName.TESTED) == (NO, AxisReason.TEST_FAILED)


# -- F06 query states (V04) -------------------------------------------------------------------


@pytest.mark.parametrize("query_state", F06_NON_DATA)
def test_f06_errors_and_denials_are_unknown_never_no(query_state: QueryState) -> None:
    record = source()
    assessment = assess(source=record, result=result(record, query_state))
    for axis in (AxisName.ACCESSIBLE, AxisName.OBSERVED, AxisName.ADEQUATE):
        assert assessment.axis(axis).state is UNKNOWN
    assert assessment.observed is None
    assert assessment.unobserved_reason == query_state.value
    assert all(a.state is not NO for a in assessment.axes)


def test_not_queried_is_unknown() -> None:
    assessment = assess()
    assert state(assessment, AxisName.OBSERVED) == (UNKNOWN, AxisReason.NOT_QUERIED)
    assert assessment.unobserved_reason == "not_queried"


def test_f06_complete_zero_is_narrow_no_with_known_count() -> None:
    record = source()
    assessment = assess(source=record, result=result(record, QueryState.COMPLETE, 0))
    assert state(assessment, AxisName.ACCESSIBLE) == (YES, AxisReason.QUERY_COMPLETE)
    assert state(assessment, AxisName.OBSERVED) == (NO, AxisReason.COMPLETE_ZERO_IN_SCOPE)
    assert state(assessment, AxisName.ADEQUATE) == (UNKNOWN, AxisReason.NO_EVENTS_TO_ASSESS)
    assert assessment.observed is not None and assessment.observed.count == 0
    assert assessment.observed.required_present.percent is None


def test_f06_partial_page_keeps_count_unknown_and_adequacy_unknown() -> None:
    record = source()
    events = normalize(clean_records(3), MAPPING, CATALOG)
    partial = result(record, QueryState.PARTIAL, 3)
    assessment = assess(source=record, result=partial, events=events)
    assert state(assessment, AxisName.ACCESSIBLE) == (YES, AxisReason.QUERY_PARTIAL)
    assert state(assessment, AxisName.OBSERVED) == (YES, AxisReason.MATCHES_IN_SCOPE)
    assert state(assessment, AxisName.ADEQUATE) == (UNKNOWN, AxisReason.QUERY_PARTIAL)
    metrics = assessment.observed
    assert metrics is not None and metrics.count is None and metrics.returned == 3
    assert metrics.time_quality.dropped is None
    assert metrics.time_quality.dropped_reason == "observation_incomplete"
    empty = assess(source=record, result=result(record, QueryState.PARTIAL, 0))
    assert state(empty, AxisName.OBSERVED) == (UNKNOWN, AxisReason.PARTIAL_WITHOUT_MATCHES)


def test_metadata_only_result_does_not_observe() -> None:
    record = source()
    meta = result(record, QueryState.COMPLETE, operation=QueryOperation.METADATA)
    assert state(assess(source=record, result=meta), AxisName.OBSERVED) == (
        UNKNOWN,
        AxisReason.METADATA_ONLY,
    )


# -- completeness (V04/V07) -------------------------------------------------------------------


def test_field_completeness_distinguishes_optional_conditional_and_required() -> None:
    records = clean_records(4)
    records[1].pop("receipt_time")  # optional absent: not a defect
    records[2]["dst"].pop("port")  # conditional absent: not a defect
    records[3]["action"] = "[REDACTED]"  # redacted required value: present but withheld
    record = source()
    events = normalize(records, MAPPING, CATALOG)
    assessment = assess(source=record, result=result(record, QueryState.COMPLETE, 4), events=events)
    metrics = assessment.observed
    assert metrics is not None
    by_path = {f.path: f for f in metrics.fields}
    assert by_path["receipt_time"].missing == 1 and not by_path["receipt_time"].defect
    assert by_path["dst.port"].missing == 1 and not by_path["dst.port"].defect
    assert by_path["nat.src_ip"].missing == 4 and not by_path["nat.src_ip"].defect
    assert by_path["action"].redacted == 1
    assert by_path["src.ip"].present_ratio == Ratio(numerator=4, denominator=4, percent="100.00")
    assert metrics.unmapped_native.get("undeclared", 0) == 0


def test_missing_required_field_makes_adequacy_no() -> None:
    records = clean_records(3)
    records[0]["src"].pop("ip")
    record = source()
    events = normalize(records, MAPPING, CATALOG)
    assessment = assess(source=record, result=result(record, QueryState.COMPLETE, 3), events=events)
    assert state(assessment, AxisName.ADEQUATE) == (NO, AxisReason.QUARANTINED_EVENTS)
    metrics = assessment.observed
    assert metrics is not None
    src_ip = next(f for f in metrics.fields if f.path == "src.ip")
    assert src_ip.defect and src_ip.missing == 1
    assert metrics.required_present.denominator is not None
    assert metrics.required_present.numerator == metrics.required_present.denominator - 1


# -- F05 time quality (V08) -------------------------------------------------------------------


def f05_assessment(**overrides: Any) -> HealthAssessment:
    record = source()
    natives = f05_records()
    events = normalize(natives, MAPPING, CATALOG)
    return assess(
        source=record,
        result=result(record, QueryState.COMPLETE, len(natives)),
        events=events,
        **overrides,
    )


def test_f05_matches_independent_oracle() -> None:
    expected = f05_expected()["expected"]
    assessment = f05_assessment()
    metrics = assessment.observed
    assert metrics is not None
    tq = metrics.time_quality
    actual = {
        "count": metrics.count,
        "events_accepted": metrics.events_accepted,
        "events_quarantined": metrics.events_quarantined,
        "invalid_timestamp": tq.invalid_timestamp,
        "ambiguous_timezone": tq.ambiguous_timezone,
        "missing_event_time": tq.missing_event_time,
        "late": tq.late,
        "receipt_before_event": tq.receipt_before_event,
        "receipt_delay_unknown": tq.receipt_delay_unknown,
        "duplicates": tq.duplicates,
        "first_seen": metrics.first_seen.isoformat().replace("+00:00", "Z")
        if metrics.first_seen
        else None,
        "last_seen": metrics.last_seen.isoformat().replace("+00:00", "Z")
        if metrics.last_seen
        else None,
        "stale": tq.stale.value,
        "stale_reason": tq.stale_reason,
        "dropped": tq.dropped,
        "dropped_reason": tq.dropped_reason,
        "adequate": assessment.axis(AxisName.ADEQUATE).state.value,
        "adequate_reason": assessment.axis(AxisName.ADEQUATE).reason.value,
    }
    assert actual == expected


def test_f05_late_threshold_is_explicit() -> None:
    metrics = f05_assessment(late_threshold=timedelta(minutes=15)).observed
    assert metrics is not None and metrics.time_quality.late == 0
    assert metrics.time_quality.late_threshold_seconds == 900


def periodic_profile() -> Any:
    return PROFILE.model_copy(update={"cadence": Cadence.PERIODIC})


@pytest.mark.parametrize(
    ("interval", "state_reason"),
    [
        (timedelta(minutes=2), (YES, "last_seen_beyond_cadence")),
        (timedelta(minutes=10), (NO, "last_seen_within_cadence")),
        (None, (UNKNOWN, "cadence_interval_undeclared")),
    ],
)
def test_f05_stale_against_declared_cadence(
    interval: timedelta | None, state_reason: tuple[AxisState, str]
) -> None:
    metrics = f05_assessment(
        profile=periodic_profile(), cadence=CadenceDeclaration(expected_interval=interval)
    ).observed
    assert metrics is not None
    assert (metrics.time_quality.stale, metrics.time_quality.stale_reason) == state_reason


def test_stale_on_complete_zero_and_unknown_cadence() -> None:
    record = source()
    zero = result(record, QueryState.COMPLETE, 0)
    cadence = CadenceDeclaration(expected_interval=timedelta(minutes=5))
    metrics = assess(
        source=record, result=zero, profile=periodic_profile(), cadence=cadence
    ).observed
    assert metrics is not None
    assert metrics.time_quality.stale is YES
    assert metrics.time_quality.stale_reason == "no_events_in_window_longer_than_cadence"
    long = CadenceDeclaration(expected_interval=timedelta(hours=1))
    metrics = assess(source=record, result=zero, profile=periodic_profile(), cadence=long).observed
    assert metrics is not None and metrics.time_quality.stale is UNKNOWN
    unknown = PROFILE.model_copy(update={"cadence": Cadence.UNKNOWN})
    metrics = assess(source=record, result=zero, profile=unknown).observed
    assert metrics is not None and metrics.time_quality.stale_reason == "cadence_unknown"
    partial = result(record, QueryState.PARTIAL, 0)
    metrics = assess(
        source=record, result=partial, profile=periodic_profile(), cadence=cadence
    ).observed
    assert metrics is not None and metrics.time_quality.stale_reason == "observation_incomplete"


def test_sparse_event_driven_source_is_not_stale() -> None:
    record = source()
    zero = assess(source=record, result=result(record, QueryState.COMPLETE, 0))
    assert zero.observed is not None
    assert zero.observed.time_quality.stale is NA
    assert zero.observed.time_quality.stale_reason == "event_driven_sparse"


@pytest.mark.parametrize(
    ("emitted", "dropped", "reason"),
    [
        (None, None, "no_declared_counter"),
        (6, 1, "measured_against_declared_counter"),
        (5, 0, "measured_against_declared_counter"),
        (4, None, "counter_inconsistent"),
    ],
)
def test_dropped_only_when_measurable(
    emitted: int | None, dropped: int | None, reason: str
) -> None:
    metrics = clean(5, declared_emitted=emitted).observed
    assert metrics is not None
    assert (metrics.time_quality.dropped, metrics.time_quality.dropped_reason) == (dropped, reason)


# -- coverage (V07) ---------------------------------------------------------------------------

IDS = [f"00000000-0000-4000-8000-0000000001{i:02d}" for i in range(6)]


def coverage_population() -> tuple[list[Any], list[HealthAssessment]]:
    observed = source(IDS[0])
    zero = source(IDS[1])
    errored = source(IDS[2])
    unassessed = source(IDS[3])
    unresolved = source(
        IDS[4],
        eligibility=Eligibility.UNKNOWN,
        reason=EligibilityReason.IDENTITY_UNRESOLVED,
        resolution=Resolution.AMBIGUOUS,
    )
    out = source(IDS[5], eligibility=Eligibility.INELIGIBLE, reason=EligibilityReason.OUT_OF_SCOPE)
    events = normalize(clean_records(2), MAPPING, CATALOG)
    assessments = [
        assess(source=observed, result=result(observed, QueryState.COMPLETE, 2), events=events),
        assess(source=zero, result=result(zero, QueryState.COMPLETE, 0)),
        assess(source=errored, result=result(errored, QueryState.FAILED)),
    ]
    return [observed, zero, errored, unassessed, unresolved, out], assessments


def test_coverage_known_denominator_verified_numerator_and_unknowns() -> None:
    population, assessments = coverage_population()
    coverage = compute_coverage(
        TENANT, population, window=WINDOW, truncated=False, assessments=assessments
    )
    assert coverage.population_known and coverage.eligible == 4
    assert coverage.observed == Ratio(numerator=1, denominator=4, percent="25.00")
    assert coverage.adequate == Ratio(numerator=1, denominator=4, percent="25.00")
    assert (coverage.not_observed, coverage.unknown) == (1, 2)
    assert (coverage.eligibility_unknown, coverage.ineligible) == (1, 1)
    assert coverage.unknown_source_ids == (UUID(IDS[2]), UUID(IDS[3]))


def test_coverage_has_no_percentage_without_a_known_nonzero_denominator() -> None:
    population, assessments = coverage_population()
    absent = compute_coverage(TENANT, None, window=WINDOW, truncated=False, assessments=assessments)
    assert absent.eligible is None and absent.observed.percent is None
    assert absent.population_reason == "inventory_absent"
    partial = compute_coverage(
        TENANT, population, window=WINDOW, truncated=True, assessments=assessments
    )
    assert partial.eligible is None and partial.observed.percent is None
    assert partial.observed.numerator == 1 and partial.population_reason == "inventory_partial"
    empty = compute_coverage(TENANT, [], window=WINDOW, truncated=False, assessments=[])
    assert empty.eligible == 0 and empty.observed.percent is None
    only_out = compute_coverage(
        TENANT, population[4:], window=WINDOW, truncated=False, assessments=[]
    )
    assert only_out.eligible == 0 and only_out.observed.percent is None
    with pytest.raises(ValueError):
        Ratio(numerator=1, denominator=0, percent="100.00")


def test_coverage_rejects_cross_tenant_and_duplicate_inputs() -> None:
    population, assessments = coverage_population()
    with pytest.raises(HealthInputError):
        compute_coverage(OTHER_TENANT, population, window=WINDOW, truncated=False, assessments=[])
    with pytest.raises(HealthInputError):
        compute_coverage(OTHER_TENANT, [], window=WINDOW, truncated=False, assessments=assessments)
    with pytest.raises(HealthInputError):
        compute_coverage(
            TENANT, population, window=WINDOW, truncated=False, assessments=assessments * 2
        )


# -- binding, determinism and evidence draft (V10 contract, S07a) ------------------------------


def test_inputs_must_be_bound_to_source_window_and_profile() -> None:
    record, other = source(), source(IDS[0])
    with pytest.raises(HealthInputError):
        assess(source=record, result=result(other, QueryState.COMPLETE, 0))
    with pytest.raises(HealthInputError):
        assess(source=record, profile=PROFILE.model_copy(update={"revision": 9}))
    events = normalize(clean_records(2), MAPPING, CATALOG)
    with pytest.raises(HealthInputError):
        assess(source=record, result=result(record, QueryState.COMPLETE, 3), events=events)
    with pytest.raises(HealthInputError):
        assess(source=record, result=result(record, QueryState.DENIED), events=events)
    shifted = HealthWindow(
        start=WINDOW.start + timedelta(minutes=1),
        end=WINDOW.end,
        reference_time=WINDOW.reference_time,
    )
    with pytest.raises(HealthInputError):
        assess(source=record, window=shifted, result=result(record, QueryState.COMPLETE, 0))


@pytest.mark.parametrize(
    "values",
    [
        {"end": WINDOW.start},
        {
            "end": WINDOW.start + timedelta(days=32),
            "reference_time": WINDOW.start + timedelta(days=40),
        },
        {"reference_time": WINDOW.end - timedelta(seconds=1)},
    ],
)
def test_window_is_explicit_bounded_and_clocked(values: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        HealthWindow(**{**WINDOW.model_dump(), **values})


def test_assessment_is_deterministic_and_drafts_assessment_output() -> None:
    first, second = f05_assessment(), f05_assessment()
    assert assessment_content(first) == assessment_content(second)
    assert assessment_digest(first) == assessment_digest(second)
    assert assessment_digest(first) != assessment_digest(clean())
    draft = assessment_draft(first, job_id=UUID(IDS[0]))
    assert draft.kind.value == "assessment_output"
    assert draft.source_ref == f"source:{first.source_id}"
    assert draft.schema_version == "ocsf-1.10.0"
    assert draft.profile_version.startswith("p2-") and draft.mapping_version.startswith("m3-")
    versions = draft.content["versions"]
    assert versions["evaluator"] == "eng021-health-2"
    assert versions["mapping_digest"] == MAPPING.content_digest
    assert versions["profile_digest"] == PROFILE.content_digest


def test_stale_is_unknown_without_last_seen_or_verified_zero() -> None:
    record = source()
    cadence = CadenceDeclaration(expected_interval=timedelta(minutes=5))
    # Complete result with matches but no event times and no source time bounds.
    matched = result(record, QueryState.COMPLETE, 2)
    metrics = assess(
        source=record, result=matched, profile=periodic_profile(), cadence=cadence
    ).observed
    assert metrics is not None and metrics.last_seen is None
    assert (metrics.time_quality.stale, metrics.time_quality.stale_reason) == (
        UNKNOWN,
        "last_seen_unknown",
    )
    meta = result(record, QueryState.COMPLETE, operation=QueryOperation.METADATA)
    metrics = assess(
        source=record, result=meta, profile=periodic_profile(), cadence=cadence
    ).observed
    assert metrics is not None
    assert (metrics.time_quality.stale, metrics.time_quality.stale_reason) == (
        UNKNOWN,
        "last_seen_unknown",
    )


def test_coverage_sets_aside_assessments_from_another_window() -> None:
    day_one, day_two = source(IDS[0]), source(IDS[1])
    events = normalize(clean_records(2), MAPPING, CATALOG)
    current = assess(source=day_one, result=result(day_one, QueryState.COMPLETE, 2), events=events)
    shift = timedelta(days=1)
    next_day = HealthWindow(
        start=WINDOW.start + shift, end=WINDOW.end + shift, reference_time=WINDOW.end + shift
    )
    other = assess_source_health(
        source=day_two,
        window=next_day,
        profile=PROFILE,
        profile_status=ReviewStatus.APPROVED,
        profile_lookup_complete=True,
        mapping=MAPPING,
        binding_present=True,
        result=None,
    )
    assert state(other, AxisName.OBSERVED) == (UNKNOWN, AxisReason.NOT_QUERIED)
    observed_other = current.model_copy(
        update={
            "source_id": day_two.source_id,
            "window_start": next_day.start,
            "window_end": next_day.end,
            "reference_time": next_day.reference_time,
        }
    )
    coverage = compute_coverage(
        TENANT,
        [day_one, day_two],
        window=WINDOW,
        truncated=False,
        assessments=[current, observed_other],
    )
    assert coverage.eligible == 2 and coverage.window_mismatch == 1
    assert coverage.observed == Ratio(numerator=1, denominator=2, percent="50.00")
    assert coverage.unknown_source_ids == (day_two.source_id,)
    assert (coverage.window_start, coverage.window_end) == (WINDOW.start, WINDOW.end)
    # An assessment from another day never satisfies or duplicates the current window.
    stale_copy = observed_other.model_copy(update={"source_id": day_one.source_id})
    again = compute_coverage(
        TENANT, [day_one], window=WINDOW, truncated=False, assessments=[current, stale_copy]
    )
    assert again.observed.numerator == 1 and again.window_mismatch == 0
