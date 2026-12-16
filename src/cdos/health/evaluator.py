"""ENG-014 pure evaluator: per-source health over an explicit window and a fixed clock.

No I/O, clock, randomness or network. Inputs are already-authorized facts: the ENG-011 source
record, the ENG-010 profile/mapping and their review status, the ENG-012 connector binding and
query result, ENG-013 normalized events for the returned sample, and an optional test record.
Errors, denials and partial results stay ``unknown``; only a complete result supports a narrow
``no`` (zero matches in this exact scope and window).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from uuid import UUID

from cdos.catalog.models import (
    Cadence,
    Conditionality,
    MappingVersion,
    NativeField,
    ProfileVersion,
    ReviewStatus,
    SemanticRole,
)
from cdos.connectors.capabilities import QueryOperation
from cdos.connectors.results import QueryResult, QueryState
from cdos.health.models import (
    DEFAULT_LATE_THRESHOLD,
    AssessmentVersions,
    Axis,
    AxisName,
    AxisReason,
    AxisState,
    CadenceDeclaration,
    Coverage,
    FieldCompleteness,
    HealthAssessment,
    HealthWindow,
    ObservedMetrics,
    Ratio,
    TestEvidence,
    TimeQuality,
)
from cdos.health.quality import classify_events, conditional_defects, event_digest
from cdos.inventory.models import Eligibility, EligibilityReason, Resolution, SourceRecord
from cdos.inventory.owners import OwnerReference
from cdos.normalize.engine import FieldOutcome, FieldResult, NormalizedEvent, QuarantineReason

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_PRESENT = frozenset({FieldOutcome.MAPPED, FieldOutcome.NOT_PROJECTED, FieldOutcome.UNMAPPED_VALUE})
_MISSING = frozenset(
    {FieldOutcome.MISSING_REQUIRED, FieldOutcome.MISSING_CONDITIONAL, FieldOutcome.ABSENT_OPTIONAL}
)
_INVALID = frozenset({FieldOutcome.INVALID_TYPE, FieldOutcome.INVALID_VALUE})
_TIME_INVALID = frozenset(
    {
        QuarantineReason.INVALID_TIMESTAMP,
        QuarantineReason.PRECISION_EXCEEDS_DECLARED,
        QuarantineReason.INVALID_TYPE,
        QuarantineReason.INVALID_VALUE,
    }
)
_TIME_AMBIGUOUS = frozenset(
    {QuarantineReason.AMBIGUOUS_TIMEZONE, QuarantineReason.TIMEZONE_CONFLICT}
)
_NON_DATA_REASON = {
    QueryState.DENIED: AxisReason.QUERY_DENIED,
    QueryState.UNAVAILABLE: AxisReason.QUERY_UNAVAILABLE,
    QueryState.INVALID: AxisReason.QUERY_INVALID,
    QueryState.CANCELLED: AxisReason.QUERY_CANCELLED,
    QueryState.FAILED: AxisReason.QUERY_FAILED,
}
LIMITATIONS = (
    "Field completeness and time quality are measured over returned sample rows only; no "
    "population inference.",
    "A complete zero result means no matches in this exact accessible scope and window only.",
    "Dropped counts are reported only against a declared source counter.",
    "Health axes are data suitability facts, not detection efficacy or control effectiveness.",
)


class HealthInputError(ValueError):
    """Inputs are not bound to the same tenant, source, profile or window."""


def _axis(name: AxisName, state: AxisState, reason: AxisReason, *refs: str | None) -> Axis:
    return Axis(name=name, state=state, reason=reason, evidence_refs=tuple(r for r in refs if r))


def _at(epoch_ms: int) -> datetime:
    return _EPOCH + timedelta(milliseconds=epoch_ms)


def assess_source_health(
    *,
    source: SourceRecord,
    window: HealthWindow,
    profile: ProfileVersion | None,
    profile_status: ReviewStatus | None,
    profile_lookup_complete: bool,
    mapping: MappingVersion | None = None,
    binding_present: bool | None,
    result: QueryResult | None,
    result_ref: str | None = None,
    events: Sequence[NormalizedEvent] = (),
    test_evidence: TestEvidence | None = None,
    cadence: CadenceDeclaration | None = None,
    late_threshold: timedelta = DEFAULT_LATE_THRESHOLD,
    declared_emitted: int | None = None,
) -> HealthAssessment:
    """Seven independent axes plus observed metrics; deterministic for identical inputs."""
    _check_binding(source, window, profile, mapping, result, events)
    source_ref = f"inventory:source:{source.source_id}:v{source.row_version}"
    profile_ref = f"catalog:profile:{source.profile_id}:r{source.profile_revision}"

    documented = _documented(profile, profile_status, profile_lookup_complete, profile_ref)
    applicable = _applicable(source, source_ref)
    configured = _configured(source, binding_present, source_ref)
    not_applicable = applicable.state is AxisState.NO

    observed_metrics: ObservedMetrics | None = None
    unobserved_reason: str | None = None
    if not_applicable:
        skipped = AxisReason.SOURCE_NOT_APPLICABLE
        accessible = _axis(AxisName.ACCESSIBLE, AxisState.NOT_APPLICABLE, skipped, source_ref)
        observed = _axis(AxisName.OBSERVED, AxisState.NOT_APPLICABLE, skipped, source_ref)
        adequate = _axis(AxisName.ADEQUATE, AxisState.NOT_APPLICABLE, skipped, source_ref)
        tested = _axis(AxisName.TESTED, AxisState.NOT_APPLICABLE, skipped, source_ref)
        unobserved_reason = skipped.value
    else:
        accessible, observed = _access_and_observation(result, result_ref)
        if result is not None and result.state in (QueryState.COMPLETE, QueryState.PARTIAL):
            fields = profile.fields if profile is not None else ()
            observed_metrics = _metrics(
                result,
                events,
                fields,
                window,
                profile.cadence if profile is not None else Cadence.UNKNOWN,
                cadence or CadenceDeclaration(),
                late_threshold,
                declared_emitted,
                profile.event_family.value if profile is not None else None,
            )
        else:
            unobserved_reason = (
                result.state.value if result is not None else AxisReason.NOT_QUERIED.value
            )
        adequate = _adequate(observed, result, observed_metrics, result_ref)
        tested = _tested(test_evidence)

    limitations: tuple[str, ...] = LIMITATIONS
    if result is not None and result.state is QueryState.PARTIAL:
        limitations += ("Partial result: counts are lower bounds or unknown.",)
    return HealthAssessment(
        tenant_id=source.tenant_id,
        source_id=source.source_id,
        event_family=profile.event_family.value if profile is not None else None,
        window_start=window.start,
        window_end=window.end,
        reference_time=window.reference_time,
        axes=(documented, applicable, configured, accessible, observed, adequate, tested),
        observed=observed_metrics,
        unobserved_reason=unobserved_reason,
        versions=AssessmentVersions(
            profile_id=source.profile_id,
            profile_revision=source.profile_revision,
            profile_digest=profile.content_digest if profile is not None else None,
            mapping_id=mapping.mapping_id if mapping is not None else None,
            mapping_revision=mapping.revision if mapping is not None else None,
            mapping_digest=mapping.content_digest if mapping is not None else None,
            schema_version=mapping.target_schema.version if mapping is not None else None,
        ),
        limitations=limitations,
        owner=OwnerReference.from_source(source),
    )


def _check_binding(
    source: SourceRecord,
    window: HealthWindow,
    profile: ProfileVersion | None,
    mapping: MappingVersion | None,
    result: QueryResult | None,
    events: Sequence[NormalizedEvent],
) -> None:
    if profile is not None and (profile.profile_id, profile.revision) != (
        source.profile_id,
        source.profile_revision,
    ):
        raise HealthInputError("profile does not match the source pin")
    if mapping is not None and (mapping.profile_id, mapping.profile_revision) != (
        source.profile_id,
        source.profile_revision,
    ):
        raise HealthInputError("mapping does not match the source profile")
    if result is not None and result.scope is not None:
        scope = result.scope
        if scope.source_id != str(source.source_id):
            raise HealthInputError("result is bound to another source")
        if (scope.interval.start, scope.interval.end) != (window.start, window.end):
            raise HealthInputError("result is bound to another window")
    if events:
        if result is None or result.state not in (QueryState.COMPLETE, QueryState.PARTIAL):
            raise HealthInputError("events require a complete or partial result")
        if result.scope is None or result.scope.operation is not QueryOperation.SAMPLE:
            raise HealthInputError("events require a sample result")
        if len(events) != len(result.rows):
            raise HealthInputError("events must correspond one-to-one with returned rows")
        for event in events:
            ref = event.mapping
            if (ref.profile_id, ref.profile_revision) != (
                source.profile_id,
                source.profile_revision,
            ) or (mapping is not None and ref.mapping_digest != mapping.content_digest):
                raise HealthInputError("event was normalized with another profile or mapping")


def _documented(
    profile: ProfileVersion | None, status: ReviewStatus | None, complete: bool, ref: str
) -> Axis:
    name = AxisName.DOCUMENTED
    if profile is None:
        if complete:
            return _axis(name, AxisState.NO, AxisReason.PROFILE_NOT_FOUND, ref)
        return _axis(name, AxisState.UNKNOWN, AxisReason.PROFILE_LOOKUP_INCOMPLETE, ref)
    if status is ReviewStatus.APPROVED:
        return _axis(name, AxisState.YES, AxisReason.PROFILE_APPROVED, ref)
    return _axis(name, AxisState.UNKNOWN, AxisReason.PROFILE_NOT_APPROVED, ref)


def _applicable(source: SourceRecord, ref: str) -> Axis:
    name = AxisName.APPLICABLE
    if source.eligibility is Eligibility.ELIGIBLE:
        return _axis(name, AxisState.YES, AxisReason.IN_AUTHORIZED_SCOPE, ref)
    if source.eligibility is Eligibility.INELIGIBLE:
        reason = (
            AxisReason.PROFILE_NOT_APPLICABLE
            if source.eligibility_reason is EligibilityReason.PROFILE_NOT_APPLICABLE
            else AxisReason.OUT_OF_SCOPE
        )
        return _axis(name, AxisState.NO, reason, ref)
    return _axis(name, AxisState.UNKNOWN, AxisReason.ELIGIBILITY_UNKNOWN, ref)


def _configured(source: SourceRecord, binding: bool | None, ref: str) -> Axis:
    name = AxisName.CONFIGURED
    if source.resolution is not Resolution.RESOLVED:
        return _axis(name, AxisState.UNKNOWN, AxisReason.IDENTITY_UNRESOLVED, ref)
    if binding is None:
        return _axis(name, AxisState.UNKNOWN, AxisReason.BINDING_UNKNOWN, ref)
    if binding:
        return _axis(name, AxisState.YES, AxisReason.BINDING_PRESENT, ref)
    return _axis(name, AxisState.NO, AxisReason.BINDING_ABSENT, ref)


def _access_and_observation(result: QueryResult | None, ref: str | None) -> tuple[Axis, Axis]:
    access, seen = AxisName.ACCESSIBLE, AxisName.OBSERVED
    if result is None:
        reason = AxisReason.NOT_QUERIED
        return _axis(access, AxisState.UNKNOWN, reason), _axis(seen, AxisState.UNKNOWN, reason)
    if result.state not in (QueryState.COMPLETE, QueryState.PARTIAL):
        # A denial or error is never evidence of inaccessibility-by-design or absence.
        reason = _NON_DATA_REASON[result.state]
        return (
            _axis(access, AxisState.UNKNOWN, reason, ref),
            _axis(seen, AxisState.UNKNOWN, reason, ref),
        )
    complete = result.state is QueryState.COMPLETE
    access_reason = AxisReason.QUERY_COMPLETE if complete else AxisReason.QUERY_PARTIAL
    accessible = _axis(access, AxisState.YES, access_reason, ref)
    if result.scope is None or result.scope.operation is QueryOperation.METADATA:
        return accessible, _axis(seen, AxisState.UNKNOWN, AxisReason.METADATA_ONLY, ref)
    if result.returned_count > 0 or (result.matched_count or 0) > 0:
        return accessible, _axis(seen, AxisState.YES, AxisReason.MATCHES_IN_SCOPE, ref)
    if result.supports_no_matches:
        return accessible, _axis(seen, AxisState.NO, AxisReason.COMPLETE_ZERO_IN_SCOPE, ref)
    return accessible, _axis(seen, AxisState.UNKNOWN, AxisReason.PARTIAL_WITHOUT_MATCHES, ref)


def _adequate(
    observed: Axis, result: QueryResult | None, metrics: ObservedMetrics | None, ref: str | None
) -> Axis:
    name = AxisName.ADEQUATE
    if observed.state is AxisState.NO:
        return _axis(name, AxisState.UNKNOWN, AxisReason.NO_EVENTS_TO_ASSESS, ref)
    if observed.state is not AxisState.YES or result is None or metrics is None:
        return _axis(name, AxisState.UNKNOWN, AxisReason.NOT_OBSERVED, ref)
    if result.state is QueryState.PARTIAL:
        return _axis(name, AxisState.UNKNOWN, AxisReason.QUERY_PARTIAL, ref)
    if metrics.events_assessed == 0:
        return _axis(name, AxisState.UNKNOWN, AxisReason.NO_EVENTS_TO_ASSESS, ref)
    if metrics.events_quarantined:
        return _axis(name, AxisState.NO, AxisReason.QUARANTINED_EVENTS, ref)
    if any(field.defect for field in metrics.fields):
        return _axis(name, AxisState.NO, AxisReason.REQUIRED_FIELD_DEFECTS, ref)
    return _axis(name, AxisState.YES, AxisReason.REQUIRED_FIELDS_COMPLETE, ref)


def _tested(evidence: TestEvidence | None) -> Axis:
    name = AxisName.TESTED
    if evidence is None:
        return _axis(name, AxisState.UNKNOWN, AxisReason.NO_TEST_EVIDENCE)
    if evidence.passed:
        return _axis(name, AxisState.YES, AxisReason.TEST_PASSED, evidence.evidence_ref)
    return _axis(name, AxisState.NO, AxisReason.TEST_FAILED, evidence.evidence_ref)


def _completeness(
    fields: Sequence[NativeField], events: Sequence[NormalizedEvent]
) -> tuple[tuple[FieldCompleteness, ...], Ratio]:
    per_field: dict[str, Counter[FieldOutcome]] = {field.path: Counter() for field in fields}
    results: dict[str, list[FieldResult]] = {field.path: [] for field in fields}
    for event in events:
        for outcome in event.field_outcomes:
            per_field.setdefault(outcome.native_path, Counter())[outcome.outcome] += 1
            results.setdefault(outcome.native_path, []).append(outcome)
    completeness: list[FieldCompleteness] = []
    required_present = required_assessed = 0
    for field in fields:
        counts = per_field[field.path]
        assessed = sum(counts.values())
        present = sum(counts[o] for o in _PRESENT)
        missing = sum(counts[o] for o in _MISSING)
        null = counts[FieldOutcome.EXPLICIT_NULL]
        empty = counts[FieldOutcome.EMPTY]
        invalid = sum(counts[o] for o in _INVALID)
        required = field.conditionality is Conditionality.REQUIRED
        if required:
            required_present += present
            required_assessed += assessed
        defects = missing + empty + invalid + (0 if field.nullable else null)
        applicable_missing = conditional_defects(results[field.path], field)
        completeness.append(
            FieldCompleteness(
                path=field.path,
                conditionality=field.conditionality.value,
                assessed=assessed,
                present=present,
                missing=missing,
                explicit_null=null,
                empty=empty,
                redacted=counts[FieldOutcome.REDACTED],
                invalid=invalid,
                unmapped_value=counts[FieldOutcome.UNMAPPED_VALUE],
                present_ratio=Ratio.of(present, assessed),
                defect=(required and defects > 0) or applicable_missing > 0,
            )
        )
    return tuple(completeness), Ratio.of(required_present, required_assessed)


def _metrics(
    result: QueryResult,
    events: Sequence[NormalizedEvent],
    fields: Sequence[NativeField],
    window: HealthWindow,
    profile_cadence: Cadence,
    cadence: CadenceDeclaration,
    late_threshold: timedelta,
    declared_emitted: int | None,
    event_family: str | None,
) -> ObservedMetrics:
    complete = result.state is QueryState.COMPLETE
    timestamp_paths = {f.path for f in fields if f.timestamp is not None}
    event_time_paths = {f.path for f in fields if f.semantic_role is SemanticRole.EVENT_TIME}
    completeness, required_ratio = _completeness(fields, events)

    invalid = ambiguous = missing_time = late = before = delay_unknown = 0
    times: list[datetime] = []
    threshold_ms = int(late_threshold.total_seconds() * 1000)
    for event in events:
        for issue in event.quarantine:
            if issue.native_path in timestamp_paths:
                invalid += issue.reason in _TIME_INVALID
                ambiguous += issue.reason in _TIME_AMBIGUOUS
        if any(
            o.native_path in event_time_paths
            and o.outcome in _MISSING | {FieldOutcome.EXPLICIT_NULL, FieldOutcome.EMPTY}
            for o in event.field_outcomes
        ):
            missing_time += 1
        if event.time.event_time is not None:
            times.append(_at(event.time.event_time.epoch_ms))
            delay = event.time.receipt_delay_ms
            if delay is None:
                delay_unknown += 1
            elif delay < 0:
                before += 1
            elif delay > threshold_ms:
                late += 1
    first_seen: datetime | None
    last_seen: datetime | None
    if times:
        first_seen, last_seen = min(times), max(times)
    elif result.source_times is not None:
        first_seen = result.source_times.earliest_event_at
        last_seen = result.source_times.latest_event_at
    else:
        first_seen = last_seen = None

    accepted = [event for event in events if event.status == "accepted"]
    duplicates = len(accepted) - len({event_digest(e) for e in accepted}) if events else None
    quality = classify_events(
        fields, events, event_family=event_family, late_threshold=late_threshold
    )
    count = result.matched_count
    stale, stale_reason = _stale(
        profile_cadence, cadence, complete, last_seen, window, result.supports_no_matches
    )
    if not complete or count is None:
        dropped, dropped_reason = None, "observation_incomplete"
    elif declared_emitted is None:
        dropped, dropped_reason = None, "no_declared_counter"
    elif declared_emitted < count:
        dropped, dropped_reason = None, "counter_inconsistent"
    else:
        dropped, dropped_reason = declared_emitted - count, "measured_against_declared_counter"
    unmapped = Counter(item.reason for event in events for item in event.unmapped_native)
    return ObservedMetrics(
        result_state="complete" if complete else "partial",
        partial_reasons=tuple(sorted(reason.value for reason in result.partial_reasons)),
        count=count,
        returned=result.returned_count,
        events_assessed=len(events),
        events_accepted=len(accepted),
        events_quarantined=len(events) - len(accepted),
        first_seen=first_seen,
        last_seen=last_seen,
        required_present=required_ratio,
        fields=completeness,
        unmapped_native=dict(sorted(unmapped.items())),
        time_quality=TimeQuality(
            invalid_timestamp=invalid,
            ambiguous_timezone=ambiguous,
            missing_event_time=missing_time,
            late=late,
            receipt_before_event=before,
            receipt_delay_unknown=delay_unknown,
            late_threshold_seconds=int(late_threshold.total_seconds()),
            stale=stale,
            stale_reason=stale_reason,  # type: ignore[arg-type]
            duplicates=duplicates,
            dropped=dropped,
            dropped_reason=dropped_reason,  # type: ignore[arg-type]
        ),
        field_classes=quality.fields,
        event_time_classes=quality.event_time_counts,
        time_flags=quality.time_flag_counts,
    )


def _stale(
    profile_cadence: Cadence,
    cadence: CadenceDeclaration,
    complete: bool,
    last_seen: datetime | None,
    window: HealthWindow,
    verified_zero: bool,
) -> tuple[AxisState, str]:
    if profile_cadence is Cadence.EVENT_DRIVEN:
        return AxisState.NOT_APPLICABLE, "event_driven_sparse"
    if profile_cadence is Cadence.UNKNOWN:
        return AxisState.UNKNOWN, "cadence_unknown"
    if cadence.expected_interval is None:
        return AxisState.UNKNOWN, "cadence_interval_undeclared"
    if not complete:
        return AxisState.UNKNOWN, "observation_incomplete"
    limit = cadence.expected_interval + cadence.grace
    if last_seen is not None:
        if not window.start <= last_seen < window.end:
            # A skewed or future source clock outside the assessed window cannot prove freshness.
            return AxisState.UNKNOWN, "last_seen_outside_window"
        if window.reference_time - last_seen > limit:
            return AxisState.YES, "last_seen_beyond_cadence"
        return AxisState.NO, "last_seen_within_cadence"
    if not verified_zero:
        # Matches without source times, or a metadata-only result: absence is not verified.
        return AxisState.UNKNOWN, "last_seen_unknown"
    if window.end - window.start >= limit:
        return AxisState.YES, "no_events_in_window_longer_than_cadence"
    return AxisState.UNKNOWN, "window_shorter_than_cadence"


def compute_coverage(
    tenant_id: UUID,
    population: Sequence[SourceRecord] | None,
    *,
    window: HealthWindow,
    truncated: bool,
    assessments: Sequence[HealthAssessment],
) -> Coverage:
    """Expected (eligible, resolved inventory sources) versus verified observations.

    The numerator counts only ``observed: yes`` (and separately ``adequate: yes``) assessments.
    An absent or truncated inventory leaves the denominator unknown and no percentage.
    Only assessments for exactly ``window`` (start, end and reference time) count; any other
    assessment is set aside as ``window_mismatch`` and its source stays unknown.
    """
    by_source: dict[UUID, HealthAssessment] = {}
    mismatched: set[UUID] = set()
    assessment: HealthAssessment | None
    for assessment in assessments:
        if assessment.tenant_id != tenant_id:
            raise HealthInputError("assessment belongs to another tenant")
        if (assessment.window_start, assessment.window_end, assessment.reference_time) != (
            window.start,
            window.end,
            window.reference_time,
        ):
            mismatched.add(assessment.source_id)
            continue
        if assessment.source_id in by_source:
            raise HealthInputError("one assessment per source")
        by_source[assessment.source_id] = assessment
    records = population or ()
    if any(record.tenant_id != tenant_id for record in records):
        raise HealthInputError("inventory record belongs to another tenant")
    eligible = [
        r
        for r in records
        if r.eligibility is Eligibility.ELIGIBLE and r.resolution is Resolution.RESOLVED
    ]
    ineligible = sum(r.eligibility is Eligibility.INELIGIBLE for r in records)
    eligibility_unknown = len(records) - len(eligible) - ineligible
    observed_ids: list[UUID] = []
    adequate = not_observed = 0
    unknown_ids: list[UUID] = []
    for record in sorted(eligible, key=lambda r: str(r.source_id)):
        assessment = by_source.get(record.source_id)
        observed = assessment.axis(AxisName.OBSERVED).state if assessment else AxisState.UNKNOWN
        if observed is AxisState.YES:
            observed_ids.append(record.source_id)
            if assessment is not None:
                adequate += assessment.axis(AxisName.ADEQUATE).state is AxisState.YES
        elif observed is AxisState.NO:
            not_observed += 1
        else:
            unknown_ids.append(record.source_id)
    if population is None:
        known, reason, denominator = False, "inventory_absent", None
    elif truncated:
        known, reason, denominator = False, "inventory_partial", None
    else:
        known, reason, denominator = True, "inventory_complete", len(eligible)
    return Coverage(
        tenant_id=tenant_id,
        population_known=known,
        population_reason=reason,  # type: ignore[arg-type]
        window_start=window.start,
        window_end=window.end,
        reference_time=window.reference_time,
        window_mismatch=len(mismatched - set(by_source)),
        eligible=denominator,
        eligibility_unknown=eligibility_unknown,
        ineligible=ineligible,
        observed=Ratio.of(len(observed_ids), denominator),
        adequate=Ratio.of(adequate, denominator),
        not_observed=not_observed,
        unknown=len(unknown_ids),
        observed_source_ids=tuple(observed_ids),
        unknown_source_ids=tuple(unknown_ids[:100]),
    )
