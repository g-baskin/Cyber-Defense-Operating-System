"""ENG-014 telemetry health contracts: seven independent axes, observed metrics and coverage.

Every value is either a verified fact or an explicit unknown. Denied, failed, unavailable,
invalid, cancelled and partial results never yield ``no`` or a healthy verdict, and there is
no overall health score: consumers read each axis with its reason and evidence references.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from decimal import Decimal
from enum import StrEnum
from typing import Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from cdos.health.quality import FieldClassCounts
from cdos.inventory.owners import OwnerReference

EVALUATOR_VERSION = "eng021-health-3"
MAX_HEALTH_WINDOW = timedelta(days=31)
DEFAULT_LATE_THRESHOLD = timedelta(minutes=5)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class AxisName(StrEnum):
    DOCUMENTED = "documented"
    APPLICABLE = "applicable"
    CONFIGURED = "configured"
    ACCESSIBLE = "accessible"
    OBSERVED = "observed"
    ADEQUATE = "adequate"
    TESTED = "tested"


class AxisState(StrEnum):
    YES = "yes"
    NO = "no"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class AxisReason(StrEnum):
    PROFILE_APPROVED = "profile_approved"
    PROFILE_NOT_FOUND = "profile_not_found"
    PROFILE_LOOKUP_INCOMPLETE = "profile_lookup_incomplete"
    PROFILE_NOT_APPROVED = "profile_not_approved"
    PROFILE_PIN_MISMATCH = "profile_pin_mismatch"
    IN_AUTHORIZED_SCOPE = "in_authorized_scope"
    OUT_OF_SCOPE = "out_of_scope"
    PROFILE_NOT_APPLICABLE = "profile_not_applicable"
    ELIGIBILITY_UNKNOWN = "eligibility_unknown"
    SOURCE_NOT_APPLICABLE = "source_not_applicable"
    BINDING_PRESENT = "binding_present"
    BINDING_ABSENT = "binding_absent"
    BINDING_UNKNOWN = "binding_unknown"
    IDENTITY_UNRESOLVED = "identity_unresolved"
    QUERY_COMPLETE = "query_complete"
    QUERY_PARTIAL = "query_partial"
    QUERY_DENIED = "query_denied"
    QUERY_UNAVAILABLE = "query_unavailable"
    QUERY_INVALID = "query_invalid"
    QUERY_CANCELLED = "query_cancelled"
    QUERY_FAILED = "query_failed"
    NOT_QUERIED = "not_queried"
    METADATA_ONLY = "metadata_only"
    MATCHES_IN_SCOPE = "matches_in_scope"
    COMPLETE_ZERO_IN_SCOPE = "complete_zero_in_scope"
    PARTIAL_WITHOUT_MATCHES = "partial_without_matches"
    REQUIRED_FIELDS_COMPLETE = "required_fields_complete"
    REQUIRED_FIELD_DEFECTS = "required_field_defects"
    QUARANTINED_EVENTS = "quarantined_events"
    NO_EVENTS_TO_ASSESS = "no_events_to_assess"
    NOT_OBSERVED = "not_observed"
    TEST_PASSED = "test_passed"
    TEST_FAILED = "test_failed"
    NO_TEST_EVIDENCE = "no_test_evidence"


class Axis(_Frozen):
    name: AxisName
    state: AxisState
    reason: AxisReason
    evidence_refs: tuple[str, ...] = ()


class Ratio(_Frozen):
    """Numerator over a known denominator; no percentage when the denominator is absent or 0."""

    numerator: int = Field(ge=0)
    denominator: int | None = Field(default=None, ge=0)
    percent: str | None = None

    @classmethod
    def of(cls, numerator: int, denominator: int | None) -> Ratio:
        if denominator is None or denominator == 0:
            return cls(numerator=numerator, denominator=denominator, percent=None)
        value = (Decimal(numerator) * 100 / Decimal(denominator)).quantize(Decimal("0.01"))
        return cls(numerator=numerator, denominator=denominator, percent=str(value))

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.percent is not None and not self.denominator:
            raise ValueError("a percentage needs a known nonzero denominator")
        if self.denominator is not None and self.numerator > self.denominator:
            raise ValueError("numerator exceeds denominator")
        return self


class HealthWindow(_Frozen):
    """Explicit half-open UTC window and the fixed reference clock used for every age."""

    start: AwareDatetime
    end: AwareDatetime
    reference_time: AwareDatetime

    @model_validator(mode="after")
    def _bounded(self) -> Self:
        for value in (self.start, self.end, self.reference_time):
            if value.utcoffset() != timedelta(0):
                raise ValueError("health window values must be UTC")
        if self.end <= self.start or self.end - self.start > MAX_HEALTH_WINDOW:
            raise ValueError("window must be nonempty and at most 31 days")
        if self.reference_time < self.end:
            raise ValueError("reference time must not precede the window end")
        return self


class CadenceDeclaration(_Frozen):
    """Expected interval between events for periodic/scheduled sources; None means undeclared."""

    expected_interval: timedelta | None = None
    grace: timedelta = timedelta(0)

    @model_validator(mode="after")
    def _positive(self) -> Self:
        if self.expected_interval is not None and self.expected_interval <= timedelta(0):
            raise ValueError("expected interval must be positive")
        if self.grace < timedelta(0):
            raise ValueError("grace must not be negative")
        return self


class TestEvidence(_Frozen):
    """Reference to an executed test record for this source; absence means not tested."""

    __test__ = False  # not a pytest class

    evidence_ref: str = Field(min_length=1, max_length=200)
    passed: bool


class FieldCompleteness(_Frozen):
    path: str
    conditionality: Literal["required", "conditional", "optional"]
    assessed: int
    present: int
    missing: int
    explicit_null: int
    empty: int
    redacted: int
    invalid: int
    unmapped_value: int
    present_ratio: Ratio
    defect: bool
    """True for a required field with any missing/null/empty/invalid value, or (ENG-021) a
    conditional field missing where its profile rule decided it applies. Optional omissions and
    conditional omissions of unknown or no applicability are recorded, never counted."""


class TimeQuality(_Frozen):
    invalid_timestamp: int
    ambiguous_timezone: int
    missing_event_time: int
    late: int
    receipt_before_event: int
    receipt_delay_unknown: int
    late_threshold_seconds: int
    stale: AxisState
    stale_reason: Literal[
        "event_driven_sparse",
        "cadence_unknown",
        "cadence_interval_undeclared",
        "last_seen_within_cadence",
        "last_seen_beyond_cadence",
        "no_events_in_window_longer_than_cadence",
        "window_shorter_than_cadence",
        "observation_incomplete",
        "last_seen_unknown",
        "last_seen_outside_window",
    ]
    duplicates: int | None
    dropped: int | None
    dropped_reason: Literal[
        "measured_against_declared_counter",
        "no_declared_counter",
        "observation_incomplete",
        "counter_inconsistent",
    ]


class ObservedMetrics(_Frozen):
    """Only built from complete or partial results; ``count`` None means unknown."""

    result_state: Literal["complete", "partial"]
    partial_reasons: tuple[str, ...]
    count: int | None
    returned: int
    events_assessed: int
    events_accepted: int
    events_quarantined: int
    first_seen: datetime | None
    last_seen: datetime | None
    required_present: Ratio
    fields: tuple[FieldCompleteness, ...]
    unmapped_native: dict[str, int]
    time_quality: TimeQuality
    field_classes: tuple[FieldClassCounts, ...] = ()
    """ENG-021 per-field class counts (summary of the per-record matrix)."""
    event_time_classes: dict[str, int] = Field(default_factory=dict)
    time_flags: dict[str, int] = Field(default_factory=dict)


class AssessmentVersions(_Frozen):
    profile_id: str
    profile_revision: int
    profile_digest: str | None
    mapping_id: str | None
    mapping_revision: int | None
    mapping_digest: str | None
    schema_version: str | None
    evaluator: str = EVALUATOR_VERSION


class HealthAssessment(_Frozen):
    tenant_id: UUID
    source_id: UUID
    event_family: str | None
    window_start: datetime
    window_end: datetime
    reference_time: datetime
    axes: tuple[Axis, ...]
    observed: ObservedMetrics | None
    unobserved_reason: str | None
    versions: AssessmentVersions
    limitations: tuple[str, ...]
    owner: OwnerReference
    """ENG-021 owner input for findings; ``unassigned`` is explicit, never omitted."""

    def axis(self, name: AxisName) -> Axis:
        return next(axis for axis in self.axes if axis.name is name)


class Coverage(_Frozen):
    """Expected-versus-observed over an explicit eligible population from the inventory."""

    tenant_id: UUID
    population_known: bool
    population_reason: Literal["inventory_complete", "inventory_partial", "inventory_absent"]
    window_start: datetime
    window_end: datetime
    reference_time: datetime
    window_mismatch: int
    """Sources whose only assessments cover another window; counted as unknown when eligible."""
    eligible: int | None
    eligibility_unknown: int
    ineligible: int
    observed: Ratio
    adequate: Ratio
    not_observed: int
    unknown: int
    observed_source_ids: tuple[UUID, ...]
    unknown_source_ids: tuple[UUID, ...]
