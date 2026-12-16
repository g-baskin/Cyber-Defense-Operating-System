"""ENG-042 deterministic management metrics (pure; no I/O, no wall clock).

Inputs are recorded records only: the sealed ENG-038 per-technique view, ENG-014/021 health
assessments as sealed ``assessment_output`` evidence (verified with the same parser as
``/api/v1/health/sources`` and filtered by the caller's evidence clearance), ENG-015 finding
views (content-addressed findings plus their status events) and ENG-036 case states. Every
metric names its window and the digests of the records it was computed from, so recomputing
from the same records gives the same digest.

Unknowns stay visible. A ratio has a denominator only when the population is known: a partial
inventory, an unknown member state or an unassessed eligible source makes the denominator
``None`` with a reason, and no percentage is given. Nothing here states that a tenant, source or
technique is secure, compliant, covered or protected.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timedelta
from decimal import Decimal
from enum import StrEnum
from typing import Final, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from cdos.cases.models import CaseState, CaseStatus, TimelineKind, VerdictState
from cdos.detection.coverage import (
    AssuranceState,
    MappingState,
    TechniqueAssurance,
    TelemetryState,
    TenantAttackAssurance,
)
from cdos.evidence.models import Classification, SealedEvidence, sha256_hex
from cdos.findings.models import FindingStatus, FindingView
from cdos.health.models import AxisName, AxisState
from cdos.health.reader import SealedHealth, parse_sealed_health

EVALUATOR_VERSION: Final = "eng042-metrics-1"
MAX_WINDOW: Final = timedelta(days=366)

LIMITATIONS: Final = (
    "Computed only from records supplied to the server; a missing record is unknown, not zero.",
    "Counts describe recorded synthetic evidence; they are not a statement about risk or "
    "control effectiveness.",
    "The ATT&CK view is a point-in-time telemetry-suitability view; configuration and testing "
    "are not assessed.",
)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class MetricsErrorCode(StrEnum):
    INPUT_CROSS_TENANT = "input_cross_tenant"


class MetricsError(ValueError):
    def __init__(self, code: MetricsErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


class Area(StrEnum):
    ATTACK_TELEMETRY = "attack_telemetry"
    SOURCE_HEALTH = "source_health"
    REMEDIATION = "remediation"
    CASES = "cases"


class AreaState(StrEnum):
    COMPUTED = "computed"
    NO_RECORDED_EVIDENCE = "no_recorded_evidence"


class MetricWindow(_Frozen):
    """Half-open UTC window [start, end); ``end`` is also the as-of time for status folding."""

    start: AwareDatetime
    end: AwareDatetime

    @model_validator(mode="after")
    def _bounded(self) -> Self:
        if self.start.utcoffset() != timedelta(0) or self.end.utcoffset() != timedelta(0):
            raise ValueError("metric window values must be UTC")
        if not self.start < self.end or self.end - self.start > MAX_WINDOW:
            raise ValueError("metric window must be nonempty and at most 366 days")
        return self


class Metric(_Frozen):
    """Numerator over a denominator; ``denominator`` None means unknown and carries a reason."""

    metric_id: str
    numerator: int = Field(ge=0)
    denominator: int | None = Field(ge=0)
    unknown_reason: str | None
    unknown: int = Field(default=0, ge=0)
    """Members whose state is unknown; never folded into the numerator or denominator."""
    excluded: int = Field(default=0, ge=0)
    """Members outside the population (for example not applicable), reported separately."""
    percent: str | None
    window: MetricWindow
    input_digests: tuple[str, ...]

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.denominator is None) == (self.unknown_reason is None):
            raise ValueError("an unknown denominator needs a reason, and only then")
        if self.percent is not None and not self.denominator:
            raise ValueError("a percentage needs a known nonzero denominator")
        if self.denominator is not None and self.numerator > self.denominator:
            raise ValueError("numerator exceeds denominator")
        return self


class DurationStat(_Frozen):
    """Whole-second durations; median is the lower median. None when there are no samples."""

    metric_id: str
    samples: int = Field(ge=0)
    median_seconds: int | None
    max_seconds: int | None
    window: MetricWindow
    input_digests: tuple[str, ...]


class Distribution(_Frozen):
    metric_id: str
    counts: dict[str, int]
    total: int = Field(ge=0)
    window: MetricWindow
    input_digests: tuple[str, ...]


class AreaMetrics(_Frozen):
    area: Area
    state: AreaState
    state_reason: str | None
    ratios: tuple[Metric, ...] = ()
    durations: tuple[DurationStat, ...] = ()
    distributions: tuple[Distribution, ...] = ()
    input_digests: tuple[str, ...] = ()
    withheld_above_clearance: int = Field(default=0, ge=0)
    """Records not used because they are above the caller's evidence clearance."""


class MetricsInputs(_Frozen):
    """Server-configured recorded inputs for one tenant and one window.

    ``eligible_source_ids`` None means the source inventory is incomplete. ``coverage`` None
    means no sealed ATT&CK view was recorded.
    """

    tenant_id: UUID
    window: MetricWindow
    coverage: TenantAttackAssurance | None = None
    eligible_source_ids: frozenset[UUID] | None = None
    health: tuple[SealedEvidence, ...] = ()
    """Sealed ENG-014/021 ``assessment_output`` evidence; verified when used."""
    findings: tuple[FindingView, ...] = ()
    cases: tuple[CaseState, ...] = ()

    @model_validator(mode="after")
    def _one_tenant(self) -> Self:
        tenants = {
            *([self.coverage.tenant_id] if self.coverage else []),
            *(e.tenant_id for e in self.health),
            *(f.finding.tenant_id for f in self.findings),
            *(e.tenant_id for f in self.findings for e in f.events),
            *(c.case.tenant_id for c in self.cases),
            # Every nested case record, not only the case header.
            *(
                record.tenant_id
                for c in self.cases
                for group in (c.links, c.alerts, c.timeline, c.verdicts, c.reviews, c.answers)
                for record in group
            ),
        }
        if tenants - {self.tenant_id}:
            raise MetricsError(MetricsErrorCode.INPUT_CROSS_TENANT)
        return self


class MetricsSummary(_Frozen):
    tenant_id: UUID
    evaluator: str = EVALUATOR_VERSION
    window: MetricWindow
    areas: tuple[AreaMetrics, ...]
    limitations: tuple[str, ...] = LIMITATIONS
    digest: str = ""


# -- helpers ---------------------------------------------------------------------------------


def _percent(numerator: int, denominator: int | None) -> str | None:
    if not denominator:
        return None
    return str((Decimal(numerator) * 100 / Decimal(denominator)).quantize(Decimal("0.01")))


def _ratio(
    metric_id: str,
    numerator: int,
    denominator: int | None,
    reason: str | None,
    window: MetricWindow,
    digests: Sequence[str],
    *,
    unknown: int = 0,
    excluded: int = 0,
) -> Metric:
    if denominator is None and reason is None:
        raise ValueError("unknown denominator without a reason")
    return Metric(
        metric_id=metric_id,
        numerator=numerator,
        denominator=None if reason else denominator,
        unknown_reason=reason,
        unknown=unknown,
        excluded=excluded,
        percent=None if reason else _percent(numerator, denominator),
        window=window,
        input_digests=tuple(sorted(set(digests))),
    )


def _durations(
    metric_id: str, values: Sequence[int], window: MetricWindow, digests: Sequence[str]
) -> DurationStat:
    ordered = sorted(values)
    return DurationStat(
        metric_id=metric_id,
        samples=len(ordered),
        median_seconds=ordered[(len(ordered) - 1) // 2] if ordered else None,
        max_seconds=ordered[-1] if ordered else None,
        window=window,
        input_digests=tuple(sorted(set(digests))),
    )


def _distribution(
    metric_id: str, counts: Counter[str], window: MetricWindow, digests: Sequence[str]
) -> Distribution:
    return Distribution(
        metric_id=metric_id,
        counts=dict(sorted(counts.items())),
        total=sum(counts.values()),
        window=window,
        input_digests=tuple(sorted(set(digests))),
    )


def _seconds(start: datetime, end: datetime) -> int:
    return max(0, int((end - start).total_seconds()))


def _empty(area: Area, reason: str) -> AreaMetrics:
    return AreaMetrics(area=area, state=AreaState.NO_RECORDED_EVIDENCE, state_reason=reason)


def _area(area: Area, **parts: object) -> AreaMetrics:
    metrics = AreaMetrics(area=area, state=AreaState.COMPUTED, state_reason=None, **parts)  # type: ignore[arg-type]
    digests: set[str] = set()
    for group in (metrics.ratios, metrics.durations, metrics.distributions):
        for item in group:
            digests.update(item.input_digests)
    return metrics.model_copy(update={"input_digests": tuple(sorted(digests))})


def finding_digest(view: FindingView) -> str:
    """Finding content plus its status path; no actor or note, so it is clearance-independent."""
    return sha256_hex(
        {
            "finding": view.finding.model_dump(mode="json"),
            "events": [
                e.model_dump(
                    mode="json",
                    include={"sequence", "from_status", "to_status", "reason", "recorded_at"},
                )
                for e in view.events
            ],
        }
    )


def case_digest(state: CaseState) -> str:
    return sha256_hex(state.model_dump(mode="json"))


# -- areas -----------------------------------------------------------------------------------


def attack_telemetry_metrics(inputs: MetricsInputs) -> AreaMetrics:
    """Telemetry suitability of mapped current techniques, overall and per ATT&CK tactic."""
    view, window = inputs.coverage, inputs.window
    if view is None:
        return _empty(Area.ATTACK_TELEMETRY, "no_sealed_attack_view")
    digests = (view.digest, view.applicability_digest)
    reason = None if view.summary.inventory_complete else "inventory_partial"
    mapped = [t for t in view.techniques if t.mapping is MappingState.MAPPED]

    def counts(rows: Sequence[TechniqueAssurance]) -> tuple[int, int]:
        adequate = sum(t.telemetry is TelemetryState.ADEQUATE for t in rows)
        unknown = sum(t.telemetry is TelemetryState.UNKNOWN for t in rows)
        return adequate, unknown

    ratios = []
    adequate, unknown = counts(mapped)
    ratios.append(
        _ratio(
            "telemetry_adequate_of_mapped",
            adequate,
            len(mapped),
            reason or ("technique_telemetry_unknown" if unknown else None),
            window,
            digests,
            unknown=unknown,
        )
    )
    ratios.append(
        _ratio(
            "assurance_established_of_mapped",
            sum(t.assurance is AssuranceState.ESTABLISHED for t in mapped),
            len(mapped),
            reason,
            window,
            digests,
        )
    )
    for tactic in sorted({tactic for t in mapped for tactic in t.tactics}):
        rows = [t for t in mapped if tactic in t.tactics]
        adequate, unknown = counts(rows)
        ratios.append(
            _ratio(
                f"telemetry_adequate_of_mapped.tactic.{tactic}",
                adequate,
                len(rows),
                reason or ("technique_telemetry_unknown" if unknown else None),
                window,
                digests,
                unknown=unknown,
            )
        )
    by_state = Counter(t.telemetry.value for t in view.techniques)
    inactive = sum(t.mapping is not MappingState.MAPPED for t in view.techniques)
    states = _distribution("techniques_by_telemetry_state", by_state, window, digests)
    mapping = _distribution(
        "techniques_by_mapping_state",
        Counter({"mapped": len(mapped), "inactive_or_unknown": inactive}),
        window,
        digests,
    )
    return _area(Area.ATTACK_TELEMETRY, ratios=tuple(ratios), distributions=(states, mapping))


def source_health_metrics(
    inputs: MetricsInputs, *, clearance: Classification | None
) -> AreaMetrics:
    """Per assessment window inside the metric window: observed and adequate eligible sources.

    Records are verified as sealed health (a record that fails verification fails the whole
    computation closed). Only records at or below ``clearance`` are used, exactly as the health
    read withholds them; a withheld record leaves its source unknown and is counted.
    """
    window = inputs.window
    tenant = inputs.tenant_id
    inside = [
        h
        for h in (parse_sealed_health(record, tenant) for record in inputs.health)
        if window.start <= h.assessment.window_start and h.assessment.window_end <= window.end
    ]
    if not inside:
        return _empty(Area.SOURCE_HEALTH, "no_health_assessment_in_window")
    by_window: dict[tuple[datetime, datetime], dict[UUID, SealedHealth]] = {}
    for item in sorted(inside, key=lambda h: (h.evidence.sealed_at, h.evidence.evidence_id)):
        key = (item.assessment.window_start, item.assessment.window_end)
        # Latest seal per source and window wins, as in the health read.
        by_window.setdefault(key, {})[item.assessment.source_id] = item
    eligible = inputs.eligible_source_ids
    ratios: list[Metric] = []
    withheld_total = 0
    for (start, end), latest in sorted(by_window.items()):
        point = MetricWindow(start=start, end=end)
        bucket = {
            source_id: h
            for source_id, h in latest.items()
            if clearance is not None and h.evidence.classification.rank <= clearance.rank
        }
        withheld_ids = set(latest) - set(bucket)
        withheld_total += len(withheld_ids)
        # Only a withheld *eligible* source leaves the eligible population's state unknown; a
        # withheld source outside the population is counted in the area total only.
        withheld = len(withheld_ids & eligible) if eligible is not None else len(withheld_ids)
        population = sorted(eligible) if eligible is not None else sorted(bucket)
        digests = [bucket[s].evidence.content_digest for s in population if s in bucket]
        unassessed = sum(s not in bucket for s in population)
        for axis in (AxisName.OBSERVED, AxisName.ADEQUATE):
            states = Counter(
                bucket[s].assessment.axis(axis).state if s in bucket else AxisState.UNKNOWN
                for s in population
            )
            unknown = states[AxisState.UNKNOWN]
            if eligible is None:
                reason: str | None = "inventory_partial"
            elif withheld:
                reason = "withheld_above_clearance"
            elif unassessed:
                reason = "eligible_source_not_assessed"
            elif unknown:
                reason = f"{axis.value}_state_unknown"
            else:
                reason = None
            ratios.append(
                _ratio(
                    f"sources_{axis.value}",
                    states[AxisState.YES],
                    states[AxisState.YES] + states[AxisState.NO],
                    reason,
                    point,
                    digests,
                    unknown=unknown,
                    excluded=states[AxisState.NOT_APPLICABLE],
                )
            )
    area = _area(Area.SOURCE_HEALTH, ratios=tuple(ratios))
    return area.model_copy(update={"withheld_above_clearance": withheld_total})


def _status_as_of(view: FindingView, as_of: datetime) -> tuple[FindingStatus, datetime | None]:
    status, changed = FindingStatus.OPEN, None
    for event in view.events:
        if event.recorded_at <= as_of:
            status, changed = event.to_status, event.recorded_at
    return status, changed


def remediation_metrics(inputs: MetricsInputs) -> AreaMetrics:
    """Finding status and owner assignment as of the window end, from recorded findings only."""
    window = inputs.window
    recorded = [f for f in inputs.findings if f.finding.reference_time <= window.end]
    if not recorded:
        return _empty(Area.REMEDIATION, "no_recorded_findings")
    digests = {f.finding.finding_id: finding_digest(f) for f in recorded}
    statuses = {f.finding.finding_id: _status_as_of(f, window.end) for f in recorded}
    open_ = [f for f in recorded if statuses[f.finding.finding_id][0] is FindingStatus.OPEN]
    open_digests = [digests[f.finding.finding_id] for f in open_]
    owners: Counter[str] = Counter(str(f.finding.owner_status) for f in open_)
    unknown = owners["unknown"]
    assigned = _ratio(
        "open_findings_with_assigned_owner",
        owners["assigned"],
        len(open_),
        "owner_state_unknown" if unknown else None,
        window,
        open_digests,
        unknown=unknown,
    )
    resolution = [
        _seconds(f.finding.reference_time, changed)
        for f in recorded
        for status, changed in [statuses[f.finding.finding_id]]
        if status is FindingStatus.RESOLVED and changed is not None and changed >= window.start
    ]
    resolved_digests = [
        digests[f.finding.finding_id]
        for f in recorded
        if statuses[f.finding.finding_id][0] is FindingStatus.RESOLVED
    ]
    all_digests = list(digests.values())
    return _area(
        Area.REMEDIATION,
        ratios=(assigned,),
        durations=(
            _durations("time_to_verified_remediation", resolution, window, resolved_digests),
        ),
        distributions=(
            _distribution(
                "findings_by_status",
                Counter(status.value for status, _ in statuses.values()),
                window,
                all_digests,
            ),
            _distribution(
                "open_findings_by_severity",
                Counter(f.finding.severity.value for f in open_),
                window,
                open_digests,
            ),
            _distribution("open_findings_by_owner_state", owners, window, open_digests),
        ),
    )


def _case_as_of(state: CaseState, as_of: datetime) -> tuple[CaseStatus, datetime | None]:
    status, closed_at = CaseStatus.OPEN, None
    for event in state.timeline:
        if event.kind is TimelineKind.STATUS_CHANGED and event.value and event.recorded_at <= as_of:
            status = CaseStatus(event.value)
            closed_at = event.recorded_at if status is CaseStatus.CLOSED else None
    return status, closed_at


def _closure_outcome(state: CaseState, as_of: datetime) -> str:
    confirmed = [
        (review.reviewed_at, verdict.determination.value)
        for verdict in state.verdicts
        for review in state.reviews
        if review.verdict_id == verdict.verdict_id
        and review.reviewed_at <= as_of
        and state.verdict_state(verdict.verdict_id) is VerdictState.CONFIRMED
    ]
    return max(confirmed)[1] if confirmed else "no_confirmed_verdict"


def case_metrics(inputs: MetricsInputs) -> AreaMetrics:
    """Cases opened in the window: closure, time to conclusion and confirmed outcomes."""
    window = inputs.window
    opened = [c for c in inputs.cases if window.start <= c.case.created_at < window.end]
    if not opened:
        return _empty(Area.CASES, "no_case_opened_in_window")
    digests = {c.case.case_id: case_digest(c) for c in opened}
    folded = {c.case.case_id: _case_as_of(c, window.end) for c in opened}
    closed = [c for c in opened if folded[c.case.case_id][0] is CaseStatus.CLOSED]
    closed_digests = [digests[c.case.case_id] for c in closed]
    outcomes = Counter(_closure_outcome(c, window.end) for c in closed)
    durations = [
        _seconds(c.case.created_at, closed_at)
        for c in closed
        for _, closed_at in [folded[c.case.case_id]]
        if closed_at is not None
    ]
    return _area(
        Area.CASES,
        ratios=(
            _ratio(
                "cases_closed_of_opened",
                len(closed),
                len(opened),
                None,
                window,
                list(digests.values()),
            ),
            _ratio(
                "closed_cases_with_confirmed_verdict",
                len(closed) - outcomes["no_confirmed_verdict"],
                len(closed),
                None,
                window,
                closed_digests,
            ),
        ),
        durations=(_durations("time_to_conclusion", durations, window, closed_digests),),
        distributions=(
            _distribution(
                "cases_by_status",
                Counter(status.value for status, _ in folded.values()),
                window,
                list(digests.values()),
            ),
            _distribution("closure_outcomes", outcomes, window, closed_digests),
        ),
    )


def compute_area(
    area: Area, inputs: MetricsInputs, *, clearance: Classification | None
) -> AreaMetrics:
    """``clearance`` is the caller's evidence clearance (``clearance_for(principal.roles)``)."""
    if area is Area.SOURCE_HEALTH:
        return source_health_metrics(inputs, clearance=clearance)
    if area is Area.ATTACK_TELEMETRY:
        return attack_telemetry_metrics(inputs)
    if area is Area.REMEDIATION:
        return remediation_metrics(inputs)
    return case_metrics(inputs)


def summary_digest(summary: MetricsSummary) -> str:
    return sha256_hex(summary.model_dump(mode="json", exclude={"digest"}))


def summarize(
    inputs: MetricsInputs,
    *,
    clearance: Classification | None,
    areas: Sequence[AreaMetrics] | None = None,
) -> MetricsSummary:
    """All areas in fixed order; ``areas`` lets a caller pass areas it computed under audit."""
    computed = (
        tuple(areas)
        if areas is not None
        else tuple(compute_area(a, inputs, clearance=clearance) for a in Area)
    )
    if [a.area for a in computed] != list(Area):
        raise ValueError("summary needs every area in order")
    summary = MetricsSummary(tenant_id=inputs.tenant_id, window=inputs.window, areas=computed)
    return summary.model_copy(update={"digest": summary_digest(summary)})
