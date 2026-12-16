"""Deterministic finding generator over sealed ENG-014 health assessments.

Inputs are sealed ``assessment_output`` evidence (integrity-verified, unredacted, same tenant
and exact scope window), the inventory population for owners and the coverage denominator, and
catalog review statuses of the mappings the assessments used. No model, clock or random value
is involved: the same inputs give the same findings in the same order with the same IDs.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, ValidationError

from cdos.catalog import ReviewStatus
from cdos.evidence.models import (
    EvidenceKind,
    RedactionState,
    SealedEvidence,
    sha256_hex,
    verify_integrity,
)
from cdos.findings.models import (
    SEVERITY_RULE,
    Finding,
    FindingKind,
    FindingProvenance,
    finding_id_for,
)
from cdos.health import (
    AxisName,
    AxisState,
    HealthAssessment,
    HealthWindow,
    assessment_digest,
    compute_coverage,
)
from cdos.health.evaluator import HealthInputError
from cdos.inventory.models import OwnerStatus, SourceRecord

ASSESSMENT_FORMAT = "cdos.health.assessment/v1"
GENERATOR_LIMITATIONS = (
    "Findings describe telemetry gaps for this synthetic scope and window only.",
    "The absence of a finding is not evidence that a gap or an attack is absent.",
    "Severity is a fixed triage label per finding kind, not a risk or threat rating.",
)
MAX_ASSESSMENTS = 100


class FindingInputError(ValueError):
    """Fixed, non-reflective rejection of generator inputs."""

    def __init__(self) -> None:
        super().__init__("Finding inputs are invalid.")


class FindingScope(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    window: HealthWindow
    source_ids: tuple[UUID, ...] | None = None
    """None means every source in the supplied inventory population."""


class _Loaded(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", arbitrary_types_allowed=True)

    assessment: HealthAssessment
    evidence_id: UUID
    digest: str


def load_assessment(record: SealedEvidence, tenant_id: UUID) -> HealthAssessment:
    """Rebuild an assessment from sealed evidence; any doubt about the record fails closed."""
    if (
        record.kind is not EvidenceKind.ASSESSMENT_OUTPUT
        or record.tenant_id != tenant_id
        or record.redaction_state is not RedactionState.NOT_REDACTED
        or not verify_integrity(record)
    ):
        raise FindingInputError()
    content = dict(record.content)
    if content.pop("record_format", None) != ASSESSMENT_FORMAT:
        raise FindingInputError()
    try:
        assessment = HealthAssessment.model_validate(content)
    except ValidationError:
        raise FindingInputError() from None
    if assessment.tenant_id != tenant_id or assessment_digest(assessment) != record.content_digest:
        raise FindingInputError()
    return assessment


def assessment_set_key(digests: Sequence[str]) -> str:
    """Stable key of the exact assessment set a scope-level finding was computed over."""
    return sha256_hex(sorted(set(digests)))


def population_scope_key(source_ids: Sequence[UUID] | None) -> str:
    """Stable key of the source population scope (``all`` when unrestricted)."""
    return "all" if source_ids is None else sha256_hex(sorted({str(s) for s in source_ids}))


def _provenance(items: Sequence[_Loaded], single: HealthAssessment | None) -> FindingProvenance:
    ordered = sorted(items, key=lambda item: item.digest)
    versions = single.versions if single is not None else None
    evaluators = sorted({item.assessment.versions.evaluator for item in items})
    return FindingProvenance(
        evaluator=",".join(evaluators),
        profile_id=versions.profile_id if versions else None,
        profile_revision=versions.profile_revision if versions else None,
        profile_digest=versions.profile_digest if versions else None,
        mapping_id=versions.mapping_id if versions else None,
        mapping_revision=versions.mapping_revision if versions else None,
        mapping_digest=versions.mapping_digest if versions else None,
        schema_version=versions.schema_version if versions else None,
        assessment_digests=tuple(item.digest for item in ordered),
        evidence_ids=tuple(item.evidence_id for item in ordered),
    )


def _finding(
    scope: FindingScope,
    kind: FindingKind,
    *,
    loaded: Sequence[_Loaded],
    single: HealthAssessment | None,
    owner: tuple[str, UUID | None],
    subject: str,
    rationale: str,
    facts: dict[str, int | str | None],
) -> Finding:
    limitations: tuple[str, ...] = GENERATOR_LIMITATIONS
    if single is not None:
        limitations = (*single.limitations, *GENERATOR_LIMITATIONS)
    values: dict[str, Any] = {
        "tenant_id": scope.tenant_id,
        "kind": kind,
        "severity": SEVERITY_RULE[kind],
        "window_start": scope.window.start,
        "window_end": scope.window.end,
        "reference_time": scope.window.reference_time,
        "source_id": single.source_id if single is not None else None,
        "owner_status": owner[0],
        "owner_id": owner[1],
        "subject": subject,
        "rationale": rationale,
        "facts": facts,
        "limitations": limitations,
        "provenance": _provenance(loaded, single),
    }
    probe = Finding.model_construct(**values, finding_id=UUID(int=0))
    return Finding.model_validate(
        values | {"finding_id": finding_id_for(probe.model_dump(mode="json"))}
    )


def _owner(source: SourceRecord | None) -> tuple[str, UUID | None]:
    if source is None:
        return ("unknown", None)
    if source.owner_status is OwnerStatus.ASSIGNED:
        return ("assigned", source.owner_id)
    return ("unassigned", None)


def _per_source(
    scope: FindingScope,
    item: _Loaded,
    source: SourceRecord | None,
    mapping_status: Mapping[tuple[str, int], ReviewStatus],
) -> list[Finding]:
    a = item.assessment
    owner = _owner(source)
    found: list[Finding] = []

    def add(kind: FindingKind, subject: str, rationale: str, **facts: int | str | None) -> None:
        found.append(
            _finding(
                scope,
                kind,
                loaded=(item,),
                single=a,
                owner=owner,
                subject=subject,
                rationale=rationale,
                facts=dict(facts),
            )
        )

    if a.axis(AxisName.APPLICABLE).state is AxisState.NO:
        return found  # out of scope or not applicable: no telemetry expectation exists
    observed = a.axis(AxisName.OBSERVED)
    if observed.state is AxisState.NO:
        add(
            FindingKind.SOURCE_NOT_OBSERVED_VERIFIED_ZERO,
            "source",
            "A complete query of the accessible in-scope data returned zero matching events "
            "for this source in the window, although the source is expected to emit telemetry.",
            observed_reason=observed.reason.value,
        )
    elif observed.state is AxisState.UNKNOWN:
        add(
            FindingKind.SOURCE_OBSERVATION_UNKNOWN,
            "source",
            "Observation of this source could not be verified in the window; this is an "
            "explicit unknown, not verified absence.",
            observed_reason=observed.reason.value,
            unobserved_reason=a.unobserved_reason,
        )
    metrics = a.observed
    if metrics is not None:
        for field in metrics.fields:
            if field.defect:
                add(
                    FindingKind.FIELD_REQUIRED_MISSING,
                    f"field:{field.path}"[:120],
                    "A required profile field was missing, null, empty or invalid in assessed "
                    "events for this source.",
                    path=field.path[:200],
                    assessed=field.assessed,
                    missing=field.missing,
                    explicit_null=field.explicit_null,
                    empty=field.empty,
                    invalid=field.invalid,
                )
        tq = metrics.time_quality
        defects = {
            "invalid_timestamp": tq.invalid_timestamp,
            "ambiguous_timezone": tq.ambiguous_timezone,
            "missing_event_time": tq.missing_event_time,
            "receipt_before_event": tq.receipt_before_event,
            "late": tq.late,
        }
        if any(defects.values()):
            add(
                FindingKind.TIME_QUALITY_DEFECT,
                "time",
                "Event time quality defects were measured in assessed events for this source.",
                late_threshold_seconds=tq.late_threshold_seconds,
                **defects,
            )
        if tq.stale is AxisState.YES:
            add(
                FindingKind.STALE_AGAINST_CADENCE,
                "cadence",
                "The most recent event for this source is older than its declared cadence "
                "allows at the reference time.",
                stale_reason=tq.stale_reason,
                last_seen=metrics.last_seen.isoformat() if metrics.last_seen else None,
            )
    if owner[0] == "unassigned":
        add(
            FindingKind.OWNERSHIP_UNASSIGNED,
            "owner",
            "The inventory records no assigned owner for this source, so gap remediation has "
            "no accountable party.",
        )
    versions = a.versions
    if versions.mapping_id is not None and versions.mapping_revision is not None:
        status = mapping_status.get((versions.mapping_id, versions.mapping_revision))
        if status is not ReviewStatus.APPROVED:
            add(
                FindingKind.MAPPING_CANDIDATE_UNREVIEWED,
                "mapping",
                "The assessment used a mapping revision that is not approved in the catalog; "
                "normalized field semantics are unreviewed.",
                mapping_status=status.value if status is not None else "unknown",
            )
    return found


def generate_findings(
    *,
    scope: FindingScope,
    assessments: Sequence[SealedEvidence],
    inventory: Sequence[SourceRecord] | None,
    inventory_truncated: bool = False,
    mapping_status: Mapping[tuple[str, int], ReviewStatus],
) -> tuple[Finding, ...]:
    if not assessments or len(assessments) > MAX_ASSESSMENTS:
        raise FindingInputError()
    window = scope.window
    loaded: list[_Loaded] = []
    seen: set[UUID] = set()
    for record in assessments:
        assessment = load_assessment(record, scope.tenant_id)
        if (assessment.window_start, assessment.window_end, assessment.reference_time) != (
            window.start,
            window.end,
            window.reference_time,
        ):
            raise FindingInputError()
        if scope.source_ids is not None and assessment.source_id not in scope.source_ids:
            raise FindingInputError()
        if assessment.source_id in seen:
            raise FindingInputError()
        seen.add(assessment.source_id)
        loaded.append(
            _Loaded(
                assessment=assessment, evidence_id=record.evidence_id, digest=record.content_digest
            )
        )
    population: list[SourceRecord] | None = None
    sources: dict[UUID, SourceRecord] = {}
    if inventory is not None:
        if any(record.tenant_id != scope.tenant_id for record in inventory):
            raise FindingInputError()
        population = [
            record
            for record in inventory
            if scope.source_ids is None or record.source_id in scope.source_ids
        ]
        sources = {record.source_id: record for record in population}

    findings: list[Finding] = []
    for item in loaded:
        findings.extend(
            _per_source(scope, item, sources.get(item.assessment.source_id), mapping_status)
        )
    try:
        coverage = compute_coverage(
            scope.tenant_id,
            population,
            window=window,
            truncated=inventory_truncated,
            assessments=[item.assessment for item in loaded],
        )
    except HealthInputError:
        raise FindingInputError() from None
    if coverage.eligible is None or coverage.observed.numerator < coverage.eligible:
        rationale = (
            "The eligible source population is not known, so coverage has no verified "
            "denominator for this scope."
            if coverage.eligible is None
            else "Fewer eligible sources were verified as observed than the known eligible "
            "population in this scope and window."
        )
        findings.append(
            _finding(
                scope,
                FindingKind.COVERAGE_GAP,
                loaded=loaded,
                single=None,
                owner=("unknown", None),
                subject="scope",
                rationale=rationale,
                facts={
                    "population_reason": coverage.population_reason,
                    "eligible": coverage.eligible,
                    "observed": coverage.observed.numerator,
                    "not_observed": coverage.not_observed,
                    "unknown": coverage.unknown,
                    "eligibility_unknown": coverage.eligibility_unknown,
                    "assessment_set": assessment_set_key([item.digest for item in loaded]),
                    "population_scope": population_scope_key(scope.source_ids),
                },
            )
        )
    return tuple(sorted(findings, key=lambda f: (f.kind.value, str(f.source_id or ""), f.subject)))
