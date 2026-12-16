"""ENG-038 per-technique ATT&CK assurance view built on ENG-022 applicability (DET-002/003).

For each ATT&CK Enterprise 20.1 technique or sub-technique that an assessed use case names, the
states are kept separate: the ATT&CK mapping, telemetry suitability (from the ENG-022 data
states, which carry the ENG-021 field quality), configuration and testing. Configuration and
testing are ``not_assessed`` in P1 because no such evidence exists, so the assurance state is
never established: telemetry suitability alone is never reported as a claim about technique
detection. Denominators are explicit and unknown when the inventory is partial. Pure and
deterministic; no I/O, clock or randomness.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from enum import StrEnum
from typing import Final
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from cdos.detection.applicability import (
    ApplicabilityAssessment,
    DataState,
    EvidenceState,
    seal_digest,
)
from cdos.knowledge.attack import ATTACK_ENTERPRISE_VERSION, AttackKnowledge

EVALUATOR_VERSION: Final = "eng038-coverage-1"
LIMITATIONS: Final = (
    "Telemetry suitability only; configuration and testing are not assessed, so no technique "
    "has established assurance.",
    "Telemetry states come from sampled field quality (ENG-021) through ENG-022 use cases; no "
    "population inference.",
    "A technique is listed only when an assessed use case names it; unlisted techniques are "
    "unknown, not absent.",
    "Telemetry evidence is never transferred from a revoked technique to its replacement.",
)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class CoverageErrorCode(StrEnum):
    ASSESSMENT_UNSEALED = "assessment_unsealed"
    UNSUPPORTED_ATTACK_VERSION = "unsupported_attack_version"


class CoverageError(ValueError):
    def __init__(self, code: CoverageErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


class TechniqueStatus(StrEnum):
    CURRENT = "current"
    REVOKED = "revoked"
    DEPRECATED = "deprecated"
    UNKNOWN = "unknown"


class MappingState(StrEnum):
    MAPPED = "mapped"
    INACTIVE_MAPPING = "inactive_mapping"
    UNKNOWN_TECHNIQUE = "unknown_technique"


class TelemetryState(StrEnum):
    ADEQUATE = "telemetry_adequate"
    PARTIAL = "telemetry_partial"
    UNKNOWN = "telemetry_unknown"
    INSUFFICIENT = "telemetry_insufficient"
    NOT_APPLICABLE = "not_applicable"


class AssuranceState(StrEnum):
    ESTABLISHED = "established"
    """Requires adequate telemetry plus configuration and test evidence; unreachable in P1."""
    NOT_ESTABLISHED = "not_established"


_FROM_DATA: Final = {
    DataState.DATA_APPLICABLE: TelemetryState.ADEQUATE,
    DataState.DATA_PARTIAL: TelemetryState.PARTIAL,
    DataState.DATA_UNKNOWN: TelemetryState.UNKNOWN,
    DataState.DATA_INSUFFICIENT: TelemetryState.INSUFFICIENT,
    DataState.NOT_APPLICABLE: TelemetryState.NOT_APPLICABLE,
}
_PRECEDENCE: Final = (
    TelemetryState.ADEQUATE,
    TelemetryState.PARTIAL,
    TelemetryState.UNKNOWN,
    TelemetryState.INSUFFICIENT,
    TelemetryState.NOT_APPLICABLE,
)


class TechniqueAssurance(_Frozen):
    technique_id: str
    name: str | None
    is_subtechnique: bool
    tactics: tuple[str, ...]
    status: TechniqueStatus
    replacement_id: str | None
    mapping: MappingState
    use_cases: tuple[str, ...]
    telemetry: TelemetryState
    telemetry_by_use_case: dict[str, str]
    configured: EvidenceState = EvidenceState.NOT_ASSESSED
    tested: EvidenceState = EvidenceState.NOT_ASSESSED
    assurance: AssuranceState
    assurance_gaps: tuple[str, ...]


class Fraction(_Frozen):
    numerator: int
    denominator: int | None
    """None when the source inventory is incomplete: the denominator is unknown."""


class AssuranceSummary(_Frozen):
    attack_current_techniques: int
    techniques_listed: int
    mapped_current: int
    inactive_mappings: int
    by_telemetry: dict[str, int]
    telemetry_adequate_of_mapped: Fraction
    configured_assessed: int
    tested_assessed: int
    assurance_established: int
    inventory_complete: bool


class TenantAttackAssurance(_Frozen):
    tenant_id: UUID
    evaluator: str = EVALUATOR_VERSION
    attack_version: str
    applicability_evaluator: str
    applicability_digest: str
    techniques: tuple[TechniqueAssurance, ...]
    summary: AssuranceSummary
    limitations: tuple[str, ...] = LIMITATIONS
    digest: str = ""


def _digest(payload: object) -> str:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode()).hexdigest()


def assurance_digest(view: TenantAttackAssurance) -> str:
    return _digest(view.model_dump(mode="json", exclude={"digest"}))


def assurance_state(
    telemetry: TelemetryState, configured: EvidenceState, tested: EvidenceState
) -> tuple[AssuranceState, tuple[str, ...]]:
    """Established only with adequate telemetry and configuration and test evidence."""
    gaps: list[str] = []
    if telemetry is not TelemetryState.ADEQUATE:
        gaps.append(f"telemetry:{telemetry.value}")
    if configured is EvidenceState.NOT_ASSESSED:
        gaps.append("configuration_evidence_absent")
    if tested is EvidenceState.NOT_ASSESSED:
        gaps.append("test_evidence_absent")
    state = AssuranceState.NOT_ESTABLISHED if gaps else AssuranceState.ESTABLISHED
    return state, tuple(gaps)


def build_attack_assurance(
    assessment: ApplicabilityAssessment, attack: AttackKnowledge
) -> TenantAttackAssurance:
    if assessment.assessment_digest != seal_digest(assessment):
        raise CoverageError(CoverageErrorCode.ASSESSMENT_UNSEALED)
    if (
        attack.source.version != ATTACK_ENTERPRISE_VERSION
        or assessment.attack_version != ATTACK_ENTERPRISE_VERSION
    ):
        raise CoverageError(CoverageErrorCode.UNSUPPORTED_ATTACK_VERSION)
    by_id = {t.id: t for t in attack.techniques}
    per_technique: dict[str, dict[str, DataState]] = {}
    for use_case in assessment.use_cases:
        for technique_id in use_case.attack.techniques:
            per_technique.setdefault(technique_id, {})[use_case.use_case_id] = use_case.data_state
    items: list[TechniqueAssurance] = []
    for technique_id in sorted(per_technique):
        states = dict(sorted(per_technique[technique_id].items()))
        telemetry = next(s for s in _PRECEDENCE if any(_FROM_DATA[d] is s for d in states.values()))
        technique = by_id.get(technique_id)
        if technique is None:
            status, mapping = TechniqueStatus.UNKNOWN, MappingState.UNKNOWN_TECHNIQUE
        elif technique.revoked:
            status, mapping = TechniqueStatus.REVOKED, MappingState.INACTIVE_MAPPING
        elif technique.deprecated:
            status, mapping = TechniqueStatus.DEPRECATED, MappingState.INACTIVE_MAPPING
        else:
            status, mapping = TechniqueStatus.CURRENT, MappingState.MAPPED
        configured = tested = EvidenceState.NOT_ASSESSED
        state, gaps = assurance_state(telemetry, configured, tested)
        if mapping is not MappingState.MAPPED:
            gaps = (f"mapping:{mapping.value}", *gaps)
        items.append(
            TechniqueAssurance(
                technique_id=technique_id,
                name=technique.name if technique else None,
                is_subtechnique=technique.is_subtechnique if technique else "." in technique_id,
                tactics=technique.tactics if technique else (),
                status=status,
                replacement_id=technique.revoked_by if technique else None,
                mapping=mapping,
                use_cases=tuple(states),
                telemetry=telemetry,
                telemetry_by_use_case={k: _FROM_DATA[v].value for k, v in states.items()},
                configured=configured,
                tested=tested,
                assurance=state,
                assurance_gaps=gaps,
            )
        )
    complete = assessment.summary.in_scope_sources is not None
    mapped = [i for i in items if i.mapping is MappingState.MAPPED]
    view = TenantAttackAssurance(
        tenant_id=assessment.tenant_id,
        attack_version=ATTACK_ENTERPRISE_VERSION,
        applicability_evaluator=assessment.evaluator,
        applicability_digest=assessment.assessment_digest,
        techniques=tuple(items),
        summary=AssuranceSummary(
            attack_current_techniques=len(attack.current_techniques()),
            techniques_listed=len(items),
            mapped_current=len(mapped),
            inactive_mappings=sum(i.mapping is MappingState.INACTIVE_MAPPING for i in items),
            by_telemetry=dict(sorted(Counter(i.telemetry.value for i in items).items())),
            telemetry_adequate_of_mapped=Fraction(
                numerator=sum(i.telemetry is TelemetryState.ADEQUATE for i in mapped),
                denominator=len(mapped) if complete else None,
            ),
            configured_assessed=0,
            tested_assessed=0,
            assurance_established=sum(i.assurance is AssuranceState.ESTABLISHED for i in items),
            inventory_complete=complete,
        ),
    )
    return view.model_copy(update={"digest": assurance_digest(view)})


class AssuranceStore:
    """Server-configured, read-only per-tenant views built from sealed ENG-022 assessments.

    Lookup is by the caller's tenant only; there is no way to address another tenant's view.
    """

    def __init__(
        self, assessments: Sequence[ApplicabilityAssessment], attack: AttackKnowledge
    ) -> None:
        views: dict[UUID, TenantAttackAssurance] = {}
        for assessment in assessments:
            if assessment.tenant_id in views:
                raise ValueError("one assessment per tenant")
            views[assessment.tenant_id] = build_attack_assurance(assessment, attack)
        self._views = views

    def for_tenant(self, tenant_id: UUID) -> TenantAttackAssurance | None:
        view = self._views.get(tenant_id)
        return view if view is not None and view.tenant_id == tenant_id else None
