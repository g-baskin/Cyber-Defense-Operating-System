"""ENG-022 versioned detection-applicability assessment (DET-001 P1 portion; V13, S11).

For one tenant, every eligible use case (ENG-020) is checked against the tenant's reviewed scope
and inventoried sources: each required semantic role must be provided by an in-scope source
through an approved profile and mapping revision that projects the expected OCSF attribute, and
its observed sample quality comes from the ENG-021 classification matrix.

The result is a statement about *data suitability only*. ATT&CK mapping, data suitability,
configuration and testing are separate states; configuration and testing are always
``not_assessed`` in P1 because no configuration or test evidence exists. A source that is not
inventoried, lacks quality evidence or sits on an unapproved revision makes the data state
``unknown``; it is never reported as verified absence. Pure: no I/O, clock or randomness.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from datetime import date, datetime
from enum import Enum, StrEnum
from typing import Final
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_serializer

from cdos.catalog.models import MappingVersion, ProfileVersion, ReviewStatus, SemanticRole
from cdos.catalog.store import Catalog
from cdos.detection.usecases import (
    DetectionUseCase,
    Environment,
    Necessity,
    UseCaseLibrary,
    library_digest,
)
from cdos.health.quality import CLASSIFIER_VERSION, DataQuality, FieldClass
from cdos.inventory.models import Eligibility, Resolution, SourceRecord
from cdos.knowledge.attack import (
    ATTACK_ENTERPRISE_VERSION,
    AttackKnowledge,
    InactiveTechniqueError,
    UnknownTechniqueError,
)
from cdos.schema.ocsf import OCSF_VERSION

EVALUATOR_VERSION: Final = "eng022-applicability-1"
_PRECISION_RANK: Final = {"second": 0, "millisecond": 1, "microsecond": 2}
LIMITATIONS: Final = (
    "Data suitability only: no statement that any detection is configured, works or has been "
    "validated.",
    "Field quality is measured over the assessed sample rows only; no population inference.",
    "Maximum clock skew from the use case is not measured; only declared timezone and precision "
    "are checked.",
    "Sources outside the inventory or without quality evidence leave the data state unknown.",
)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ApplicabilityErrorCode(StrEnum):
    CROSS_TENANT_INPUT = "cross_tenant_input"
    DUPLICATE_SOURCE = "duplicate_source"
    EVIDENCE_PIN_MISMATCH = "evidence_pin_mismatch"
    UNSUPPORTED_ATTACK_VERSION = "unsupported_attack_version"


class ApplicabilityError(ValueError):
    def __init__(self, code: ApplicabilityErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


class AttackState(StrEnum):
    MAPPED = "mapped"
    INACTIVE_TECHNIQUE = "inactive_technique"
    UNKNOWN_TECHNIQUE = "unknown_technique"


class DataState(StrEnum):
    DATA_APPLICABLE = "data_applicable"
    DATA_PARTIAL = "data_partial"
    DATA_INSUFFICIENT = "data_insufficient"
    DATA_UNKNOWN = "data_unknown"
    NOT_APPLICABLE = "not_applicable"


class RoleState(StrEnum):
    PRESENT_VALID = "present_valid"
    PARTIAL = "partial"
    UNKNOWN = "unknown"
    NOT_PRESENT_IN_SAMPLE = "not_present_in_sample"
    NOT_PROJECTED = "not_projected"
    TIME_QUALITY_INSUFFICIENT = "time_quality_insufficient"
    NO_IN_SCOPE_SOURCE = "no_in_scope_source"


class EvidenceState(StrEnum):
    NOT_ASSESSED = "not_assessed"


_ROLE_ORDER: Final = (
    RoleState.PRESENT_VALID,
    RoleState.PARTIAL,
    RoleState.UNKNOWN,
    RoleState.NOT_PRESENT_IN_SAMPLE,
    RoleState.TIME_QUALITY_INSUFFICIENT,
    RoleState.NOT_PROJECTED,
)
_INSUFFICIENT: Final = frozenset(
    {
        RoleState.NOT_PRESENT_IN_SAMPLE,
        RoleState.NOT_PROJECTED,
        RoleState.TIME_QUALITY_INSUFFICIENT,
    }
)


class TenantScope(_Frozen):
    """Reviewed scope for the tenant: environments in scope and inventory completeness."""

    tenant_id: UUID
    environments: frozenset[Environment]
    inventory_complete: bool
    scope_ref: str = Field(min_length=1, max_length=200)

    @field_serializer("environments")
    def _sorted(self, value: frozenset[Environment]) -> list[str]:
        return sorted(e.value for e in value)


class SourceInput(_Frozen):
    """One inventoried source, its reviewed environments and its ENG-021 quality evidence."""

    source: SourceRecord
    environments: frozenset[Environment]
    mapping_id: str | None = Field(default=None, min_length=1, max_length=100)
    mapping_revision: int | None = Field(default=None, ge=1)
    """The exact mapping ID and revision used for the quality evidence; both are required."""

    @field_serializer("environments")
    def _sorted(self, value: frozenset[Environment]) -> list[str]:
        return sorted(e.value for e in value)

    quality: DataQuality | None = None
    quality_ref: str | None = Field(default=None, max_length=200)


class SourceSupport(_Frozen):
    source_id: UUID
    state: RoleState
    present: int | None
    denominator: int | None
    reason: str | None


class RoleAssessment(_Frozen):
    event_family: str
    role: str
    ocsf_attribute: str
    necessity: str
    state: RoleState
    sources: tuple[SourceSupport, ...]


class AttackMapping(_Frozen):
    state: AttackState
    attack_version: str
    techniques: tuple[str, ...]
    inactive: dict[str, str | None]
    """Inactive technique ID to its ATT&CK replacement (None when ATT&CK names none)."""


class UseCaseApplicability(_Frozen):
    use_case_id: str
    revision: int
    content_digest: str
    use_case_status: str
    attack: AttackMapping
    data_state: DataState
    data_reason: str
    configured: EvidenceState = EvidenceState.NOT_ASSESSED
    configured_reason: str = "no_configuration_evidence_in_p1"
    tested: EvidenceState = EvidenceState.NOT_ASSESSED
    tested_reason: str = "no_test_evidence_in_p1"
    roles: tuple[RoleAssessment, ...]


class InputDigests(_Frozen):
    library: str
    scope: str
    catalog: dict[str, str]
    quality: dict[str, str | None]


class Summary(_Frozen):
    use_cases_assessed: int
    excluded: dict[str, str]
    by_data_state: dict[str, int]
    by_attack_state: dict[str, int]
    in_scope_sources: int | None
    """None when the inventory is incomplete: the source denominator is unknown."""


class ApplicabilityAssessment(_Frozen):
    tenant_id: UUID
    evaluator: str = EVALUATOR_VERSION
    attack_version: str
    ocsf_version: str
    quality_classifier: str = CLASSIFIER_VERSION
    library_id: str
    library_version: str
    candidates_included: bool
    inputs: InputDigests
    use_cases: tuple[UseCaseApplicability, ...]
    summary: Summary
    limitations: tuple[str, ...] = LIMITATIONS
    assessment_digest: str = ""


def _canonical(value: object) -> object:
    """JSON-ready value with every set/frozenset sorted, so digests never depend on hash order."""
    if isinstance(value, BaseModel):
        return _canonical(value.model_dump(mode="python"))
    if isinstance(value, dict):
        return {str(_canonical(k)): _canonical(v) for k, v in value.items()}
    if isinstance(value, set | frozenset):
        items = [_canonical(v) for v in value]
        return sorted(items, key=lambda v: json.dumps(v, sort_keys=True, ensure_ascii=False))
    if isinstance(value, list | tuple):
        return [_canonical(v) for v in value]
    if isinstance(value, Enum):
        return _canonical(value.value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime | date):
        return value.isoformat()
    return value


def _digest(payload: object) -> str:
    data = json.dumps(
        _canonical(payload), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(data.encode()).hexdigest()


def seal_digest(assessment: ApplicabilityAssessment) -> str:
    return _digest(assessment.model_dump(mode="json", exclude={"assessment_digest"}))


def _eligible_status(status: ReviewStatus, allow_candidates: bool) -> bool:
    return status is ReviewStatus.APPROVED or (
        allow_candidates and status is ReviewStatus.CANDIDATE
    )


class _Bound(_Frozen):
    """A source resolved to its catalog revisions (or the reason it could not be)."""

    item: SourceInput
    family: str | None
    """Event family from the catalog, even for an unapproved revision; None if not found."""
    profile: ProfileVersion | None
    mapping: MappingVersion | None
    reason: str | None


def _bind(item: SourceInput, catalog: Catalog, allow_candidates: bool) -> _Bound:
    source = item.source
    try:
        profile = catalog.get("profile", source.profile_id, source.profile_revision)
    except Exception:  # noqa: BLE001 - any lookup failure is an unknown, never a pass
        return _Bound(
            item=item, family=None, profile=None, mapping=None, reason="profile_not_in_catalog"
        )
    if not isinstance(profile, ProfileVersion):  # pragma: no cover - kind-keyed lookup
        return _Bound(item=item, family=None, profile=None, mapping=None, reason="profile_kind")
    family = profile.event_family.value
    status = catalog.status_of("profile", source.profile_id, source.profile_revision)
    if not _eligible_status(status, allow_candidates):
        return _Bound(
            item=item, family=family, profile=None, mapping=None, reason="profile_not_approved"
        )
    if item.mapping_id is None or item.mapping_revision is None:
        # Never pick a mapping implicitly: several chains can share a revision number.
        return _Bound(
            item=item, family=family, profile=profile, mapping=None, reason="mapping_not_declared"
        )
    try:
        mapping = catalog.get("mapping", item.mapping_id, item.mapping_revision)
    except Exception:  # noqa: BLE001 - an unresolvable pin is unknown, never a pass
        return _Bound(
            item=item, family=family, profile=profile, mapping=None, reason="mapping_not_in_catalog"
        )
    if not isinstance(mapping, MappingVersion) or (
        mapping.profile_id,
        mapping.profile_revision,
    ) != (profile.profile_id, profile.revision):
        return _Bound(
            item=item, family=family, profile=profile, mapping=None, reason="mapping_not_pinned"
        )
    mapping_status = catalog.status_of("mapping", mapping.mapping_id, mapping.revision)
    if not _eligible_status(mapping_status, allow_candidates):
        return _Bound(
            item=item, family=family, profile=profile, mapping=None, reason="mapping_not_approved"
        )
    return _Bound(item=item, family=family, profile=profile, mapping=mapping, reason=None)


def _time_ok(profile: ProfileVersion, minimum: str) -> bool:
    for field in profile.fields:
        if field.semantic_role is SemanticRole.EVENT_TIME and field.timestamp is not None:
            semantics = field.timestamp
            if semantics.timezone in ("unknown", "device_local"):
                return False
            rank = _PRECISION_RANK.get(semantics.precision)
            return rank is not None and rank >= _PRECISION_RANK[minimum]
    return False


def _support(
    bound: _Bound, role: SemanticRole, attribute: str, min_precision: str
) -> SourceSupport:
    sid = bound.item.source.source_id
    if bound.profile is None or bound.mapping is None:
        return SourceSupport(
            source_id=sid,
            state=RoleState.UNKNOWN,
            present=None,
            denominator=None,
            reason=bound.reason,
        )
    field = next((f for f in bound.profile.fields if f.semantic_role is role), None)
    if field is None:
        return SourceSupport(
            source_id=sid,
            state=RoleState.NOT_PROJECTED,
            present=None,
            denominator=None,
            reason="role_not_in_profile",
        )
    projected = any(
        m.native_path == field.path and m.target_attribute == attribute
        for m in bound.mapping.field_mappings
    )
    if not projected:
        return SourceSupport(
            source_id=sid,
            state=RoleState.NOT_PROJECTED,
            present=None,
            denominator=None,
            reason="attribute_not_projected_by_mapping",
        )
    if role is SemanticRole.EVENT_TIME and not _time_ok(bound.profile, min_precision):
        return SourceSupport(
            source_id=sid,
            state=RoleState.TIME_QUALITY_INSUFFICIENT,
            present=None,
            denominator=None,
            reason="declared_time_semantics_below_minimum",
        )
    quality = bound.item.quality
    if quality is None:
        return SourceSupport(
            source_id=sid,
            state=RoleState.UNKNOWN,
            present=None,
            denominator=None,
            reason="no_quality_evidence",
        )
    counts = next((c.counts for c in quality.fields if c.path == field.path), None)
    if counts is None:
        return SourceSupport(
            source_id=sid,
            state=RoleState.UNKNOWN,
            present=None,
            denominator=None,
            reason="field_not_in_quality_evidence",
        )
    not_applicable = counts.get(FieldClass.MISSING_CONDITIONAL_NOT_APPLICABLE.value, 0)
    denominator = sum(counts.values()) - not_applicable
    present = counts.get(FieldClass.PRESENT_VALID.value, 0)
    undetermined = counts.get(FieldClass.UNKNOWN.value, 0)
    if denominator <= 0:
        state, reason = RoleState.UNKNOWN, "no_applicable_records_assessed"
    elif undetermined == denominator:
        # Every observation is a missing value whose applicability could not be decided:
        # that is not evidence the data is absent.
        state, reason = RoleState.UNKNOWN, "applicability_undetermined"
    elif present == denominator:
        state, reason = RoleState.PRESENT_VALID, None
    elif present == 0:
        state, reason = RoleState.NOT_PRESENT_IN_SAMPLE, None
    else:
        state, reason = RoleState.PARTIAL, None
    return SourceSupport(
        source_id=sid, state=state, present=present, denominator=denominator, reason=reason
    )


def _attack(use_case: DetectionUseCase, attack: AttackKnowledge) -> AttackMapping:
    inactive: dict[str, str | None] = {}
    unknown = False
    for technique_id in use_case.techniques:
        try:
            attack.technique(technique_id)
        except InactiveTechniqueError as exc:
            inactive[technique_id] = exc.replacement_id
        except UnknownTechniqueError:
            unknown = True
    state = (
        AttackState.UNKNOWN_TECHNIQUE
        if unknown
        else AttackState.INACTIVE_TECHNIQUE
        if inactive
        else AttackState.MAPPED
    )
    return AttackMapping(
        state=state,
        attack_version=ATTACK_ENTERPRISE_VERSION,
        techniques=use_case.techniques,
        inactive=dict(sorted(inactive.items())),
    )


def _assess_use_case(
    use_case: DetectionUseCase,
    scope: TenantScope,
    bound: Sequence[_Bound],
    attack: AttackKnowledge,
) -> UseCaseApplicability:
    environments = set(use_case.applicability.environments)
    mapping = _attack(use_case, attack)
    roles: list[RoleAssessment] = []
    common = {
        "use_case_id": use_case.use_case_id,
        "revision": use_case.revision,
        "content_digest": use_case.content_digest,
        "use_case_status": use_case.review.status.value,
        "attack": mapping,
    }
    if not environments & scope.environments:
        return UseCaseApplicability(
            **common,  # type: ignore[arg-type]
            data_state=DataState.NOT_APPLICABLE,
            data_reason="environment_outside_reviewed_scope",
            roles=(),
        )
    required: list[RoleState] = []
    unknown_reasons: set[str | None] = set()
    for family in use_case.data:
        # A source whose profile is missing from the catalog may belong to any family: unknown.
        candidates = [
            b
            for b in bound
            if b.item.environments & environments and b.family in (None, family.event_family.value)
        ]
        for requirement in family.fields:
            supports = tuple(
                _support(
                    b,
                    requirement.role,
                    requirement.ocsf_attribute,
                    use_case.minimum_time_quality.min_precision,
                )
                for b in sorted(candidates, key=lambda b: str(b.item.source.source_id))
            )
            if supports:
                state = next(s for s in _ROLE_ORDER if any(x.state is s for x in supports))
            else:
                state = RoleState.NO_IN_SCOPE_SOURCE
            roles.append(
                RoleAssessment(
                    event_family=family.event_family.value,
                    role=requirement.role.value,
                    ocsf_attribute=requirement.ocsf_attribute,
                    necessity=requirement.necessity.value,
                    state=state,
                    sources=supports,
                )
            )
            if requirement.necessity is Necessity.REQUIRED:
                required.append(state)
                if state is RoleState.UNKNOWN:
                    unknown_reasons.update(x.reason for x in supports if x.state is state)
    if any(s in _INSUFFICIENT for s in required):
        data_state, reason = DataState.DATA_INSUFFICIENT, "required_role_not_provided"
    elif RoleState.NO_IN_SCOPE_SOURCE in required:
        data_state, reason = DataState.DATA_UNKNOWN, "no_in_scope_source_for_required_family"
    elif RoleState.UNKNOWN in required:
        reason = (
            "applicability_undetermined"
            if unknown_reasons == {"applicability_undetermined"}
            else "required_role_quality_unknown"
        )
        data_state = DataState.DATA_UNKNOWN
    elif RoleState.PARTIAL in required:
        data_state, reason = DataState.DATA_PARTIAL, "required_role_partially_present_in_sample"
    else:
        data_state, reason = DataState.DATA_APPLICABLE, "required_roles_present_valid_in_sample"
    return UseCaseApplicability(
        **common,  # type: ignore[arg-type]
        data_state=data_state,
        data_reason=reason,
        roles=tuple(roles),
    )


def assess_applicability(
    *,
    scope: TenantScope,
    library: UseCaseLibrary,
    catalog: Catalog,
    sources: Sequence[SourceInput],
    attack: AttackKnowledge,
    allow_candidates: bool = False,
) -> ApplicabilityAssessment:
    """Deterministic, sealed per-tenant assessment over approved inputs.

    ``allow_candidates`` admits candidate use cases and catalog revisions; the output records
    that choice and each use case's status so candidates are never mistaken for approved.
    """
    if attack.source.version != ATTACK_ENTERPRISE_VERSION:
        raise ApplicabilityError(ApplicabilityErrorCode.UNSUPPORTED_ATTACK_VERSION)
    seen: set[UUID] = set()
    for item in sources:
        if item.source.tenant_id != scope.tenant_id:
            raise ApplicabilityError(ApplicabilityErrorCode.CROSS_TENANT_INPUT)
        if item.source.source_id in seen:
            raise ApplicabilityError(ApplicabilityErrorCode.DUPLICATE_SOURCE)
        seen.add(item.source.source_id)
    in_scope = [
        item
        for item in sources
        if item.source.eligibility is Eligibility.ELIGIBLE
        and item.source.resolution is Resolution.RESOLVED
        and item.environments & scope.environments
    ]
    bound = [_bind(item, catalog, allow_candidates) for item in in_scope]
    catalog_digests: dict[str, str] = {}
    for b in bound:
        if b.profile is not None:
            if b.item.source.profile_revision != b.profile.revision:  # pragma: no cover
                raise ApplicabilityError(ApplicabilityErrorCode.EVIDENCE_PIN_MISMATCH)
            key = f"profile:{b.profile.profile_id}:r{b.profile.revision}"
            catalog_digests[key] = b.profile.content_digest
        if b.mapping is not None:
            key = f"mapping:{b.mapping.mapping_id}:r{b.mapping.revision}"
            catalog_digests[key] = b.mapping.content_digest
    excluded: dict[str, str] = {}
    assessed: list[UseCaseApplicability] = []
    for use_case in library.use_cases:
        if not _eligible_status(use_case.review.status, allow_candidates):
            excluded[use_case.use_case_id] = f"use_case_{use_case.review.status.value}"
            continue
        assessed.append(_assess_use_case(use_case, scope, bound, attack))
    quality_digests = {
        str(item.source.source_id): (_digest(item.quality) if item.quality is not None else None)
        for item in sorted(in_scope, key=lambda i: str(i.source.source_id))
    }
    assessment = ApplicabilityAssessment(
        tenant_id=scope.tenant_id,
        attack_version=ATTACK_ENTERPRISE_VERSION,
        ocsf_version=OCSF_VERSION,
        library_id=library.library_id,
        library_version=library.version,
        candidates_included=allow_candidates,
        inputs=InputDigests(
            library=library_digest(library),
            scope=_digest(scope),
            catalog=dict(sorted(catalog_digests.items())),
            quality=quality_digests,
        ),
        use_cases=tuple(assessed),
        summary=Summary(
            use_cases_assessed=len(assessed),
            excluded=dict(sorted(excluded.items())),
            by_data_state=dict(sorted(Counter(u.data_state.value for u in assessed).items())),
            by_attack_state=dict(sorted(Counter(u.attack.state.value for u in assessed).items())),
            in_scope_sources=len(in_scope) if scope.inventory_complete else None,
        ),
    )
    return assessment.model_copy(update={"assessment_digest": seal_digest(assessment)})
