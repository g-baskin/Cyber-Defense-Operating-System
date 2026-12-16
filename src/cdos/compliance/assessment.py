"""Per-control evidence status from typed evidence records (ENG-039, GRC-001).

The output reports only whether mapped evidence was supplied. It has no score, no pass/fail
roll-up and no conformance, attestation or authorization status. ``evidence_present`` means a
record of a mapped type exists for the tenant; it does not mean the control is implemented or
effective. Controls without a reviewed mapping stay ``not_assessed``.

Mapping eligibility: an approved mapping determines status. A candidate (unreviewed) mapping is
used only when the caller passes ``allow_candidate=True``; every result then carries
``mapping_status=candidate``. Rejected, retired or superseded mappings, and candidates without the
flag, never determine status: their mapped controls are ``not_assessed`` with
``not_assessed_reason=mapping_not_eligible``. Scope and not-applicable references must belong to a
framework the mapping pins, so every result has a pinned catalog version in the report.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Final, Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from cdos.catalog.models import ActorId, ReviewStatus
from cdos.compliance.mapping import validate_control_ref, validate_mapping
from cdos.compliance.models import (
    ComplianceError,
    ComplianceErrorCode,
    ControlMappingSet,
    ControlRef,
    EvidenceType,
)
from cdos.knowledge.controls import ControlFramework

DISCLAIMER: Final = (
    "Evidence status per mapped control only. This output is not an audit opinion, an "
    "attestation, an authorization or a statement that any control is implemented, effective "
    "or satisfied, and it does not establish conformance with any framework. Mappings and "
    "status require review by qualified personnel; an independent assessment is separate."
)
ASSESSMENT_SCHEMA: Final = "cdos.control-evidence-status/1"


class EvidenceStatus(StrEnum):
    EVIDENCE_PRESENT = "evidence_present"
    EVIDENCE_MISSING = "evidence_missing"
    NOT_ASSESSED = "not_assessed"
    NOT_APPLICABLE = "not_applicable"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


TenantId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")]
EvidenceId = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9:._-]{2,127}$")]


class EvidenceInput(_Frozen):
    """Minimal typed evidence reference. ENG-008 evidence records replace this later.

    ``evidence_type`` is free text on purpose: types the mapping does not know are accepted but
    never count toward any control.
    """

    evidence_id: EvidenceId
    evidence_type: str = Field(pattern=r"^[a-z][a-z0-9_]{2,63}$")
    tenant_id: TenantId
    collected_at: AwareDatetime
    reference: str = Field(min_length=3, max_length=200)


class NotApplicableDecision(_Frozen):
    control: ControlRef
    reason: str = Field(min_length=10, max_length=500)
    decided_by: ActorId


class NotAssessedReason(StrEnum):
    NO_MAPPING = "no_mapping"
    MAPPING_NOT_ELIGIBLE = "mapping_not_eligible"


class ControlEvidenceStatus(_Frozen):
    control: ControlRef
    status: EvidenceStatus
    evidence_ids: tuple[str, ...] = ()
    expected_evidence_types: tuple[EvidenceType, ...] = ()
    mapping_entry_ids: tuple[str, ...] = ()
    not_applicable_reason: str | None = None
    not_applicable_decided_by: str | None = None
    not_assessed_reason: NotAssessedReason | None = None
    mapping_status: ReviewStatus

    @model_validator(mode="after")
    def consistent(self) -> Self:
        present = self.status is EvidenceStatus.EVIDENCE_PRESENT
        if present != bool(self.evidence_ids):
            raise ValueError("evidence_present requires evidence and only it carries evidence")
        na = self.status is EvidenceStatus.NOT_APPLICABLE
        if na != (self.not_applicable_reason is not None):
            raise ValueError("not_applicable requires a reason")
        unassessed = self.status is EvidenceStatus.NOT_ASSESSED
        if unassessed != (self.not_assessed_reason is not None):
            raise ValueError("not_assessed requires a reason and only it carries one")
        return self


class ControlEvidenceReport(_Frozen):
    schema_: Literal["cdos.control-evidence-status/1"] = Field(
        default=ASSESSMENT_SCHEMA, alias="schema"
    )
    tenant_id: TenantId
    evaluated_at: datetime
    mapping_id: str
    mapping_version: str
    mapping_revision: int
    mapping_review_status: ReviewStatus
    mapping_eligible: bool
    mapping_digest: str
    catalogs: dict[ControlFramework, str]
    results: tuple[ControlEvidenceStatus, ...]
    unmapped_evidence_ids: tuple[str, ...]
    disclaimer: Literal[
        "Evidence status per mapped control only. This output is not an audit opinion, an "
        "attestation, an authorization or a statement that any control is implemented, effective "
        "or satisfied, and it does not establish conformance with any framework. Mappings and "
        "status require review by qualified personnel; an independent assessment is separate."
    ] = DISCLAIMER

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)


def assess_control_evidence(
    mapping: ControlMappingSet,
    tenant_id: str,
    evidence: Iterable[EvidenceInput],
    evaluated_at: datetime,
    *,
    scope: Iterable[ControlRef] = (),
    not_applicable: Iterable[NotApplicableDecision] = (),
    allow_candidate: bool = False,
) -> ControlEvidenceReport:
    """Return per-control evidence status for one tenant. Deterministic for equal inputs.

    Evidence from another tenant fails closed. ``scope`` adds controls beyond those the mapping
    names; unmapped controls are reported as ``not_assessed``. See the module docstring for
    mapping eligibility and ``allow_candidate``.
    """
    validate_mapping(mapping)
    mstatus = mapping.review.status
    eligible = mstatus is ReviewStatus.APPROVED or (
        allow_candidate and mstatus is ReviewStatus.CANDIDATE
    )
    if evaluated_at.tzinfo is None:
        raise ComplianceError(ComplianceErrorCode.RECORD_INVALID, "evaluated_at must be aware")
    records = tuple(evidence)
    ids = [r.evidence_id for r in records]
    if len(set(ids)) != len(ids):
        raise ComplianceError(ComplianceErrorCode.DUPLICATE_EVIDENCE, "duplicate evidence_id")
    if any(r.tenant_id != tenant_id for r in records):
        raise ComplianceError(ComplianceErrorCode.CROSS_TENANT_EVIDENCE, "evidence outside tenant")

    by_type: dict[str, list[str]] = {}
    for r in records:
        by_type.setdefault(r.evidence_type, []).append(r.evidence_id)
    known = {t.value for t in EvidenceType}
    mapped_types = {e.evidence_type.value for e in mapping.entries}
    unmapped = sorted(r.evidence_id for r in records if r.evidence_type not in mapped_types)

    decisions = {d.control.key: d for d in not_applicable}
    universe: dict[str, ControlRef] = {c.key: c for c in mapping.controls()}
    for ref in (*scope, *(d.control for d in decisions.values())):
        if ref.framework not in mapping.catalogs:
            raise ComplianceError(ComplianceErrorCode.FRAMEWORK_NOT_PINNED, ref.key)
        validate_control_ref(ref)
        universe.setdefault(ref.key, ref)

    results: list[ControlEvidenceStatus] = []
    for key in sorted(universe):
        ref = universe[key]
        entries = [e for e in mapping.entries if any(c.key == key for c in e.controls)]
        types = tuple(sorted({e.evidence_type for e in entries}))
        entry_ids = tuple(e.entry_id for e in entries)
        decision = decisions.get(key)
        if decision is not None:
            results.append(
                ControlEvidenceStatus(
                    control=ref,
                    status=EvidenceStatus.NOT_APPLICABLE,
                    expected_evidence_types=types,
                    mapping_entry_ids=entry_ids,
                    not_applicable_reason=decision.reason,
                    not_applicable_decided_by=decision.decided_by,
                    mapping_status=mstatus,
                )
            )
            continue
        if not entries or not eligible:
            results.append(
                ControlEvidenceStatus(
                    control=ref,
                    status=EvidenceStatus.NOT_ASSESSED,
                    expected_evidence_types=types,
                    mapping_entry_ids=entry_ids,
                    not_assessed_reason=NotAssessedReason.MAPPING_NOT_ELIGIBLE
                    if entries
                    else NotAssessedReason.NO_MAPPING,
                    mapping_status=mstatus,
                )
            )
            continue
        found = sorted(i for t in types if t.value in known for i in by_type.get(t.value, ()))
        results.append(
            ControlEvidenceStatus(
                control=ref,
                status=EvidenceStatus.EVIDENCE_PRESENT
                if found
                else EvidenceStatus.EVIDENCE_MISSING,
                evidence_ids=tuple(found),
                expected_evidence_types=types,
                mapping_entry_ids=entry_ids,
                mapping_status=mstatus,
            )
        )
    return ControlEvidenceReport(
        tenant_id=tenant_id,
        evaluated_at=evaluated_at,
        mapping_id=mapping.mapping_id,
        mapping_version=mapping.version,
        mapping_revision=mapping.revision,
        mapping_review_status=mstatus,
        mapping_eligible=eligible,
        mapping_digest=mapping.content_digest,
        catalogs=dict(mapping.catalogs),
        results=tuple(results),
        unmapped_evidence_ids=tuple(unmapped),
    )
