"""Control assessments linked to sealed ENG-008 evidence by reference (ENG-039, GRC-001).

A link names an evidence item by identifier and record digest, plus the CDOS evidence type it is
offered as. Before a link counts, the item must exist in the caller's tenant (tenant-scoped store
under RLS), still verify as sealed (content and record digests recompute), carry the linked
record digest, and be of an evidence kind compatible with the evidence type. Any failing link
rejects the whole assessment: partial silent acceptance would overstate evidence.

Status vocabulary, per control. None of these means implemented, effective, satisfied or compliant:

- ``evidence_verified``: at least one verified, test-backed evidence item (a test evidence type
  sealed as an assessment output) is linked to a mapped evidence type.
- ``evidence_linked``: verified evidence is linked, but none of it is test-backed.
- ``unknown``: the control is mapped and eligible, but no verified evidence is linked.
- ``not_assessed``: no eligible (approved, or explicitly allowed candidate) mapping.
- ``not_applicable``: a recorded human decision, carried through unchanged.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Final, Protocol
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from cdos.catalog.models import ReviewStatus
from cdos.compliance.assessment import (
    ControlEvidenceReport,
    EvidenceInput,
    EvidenceStatus,
    NotApplicableDecision,
    NotAssessedReason,
    assess_control_evidence,
)
from cdos.compliance.models import (
    ComplianceError,
    ComplianceErrorCode,
    ControlMappingSet,
    ControlRef,
    EvidenceType,
)
from cdos.evidence.models import Classification, EvidenceKind, SealedEvidence, verify_integrity

MAX_LINKS: Final = 200
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]

TEST_EVIDENCE_TYPES: Final = frozenset(
    {
        EvidenceType.TENANT_ISOLATION_TEST,
        EvidenceType.AUTHORIZATION_POLICY_TEST,
        EvidenceType.INPUT_VALIDATION_TEST,
    }
)
_RECORDS = frozenset(
    {EvidenceKind.REPORT, EvidenceKind.ASSESSMENT_OUTPUT, EvidenceKind.QUERY_RESULT_SUMMARY}
)
# Which sealed evidence kinds may stand for which CDOS evidence type. Test types require an
# assessment output, so a sample or report can never be presented as a test result.
ALLOWED_KINDS: Final[dict[EvidenceType, frozenset[EvidenceKind]]] = {
    **{t: frozenset({EvidenceKind.ASSESSMENT_OUTPUT}) for t in TEST_EVIDENCE_TYPES},
    EvidenceType.PROTECTED_AUDIT_RECORD: _RECORDS,
    EvidenceType.DURABLE_JOB_RECORD: _RECORDS,
    EvidenceType.EVIDENCE_RECORD: _RECORDS,
    EvidenceType.SOURCE_INVENTORY_RECORD: _RECORDS,
    EvidenceType.DEPENDENCY_PROVENANCE_RECORD: _RECORDS,
    EvidenceType.TELEMETRY_HEALTH_RESULT: frozenset(
        {EvidenceKind.ASSESSMENT_OUTPUT, EvidenceKind.QUERY_RESULT_SUMMARY}
    ),
    EvidenceType.ATTACK_COVERAGE_ASSESSMENT: frozenset(
        {EvidenceKind.ASSESSMENT_OUTPUT, EvidenceKind.REPORT}
    ),
    EvidenceType.VULNERABILITY_SCAN_RESULT: frozenset(
        {EvidenceKind.ASSESSMENT_OUTPUT, EvidenceKind.REPORT}
    ),
    EvidenceType.AI_INVENTORY_RECORD: frozenset({EvidenceKind.AI_INVENTORY_SNAPSHOT}),
}


class SealedEvidenceStore(Protocol):
    """Tenant-scoped read of sealed evidence (``PostgresEvidenceStore`` under forced RLS)."""

    def get(self, tenant_id: UUID, evidence_ids: Sequence[UUID]) -> tuple[SealedEvidence, ...]: ...


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class EvidenceLink(_Frozen):
    evidence_id: UUID
    record_digest: Digest
    evidence_type: EvidenceType


class VerifiedEvidence(_Frozen):
    evidence_id: UUID
    evidence_type: EvidenceType
    kind: EvidenceKind
    classification: Classification
    record_digest: Digest
    content_digest: Digest
    sealed_at: AwareDatetime
    test_backed: bool


class LinkedStatus(StrEnum):
    EVIDENCE_VERIFIED = "evidence_verified"
    EVIDENCE_LINKED = "evidence_linked"
    UNKNOWN = "unknown"
    NOT_ASSESSED = "not_assessed"
    NOT_APPLICABLE = "not_applicable"


class LinkedControl(_Frozen):
    control: ControlRef
    status: LinkedStatus
    evidence_ids: tuple[UUID, ...] = ()
    expected_evidence_types: tuple[EvidenceType, ...] = ()
    mapping_status: ReviewStatus
    not_assessed_reason: NotAssessedReason | None = None
    not_applicable_reason: str | None = None


class LinkedAssessment(_Frozen):
    tenant_id: UUID
    evaluated_at: AwareDatetime
    report: ControlEvidenceReport
    evidence: tuple[VerifiedEvidence, ...]
    controls: tuple[LinkedControl, ...]


def _reject(code: ComplianceErrorCode) -> ComplianceError:
    # Fixed detail: never echo identifiers, digests or content of the rejected link.
    return ComplianceError(code, "evidence link rejected")


def verify_links(
    tenant_id: UUID, links: Iterable[EvidenceLink], store: SealedEvidenceStore
) -> tuple[VerifiedEvidence, ...]:
    """Verify every link or reject the whole set. Output is sorted by evidence ID."""
    items = sorted(links, key=lambda link: link.evidence_id)
    if len(items) > MAX_LINKS:
        raise ComplianceError(ComplianceErrorCode.RECORD_INVALID, "too many evidence links")
    if len({link.evidence_id for link in items}) != len(items):
        raise ComplianceError(ComplianceErrorCode.DUPLICATE_EVIDENCE, "duplicate evidence link")
    if not items:
        return ()
    found = {r.evidence_id: r for r in store.get(tenant_id, [i.evidence_id for i in items])}
    verified: list[VerifiedEvidence] = []
    for link in items:
        record = found.get(link.evidence_id)
        if record is None or record.tenant_id != tenant_id:
            raise _reject(ComplianceErrorCode.EVIDENCE_UNAVAILABLE)
        if not verify_integrity(record):
            raise _reject(ComplianceErrorCode.EVIDENCE_NOT_SEALED)
        if record.record_digest != link.record_digest:
            raise _reject(ComplianceErrorCode.EVIDENCE_DIGEST_MISMATCH)
        if record.kind not in ALLOWED_KINDS[link.evidence_type]:
            raise _reject(ComplianceErrorCode.EVIDENCE_KIND_MISMATCH)
        verified.append(
            VerifiedEvidence(
                evidence_id=record.evidence_id,
                evidence_type=link.evidence_type,
                kind=record.kind,
                classification=record.classification,
                record_digest=record.record_digest,
                content_digest=record.content_digest,
                sealed_at=record.sealed_at,
                test_backed=link.evidence_type in TEST_EVIDENCE_TYPES,
            )
        )
    return tuple(verified)


def assess_linked_evidence(
    mapping: ControlMappingSet,
    tenant_id: UUID,
    links: Iterable[EvidenceLink],
    store: SealedEvidenceStore,
    evaluated_at: datetime,
    *,
    scope: Iterable[ControlRef] = (),
    not_applicable: Iterable[NotApplicableDecision] = (),
    allow_candidate: bool = False,
) -> LinkedAssessment:
    """Deterministic per-control status from verified sealed evidence for one tenant."""
    evidence = verify_links(tenant_id, links, store)
    report = assess_control_evidence(
        mapping,
        str(tenant_id),
        [
            EvidenceInput(
                evidence_id=str(item.evidence_id),
                evidence_type=item.evidence_type.value,
                tenant_id=str(tenant_id),
                collected_at=item.sealed_at,
                reference=f"urn:uuid:{item.evidence_id}",
            )
            for item in evidence
        ],
        evaluated_at,
        scope=scope,
        not_applicable=not_applicable,
        allow_candidate=allow_candidate,
    )
    by_id = {str(item.evidence_id): item for item in evidence}
    controls: list[LinkedControl] = []
    for result in report.results:
        linked = [by_id[i] for i in result.evidence_ids]
        if result.status is EvidenceStatus.EVIDENCE_PRESENT:
            status = (
                LinkedStatus.EVIDENCE_VERIFIED
                if any(item.test_backed for item in linked)
                else LinkedStatus.EVIDENCE_LINKED
            )
        elif result.status is EvidenceStatus.EVIDENCE_MISSING:
            status = LinkedStatus.UNKNOWN
        elif result.status is EvidenceStatus.NOT_APPLICABLE:
            status = LinkedStatus.NOT_APPLICABLE
        else:
            status = LinkedStatus.NOT_ASSESSED
        controls.append(
            LinkedControl(
                control=result.control,
                status=status,
                evidence_ids=tuple(item.evidence_id for item in linked),
                expected_evidence_types=result.expected_evidence_types,
                mapping_status=result.mapping_status,
                not_assessed_reason=result.not_assessed_reason,
                not_applicable_reason=result.not_applicable_reason,
            )
        )
    return LinkedAssessment(
        tenant_id=tenant_id,
        evaluated_at=evaluated_at,
        report=report,
        evidence=evidence,
        controls=tuple(controls),
    )
