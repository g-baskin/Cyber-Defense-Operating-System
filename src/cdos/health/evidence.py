"""Seal an ENG-014 health assessment as ENG-008 ``assessment_output`` evidence.

The content is the canonical assessment (no generated IDs or wall-clock values), so two runs
over the same fixture, profile, mapping, window and reference clock produce the same digest.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from cdos.domain.identity import PrincipalContext
from cdos.evidence.models import (
    Classification,
    EvidenceDraft,
    EvidenceKind,
    RetentionClass,
    SealedEvidence,
    sha256_hex,
    validate_content,
)
from cdos.evidence.service import EvidenceService
from cdos.health.models import HealthAssessment


def assessment_content(assessment: HealthAssessment) -> dict[str, Any]:
    content: dict[str, Any] = assessment.model_dump(mode="json")
    content["record_format"] = "cdos.health.assessment/v1"
    return validate_content(content)


def assessment_digest(assessment: HealthAssessment) -> str:
    return sha256_hex(assessment_content(assessment))


def assessment_draft(
    assessment: HealthAssessment,
    *,
    job_id: UUID,
    classification: Classification = Classification.INTERNAL,
    retention_class: RetentionClass = RetentionClass.EVAL_90D,
) -> EvidenceDraft:
    versions = assessment.versions
    profile_label = f"p{versions.profile_revision}"
    if versions.profile_digest:
        profile_label += f"-{versions.profile_digest[:16]}"
    mapping_label = "none"
    if versions.mapping_revision is not None and versions.mapping_digest:
        mapping_label = f"m{versions.mapping_revision}-{versions.mapping_digest[:16]}"
    schema_label = f"ocsf-{versions.schema_version}" if versions.schema_version else "none"
    return EvidenceDraft(
        kind=EvidenceKind.ASSESSMENT_OUTPUT,
        classification=classification,
        job_id=job_id,
        profile_version=profile_label,
        mapping_version=mapping_label,
        schema_version=schema_label,
        source_ref=f"source:{assessment.source_id}",
        window_start=assessment.window_start,
        window_end=assessment.window_end,
        retention_class=retention_class,
        content=assessment_content(assessment),
    )


def seal_assessment(
    service: EvidenceService,
    principal: PrincipalContext,
    assessment: HealthAssessment,
    *,
    job_id: UUID,
    classification: Classification = Classification.INTERNAL,
) -> SealedEvidence:
    """Seal through the audited evidence service; tenant scope comes only from the principal."""
    if str(assessment.tenant_id) != principal.tenant_id:
        from cdos.evidence.service import EvidenceDenied

        raise EvidenceDenied()
    draft = assessment_draft(assessment, job_id=job_id, classification=classification)
    return service.seal(principal, draft)
