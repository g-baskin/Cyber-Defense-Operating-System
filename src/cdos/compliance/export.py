"""Tenant-scoped OSCAL assessment-results export service (ENG-039).

Assessments are server-configured (tenant, links, scope, evaluation time); callers only choose
which of their own tenant's assessments to export. Another tenant's assessment and a missing one
both return ``None``, as does one whose linked evidence is above the caller's clearance.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from cdos.compliance.assessment import NotApplicableDecision
from cdos.compliance.evidence_links import (
    MAX_LINKS,
    EvidenceLink,
    SealedEvidenceStore,
    assess_linked_evidence,
)
from cdos.compliance.models import ControlMappingSet, ControlRef
from cdos.compliance.oscal import build_assessment_results
from cdos.evidence.models import Classification


class ComplianceAssessmentConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    assessment_id: UUID
    tenant_id: UUID
    title: str = Field(min_length=5, max_length=200)
    evaluated_at: AwareDatetime
    links: tuple[EvidenceLink, ...] = Field(default=(), max_length=MAX_LINKS)
    scope: tuple[ControlRef, ...] = Field(default=(), max_length=500)
    not_applicable: tuple[NotApplicableDecision, ...] = Field(default=(), max_length=500)
    allow_candidate: bool = False


class ComplianceExportService:
    def __init__(
        self,
        *,
        mapping: ControlMappingSet,
        store: SealedEvidenceStore,
        assessments: Iterable[ComplianceAssessmentConfig],
    ) -> None:
        self._mapping = mapping
        self._store = store
        self._assessments = {(a.tenant_id, a.assessment_id): a for a in assessments}

    def export(
        self, tenant_id: UUID, assessment_id: UUID, clearance: Classification | None
    ) -> dict[str, Any] | None:
        config = self._assessments.get((tenant_id, assessment_id))
        if config is None or clearance is None:
            return None
        assessment = assess_linked_evidence(
            self._mapping,
            tenant_id,
            config.links,
            self._store,
            config.evaluated_at,
            scope=config.scope,
            not_applicable=config.not_applicable,
            allow_candidate=config.allow_candidate,
        )
        if any(item.classification.rank > clearance.rank for item in assessment.evidence):
            return None
        return build_assessment_results(
            assessment, assessment_id=config.assessment_id, title=config.title
        )
