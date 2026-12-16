"""ENG-023a /api/v1/evidence/{id}: classification-gated ENG-008 read of sealed evidence.

Content is returned as sealed (redaction applied at seal time per the recorded rule set).
Not found, other tenant, above clearance, integrity mismatch and role denial all answer the
same 404 so the endpoint is not an existence or classification oracle; the audit keeps the reason.
"""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import AwareDatetime, BaseModel, ConfigDict

from cdos.api.routes.common import (
    ERROR_RESPONSES,
    RouteContext,
    audit_unavailable,
    not_found,
    service_unavailable,
)
from cdos.domain.identity import PrincipalContext
from cdos.evidence.models import (
    Classification,
    EvidenceKind,
    EvidenceRef,
    RedactionState,
    RedactionTransform,
    RetentionClass,
    SealedEvidence,
)
from cdos.evidence.service import EvidenceAuditUnavailable, EvidenceDenied, EvidenceUnavailable


class RedactionView(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str
    transform: RedactionTransform
    classification: Classification


class EvidenceView(BaseModel):
    model_config = ConfigDict(frozen=True)

    evidence_id: UUID
    version: int
    supersedes_id: UUID | None
    kind: EvidenceKind
    classification: Classification
    job_id: UUID
    profile_version: str
    mapping_version: str
    schema_version: str
    source_ref: str
    window_start: AwareDatetime
    window_end: AwareDatetime
    redaction_state: RedactionState
    redaction_ruleset: str | None
    redactions: list[RedactionView]
    legal_hold: bool
    retention_class: RetentionClass
    content: dict[str, Any]
    content_digest: str
    record_digest: str
    sealed_at: AwareDatetime

    @classmethod
    def of(cls, record: SealedEvidence) -> "EvidenceView":
        data = record.model_dump(mode="json", exclude={"tenant_id", "sealed_by", "redactions"})
        data["redactions"] = [
            RedactionView(path=r.path, transform=r.transform, classification=r.classification)
            for r in record.redactions
        ]
        return cls.model_validate(data)


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/evidence", tags=["evidence"], responses=ERROR_RESPONSES)

    @router.get("/{evidence_id}", response_model=EvidenceView, summary="Read sealed evidence")
    def read_evidence(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
        evidence_id: UUID,
    ) -> EvidenceView:
        reader = ctx.require(ctx.services.evidence, principal)
        try:
            ref = EvidenceRef(tenant_id=UUID(principal.tenant_id), evidence_id=evidence_id)
            record = reader.read(principal, ref)
        except (EvidenceDenied, ValueError):
            raise not_found(principal.request_id) from None
        except EvidenceAuditUnavailable:
            raise audit_unavailable(principal.request_id) from None
        except EvidenceUnavailable:
            raise service_unavailable(principal.request_id) from None
        return EvidenceView.of(record)

    return router
