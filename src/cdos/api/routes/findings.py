"""ENG-023d /api/v1/findings: ENG-015 findings with their status history (read-only).

``FindingService.list_findings`` authorizes and audits the read and applies its redaction
boundary (status actors and notes are dropped below confidential clearance). The tenant comes
only from the principal and RLS; another tenant's finding answers exactly like an absent one.
Findings are telemetry gaps for triage, not risk ratings, verdicts or compliance results.
"""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import AwareDatetime, BaseModel, ConfigDict

from cdos.api.routes.common import (
    DEFAULT_PAGE_SIZE,
    ERROR_RESPONSES,
    Cursor,
    Limit,
    Page,
    RouteContext,
    audit_unavailable,
    denied,
    not_found,
    page_items,
    service_unavailable,
    uuid_cursor,
)
from cdos.domain.identity import PrincipalContext
from cdos.findings.models import FindingKind, FindingStatus, FindingView, Severity
from cdos.findings.service import FindingAuditUnavailable, FindingDenied, FindingUnavailable

FINDING_FILTERS = ("kind", "severity", "status", "source_id")


class FindingSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    finding_id: UUID
    kind: FindingKind
    severity: Severity
    status: FindingStatus
    source_id: UUID | None
    owner_status: str
    owner_id: UUID | None
    window_start: AwareDatetime
    window_end: AwareDatetime
    reference_time: AwareDatetime
    subject: dict[str, Any]
    rationale: str
    facts: dict[str, Any]
    limitations: list[str]
    provenance: dict[str, Any]
    events: list[dict[str, Any]]

    @classmethod
    def of(cls, view: FindingView) -> "FindingSummary":
        f = view.finding.model_dump(mode="json")
        return cls(
            finding_id=view.finding.finding_id,
            kind=view.finding.kind,
            severity=view.finding.severity,
            status=view.status,
            source_id=view.finding.source_id,
            owner_status=view.finding.owner_status,
            owner_id=view.finding.owner_id,
            window_start=view.finding.window_start,
            window_end=view.finding.window_end,
            reference_time=view.finding.reference_time,
            subject=f["subject"],
            rationale=view.finding.rationale,
            facts=f["facts"],
            limitations=list(view.finding.limitations),
            provenance=f["provenance"],
            events=[
                e.model_dump(mode="json", exclude={"tenant_id", "finding_id"}) for e in view.events
            ],
        )


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/findings", tags=["findings"], responses=ERROR_RESPONSES)

    def load(principal: PrincipalContext) -> tuple[FindingView, ...]:
        service = ctx.require(ctx.services.findings, principal)
        try:
            return service.list_findings(principal, UUID(principal.tenant_id))
        except FindingDenied:
            raise denied(principal.request_id) from None
        except FindingAuditUnavailable:
            raise audit_unavailable(principal.request_id) from None
        except (FindingUnavailable, ValueError):
            raise service_unavailable(principal.request_id) from None

    @router.get("", response_model=Page[FindingSummary], summary="List findings")
    def list_findings(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard(*FINDING_FILTERS))],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
        kind: FindingKind | None = None,
        severity: Severity | None = None,
        status: FindingStatus | None = None,
        source_id: UUID | None = None,
    ) -> Page[FindingSummary]:
        after = uuid_cursor(cursor, principal.request_id)
        views = [
            v
            for v in load(principal)
            if (kind is None or v.finding.kind is kind)
            and (severity is None or v.finding.severity is severity)
            and (status is None or v.status is status)
            and (source_id is None or v.finding.source_id == source_id)
        ]
        chunk, next_cursor = page_items(
            views,
            key=lambda v: str(v.finding.finding_id),
            after=str(after) if after else None,
            limit=limit,
        )
        return Page(
            items=[FindingSummary.of(v) for v in chunk], limit=limit, next_cursor=next_cursor
        )

    @router.get("/{finding_id}", response_model=FindingSummary, summary="One finding")
    def get_finding(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
        finding_id: UUID,
    ) -> FindingSummary:
        for view in load(principal):
            if view.finding.finding_id == finding_id:
                return FindingSummary.of(view)
        raise not_found(principal.request_id)

    return router
