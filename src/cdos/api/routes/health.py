"""ENG-023d /api/v1/health/sources: latest sealed health assessment summary per source.

Reads are authorized and audited as an evidence list in the caller's tenant (policy + protected
audit), then scoped again by RLS. Records above the caller's evidence clearance are withheld and
counted, never shown. A source with no sealed assessment, or another tenant's source, is 404.
The summary reports axes, quality classes and owner state as recorded; it is not a verdict.
"""

from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import AwareDatetime, BaseModel, ConfigDict

from cdos.api.routes.common import (
    DEFAULT_PAGE_SIZE,
    ERROR_RESPONSES,
    Cursor,
    Limit,
    RouteContext,
    missing,
    page_items,
    uuid_cursor,
)
from cdos.domain.identity import PrincipalContext
from cdos.evidence.models import Classification, clearance_for
from cdos.health.models import AxisName, AxisReason, AxisState
from cdos.health.reader import SealedHealth
from cdos.policy.engine import Operation

HEALTH_RESOURCE_TYPE = "evidence"
HEALTH_FILTERS = ("result_state", "owner_status")


class AxisView(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: AxisName
    state: AxisState
    reason: AxisReason


class OwnerStateView(BaseModel):
    model_config = ConfigDict(frozen=True)

    status: str
    owner_id: UUID | None


class HealthSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    source_id: UUID
    evidence_id: UUID
    record_digest: str
    content_digest: str
    sealed_at: AwareDatetime
    classification: Classification
    integrity_verified: bool = True
    event_family: str | None
    window_start: AwareDatetime
    window_end: AwareDatetime
    reference_time: AwareDatetime
    axes: list[AxisView]
    result_state: str | None
    partial_reasons: list[str]
    unobserved_reason: str | None
    events_assessed: int | None
    events_accepted: int | None
    events_quarantined: int | None
    first_seen: AwareDatetime | None
    last_seen: AwareDatetime | None
    required_present: dict[str, Any] | None
    field_classes: list[dict[str, Any]]
    event_time_classes: dict[str, int]
    time_flags: dict[str, int]
    owner: OwnerStateView
    versions: dict[str, Any]
    limitations: list[str]

    @classmethod
    def of(cls, item: SealedHealth) -> "HealthSummary":
        a, e, o = item.assessment, item.evidence, item.assessment.observed
        return cls(
            source_id=a.source_id,
            evidence_id=e.evidence_id,
            record_digest=e.record_digest,
            content_digest=e.content_digest,
            sealed_at=e.sealed_at,
            classification=e.classification,
            event_family=a.event_family,
            window_start=a.window_start,
            window_end=a.window_end,
            reference_time=a.reference_time,
            axes=[AxisView(name=x.name, state=x.state, reason=x.reason) for x in a.axes],
            result_state=o.result_state if o else None,
            partial_reasons=list(o.partial_reasons) if o else [],
            unobserved_reason=a.unobserved_reason,
            events_assessed=o.events_assessed if o else None,
            events_accepted=o.events_accepted if o else None,
            events_quarantined=o.events_quarantined if o else None,
            first_seen=o.first_seen if o else None,
            last_seen=o.last_seen if o else None,
            required_present=o.required_present.model_dump(mode="json") if o else None,
            field_classes=[f.model_dump(mode="json") for f in o.field_classes] if o else [],
            event_time_classes=dict(o.event_time_classes) if o else {},
            time_flags=dict(o.time_flags) if o else {},
            owner=OwnerStateView(status=a.owner.status.value, owner_id=a.owner.owner_id),
            versions=a.versions.model_dump(mode="json"),
            limitations=list(a.limitations),
        )


class HealthPage(BaseModel):
    model_config = ConfigDict(frozen=True)

    items: list[HealthSummary]
    limit: int
    next_cursor: str | None = None
    withheld_above_clearance: int


def _visible(
    principal: PrincipalContext, latest: dict[UUID, SealedHealth]
) -> tuple[list[SealedHealth], int]:
    clearance = clearance_for(principal.roles)
    shown = [
        h
        for h in latest.values()
        if clearance is not None and h.evidence.classification.rank <= clearance.rank
    ]
    return shown, len(latest) - len(shown)


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/health", tags=["health"], responses=ERROR_RESPONSES)

    def read(principal: PrincipalContext, operation: Operation, work: Any) -> Any:
        reader = ctx.require(ctx.services.health, principal)
        tenant = UUID(principal.tenant_id)
        return ctx.audited_read(
            principal,
            resource_type=HEALTH_RESOURCE_TYPE,
            operation=operation,
            work=lambda: work(reader.latest(tenant)),
        )

    @router.get("/sources", response_model=HealthPage, summary="Latest health per source")
    def list_health(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard(*HEALTH_FILTERS))],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
        result_state: Literal["complete", "partial", "unobserved"] | None = None,
        owner_status: Literal["assigned", "unassigned"] | None = None,
    ) -> HealthPage:
        after = uuid_cursor(cursor, principal.request_id)

        def work(latest: dict[UUID, SealedHealth]) -> HealthPage:
            shown, withheld = _visible(principal, latest)
            summaries = [HealthSummary.of(h) for h in shown]
            summaries = [
                s
                for s in summaries
                if (result_state is None or (s.result_state or "unobserved") == result_state)
                and (owner_status is None or s.owner.status == owner_status)
            ]
            chunk, next_cursor = page_items(
                summaries,
                key=lambda s: str(s.source_id),
                after=str(after) if after else None,
                limit=limit,
            )
            return HealthPage(
                items=chunk,
                limit=limit,
                next_cursor=next_cursor,
                withheld_above_clearance=withheld,
            )

        result: HealthPage = read(principal, Operation.LIST, work)
        return result

    @router.get(
        "/sources/{source_id}", response_model=HealthSummary, summary="Latest health of a source"
    )
    def get_health(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
        source_id: UUID,
    ) -> HealthSummary:
        def work(latest: dict[UUID, SealedHealth]) -> HealthSummary:
            shown, _ = _visible(principal, latest)
            for item in shown:
                if item.assessment.source_id == source_id:
                    return HealthSummary.of(item)
            raise missing()

        result: HealthSummary = read(principal, Operation.LIST, work)
        return result

    return router
