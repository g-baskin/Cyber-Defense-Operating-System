"""ENG-023a /api/v1/sources: ENG-011 inventory reads (owner history is tenant-admin only).

The inventory service authorizes and audits each read itself; RLS scopes rows to the
principal's tenant, so another tenant's source answers exactly like an absent one (404).
"""

from collections.abc import Callable
from typing import Annotated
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
    decode_cursor,
    denied,
    encode_cursor,
    not_found,
    operation_failed,
    page_items,
    uuid_cursor,
)
from cdos.audit.service import AuditedAuthorizationDenied, AuditedOperationFailed, AuditUnavailable
from cdos.connectors.capabilities import SourceFormat
from cdos.domain.identity import PrincipalContext
from cdos.inventory.models import (
    Eligibility,
    EligibilityReason,
    InventoryError,
    InventoryErrorCode,
    Origin,
    OwnerAction,
    OwnerHistoryEntry,
    OwnerStatus,
    Resolution,
    SourceFilter,
    SourceRecord,
)

SOURCE_FILTERS = ("eligibility", "owner_status", "resolution", "source_format")


class SourceView(BaseModel):
    model_config = ConfigDict(frozen=True)

    source_id: UUID
    display_name: str
    connector_id: str
    capability_version: str
    profile_id: str
    profile_revision: int
    environment: str
    source_format: SourceFormat
    origin: Origin
    eligibility: Eligibility
    eligibility_reason: EligibilityReason
    owner_status: OwnerStatus
    owner_id: UUID | None
    resolution: Resolution
    has_resolution_evidence: bool
    created_at: AwareDatetime
    updated_at: AwareDatetime

    @classmethod
    def of(cls, record: SourceRecord) -> "SourceView":
        return cls(
            has_resolution_evidence=record.resolution_evidence_ref is not None,
            **record.model_dump(
                exclude={"tenant_id", "discovery_key", "resolution_evidence_ref", "row_version"}
            ),
        )


class OwnerHistoryView(BaseModel):
    model_config = ConfigDict(frozen=True)

    sequence: int
    action: OwnerAction
    owner_id: UUID | None
    actor_id: UUID
    recorded_at: AwareDatetime

    @classmethod
    def of(cls, entry: OwnerHistoryEntry) -> "OwnerHistoryView":
        return cls.model_validate(
            entry.model_dump(include={"sequence", "action", "owner_id", "actor_id", "recorded_at"})
        )


def _call[T](principal: PrincipalContext, call: Callable[[], T]) -> T:
    try:
        return call()
    except InventoryError as error:
        if error.code is InventoryErrorCode.SOURCE_NOT_FOUND:
            raise not_found(principal.request_id) from None
        raise operation_failed(principal.request_id) from None
    except AuditedAuthorizationDenied:
        raise denied(principal.request_id) from None
    except AuditUnavailable:
        raise audit_unavailable(principal.request_id) from None
    except AuditedOperationFailed:
        raise operation_failed(principal.request_id) from None


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/sources", tags=["sources"], responses=ERROR_RESPONSES)

    @router.get("", response_model=Page[SourceView], summary="List inventoried sources")
    def list_sources(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard(*SOURCE_FILTERS))],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
        eligibility: Eligibility | None = None,
        owner_status: OwnerStatus | None = None,
        resolution: Resolution | None = None,
        source_format: SourceFormat | None = None,
    ) -> Page[SourceView]:
        reader = ctx.require(ctx.services.inventory, principal)
        after = uuid_cursor(cursor, principal.request_id)
        filters = SourceFilter(
            eligibility=eligibility,
            owner_status=owner_status,
            resolution=resolution,
            source_format=source_format,
        )
        page = _call(
            principal, lambda: reader.list(principal, limit=limit, after=after, filters=filters)
        )
        return Page(
            items=[SourceView.of(item) for item in page.items],
            limit=limit,
            next_cursor=encode_cursor(str(page.next_after)) if page.next_after else None,
        )

    @router.get("/{source_id}", response_model=SourceView, summary="Get one source")
    def get_source(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
        source_id: UUID,
    ) -> SourceView:
        reader = ctx.require(ctx.services.inventory, principal)
        return SourceView.of(_call(principal, lambda: reader.get(principal, source_id)))

    @router.get(
        "/{source_id}/owner-history",
        response_model=Page[OwnerHistoryView],
        summary="Owner assignment history (tenant admin only)",
    )
    def owner_history(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
        source_id: UUID,
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
    ) -> Page[OwnerHistoryView]:
        reader = ctx.require(ctx.services.inventory, principal)
        after = decode_cursor(cursor, principal.request_id)
        entries = _call(principal, lambda: reader.owner_history(principal, source_id))
        chunk, next_cursor = page_items(
            entries, key=lambda e: f"{e.sequence:010d}", after=after, limit=limit
        )
        return Page(
            items=[OwnerHistoryView.of(e) for e in chunk], limit=limit, next_cursor=next_cursor
        )

    return router
