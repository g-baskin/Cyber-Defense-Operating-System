"""ENG-023a /api/v1/catalog: ENG-010/019 profile and mapping versions with review status.

Every revision is listed with its effective status (approved, candidate, superseded, ...), so the
workspace never presents a candidate as approved. Catalog content is tenant-neutral reference
data; reads are still authenticated, authorized and audited against the caller's tenant.
"""

from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict

from cdos.api.routes.common import (
    DEFAULT_PAGE_SIZE,
    ERROR_RESPONSES,
    KNOWLEDGE_RESOURCE_TYPE,
    Cursor,
    Limit,
    Page,
    RouteContext,
    decode_cursor,
    page_items,
)
from cdos.catalog import Catalog, MappingVersion, ProfileVersion, ReviewStatus
from cdos.catalog.models import EventFamily, NativeFormat
from cdos.domain.identity import PrincipalContext
from cdos.policy.engine import Operation


class ProfileSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    profile_id: str
    revision: int
    status: ReviewStatus
    vendor: str
    product: str
    event_family: EventFamily
    native_event_type: str
    native_format: NativeFormat
    synthetic: bool
    field_count: int
    limitations: list[str]
    content_digest: str


class MappingSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    mapping_id: str
    revision: int
    status: ReviewStatus
    profile_id: str
    profile_revision: int
    target_schema: str
    target_version: str
    target_class: str
    field_mapping_count: int
    unmapped_native_path_count: int
    synthetic: bool
    limitations: list[str]
    content_digest: str


def _profiles(catalog: Catalog) -> list[ProfileSummary]:
    return [
        ProfileSummary(
            profile_id=r.profile_id,
            revision=r.revision,
            status=catalog.status_of("profile", r.profile_id, r.revision),
            vendor=r.vendor,
            product=r.product,
            event_family=r.event_family,
            native_event_type=r.native_event_type,
            native_format=r.native_format,
            synthetic=r.synthetic,
            field_count=len(r.fields),
            limitations=list(r.limitations),
            content_digest=r.content_digest,
        )
        for r in catalog.records()
        if isinstance(r, ProfileVersion)
    ]


def _mappings(catalog: Catalog) -> list[MappingSummary]:
    return [
        MappingSummary(
            mapping_id=r.mapping_id,
            revision=r.revision,
            status=catalog.status_of("mapping", r.mapping_id, r.revision),
            profile_id=r.profile_id,
            profile_revision=r.profile_revision,
            target_schema=r.target_schema.name,
            target_version=r.target_schema.version,
            target_class=r.target_schema.class_ref,
            field_mapping_count=len(r.field_mappings),
            unmapped_native_path_count=len(r.unmapped_native_paths),
            synthetic=r.synthetic,
            limitations=list(r.limitations),
            content_digest=r.content_digest,
        )
        for r in catalog.records()
        if isinstance(r, MappingVersion)
    ]


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/catalog", tags=["catalog"], responses=ERROR_RESPONSES)

    @router.get("/profiles", response_model=Page[ProfileSummary], summary="Profile versions")
    def list_profiles(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard("status", "event_family"))],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
        status: ReviewStatus | None = None,
        event_family: EventFamily | None = None,
    ) -> Page[ProfileSummary]:
        catalog = ctx.require(ctx.services.catalog, principal)
        after = decode_cursor(cursor, principal.request_id)

        def work() -> tuple[list[ProfileSummary], str | None]:
            items = [
                p
                for p in _profiles(catalog)
                if (status is None or p.status is status)
                and (event_family is None or p.event_family is event_family)
            ]
            return page_items(
                items, key=lambda p: f"{p.profile_id}@{p.revision:05d}", after=after, limit=limit
            )

        chunk, next_cursor = ctx.audited_read(
            principal, resource_type=KNOWLEDGE_RESOURCE_TYPE, operation=Operation.LIST, work=work
        )
        return Page(items=chunk, limit=limit, next_cursor=next_cursor)

    @router.get("/mappings", response_model=Page[MappingSummary], summary="Mapping versions")
    def list_mappings(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard("status"))],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
        status: ReviewStatus | None = None,
    ) -> Page[MappingSummary]:
        catalog = ctx.require(ctx.services.catalog, principal)
        after = decode_cursor(cursor, principal.request_id)

        def work() -> tuple[list[MappingSummary], str | None]:
            items = [m for m in _mappings(catalog) if status is None or m.status is status]
            return page_items(
                items, key=lambda m: f"{m.mapping_id}@{m.revision:05d}", after=after, limit=limit
            )

        chunk, next_cursor = ctx.audited_read(
            principal, resource_type=KNOWLEDGE_RESOURCE_TYPE, operation=Operation.LIST, work=work
        )
        return Page(items=chunk, limit=limit, next_cursor=next_cursor)

    return router
