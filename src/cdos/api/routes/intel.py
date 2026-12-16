"""ENG-041 /api/v1/intel: read-only synthetic indicators and matched-indicator observations.

A match states that a normalized field equals an approved indicator value; it is never a
verdict. The tenant comes only from the principal; another tenant's match answers 404.
"""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends

from cdos.api.routes.common import (
    DEFAULT_PAGE_SIZE,
    ERROR_RESPONSES,
    Cursor,
    Limit,
    Page,
    RouteContext,
    decode_cursor,
    missing,
    not_found,
    page_items,
)
from cdos.domain.identity import PrincipalContext
from cdos.intel.models import IndicatorType
from cdos.intel.views import IndicatorView, MatchView
from cdos.policy.engine import Operation


def _tenant(principal: PrincipalContext) -> UUID:
    try:
        return UUID(principal.tenant_id)
    except ValueError:
        raise not_found(principal.request_id) from None


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/intel", tags=["intel"], responses=ERROR_RESPONSES)

    @router.get(
        "/indicators", response_model=Page[IndicatorView], summary="Synthetic intel indicators"
    )
    def list_indicators(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard("type"))],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
        type: IndicatorType | None = None,
    ) -> Page[IndicatorView]:
        reader = ctx.require(ctx.services.intel, principal)
        tenant_id = _tenant(principal)
        after = decode_cursor(cursor, principal.request_id)

        def work() -> tuple[list[IndicatorView], str | None]:
            items = [
                i for i in reader.indicators(tenant_id) if type is None or i.indicator_type == type
            ]
            return page_items(
                items,
                key=lambda i: f"{i.feed_id}:{i.feed_version}:{i.indicator_id}",
                after=after,
                limit=limit,
            )

        chunk, next_cursor = ctx.audited_read(
            principal, resource_type="intel_indicator", operation=Operation.LIST, work=work
        )
        return Page(items=chunk, limit=limit, next_cursor=next_cursor)

    @router.get(
        "/matches", response_model=Page[MatchView], summary="Matched-indicator observations"
    )
    def list_matches(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
    ) -> Page[MatchView]:
        reader = ctx.require(ctx.services.intel, principal)
        tenant_id = _tenant(principal)
        after = decode_cursor(cursor, principal.request_id)

        def work() -> tuple[list[MatchView], str | None]:
            return page_items(
                reader.matches(tenant_id, None),
                key=lambda m: str(m.match_id),
                after=after,
                limit=limit,
            )

        chunk, next_cursor = ctx.audited_read(
            principal, resource_type="intel_match", operation=Operation.LIST, work=work
        )
        return Page(items=chunk, limit=limit, next_cursor=next_cursor)

    @router.get(
        "/matches/{match_id}", response_model=MatchView, summary="One matched-indicator observation"
    )
    def get_match(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
        match_id: UUID,
    ) -> MatchView:
        reader = ctx.require(ctx.services.intel, principal)
        tenant_id = _tenant(principal)

        def work() -> MatchView:
            found = [m for m in reader.matches(tenant_id, match_id) if m.match_id == match_id]
            if len(found) != 1:
                raise missing()
            return found[0]

        return ctx.audited_read(
            principal,
            resource_type="intel_match",
            operation=Operation.READ,
            work=work,
            resource_id=str(match_id),
        )

    return router
