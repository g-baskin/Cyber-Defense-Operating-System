"""ENG-023a /api/v1/compliance: pinned control catalogs (ENG-039), catalog data only.

No mapping status, assessment, score or compliance claim is exposed here.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Query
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
    missing,
    page_items,
)
from cdos.domain.identity import PrincipalContext
from cdos.knowledge.controls import ControlFramework, ControlKind
from cdos.policy.engine import Operation


class FrameworkView(BaseModel):
    model_config = ConfigDict(frozen=True)

    framework: ControlFramework
    version: str
    title: str
    source_url: str
    rights_status: str
    control_count: int
    certification_claim: bool = False


class ControlView(BaseModel):
    model_config = ConfigDict(frozen=True)

    framework: ControlFramework
    id: str
    kind: ControlKind
    title: str
    parent: str | None
    withdrawn: bool
    withdrawn_to: list[str]


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/compliance", tags=["compliance"], responses=ERROR_RESPONSES)

    @router.get("/frameworks", response_model=Page[FrameworkView], summary="Control catalogs")
    def list_frameworks(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
    ) -> Page[FrameworkView]:
        catalogs = ctx.require(ctx.services.control_catalogs, principal)
        after = decode_cursor(cursor, principal.request_id)

        def work() -> tuple[list[FrameworkView], str | None]:
            views = [
                FrameworkView(
                    framework=framework,
                    version=catalog.version,
                    title=catalog.source.title,
                    source_url=catalog.source.url,
                    rights_status=catalog.rights.status,
                    control_count=len(catalog.controls),
                )
                for framework, catalog in catalogs.items()
            ]
            return page_items(views, key=lambda f: f.framework.value, after=after, limit=limit)

        chunk, next_cursor = ctx.audited_read(
            principal, resource_type=KNOWLEDGE_RESOURCE_TYPE, operation=Operation.LIST, work=work
        )
        return Page(items=chunk, limit=limit, next_cursor=next_cursor)

    @router.get("/controls", response_model=Page[ControlView], summary="Controls of a catalog")
    def list_controls(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard("framework", "kind"))],
        framework: Annotated[ControlFramework, Query()],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
        kind: ControlKind | None = None,
    ) -> Page[ControlView]:
        catalogs = ctx.require(ctx.services.control_catalogs, principal)
        after = decode_cursor(cursor, principal.request_id)

        def work() -> tuple[list[ControlView], str | None]:
            catalog = catalogs.get(framework)
            if catalog is None:
                raise missing()
            views = [
                ControlView(framework=framework, **c.model_dump())
                for c in catalog.controls
                if kind is None or c.kind == kind
            ]
            return page_items(views, key=lambda c: c.id, after=after, limit=limit)

        chunk, next_cursor = ctx.audited_read(
            principal, resource_type=KNOWLEDGE_RESOURCE_TYPE, operation=Operation.LIST, work=work
        )
        return Page(items=chunk, limit=limit, next_cursor=next_cursor)

    return router
