"""ENG-023a /api/v1/attack: pinned ATT&CK subset (public knowledge, still authenticated)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Path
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
from cdos.policy.engine import Operation

TECHNIQUE_ID_PATTERN = r"^T\d{4}(\.\d{3})?$"


class TacticView(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    shortname: str
    order: int
    url: str


class TechniqueView(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    tactics: list[str]
    platforms: list[str]
    is_subtechnique: bool
    parent_id: str | None
    revoked: bool
    deprecated: bool
    revoked_by: str | None
    url: str


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/attack", tags=["attack"], responses=ERROR_RESPONSES)

    @router.get("/tactics", response_model=Page[TacticView], summary="ATT&CK tactics")
    def list_tactics(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
    ) -> Page[TacticView]:
        knowledge = ctx.require(ctx.services.attack, principal)
        after = decode_cursor(cursor, principal.request_id)

        def work() -> tuple[list[TacticView], str | None]:
            views = [TacticView.model_validate(t.model_dump()) for t in knowledge.tactics]
            return page_items(views, key=lambda t: f"{t.order:04d}", after=after, limit=limit)

        chunk, next_cursor = ctx.audited_read(
            principal, resource_type=KNOWLEDGE_RESOURCE_TYPE, operation=Operation.LIST, work=work
        )
        return Page(items=chunk, limit=limit, next_cursor=next_cursor)

    @router.get(
        "/techniques/{technique_id}",
        response_model=TechniqueView,
        summary="One technique, including revoked/deprecated status",
    )
    def get_technique(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
        technique_id: Annotated[str, Path(pattern=TECHNIQUE_ID_PATTERN, max_length=9)],
    ) -> TechniqueView:
        knowledge = ctx.require(ctx.services.attack, principal)

        def work() -> TechniqueView:
            for technique in knowledge.techniques:
                if technique.id == technique_id:
                    return TechniqueView.model_validate(technique.model_dump())
            raise missing()

        return ctx.audited_read(
            principal, resource_type=KNOWLEDGE_RESOURCE_TYPE, operation=Operation.READ, work=work
        )

    return router
