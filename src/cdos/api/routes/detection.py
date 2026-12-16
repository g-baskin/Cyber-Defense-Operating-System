"""ENG-023a /api/v1/detection/usecases: ENG-020 detection use-case requirements.

These are data requirements with their review status, not validated or deployed detections.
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
from cdos.catalog import ReviewStatus
from cdos.catalog.models import EventFamily
from cdos.detection.usecases import DetectionUseCase, Environment
from cdos.domain.identity import PrincipalContext
from cdos.policy.engine import Operation


class UseCaseSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    use_case_id: str
    version: str
    revision: int
    status: ReviewStatus
    title: str
    objective: str
    techniques: list[str]
    event_families: list[EventFamily]
    environments: list[Environment]
    limitations: list[str]
    content_digest: str

    @classmethod
    def of(cls, use_case: DetectionUseCase) -> "UseCaseSummary":
        return cls(
            use_case_id=use_case.use_case_id,
            version=use_case.version,
            revision=use_case.revision,
            status=use_case.review.status,
            title=use_case.title,
            objective=use_case.objective,
            techniques=list(use_case.techniques),
            event_families=list(use_case.event_families),
            environments=list(use_case.applicability.environments),
            limitations=list(use_case.limitations),
            content_digest=use_case.content_digest,
        )


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/detection", tags=["detection"], responses=ERROR_RESPONSES)

    @router.get("/usecases", response_model=Page[UseCaseSummary], summary="Detection use cases")
    def list_use_cases(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard("status", "event_family"))],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
        status: ReviewStatus | None = None,
        event_family: EventFamily | None = None,
    ) -> Page[UseCaseSummary]:
        library = ctx.require(ctx.services.use_cases, principal)
        after = decode_cursor(cursor, principal.request_id)

        def work() -> tuple[list[UseCaseSummary], str | None]:
            items = [
                UseCaseSummary.of(u)
                for u in library.use_cases
                if (status is None or u.review.status is status)
                and (event_family is None or event_family in u.event_families)
            ]
            return page_items(items, key=lambda u: u.use_case_id, after=after, limit=limit)

        chunk, next_cursor = ctx.audited_read(
            principal, resource_type=KNOWLEDGE_RESOURCE_TYPE, operation=Operation.LIST, work=work
        )
        return Page(items=chunk, limit=limit, next_cursor=next_cursor)

    return router
