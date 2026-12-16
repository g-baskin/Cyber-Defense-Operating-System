"""ENG-023a /api/v1/agents: ENG-033 registry definitions (read-only; execution disabled).

Tool and skill definitions are tenant-neutral; an agent definition is listed only when the
caller's tenant is in its declared tenant scope. Descriptions are inert data, never instructions.
"""

from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict

from cdos.agents.models import AgentDefinition, Definition, DefinitionKind, ReviewStatus, RiskTier
from cdos.api.routes.common import (
    AGENT_RESOURCE_TYPE,
    DEFAULT_PAGE_SIZE,
    ERROR_RESPONSES,
    Cursor,
    Limit,
    Page,
    RouteContext,
    decode_cursor,
    page_items,
)
from cdos.domain.identity import PrincipalContext
from cdos.policy.engine import Operation


class DefinitionView(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: DefinitionKind
    definition_id: str
    version: str
    revision: int
    review_status: ReviewStatus
    owner_id: str
    description: str
    role: str | None = None
    risk_tier: RiskTier | None = None
    content_digest: str
    execution_enabled: bool = False

    @classmethod
    def of(cls, record: Definition) -> "DefinitionView":
        agent = record if isinstance(record, AgentDefinition) else None
        return cls(
            kind=record.kind,
            definition_id=record.definition_id,
            version=record.version,
            revision=record.revision,
            review_status=record.review.status,
            owner_id=record.owner_id,
            description=record.description,
            role=agent.role if agent else None,
            risk_tier=agent.risk_tier if agent else None,
            content_digest=record.content_digest,
        )


def _visible(record: Definition, tenant_id: str) -> bool:
    return not isinstance(record, AgentDefinition) or tenant_id in record.tenant_scope


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/agents", tags=["agents"], responses=ERROR_RESPONSES)

    @router.get("", response_model=Page[DefinitionView], summary="Registry definitions")
    def list_definitions(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard("kind", "status"))],
        limit: Limit = DEFAULT_PAGE_SIZE,
        cursor: Cursor = None,
        kind: DefinitionKind | None = None,
        status: ReviewStatus | None = None,
    ) -> Page[DefinitionView]:
        registry = ctx.require(ctx.services.agents, principal)
        after = decode_cursor(cursor, principal.request_id)

        def work() -> tuple[list[DefinitionView], str | None]:
            latest = [chain[-1] for chain in registry.snapshot().values() if chain]
            views = [
                DefinitionView.of(r)
                for r in latest
                if _visible(r, principal.tenant_id)
                and (kind is None or r.kind is kind)
                and (status is None or r.review.status is status)
            ]
            return page_items(
                views,
                key=lambda v: f"{v.kind.value}:{v.definition_id}@{v.version}",
                after=after,
                limit=limit,
            )

        chunk, next_cursor = ctx.audited_read(
            principal, resource_type=AGENT_RESOURCE_TYPE, operation=Operation.LIST, work=work
        )
        return Page(items=chunk, limit=limit, next_cursor=next_cursor)

    return router
