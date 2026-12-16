"""ENG-023a /api/v1/compliance: pinned control catalogs (ENG-039), catalog data only.

No mapping status, assessment, score or compliance claim is exposed here.
"""

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict

from cdos.api.routes.common import (
    DEFAULT_PAGE_SIZE,
    ERROR_RESPONSES,
    EXPORT_ERROR_RESPONSES,
    KNOWLEDGE_RESOURCE_TYPE,
    Cursor,
    Limit,
    Page,
    RouteContext,
    decode_cursor,
    missing,
    not_found,
    page_items,
)
from cdos.compliance.models import ComplianceError
from cdos.domain.identity import PrincipalContext
from cdos.evidence.models import clearance_for
from cdos.knowledge.controls import ControlFramework, ControlKind
from cdos.policy.engine import Operation

COMPLIANCE_RESOURCE_TYPE = "compliance_assessment"


def missing_tenant(principal: PrincipalContext) -> Exception:
    return not_found(principal.request_id)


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

    @router.get(
        "/assessment-results",
        response_model=dict[str, Any],
        responses=EXPORT_ERROR_RESPONSES,
        summary="OSCAL assessment-results export (evidence status; not a certification)",
    )
    def export_assessment_results(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard("assessment_id"))],
        assessment_id: Annotated[UUID, Query()],
    ) -> dict[str, Any]:
        service = ctx.require(ctx.services.compliance_export, principal)
        try:
            tenant_id = UUID(principal.tenant_id)
        except ValueError:
            raise missing_tenant(principal) from None
        clearance = clearance_for(principal.roles)

        def work() -> dict[str, Any]:
            document = service.export(tenant_id, assessment_id, clearance)
            if document is None:
                raise missing()
            return document

        return ctx.audited_read(
            principal,
            resource_type=COMPLIANCE_RESOURCE_TYPE,
            operation=Operation.EXPORT,
            work=work,
            resource_id=str(assessment_id),
            rejected=(ComplianceError,),
        )

    return router
