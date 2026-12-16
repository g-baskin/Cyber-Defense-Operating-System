"""ENG-038 /api/v1/coverage: per-technique ATT&CK assurance states and a Navigator layer.

Read-only and tenant-scoped from the verified principal only. The view separates ATT&CK
mapping, telemetry suitability, configuration and testing; configuration and testing are not
assessed in P1, so no technique has established assurance. A tenant without a view, and any
other tenant's view, answer the same ``not_found``.
"""

from collections.abc import Callable
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends

from cdos.api.routes.common import ERROR_RESPONSES, RouteContext, missing, not_found
from cdos.detection.coverage import TenantAttackAssurance
from cdos.detection.layer import build_layer, validate_layer
from cdos.domain.identity import PrincipalContext
from cdos.policy.engine import Operation

COVERAGE_RESOURCE_TYPE = "assessment"


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/coverage", tags=["coverage"], responses=ERROR_RESPONSES)

    def _read[T](principal: PrincipalContext, render: Callable[[TenantAttackAssurance], T]) -> T:
        store = ctx.require(ctx.services.coverage, principal)
        try:
            tenant_id = UUID(principal.tenant_id)
        except ValueError:
            raise not_found(principal.request_id) from None

        def work() -> T:
            view = store.for_tenant(tenant_id)
            if view is None or view.tenant_id != tenant_id:
                raise missing()
            # Rendering and layer validation run inside the audited read: a failure is an
            # audited operation failure (503), never a partial or unvalidated response.
            return render(view)

        return ctx.audited_read(
            principal, resource_type=COVERAGE_RESOURCE_TYPE, operation=Operation.READ, work=work
        )

    @router.get(
        "",
        response_model=TenantAttackAssurance,
        summary="Per-technique mapping, telemetry, configuration and test states (no claim)",
    )
    def get_assurance(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
    ) -> TenantAttackAssurance:
        return _read(principal, lambda view: view)

    @router.get(
        "/layer",
        response_model=dict[str, Any],
        summary="ATT&CK Navigator layer 4.5 of telemetry suitability (not a coverage claim)",
    )
    def get_layer(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
    ) -> dict[str, Any]:
        def render(view: TenantAttackAssurance) -> dict[str, Any]:
            layer = build_layer(view)
            validate_layer(layer)
            return layer

        return _read(principal, render)

    return router
