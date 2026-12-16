"""ENG-042 /api/v1/metrics: management metrics over recorded records (read-only).

Authorization is identical to the underlying reads: each area is an audited read of the same
resource type and operation as the data it summarizes (ATT&CK view: ``assessment``/read, as
``/api/v1/coverage``; source health: ``evidence``/list, as ``/api/v1/health/sources``, with the
same evidence-clearance withholding; remediation: ``finding``/list, as ``/api/v1/findings``;
cases: ``case``/read, as ``GET /api/v1/cases``). A role denied the data is denied the metric.
The summary performs the four area reads in order and stops at the first denial. The tenant
comes only from the verified principal; another tenant's inputs answer the same ``not_found``
as none.
"""

from collections.abc import Callable
from typing import Annotated, Final
from uuid import UUID

from fastapi import APIRouter, Depends

from cdos.api.routes.common import ERROR_RESPONSES, RouteContext, missing, not_found
from cdos.domain.identity import PrincipalContext
from cdos.evidence.models import clearance_for
from cdos.metrics import Area, AreaMetrics, MetricsInputs, MetricsSummary, compute_area, summarize
from cdos.policy.engine import Operation

AREA_POLICY: Final[dict[Area, tuple[str, Operation]]] = {
    Area.ATTACK_TELEMETRY: ("assessment", Operation.READ),
    Area.SOURCE_HEALTH: ("evidence", Operation.LIST),
    Area.REMEDIATION: ("finding", Operation.LIST),
    Area.CASES: ("case", Operation.READ),
}
AREA_PATHS: Final = {
    Area.ATTACK_TELEMETRY: "/attack-telemetry",
    Area.SOURCE_HEALTH: "/source-health",
    Area.REMEDIATION: "/remediation",
    Area.CASES: "/cases",
}


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/metrics", tags=["metrics"], responses=ERROR_RESPONSES)

    def _read_area(principal: PrincipalContext, area: Area) -> tuple[MetricsInputs, AreaMetrics]:
        store = ctx.require(ctx.services.metrics, principal)
        try:
            tenant_id = UUID(principal.tenant_id)
        except ValueError:
            raise not_found(principal.request_id) from None

        def work() -> tuple[MetricsInputs, AreaMetrics]:
            inputs = store.inputs_for(tenant_id)
            if inputs is None or inputs.tenant_id != tenant_id:
                raise missing()
            return inputs, compute_area(area, inputs, clearance=clearance_for(principal.roles))

        resource_type, operation = AREA_POLICY[area]
        return ctx.audited_read(
            principal, resource_type=resource_type, operation=operation, work=work
        )

    @router.get(
        "/summary",
        response_model=MetricsSummary,
        summary="All metric areas; requires every underlying read permission",
    )
    def get_summary(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
    ) -> MetricsSummary:
        results = [_read_area(principal, area) for area in Area]
        inputs = results[0][0]
        if any(i is not inputs and i != inputs for i, _ in results):
            # The store changed between area reads; never assemble a mixed summary.
            raise not_found(principal.request_id)
        return summarize(
            inputs,
            clearance=clearance_for(principal.roles),
            areas=[metrics for _, metrics in results],
        )

    def _area_route(area: Area) -> Callable[..., AreaMetrics]:
        def get_area(
            principal: Annotated[PrincipalContext, Depends(ctx.principal)],
            _guard: Annotated[None, Depends(ctx.query_guard())],
        ) -> AreaMetrics:
            return _read_area(principal, area)[1]

        get_area.__name__ = f"get_metrics_{area.value}"
        return get_area

    for area, path in AREA_PATHS.items():
        resource_type, operation = AREA_POLICY[area]
        router.add_api_route(
            path,
            _area_route(area),
            methods=["GET"],
            response_model=AreaMetrics,
            summary=f"{area.value} metrics (same policy as {resource_type}/{operation.value})",
        )

    return router
