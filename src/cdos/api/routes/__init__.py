"""ENG-023a /api/v1 workspace routers (GET only), plus ENG-036b case writes (POST, audited)."""

from collections.abc import Callable, Sequence

from fastapi import APIRouter

from cdos.api.routes import (
    agents,
    ai,
    attack,
    cases,
    catalog,
    compliance,
    coverage,
    detection,
    evidence,
    findings,
    graph,
    health,
    intel,
    jobs,
    metrics,
    sources,
)
from cdos.api.routes.common import RouteContext, WorkspaceServices
from cdos.api.routes.extensions import RESERVED_ENDPOINTS, ExtensionPoint
from cdos.audit.service import AuditService
from cdos.domain.identity import PrincipalContext
from cdos.policy.engine import PrincipalValidator

_BUILDERS = (
    sources,
    catalog,
    evidence,
    jobs,
    attack,
    detection,
    coverage,
    metrics,
    compliance,
    agents,
    health,
    findings,
    ai,
    graph,
    cases,
    intel,
)


def packaged_knowledge(**services: object) -> WorkspaceServices:
    """Load the packaged, integrity-checked reference knowledge plus any supplied services."""
    from cdos.agents.synthetic import synthetic_registry
    from cdos.ai_assurance.frameworks import load_framework_register
    from cdos.catalog import load_approved_catalog
    from cdos.detection.usecases import load_candidate_library
    from cdos.knowledge.attack import load_attack_knowledge
    from cdos.knowledge.controls import ControlFramework, load_control_catalog

    values: dict[str, object] = {
        "catalog": load_approved_catalog()[1],
        "attack": load_attack_knowledge(),
        "use_cases": load_candidate_library(),
        "control_catalogs": {f: load_control_catalog(f) for f in ControlFramework},
        "agents": synthetic_registry(),
        "ai_frameworks": load_framework_register(),
    }
    values.update(services)
    return WorkspaceServices(**values)  # type: ignore[arg-type]


def build_workspace_router(
    *,
    principal: Callable[..., PrincipalContext],
    audit: AuditService | None,
    validator: PrincipalValidator | None,
    services: WorkspaceServices,
    extra: Sequence[Callable[[RouteContext], APIRouter]] = (),
) -> APIRouter:
    ctx = RouteContext(principal=principal, audit=audit, validator=validator, services=services)
    router = APIRouter()
    for module in _BUILDERS:
        router.include_router(module.build(ctx))
    for builder in extra:
        router.include_router(builder(ctx))
    return router


__all__ = [
    "RESERVED_ENDPOINTS",
    "ExtensionPoint",
    "RouteContext",
    "WorkspaceServices",
    "build_workspace_router",
    "packaged_knowledge",
]
