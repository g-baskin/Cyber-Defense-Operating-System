"""ENG-032 /api/v1/ai: read-only AI assurance views (V17-V19, A01-A08; AI-001-006).

Frameworks are the pinned ENG-029 register with final/draft/community status. Inventory,
coverage and framework evidence come from the caller's own tenant snapshot; another tenant's
asset reads exactly like a missing one. Every response that touches frameworks states
``conformance: "not_assessed"``; no score, rating or compliance status exists in this API.
"""

from collections.abc import Callable
from datetime import date
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict

from cdos.ai_assurance.frameworks import FrameworkRegister, FrameworkStatus
from cdos.ai_assurance.workspace import CONFORMANCE_STATEMENT, AIAssuranceSnapshot
from cdos.api.routes.common import ERROR_RESPONSES, RouteContext, missing
from cdos.domain.identity import PrincipalContext
from cdos.health.ai_coverage import AIDimensionCoverage
from cdos.policy.engine import Operation

AI_ASSURANCE_RESOURCE_TYPE = "ai_assurance"
NotAssessed = Literal["not_assessed"]


class _View(BaseModel):
    model_config = ConfigDict(frozen=True)


class FrameworkSourceView(_View):
    framework_id: str
    title: str
    publisher: str
    edition: str
    document_id: str
    status: FrameworkStatus
    released_on: date
    official_url: str
    handling: Literal["metadata_only", "link_only"]
    mappable: bool
    conformance: NotAssessed = "not_assessed"


class FrameworkRegisterView(_View):
    register_version: str
    retrieved_on: date
    items: list[FrameworkSourceView]
    conformance: NotAssessed = "not_assessed"
    statement: str = CONFORMANCE_STATEMENT


class AssetView(_View):
    asset_id: UUID
    kind: str
    display_name: str
    inventory_state: str
    owner_ref: str | None
    data_classes: list[str]
    risk_tier: str
    lifecycle: str
    unknowns: list[str]
    relations: list[dict[str, str]]
    agent_definition_ids: list[str]
    tool_definition_ids: list[str]


class InventoryView(_View):
    tenant_id: UUID
    population_complete: bool
    assets: list[AssetView]
    agents: dict[str, str]
    agent_tools: dict[str, dict[str, str]]
    gated_tools: list[str]
    models: dict[str, str]
    memory_stores: dict[str, str]
    unresolved_agents: list[str]
    unresolved_tools: list[str]
    unknown_models: list[str]
    unknown_memory_stores: list[str]


class CoverageView(_View):
    tenant_id: UUID
    evaluator: str
    records_assessed: int
    accepted: int
    quarantined: int
    rejected: int
    dimensions: list[AIDimensionCoverage]
    scope_note: str = (
        "Observation coverage of the declared AI inventory only; an unknown denominator means "
        "the population is incomplete or holds unknown assets. Not adequacy or tested detection."
    )


class RequirementEvidenceView(_View):
    requirement: str
    framework_id: str
    identifier: str
    framework_status: FrameworkStatus
    evidence_state: str
    evidence_ids: list[str]
    expected_evidence_types: list[str]
    mapping_entry_ids: list[str]
    not_assessed_reason: str | None
    conformance: NotAssessed = "not_assessed"


class FrameworkEvidenceView(_View):
    tenant_id: UUID
    use_case_id: UUID
    use_case_fully_linked: bool
    missing_links: list[str]
    mapping_id: str
    mapping_version: str
    mapping_revision: int
    mapping_review_status: str
    mapping_eligible: bool
    mapping_digest: str
    register_version: str
    evaluated_at: str
    requirements: list[RequirementEvidenceView]
    conformance: NotAssessed = "not_assessed"
    statement: str = CONFORMANCE_STATEMENT
    disclaimer: str


def _asset(snapshot: AIAssuranceSnapshot, asset_id: UUID) -> AssetView:
    for asset in snapshot.inventory.assets:
        if asset.asset_id == asset_id:
            d = asset.declaration
            return AssetView(
                asset_id=asset.asset_id,
                kind=d.kind.value,
                display_name=d.display_name,
                inventory_state=d.inventory_state.value,
                owner_ref=d.owner_ref,
                data_classes=sorted(c.value for c in d.data_classes),
                risk_tier=d.risk_tier.value,
                lifecycle=d.lifecycle.value,
                unknowns=[u.value for u in d.unknowns()],
                relations=sorted(
                    (
                        {"relation": r.relation.value, "target_asset_id": str(r.target_asset_id)}
                        for r in d.relations
                    ),
                    key=lambda r: (r["relation"], r["target_asset_id"]),
                ),
                agent_definition_ids=sorted(d.agent_definition_ids),
                tool_definition_ids=sorted(d.tool_definition_ids),
            )
    raise missing()


def _frameworks(register: FrameworkRegister) -> FrameworkRegisterView:
    items = [
        FrameworkSourceView(
            framework_id=e.framework_id,
            title=e.title,
            publisher=e.publisher,
            edition=e.edition,
            document_id=e.document_id,
            status=e.status,
            released_on=e.released_on,
            official_url=e.official_url,
            handling=e.handling,
            mappable=e.handling != "link_only" and e.status is not FrameworkStatus.DRAFT,
        )
        for e in sorted(register.entries, key=lambda e: e.framework_id)
    ]
    return FrameworkRegisterView(
        register_version=register.register_version, retrieved_on=register.retrieved_on, items=items
    )


def _inventory(s: AIAssuranceSnapshot) -> InventoryView:
    v = s.view
    return InventoryView(
        tenant_id=s.tenant_id,
        population_complete=s.inventory.complete,
        assets=[
            _asset(s, a.asset_id) for a in sorted(s.inventory.assets, key=lambda a: a.asset_id)
        ],
        agents=dict(sorted(v.agents.items())),
        agent_tools={k: dict(sorted(t.items())) for k, t in sorted(v.agent_tools.items())},
        gated_tools=list(v.gated_tools),
        models=dict(sorted(v.models.items())),
        memory_stores=dict(sorted(v.memory_stores.items())),
        unresolved_agents=list(v.unresolved_agents),
        unresolved_tools=list(v.unresolved_tools),
        unknown_models=list(v.unknown_models),
        unknown_memory_stores=list(v.unknown_memory_stores),
    )


def _coverage(s: AIAssuranceSnapshot) -> CoverageView:
    c = s.coverage
    return CoverageView(
        tenant_id=c.tenant_id,
        evaluator=c.evaluator,
        records_assessed=c.records_assessed,
        accepted=c.accepted,
        quarantined=c.quarantined,
        rejected=c.rejected,
        dimensions=list(c.dimensions),
    )


def _evidence(s: AIAssuranceSnapshot) -> FrameworkEvidenceView:
    r = s.framework_report
    return FrameworkEvidenceView(
        tenant_id=s.tenant_id,
        use_case_id=s.linkage.use_case_id,
        use_case_fully_linked=s.linkage.fully_linked,
        missing_links=list(s.linkage.missing_links),
        mapping_id=r.mapping_id,
        mapping_version=r.mapping_version,
        mapping_revision=r.mapping_revision,
        mapping_review_status=r.mapping_review_status.value,
        mapping_eligible=r.mapping_eligible,
        mapping_digest=r.mapping_digest,
        register_version=r.register_version,
        evaluated_at=r.evaluated_at.isoformat(),
        requirements=[
            RequirementEvidenceView(
                requirement=x.ref.key,
                framework_id=x.ref.framework_id,
                identifier=x.ref.identifier,
                framework_status=x.framework_status,
                evidence_state=x.status.value,
                evidence_ids=list(x.evidence_ids),
                expected_evidence_types=[t.value for t in x.expected_evidence_types],
                mapping_entry_ids=list(x.mapping_entry_ids),
                not_assessed_reason=x.not_assessed_reason.value if x.not_assessed_reason else None,
            )
            for x in r.results
        ],
        disclaimer=r.disclaimer,
    )


def build(ctx: RouteContext) -> APIRouter:
    router = APIRouter(prefix="/api/v1/ai", tags=["ai-assurance"], responses=ERROR_RESPONSES)

    def snapshot_read[T](
        principal: PrincipalContext, render: Callable[[AIAssuranceSnapshot], T]
    ) -> T:
        store = ctx.require(ctx.services.ai_assurance, principal)

        def work() -> T:
            snapshot = store.get(UUID(principal.tenant_id))
            if snapshot is None:
                raise missing()
            return render(snapshot)

        return ctx.audited_read(
            principal,
            resource_type=AI_ASSURANCE_RESOURCE_TYPE,
            operation=Operation.READ,
            work=work,
        )

    @router.get(
        "/frameworks", response_model=FrameworkRegisterView, summary="Pinned AI framework sources"
    )
    def frameworks(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
    ) -> FrameworkRegisterView:
        register = ctx.require(ctx.services.ai_frameworks, principal)
        return ctx.audited_read(
            principal,
            resource_type=AI_ASSURANCE_RESOURCE_TYPE,
            operation=Operation.LIST,
            work=lambda: _frameworks(register),
        )

    @router.get("/inventory", response_model=InventoryView, summary="Tenant AI inventory view")
    def inventory(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
    ) -> InventoryView:
        return snapshot_read(principal, _inventory)

    @router.get(
        "/inventory/assets/{asset_id}", response_model=AssetView, summary="One AI inventory asset"
    )
    def asset(
        asset_id: UUID,
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
    ) -> AssetView:
        return snapshot_read(principal, lambda s: _asset(s, asset_id))

    @router.get("/coverage", response_model=CoverageView, summary="AI telemetry coverage")
    def coverage(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
    ) -> CoverageView:
        return snapshot_read(principal, _coverage)

    @router.get(
        "/framework-evidence",
        response_model=FrameworkEvidenceView,
        summary="Per-requirement AI framework evidence state (no conformance)",
    )
    def evidence(
        principal: Annotated[PrincipalContext, Depends(ctx.principal)],
        _guard: Annotated[None, Depends(ctx.query_guard())],
    ) -> FrameworkEvidenceView:
        return snapshot_read(principal, _evidence)

    return router
