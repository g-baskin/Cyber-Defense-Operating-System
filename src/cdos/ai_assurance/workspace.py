"""Per-tenant AI assurance snapshots for the read-only workspace API (ENG-032; V17-V19, A01-A08).

A snapshot bundles the tenant's AI inventory, its reconciled inventory view, AI telemetry
coverage and the framework evidence status for one linked use case. Every value is computed by
the ENG-029/030/031 deterministic functions; nothing here scores, rates or asserts conformance.
The store is server-configured; P1 ships no tenant data, so without a configured store the API
answers ``service_unavailable``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Protocol
from uuid import UUID

from cdos.agents.registry import AgentRegistry
from cdos.ai_assurance.frameworks import (
    AIFrameworkEvidenceReport,
    AIFrameworkMappingSet,
    assess_ai_framework_evidence,
)
from cdos.ai_controls.linkage import UseCaseLinkage, framework_evidence, link_use_case
from cdos.ai_controls.scenarios import ControlEvidence
from cdos.ai_telemetry.assess import AIRecordResult, AIRecordStatus
from cdos.ai_telemetry.inventory import AIInventoryView, TenantAIInventory, build_inventory_view
from cdos.approvals.models import AutonomyPolicy
from cdos.health.ai_coverage import AICoverage, compute_ai_coverage

CONFORMANCE_STATEMENT: Final = (
    "No conformance, compliance, certification or authorization status is assessed or implied. "
    "Evidence states report only whether typed evidence references exist for a reviewed scope."
)


@dataclass(frozen=True)
class AIAssuranceSnapshot:
    tenant_id: UUID
    inventory: TenantAIInventory
    view: AIInventoryView
    coverage: AICoverage
    linkage: UseCaseLinkage
    framework_report: AIFrameworkEvidenceReport


class AIAssuranceReader(Protocol):
    def get(self, tenant_id: UUID) -> AIAssuranceSnapshot | None: ...


class StaticAIAssuranceStore:
    """Immutable, tenant-keyed snapshots; a lookup never crosses tenants."""

    def __init__(self, snapshots: Sequence[AIAssuranceSnapshot]) -> None:
        by_tenant: dict[UUID, AIAssuranceSnapshot] = {}
        for snapshot in snapshots:
            if snapshot.tenant_id in by_tenant:
                raise ValueError("one snapshot per tenant")
            if snapshot.inventory.tenant_id != snapshot.tenant_id or (
                snapshot.coverage.tenant_id != snapshot.tenant_id
            ):
                raise ValueError("snapshot parts belong to another tenant")
            by_tenant[snapshot.tenant_id] = snapshot
        self._by_tenant: Mapping[UUID, AIAssuranceSnapshot] = dict(by_tenant)

    def get(self, tenant_id: UUID) -> AIAssuranceSnapshot | None:
        return self._by_tenant.get(tenant_id)


def build_snapshot(
    *,
    inventory: TenantAIInventory,
    registry: AgentRegistry,
    autonomy: AutonomyPolicy | None,
    results: Sequence[AIRecordResult],
    control_evidence: Sequence[ControlEvidence],
    use_case_id: UUID,
    mapping: AIFrameworkMappingSet,
    evaluated_at: datetime,
    allow_candidate: bool = False,
) -> AIAssuranceSnapshot:
    view = build_inventory_view(inventory, registry, autonomy)
    coverage = compute_ai_coverage(view, results)
    linkage = link_use_case(inventory, use_case_id)
    minimization = [
        f"record:{r.record_id or r.index}" for r in results if r.status is AIRecordStatus.REJECTED
    ]
    evidence = framework_evidence(
        inventory,
        linkage,
        control_evidence=control_evidence,
        minimization_refs=minimization,
        collected_at=evaluated_at,
    )
    report = assess_ai_framework_evidence(
        mapping, str(inventory.tenant_id), evidence, evaluated_at, allow_candidate=allow_candidate
    )
    return AIAssuranceSnapshot(
        tenant_id=inventory.tenant_id,
        inventory=inventory,
        view=view,
        coverage=coverage,
        linkage=linkage,
        framework_report=report,
    )
