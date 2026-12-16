"""Per-tenant AI assurance snapshots for the read-only workspace API (ENG-032; V17-V19, A01-A08).

A snapshot bundles the tenant's AI inventory, its reconciled inventory view, AI telemetry
coverage and the framework evidence status for one linked use case. Every value is computed by
the ENG-029/030/031 deterministic functions; nothing here scores, rates or asserts conformance.
The store is server-configured; P1 ships no tenant data, so without a configured store the API
answers ``service_unavailable``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, fields, is_dataclass
from datetime import datetime
from typing import Final, Protocol
from uuid import UUID

from pydantic import BaseModel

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


def _tenant_ids(value: object) -> set[str]:
    """Every ``tenant_id`` carried anywhere inside ``value`` (models, dataclasses, containers)."""
    found: set[str] = set()
    if isinstance(value, BaseModel):
        for name in type(value).model_fields:
            item = getattr(value, name)
            if name == "tenant_id":
                found.add(str(item))
            else:
                found |= _tenant_ids(item)
    elif is_dataclass(value) and not isinstance(value, type):
        for field in fields(value):
            item = getattr(value, field.name)
            if field.name == "tenant_id":
                found.add(str(item))
            else:
                found |= _tenant_ids(item)
    elif isinstance(value, Mapping):
        for item in value.values():
            found |= _tenant_ids(item)
    elif isinstance(value, (tuple, list, set, frozenset)):
        for item in value:
            found |= _tenant_ids(item)
    return found


@dataclass(frozen=True)
class AIAssuranceSnapshot:
    """One tenant's assurance views. Every tenant-bearing part, at any depth, must name
    ``tenant_id``; a mixed snapshot is refused at construction (including ``dataclasses.replace``).
    """

    tenant_id: UUID
    inventory: TenantAIInventory
    view: AIInventoryView
    coverage: AICoverage
    linkage: UseCaseLinkage
    framework_report: AIFrameworkEvidenceReport

    def __post_init__(self) -> None:
        if _tenant_ids(self) != {str(self.tenant_id)}:
            raise ValueError("snapshot parts belong to another tenant")


class AIAssuranceReader(Protocol):
    def get(self, tenant_id: UUID) -> AIAssuranceSnapshot | None: ...


class StaticAIAssuranceStore:
    """Immutable, tenant-keyed snapshots; a lookup never crosses tenants."""

    def __init__(self, snapshots: Sequence[AIAssuranceSnapshot]) -> None:
        by_tenant: dict[UUID, AIAssuranceSnapshot] = {}
        for snapshot in snapshots:
            if snapshot.tenant_id in by_tenant:
                raise ValueError("one snapshot per tenant")
            if _tenant_ids(snapshot) != {str(snapshot.tenant_id)}:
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
    # A retransmitted rejected record yields the same reference; keep one (first-seen order)
    # so repeats cannot raise duplicate evidence IDs.
    minimization = list(
        dict.fromkeys(
            f"record:{r.record_id or r.index}"
            for r in results
            if r.status is AIRecordStatus.REJECTED
        )
    )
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
