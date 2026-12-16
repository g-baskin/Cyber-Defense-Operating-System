"""Link one AI use case to owner, data classes, risk tier, assets and framework evidence.

Linkage reads only declared inventory relations; a missing link stays a named gap. Framework
evidence inputs feed the ENG-029 ``assess_ai_framework_evidence``, which reports evidence
status per identifier and never a compliance or conformance result (V17, A01, A08).
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from cdos.ai_assurance.frameworks import AIEvidenceType
from cdos.ai_assurance.inventory import AssetKind, RelationType, RiskTier
from cdos.ai_controls.scenarios import ControlEvidence
from cdos.ai_telemetry.inventory import TenantAIInventory
from cdos.compliance.assessment import EvidenceInput


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class UseCaseLinkage(_Frozen):
    tenant_id: UUID
    use_case_id: UUID
    owner_ref: str | None
    data_classes: tuple[str, ...]
    risk_tier: str
    system_ids: tuple[str, ...]
    model_ids: tuple[str, ...]
    provider_ids: tuple[str, ...]
    memory_store_ids: tuple[str, ...]
    evaluation_ids: tuple[str, ...]
    agent_ids: tuple[str, ...]
    tool_ids: tuple[str, ...]
    unknowns: tuple[str, ...]
    missing_links: tuple[str, ...]
    fully_linked: bool


def _targets(inventory: TenantAIInventory, source: UUID, relation: RelationType) -> list[UUID]:
    declaration = inventory.get(source).declaration
    return sorted(r.target_asset_id for r in declaration.relations if r.relation is relation)


def link_use_case(inventory: TenantAIInventory, use_case_id: UUID) -> UseCaseLinkage:
    use_case = inventory.get(use_case_id).declaration
    if use_case.kind is not AssetKind.USE_CASE:
        raise ValueError("asset is not a use case")
    systems = _targets(inventory, use_case_id, RelationType.PART_OF)
    models = set(_targets(inventory, use_case_id, RelationType.USES_MODEL))
    memory = set(_targets(inventory, use_case_id, RelationType.USES_MEMORY))
    providers: set[UUID] = set()
    for system in systems:
        models |= set(_targets(inventory, system, RelationType.USES_MODEL))
        memory |= set(_targets(inventory, system, RelationType.USES_MEMORY))
        providers |= set(_targets(inventory, system, RelationType.USES_PROVIDER))
    for model in models:
        providers |= set(_targets(inventory, model, RelationType.PROVIDED_BY))
    evaluations = sorted(
        a.asset_id
        for a in inventory.assets
        if a.declaration.kind is AssetKind.EVALUATION
        and any(
            r.relation is RelationType.EVALUATES and r.target_asset_id in {use_case_id, *systems}
            for r in a.declaration.relations
        )
    )
    agents = set(use_case.agent_definition_ids)
    tools = set(use_case.tool_definition_ids)
    for system in systems:
        agents |= set(inventory.get(system).declaration.agent_definition_ids)
        tools |= set(inventory.get(system).declaration.tool_definition_ids)
    missing = []
    checks = (
        ("owner", use_case.owner_ref is None),
        ("data_classes", not use_case.data_classes),
        ("risk_tier", use_case.risk_tier is RiskTier.NOT_ASSESSED),
        ("ai_system", not systems),
        ("model", not models),
        ("provider", not providers),
        ("memory_store", not memory),
        ("evaluation", not evaluations),
        ("agent", not agents),
    )
    missing = [name for name, absent in checks if absent]
    return UseCaseLinkage(
        tenant_id=inventory.tenant_id,
        use_case_id=use_case_id,
        owner_ref=use_case.owner_ref,
        data_classes=tuple(sorted(c.value for c in use_case.data_classes)),
        risk_tier=use_case.risk_tier.value,
        system_ids=tuple(str(i) for i in systems),
        model_ids=tuple(sorted(str(i) for i in models)),
        provider_ids=tuple(sorted(str(i) for i in providers)),
        memory_store_ids=tuple(sorted(str(i) for i in memory)),
        evaluation_ids=tuple(str(i) for i in evaluations),
        agent_ids=tuple(sorted(agents)),
        tool_ids=tuple(sorted(tools)),
        unknowns=tuple(u.value for u in use_case.unknowns()),
        missing_links=tuple(missing),
        fully_linked=not missing,
    )


def framework_evidence(
    inventory: TenantAIInventory,
    linkage: UseCaseLinkage,
    *,
    control_evidence: Sequence[ControlEvidence],
    minimization_refs: Sequence[str],
    collected_at: datetime,
) -> tuple[EvidenceInput, ...]:
    """Typed evidence references for the linked use case; only what the records support."""
    tenant = str(linkage.tenant_id)
    uc = str(linkage.use_case_id)
    items: list[tuple[str, AIEvidenceType, str]] = []
    if linkage.owner_ref is not None:
        items.append((f"f14:{uc}:owner", AIEvidenceType.AI_OWNER_RECORD, f"inventory:{uc}"))
    if linkage.risk_tier != RiskTier.NOT_ASSESSED.value:
        items.append((f"f14:{uc}:risk-tier", AIEvidenceType.AI_RISK_TIER_RECORD, f"inventory:{uc}"))
    for asset in sorted({*linkage.model_ids, *linkage.system_ids, uc}):
        if inventory.get(UUID(asset)).declaration.unknowns():
            items.append(
                (
                    f"f14:{asset}:unknowns",
                    AIEvidenceType.AI_UNKNOWN_STATE_RECORD,
                    f"inventory:{asset}",
                )
            )
    for asset in linkage.provider_ids:
        items.append(
            (f"f14:{asset}:provider", AIEvidenceType.AI_PROVIDER_RECORD, f"inventory:{asset}")
        )
    for asset in linkage.memory_store_ids:
        items.append(
            (f"f14:{asset}:memory", AIEvidenceType.AI_MEMORY_STORE_RECORD, f"inventory:{asset}")
        )
    for asset in linkage.evaluation_ids:
        items.append(
            (f"f14:{asset}:evaluation", AIEvidenceType.AI_EVALUATION_RECORD, f"inventory:{asset}")
        )
    tenant_chain = [c for c in control_evidence if c.tenant_id == linkage.tenant_id]
    if tenant_chain:
        head = tenant_chain[-1].digest
        items.append(
            (
                f"f14:control:{head[:16]}",
                AIEvidenceType.AI_MODEL_DISABLED_POLICY_TEST,
                f"chain:{head}",
            )
        )
    for ref in minimization_refs:
        items.append((f"f14:minimization:{ref}", AIEvidenceType.AI_EVIDENCE_MINIMIZATION_TEST, ref))
    return tuple(
        EvidenceInput(
            evidence_id=evidence_id,
            evidence_type=kind.value,
            tenant_id=tenant,
            collected_at=collected_at,
            reference=reference,
        )
        for evidence_id, kind, reference in items
    )
