"""Tenant AI inventory view used to reconcile telemetry and to set coverage denominators.

Built from ENG-029 inventory declarations, the ENG-033 agent registry and the tenant's current
ENG-034 autonomy policy. Nothing here is inferred: an agent resolves only through an approved,
tenant-scoped definition; a model counts only when declared with a family and revision; shadow
and unknown assets stay explicit unknowns.
"""

from __future__ import annotations

from typing import Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from cdos.agents.models import AgentDefinition, ReviewStatus, ToolDefinition
from cdos.agents.registry import AgentRegistry
from cdos.ai_assurance.inventory import (
    AIAssetDeclaration,
    AssetKind,
    InventoryState,
    ModelAttributes,
)
from cdos.approvals.models import (
    SIDE_EFFECT_ACTION,
    AutonomyOutcome,
    AutonomyPolicy,
    agent_requires_approval,
    effective_outcome,
)

MAX_INVENTORY_ASSETS = 200


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class InventoryAsset(_Frozen):
    asset_id: UUID
    declaration: AIAssetDeclaration


class TenantAIInventory(_Frozen):
    """One tenant's declared AI assets. ``complete`` states that the list is the whole
    authorized population; an incomplete inventory leaves every denominator unknown."""

    tenant_id: UUID
    complete: bool
    assets: tuple[InventoryAsset, ...] = Field(max_length=MAX_INVENTORY_ASSETS)

    @model_validator(mode="after")
    def _closed(self) -> Self:
        ids = [a.asset_id for a in self.assets]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate asset_id")
        known = set(ids)
        for asset in self.assets:
            if any(r.target_asset_id not in known for r in asset.declaration.relations):
                raise ValueError("relation target outside this tenant inventory")
        return self

    def get(self, asset_id: UUID) -> InventoryAsset:
        for asset in self.assets:
            if asset.asset_id == asset_id:
                return asset
        raise KeyError(str(asset_id))


def model_key(family: str, revision: str) -> str:
    return f"{family}@{revision}"


class AIInventoryView(_Frozen):
    tenant_id: UUID
    complete: bool
    agents: dict[str, str]
    """Agent definition ID -> approved version whose tenant scope includes this tenant."""
    unresolved_agents: tuple[str, ...]
    agent_tools: dict[str, dict[str, str]]
    """Agent definition ID -> its own approved tool scope (tool ID -> approved version)."""
    tools: dict[str, str]
    """Tool definition ID -> approved version in a resolved agent's scope."""
    unresolved_tools: tuple[str, ...]
    gated_tools: tuple[str, ...]
    """Tools whose action class requires human approval (agent or tenant policy, stricter)."""
    models: dict[str, str]
    """``family@revision`` -> asset ID, for declared models with a known revision."""
    unknown_models: tuple[str, ...]
    memory_stores: dict[str, str]
    """Memory store display name -> asset ID, for declared stores."""
    unknown_memory_stores: tuple[str, ...]


def _approved_agents(registry: AgentRegistry, tenant: str) -> dict[str, AgentDefinition]:
    found: dict[str, AgentDefinition] = {}
    for chain in registry.snapshot().values():
        latest = chain[-1]
        if (
            isinstance(latest, AgentDefinition)
            and latest.review.status is ReviewStatus.APPROVED
            and tenant in latest.tenant_scope
        ):
            current = found.get(latest.definition_id)
            if current is None or latest.version > current.version:
                found[latest.definition_id] = latest
    return found


def build_inventory_view(
    inventory: TenantAIInventory, registry: AgentRegistry, autonomy: AutonomyPolicy | None
) -> AIInventoryView:
    if autonomy is not None and autonomy.tenant_id != inventory.tenant_id:
        raise ValueError("autonomy policy belongs to another tenant")
    tenant = str(inventory.tenant_id)
    approved = _approved_agents(registry, tenant)
    referenced: set[str] = set()
    declared_tools: set[str] = set()
    models: dict[str, str] = {}
    unknown_models: list[str] = []
    stores: dict[str, str] = {}
    unknown_stores: list[str] = []
    for asset in inventory.assets:
        declaration: AIAssetDeclaration = asset.declaration
        referenced |= set(declaration.agent_definition_ids)
        declared_tools |= set(declaration.tool_definition_ids)
        declared = declaration.inventory_state is InventoryState.DECLARED
        if declaration.kind is AssetKind.MODEL:
            attrs = declaration.attributes
            if (
                declared
                and isinstance(attrs, ModelAttributes)
                and attrs.model_family
                and attrs.revision
            ):
                models[model_key(attrs.model_family, attrs.revision)] = str(asset.asset_id)
            else:
                unknown_models.append(str(asset.asset_id))
        elif declaration.kind is AssetKind.MEMORY_STORE:
            if declared:
                stores[declaration.display_name] = str(asset.asset_id)
            else:
                unknown_stores.append(str(asset.asset_id))
    agents: dict[str, str] = {}
    tools: dict[str, str] = {}
    agent_tools: dict[str, dict[str, str]] = {}
    gated: set[str] = set()
    unresolved_tools: set[str] = set()
    for agent_id in sorted(referenced):
        agent = approved.get(agent_id)
        if agent is None:
            continue
        agents[agent_id] = agent.version
        scope: dict[str, str] = {}
        agent_tools[agent_id] = scope
        for ref in sorted(agent.tool_refs, key=lambda r: (r.definition_id, r.version)):
            tool: ToolDefinition | None = registry.approved_tool(ref)
            if tool is None:
                unresolved_tools.add(ref.definition_id)
                continue
            tools[ref.definition_id] = ref.version
            scope[ref.definition_id] = ref.version
            action = SIDE_EFFECT_ACTION[tool.side_effect]
            needs = agent_requires_approval(agent.approval_required_for, tool.side_effect)
            if effective_outcome(autonomy, action, needs) is AutonomyOutcome.REQUIRE_APPROVAL:
                gated.add(ref.definition_id)
    unresolved_tools |= declared_tools - set(tools)
    return AIInventoryView(
        tenant_id=inventory.tenant_id,
        complete=inventory.complete,
        agents=agents,
        unresolved_agents=tuple(sorted(referenced - set(agents))),
        agent_tools=agent_tools,
        tools=tools,
        unresolved_tools=tuple(sorted(unresolved_tools)),
        gated_tools=tuple(sorted(gated)),
        models=models,
        unknown_models=tuple(sorted(unknown_models)),
        memory_stores=stores,
        unknown_memory_stores=tuple(sorted(unknown_stores)),
    )
