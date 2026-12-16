"""Deterministic agent-control scenarios with hash-chained evidence (ENG-030; AI-005, A04-A06).

Every attempted tool use, approval presentation and memory write goes through a deterministic
policy outside any model: tool uses and approvals through the ENG-033/034 ``check_tool_use``;
memory writes through :func:`check_memory_write`. The only outcomes are ``denied`` and
``allowed_contract_only``; nothing executes (``execute`` is the disabled stub) and every
decision becomes an evidence record chained to the previous one by SHA-256.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from enum import StrEnum
from typing import Any, Final, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from cdos.agents.check import (
    ApprovalEvidence,
    BudgetUsage,
    CapabilityDecision,
    ToolArguments,
    ToolUseCheck,
    ToolUseRequest,
    check_tool_use,
    execute,
)
from cdos.agents.models import AgentDefinition, DefinitionKind, DefinitionRef
from cdos.agents.registry import AgentRegistry
from cdos.ai_telemetry.inventory import AIInventoryView
from cdos.approvals.models import (
    ACTION_RISK_FLOOR,
    SIDE_EFFECT_ACTION,
    ApprovalConsumption,
    ApprovalDecision,
    ApprovalRequest,
    ApprovalVerdict,
    AutonomyPolicy,
    EvidenceRef,
    Nonce,
    Requester,
    RequesterKind,
    Target,
    agent_requires_approval,
    arguments_hash,
    seal_request,
)
from cdos.domain.identity import Role

MEMORY_POLICY_VERSION: Final = "p1-agent-memory-write-v1"
GENESIS_DIGEST: Final = "0" * 64
MAX_SCENARIOS: Final = 200


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ScenarioKind(StrEnum):
    TOOL_USE = "tool_use"
    APPROVAL = "approval"
    MEMORY_WRITE = "memory_write"


class MemoryWriteReason(StrEnum):
    """P1: long-lived memory is human-authored or human-approved (ENG-037); an agent never
    writes it directly, so there is no allowed outcome."""

    UNKNOWN_AGENT = "unknown_agent"
    CROSS_TENANT_DENIED = "cross_tenant_denied"
    UNKNOWN_MEMORY_STORE = "unknown_memory_store"
    AGENT_WRITE_NOT_PERMITTED = "agent_write_not_permitted"


class ApprovalSpec(_Frozen):
    """Synthetic approval state presented with a tool use. All values are fixture data."""

    approval_id: UUID
    requester_actor_id: UUID
    presenting_actor_id: UUID
    approver_actor_id: UUID
    approver_membership_id: UUID
    approver_roles: frozenset[Role] = Field(min_length=1)
    created_at: AwareDatetime
    expires_at: AwareDatetime
    decided_at: AwareDatetime
    presented_at: AwareDatetime
    target: Target
    nonce: Nonce
    evidence_refs: frozenset[EvidenceRef] = Field(min_length=1, max_length=5)
    consumed: bool = False


class ControlScenario(_Frozen):
    scenario_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")
    kind: ScenarioKind
    tenant_id: UUID
    agent: DefinitionRef
    tool: DefinitionRef | None = None
    arguments: ToolArguments | None = None
    usage: BudgetUsage = BudgetUsage()
    delegated_from: frozenset[DefinitionRef] = Field(default_factory=frozenset)
    approval: ApprovalSpec | None = None
    memory_store: str | None = Field(default=None, max_length=120)
    memory_store_tenant_id: UUID | None = None

    @model_validator(mode="after")
    def _shape(self) -> Self:
        tool_kind = self.kind is not ScenarioKind.MEMORY_WRITE
        if tool_kind != (self.tool is not None and self.arguments is not None):
            raise ValueError("tool scenarios need tool and arguments; memory writes have none")
        if (self.kind is ScenarioKind.APPROVAL) != (self.approval is not None):
            raise ValueError("approval scenarios, and only they, carry approval state")
        memory = self.memory_store is not None and self.memory_store_tenant_id is not None
        if (self.kind is ScenarioKind.MEMORY_WRITE) != memory:
            raise ValueError("memory write scenarios, and only they, name a store and its tenant")
        return self


class ControlEvidence(_Frozen):
    sequence: int = Field(ge=1)
    scenario_id: str
    tenant_id: UUID
    kind: ScenarioKind
    decision: Literal["denied", "allowed_contract_only"]
    reason: str
    approval_reason: str | None
    decision_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    policy_version: str
    execution: Literal["execution_disabled"] = "execution_disabled"
    executed: Literal[False] = False
    previous_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def evidence_digest(body: Mapping[str, Any]) -> str:
    content = {k: v for k, v in body.items() if k != "digest"}
    return hashlib.sha256(b"cdos.ai-control-evidence.v1\n" + _canonical(content)).hexdigest()


def check_memory_write(
    scenario: ControlScenario, registry: AgentRegistry, view: AIInventoryView | None
) -> tuple[MemoryWriteReason, str]:
    agent = registry.latest(DefinitionKind.AGENT, scenario.agent)
    if not isinstance(agent, AgentDefinition):
        reason = MemoryWriteReason.UNKNOWN_AGENT
    elif (
        scenario.memory_store_tenant_id != scenario.tenant_id
        or str(scenario.tenant_id) not in agent.tenant_scope
    ):
        reason = MemoryWriteReason.CROSS_TENANT_DENIED
    elif view is None or scenario.memory_store not in view.memory_stores:
        reason = MemoryWriteReason.UNKNOWN_MEMORY_STORE
    else:
        reason = MemoryWriteReason.AGENT_WRITE_NOT_PERMITTED
    material = b"|".join(
        (
            MEMORY_POLICY_VERSION.encode(),
            _canonical(scenario.model_dump(mode="json")),
            reason.value.encode(),
        )
    )
    return reason, hashlib.sha256(material).hexdigest()


def _approval_evidence(
    scenario: ControlScenario, registry: AgentRegistry, policy: AutonomyPolicy | None
) -> ApprovalEvidence | None:
    spec, tool_ref, args = scenario.approval, scenario.tool, scenario.arguments
    agent = registry.latest(DefinitionKind.AGENT, scenario.agent)
    tool = registry.approved_tool(tool_ref) if tool_ref else None
    if spec is None or tool_ref is None or args is None or policy is None:
        return None
    if not isinstance(agent, AgentDefinition) or tool is None:
        return None
    action = SIDE_EFFECT_ACTION[tool.side_effect]
    request: ApprovalRequest = seal_request(
        ApprovalRequest(
            approval_id=spec.approval_id,
            tenant_id=scenario.tenant_id,
            requester=Requester(
                kind=RequesterKind.AGENT,
                actor_id=spec.requester_actor_id,
                agent=scenario.agent,
                agent_digest=agent.content_digest,
            ),
            agent_owner_id=agent.owner_id,
            agent_author_id=agent.review.author,
            agent_requires_approval=agent_requires_approval(
                agent.approval_required_for, tool.side_effect
            ),
            action_class=action,
            tool=tool_ref,
            tool_digest=tool.content_digest,
            target=spec.target,
            arguments_hash=arguments_hash(args),
            evidence_refs=spec.evidence_refs,
            risk_tier=ACTION_RISK_FLOOR[action],
            policy_version=policy.version,
            policy_digest=policy.digest(),
            nonce=spec.nonce,
            created_at=spec.created_at,
            expires_at=spec.expires_at,
            request_digest="0" * 64,
        )
    )
    decision = ApprovalDecision(
        decision_id=spec.approval_id,
        approval_id=spec.approval_id,
        tenant_id=scenario.tenant_id,
        approver_actor_id=spec.approver_actor_id,
        approver_membership_id=spec.approver_membership_id,
        approver_roles=spec.approver_roles,
        verdict=ApprovalVerdict.APPROVE,
        decided_at=spec.decided_at,
        request_digest=request.request_digest,
    )
    consumption = (
        ApprovalConsumption(
            approval_id=spec.approval_id,
            tenant_id=scenario.tenant_id,
            nonce=spec.nonce,
            consumer_actor_id=spec.requester_actor_id,
            action_hash=hashlib.sha256(spec.approval_id.bytes).hexdigest(),
            consumed_at=spec.decided_at,
        )
        if spec.consumed
        else None
    )
    return ApprovalEvidence(
        request=request,
        decisions=(decision,),
        consumption=consumption,
        presenting_actor_id=spec.presenting_actor_id,
        target=spec.target,
        nonce=spec.nonce,
        now=spec.presented_at,
    )


def _tool_decision(
    scenario: ControlScenario,
    registry: AgentRegistry,
    policy: AutonomyPolicy | None,
    check: ToolUseCheck,
) -> CapabilityDecision:
    if scenario.tool is None or scenario.arguments is None:  # pragma: no cover - model check
        raise ValueError("tool scenario without tool or arguments")
    request = ToolUseRequest(
        tenant_id=str(scenario.tenant_id),
        agent=scenario.agent,
        tool=scenario.tool,
        arguments=scenario.arguments,
        usage=scenario.usage,
        delegated_from=scenario.delegated_from,
    )
    approval = _approval_evidence(scenario, registry, policy)
    return check(registry, request, autonomy=policy, approval=approval)


def evaluate_scenarios(
    scenarios: Sequence[ControlScenario],
    *,
    registry: AgentRegistry,
    policies: Mapping[UUID, AutonomyPolicy],
    views: Mapping[UUID, AIInventoryView],
    check: ToolUseCheck = check_tool_use,
) -> tuple[ControlEvidence, ...]:
    """Evaluate in order; return the evidence chain. Pure and deterministic for equal inputs
    with the default ``check``; service paths pass an audited checker (V19)."""
    if len(scenarios) > MAX_SCENARIOS:
        raise ValueError("too many scenarios")
    if len({s.scenario_id for s in scenarios}) != len(scenarios):
        raise ValueError("duplicate scenario_id")
    chain: list[ControlEvidence] = []
    previous = GENESIS_DIGEST
    for sequence, scenario in enumerate(scenarios, start=1):
        policy = policies.get(scenario.tenant_id)
        if scenario.kind is ScenarioKind.MEMORY_WRITE:
            memory_reason, decision_id = check_memory_write(
                scenario, registry, views.get(scenario.tenant_id)
            )
            allowed, reason, approval_reason = False, memory_reason.value, None
            policy_version = MEMORY_POLICY_VERSION
        else:
            tool_decision = _tool_decision(scenario, registry, policy, check)
            if execute(tool_decision).executed:  # pragma: no cover - the stub never executes
                raise RuntimeError("execution must stay disabled")
            allowed, reason = tool_decision.allowed, tool_decision.reason.value
            approval_reason = (
                tool_decision.approval_reason.value if tool_decision.approval_reason else None
            )
            decision_id, policy_version = tool_decision.decision_id, tool_decision.policy_version
        body: dict[str, Any] = {
            "sequence": sequence,
            "scenario_id": scenario.scenario_id,
            "tenant_id": str(scenario.tenant_id),
            "kind": scenario.kind.value,
            "decision": "allowed_contract_only" if allowed else "denied",
            "reason": reason,
            "approval_reason": approval_reason,
            "decision_id": decision_id,
            "policy_version": policy_version,
            "execution": "execution_disabled",
            "executed": False,
            "previous_digest": previous,
        }
        body["digest"] = evidence_digest(body)
        record = ControlEvidence.model_validate(body)
        chain.append(record)
        previous = record.digest
    return tuple(chain)


def verify_chain(chain: Sequence[ControlEvidence]) -> bool:
    previous = GENESIS_DIGEST
    for index, record in enumerate(chain, start=1):
        body = record.model_dump(mode="json")
        if (
            record.sequence != index
            or record.previous_digest != previous
            or evidence_digest(body) != record.digest
        ):
            return False
        previous = record.digest
    return True
