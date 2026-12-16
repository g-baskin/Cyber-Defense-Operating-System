"""Deterministic, model-independent capability check (AI-005, A04-A06).

Answers: may agent X (approved version V) use tool T with arguments A for tenant Y within budget?
Default deny with a stable reason. Only the agent's own approved definition grants tool scope:
delegation chains are refused (no transitive trust). Descriptions and purposes are never read.
There is no execution path: :func:`execute` always returns ``execution_disabled``.

ENG-034: when the agent definition or the tenant autonomy policy requires approval for the
tool's action class, the request is allowed (contract only) only if a valid, unconsumed
approval matches the exact actor, tool version, tenant, target, arguments and nonce.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from cdos.agents.models import (
    CLASSIFICATION_RANK,
    P1_PUBLISHABLE_SIDE_EFFECTS,
    AgentDefinition,
    DataClassification,
    DefinitionKind,
    DefinitionRef,
    ReviewStatus,
    TenantId,
    canonical_bytes,
)
from cdos.agents.registry import AgentRegistry
from cdos.approvals.models import (
    SIDE_EFFECT_ACTION,
    ApprovalConsumption,
    ApprovalDecision,
    ApprovalRequest,
    AutonomyOutcome,
    AutonomyPolicy,
    Nonce,
    PresentedAction,
    Requester,
    RequesterKind,
    Target,
    agent_requires_approval,
    arguments_hash,
    effective_outcome,
)
from cdos.approvals.reasons import ApprovalReason
from cdos.approvals.verify import verify_approval
from cdos.connectors.capabilities import FieldName, QueryOperation, UnsupportedCapability
from cdos.connectors.limits import P1_MAX_RESULT_BYTES, P1_MAX_SAMPLE_ROWS

POLICY_VERSION = "p1-agent-capability-v1"


class CapabilityReason(StrEnum):
    ALLOWED = "allowed_contract_only"
    DELEGATION_DENIED = "delegation_denied"
    UNKNOWN_AGENT = "unknown_agent"
    AGENT_NOT_APPROVED = "agent_not_approved"
    AGENT_RETIRED = "agent_retired"
    CROSS_TENANT_DENIED = "cross_tenant_denied"
    TOOL_NOT_IN_SCOPE = "tool_not_in_scope"
    UNKNOWN_TOOL = "unknown_tool"
    TOOL_NOT_APPROVED = "tool_not_approved"
    TOOL_RETIRED = "tool_retired"
    CAPABILITY_UNAVAILABLE = "capability_unavailable"
    SIDE_EFFECT_DENIED = "side_effect_denied"
    APPROVAL_REQUIRED = "approval_required"
    OPERATION_OUT_OF_SCOPE = "operation_out_of_scope"
    FIELD_OUT_OF_SCOPE = "field_out_of_scope"
    CLASSIFICATION_EXCEEDED = "classification_exceeded"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CAPABILITY_LIMIT_EXCEEDED = "capability_limit_exceeded"
    FORBIDDEN_BY_POLICY = "forbidden_by_policy"
    APPROVAL_INVALID = "approval_invalid"


R = CapabilityReason


class ToolArguments(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    operation: QueryOperation
    fields: frozenset[FieldName] = Field(default_factory=frozenset)
    row_limit: int = Field(default=0, ge=0, le=P1_MAX_SAMPLE_ROWS)
    byte_limit: int = Field(default=1, ge=1, le=P1_MAX_RESULT_BYTES)
    classification: DataClassification = DataClassification.INTERNAL


class BudgetUsage(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    steps_used: int = Field(default=0, ge=0)
    tool_calls_used: int = Field(default=0, ge=0)
    rows_used: int = Field(default=0, ge=0)
    bytes_used: int = Field(default=0, ge=0)


class ToolUseRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: TenantId
    agent: DefinitionRef
    tool: DefinitionRef
    arguments: ToolArguments
    usage: BudgetUsage = BudgetUsage()
    delegated_from: frozenset[DefinitionRef] = Field(default_factory=frozenset)


class CapabilityDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed: bool
    reason: CapabilityReason
    decision_id: str = Field(pattern=r"^[0-9a-f]{64}$")
    policy_version: str = POLICY_VERSION
    agent_digest: str | None = None
    tool_digest: str | None = None
    approval_reason: ApprovalReason | None = None
    execution: Literal["execution_disabled"] = "execution_disabled"


class ApprovalEvidence(BaseModel):
    """Stored approval state plus the presented target/nonce and a trusted clock reading.
    Verification is bound to the ``autonomy`` policy passed to :func:`check_tool_use` (the
    tenant's current policy), never to a policy carried with the evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    request: ApprovalRequest
    decisions: tuple[ApprovalDecision, ...] = ()
    consumption: ApprovalConsumption | None = None
    presenting_actor_id: UUID
    target: Target
    nonce: Nonce
    now: datetime


class ExecutionOutcome(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    state: Literal["execution_disabled"] = "execution_disabled"
    executed: Literal[False] = False


def execute(*_args: object, **_kwargs: object) -> ExecutionOutcome:
    """Execution is disabled in P1; this never runs, imports or contacts anything."""
    return ExecutionOutcome()


def _decide(
    request: ToolUseRequest,
    reason: CapabilityReason,
    agent: str | None,
    tool: str | None,
    approval_reason: ApprovalReason | None = None,
) -> CapabilityDecision:
    material = b"|".join(
        (
            POLICY_VERSION.encode(),
            canonical_bytes(request),
            reason.value.encode(),
            (agent or "-").encode(),
            (tool or "-").encode(),
        )
    )
    return CapabilityDecision(
        allowed=reason is R.ALLOWED,
        reason=reason,
        decision_id=hashlib.sha256(material).hexdigest(),
        agent_digest=agent,
        tool_digest=tool,
        approval_reason=approval_reason,
    )


def _status_reason(status: ReviewStatus | None, missing: R, unapproved: R, retired: R) -> R | None:
    if status is None:
        return missing
    if status is ReviewStatus.RETIRED:
        return retired
    if status is not ReviewStatus.APPROVED:
        return unapproved
    return None


def _approval_reason(
    request: ToolUseRequest,
    agent_digest: str,
    tool_digest: str,
    approval: ApprovalEvidence,
    policy: AutonomyPolicy | None,
    agent_requirement: bool,
) -> ApprovalReason:
    if policy is None:
        return ApprovalReason.POLICY_UNAVAILABLE
    try:
        tenant = UUID(request.tenant_id)
    except ValueError:
        return ApprovalReason.CROSS_TENANT_DENIED
    presented = PresentedAction(
        approval_id=approval.request.approval_id,
        tenant_id=tenant,
        requester=Requester(
            kind=RequesterKind.AGENT,
            actor_id=approval.presenting_actor_id,
            agent=request.agent,
            agent_digest=agent_digest,
        ),
        action_class=approval.request.action_class,
        tool=request.tool,
        tool_digest=tool_digest,
        target=approval.target,
        arguments_hash=arguments_hash(request.arguments),
        nonce=approval.nonce,
    )
    check = verify_approval(
        approval.request,
        presented,
        decisions=approval.decisions,
        consumption=approval.consumption,
        policy=policy,
        now=approval.now,
        agent_requires_approval=agent_requirement,
    )
    return check.reason


def check_tool_use(
    registry: AgentRegistry,
    request: ToolUseRequest,
    *,
    autonomy: AutonomyPolicy | None = None,
    approval: ApprovalEvidence | None = None,
) -> CapabilityDecision:
    if request.delegated_from:
        return _decide(request, R.DELEGATION_DENIED, None, None)

    agent_record = registry.latest(DefinitionKind.AGENT, request.agent)
    reason = _status_reason(
        agent_record.review.status if agent_record else None,
        R.UNKNOWN_AGENT,
        R.AGENT_NOT_APPROVED,
        R.AGENT_RETIRED,
    )
    if reason is not None or not isinstance(agent_record, AgentDefinition):
        return _decide(request, reason or R.UNKNOWN_AGENT, None, None)
    agent = agent_record
    a_digest = agent.content_digest

    if request.tenant_id not in agent.tenant_scope:
        return _decide(request, R.CROSS_TENANT_DENIED, a_digest, None)
    if request.tool not in agent.tool_refs:
        return _decide(request, R.TOOL_NOT_IN_SCOPE, a_digest, None)

    tool_record = registry.latest(DefinitionKind.TOOL, request.tool)
    reason = _status_reason(
        tool_record.review.status if tool_record else None,
        R.UNKNOWN_TOOL,
        R.TOOL_NOT_APPROVED,
        R.TOOL_RETIRED,
    )
    tool = registry.approved_tool(request.tool)
    if reason is not None or tool is None:
        return _decide(request, reason or R.UNKNOWN_TOOL, a_digest, None)
    t_digest = tool.content_digest

    try:
        capability = registry.capabilities.require(tool.connector_id, tool.operation.value)
    except UnsupportedCapability:
        return _decide(request, R.CAPABILITY_UNAVAILABLE, a_digest, t_digest)
    if capability.capability_version != tool.capability_version:
        return _decide(request, R.CAPABILITY_UNAVAILABLE, a_digest, t_digest)
    if tool.side_effect not in P1_PUBLISHABLE_SIDE_EFFECTS:
        return _decide(request, R.SIDE_EFFECT_DENIED, a_digest, t_digest)
    action = SIDE_EFFECT_ACTION[tool.side_effect]
    agent_requirement = agent_requires_approval(agent.approval_required_for, tool.side_effect)
    if autonomy is not None and str(autonomy.tenant_id) != request.tenant_id:
        return _decide(request, R.CROSS_TENANT_DENIED, a_digest, t_digest)
    # Effective requirement: the stricter of the agent's and the tenant's current policy.
    outcome = effective_outcome(autonomy, action, agent_requirement)
    if outcome is AutonomyOutcome.FORBID:
        return _decide(request, R.FORBIDDEN_BY_POLICY, a_digest, t_digest)
    approval_reason: ApprovalReason | None = None
    if outcome is AutonomyOutcome.REQUIRE_APPROVAL:
        if approval is None:
            return _decide(request, R.APPROVAL_REQUIRED, a_digest, t_digest)
        if approval.request.action_class is not action:
            return _decide(
                request, R.APPROVAL_INVALID, a_digest, t_digest, ApprovalReason.ACTION_MISMATCH
            )
        approval_reason = _approval_reason(
            request, a_digest, t_digest, approval, autonomy, agent_requirement
        )
        if approval_reason is not ApprovalReason.APPROVAL_VALID:
            return _decide(request, R.APPROVAL_INVALID, a_digest, t_digest, approval_reason)

    args = request.arguments
    if args.operation is not tool.operation:
        return _decide(request, R.OPERATION_OUT_OF_SCOPE, a_digest, t_digest)
    if not args.fields <= tool.readable_fields:
        return _decide(request, R.FIELD_OUT_OF_SCOPE, a_digest, t_digest)
    ceiling = min(
        CLASSIFICATION_RANK[tool.max_classification], CLASSIFICATION_RANK[agent.max_classification]
    )
    if CLASSIFICATION_RANK[args.classification] > ceiling:
        return _decide(request, R.CLASSIFICATION_EXCEEDED, a_digest, t_digest)

    # The connector capability's own per-query limits apply in addition to the agent budget;
    # the effective bound is the tighter of the two (as in ENG-006 query authorization).
    limits = capability.limits
    if (
        len(args.fields) > limits.max_fields
        or args.row_limit > limits.max_sample_rows
        or args.byte_limit > limits.max_result_bytes
    ):
        return _decide(request, R.CAPABILITY_LIMIT_EXCEEDED, a_digest, t_digest)

    usage, budget = request.usage, agent.budget
    if (
        usage.steps_used + 1 > budget.max_steps
        or usage.tool_calls_used + 1 > budget.max_tool_calls
        or usage.rows_used + args.row_limit > budget.max_rows
        or usage.bytes_used + args.byte_limit > budget.max_bytes
    ):
        return _decide(request, R.BUDGET_EXHAUSTED, a_digest, t_digest)
    return _decide(request, R.ALLOWED, a_digest, t_digest, approval_reason)
