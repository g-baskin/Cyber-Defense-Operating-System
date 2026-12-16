"""Deterministic, model-independent approval verification (AGT-004, AI-018, A04-A06).

``verify_approval`` is a pure function of its inputs: the same request, decisions,
consumption, policy, presented action and time always give the same answer. Any mismatch,
expiry, consumption, revocation, rejection, ineligible approver or missing second approver
denies with a stable reason. Free text is never read.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from cdos.approvals.models import (
    APPROVER_ROLE,
    NON_HUMAN_ROLES,
    ApprovalConsumption,
    ApprovalDecision,
    ApprovalRequest,
    ApprovalVerdict,
    AutonomyOutcome,
    AutonomyPolicy,
    PresentedAction,
    as_utc,
    effective_outcome,
)
from cdos.approvals.reasons import ApprovalReason as AR
from cdos.domain.identity import Role


class ApprovalCheck(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    valid: bool
    reason: AR
    approvers: tuple[UUID, ...] = ()


def _deny(reason: AR) -> ApprovalCheck:
    return ApprovalCheck(valid=False, reason=reason)


def approver_denial(
    request: ApprovalRequest, approver_actor_id: UUID, roles: Iterable[Role]
) -> AR | None:
    """Separation of duties for approve/reject decisions."""
    role_set = frozenset(roles)
    if APPROVER_ROLE not in role_set or role_set & NON_HUMAN_ROLES:
        return AR.APPROVER_ROLE_REQUIRED
    if approver_actor_id == request.requester.actor_id:
        return AR.SELF_APPROVAL_DENIED
    if str(approver_actor_id) in {request.agent_owner_id, request.agent_author_id}:
        return AR.AGENT_OWNER_APPROVAL_DENIED
    return None


def _binding_denial(request: ApprovalRequest, presented: PresentedAction) -> AR | None:
    if presented.approval_id != request.approval_id:
        return AR.UNKNOWN_APPROVAL
    if presented.requester != request.requester:
        return AR.ACTOR_MISMATCH
    if presented.action_class is not request.action_class:
        return AR.ACTION_MISMATCH
    if presented.tool != request.tool or presented.tool_digest != request.tool_digest:
        return AR.TOOL_VERSION_MISMATCH
    if presented.target != request.target:
        return AR.TARGET_MISMATCH
    if presented.arguments_hash != request.arguments_hash:
        return AR.ARGUMENTS_MISMATCH
    if presented.nonce != request.nonce:
        return AR.NONCE_MISMATCH
    return None


def verify_approval(
    request: ApprovalRequest,
    presented: PresentedAction,
    *,
    decisions: Iterable[ApprovalDecision],
    consumption: ApprovalConsumption | None,
    policy: AutonomyPolicy,
    now: datetime,
    agent_requires_approval: bool = False,
) -> ApprovalCheck:
    """``policy`` is the tenant's CURRENT autonomy policy, not the version pinned on the
    request. Same version: its digest must match the pin. Newer version: the approval stays
    valid only if the newer policy is not stricter for this request (forbid, a newly required
    second approver or a shorter maximum lifetime deny). Older version: denied.
    ``agent_requires_approval`` is the live agent requirement; the effective requirement is the
    stricter of it, the requirement sealed on the request and the current policy outcome."""
    now = as_utc(now)
    ordered = sorted(decisions, key=lambda d: (d.decided_at, str(d.decision_id)))
    if request.computed_digest() != request.request_digest:
        return _deny(AR.REQUEST_TAMPERED)
    tenants = {presented.tenant_id, policy.tenant_id, *(d.tenant_id for d in ordered)}
    if consumption is not None:
        tenants.add(consumption.tenant_id)
    if tenants != {request.tenant_id}:
        return _deny(AR.CROSS_TENANT_DENIED)
    if any(
        d.approval_id != request.approval_id or d.request_digest != request.request_digest
        for d in ordered
    ):
        return _deny(AR.REQUEST_TAMPERED)
    binding = _binding_denial(request, presented)
    if binding is not None:
        return _deny(binding)
    if policy.version < request.policy_version:
        return _deny(AR.POLICY_VERSION_MISMATCH)
    pinned = policy.version == request.policy_version
    if pinned and policy.digest() != request.policy_digest:
        return _deny(AR.POLICY_VERSION_MISMATCH)
    required = request.agent_requires_approval or agent_requires_approval
    outcome = effective_outcome(policy, request.action_class, required)
    if outcome is AutonomyOutcome.FORBID:
        return _deny(AR.FORBIDDEN_BY_POLICY)
    if outcome is AutonomyOutcome.AUTO and pinned:
        return _deny(AR.APPROVAL_NOT_REQUIRED)
    if not pinned and request.lifetime_seconds > policy.max_approval_ttl_seconds:
        return _deny(AR.STALE_POLICY)
    if consumption is not None:
        return _deny(AR.APPROVAL_ALREADY_CONSUMED)
    if now >= request.expires_at:
        return _deny(AR.APPROVAL_EXPIRED)
    if any(d.verdict is ApprovalVerdict.REVOKE for d in ordered):
        return _deny(AR.APPROVAL_REVOKED)
    if any(d.verdict is ApprovalVerdict.REJECT for d in ordered):
        return _deny(AR.APPROVAL_REJECTED)
    approvers: list[UUID] = []
    for decision in ordered:
        denial = approver_denial(request, decision.approver_actor_id, decision.approver_roles)
        if denial is not None:
            return _deny(denial)
        if not request.created_at <= decision.decided_at < request.expires_at:
            return _deny(AR.APPROVAL_EXPIRED)
        if decision.approver_actor_id not in approvers:
            approvers.append(decision.approver_actor_id)
    if not approvers:
        return _deny(AR.APPROVAL_MISSING)
    if request.action_class in policy.two_person_classes and len(approvers) < 2:
        return _deny(AR.SECOND_APPROVER_REQUIRED if pinned else AR.STALE_POLICY)
    return ApprovalCheck(valid=True, reason=AR.APPROVAL_VALID, approvers=tuple(approvers))
