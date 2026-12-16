"""Typed, immutable autonomy policy and approval records (ENG-034; AGT-004, AI-018).

Every approval is bound to one exact actor, action class, tool version, tenant, target,
canonical argument hash, evidence set, policy version, nonce and expiry. Records are frozen;
the request is sealed with a SHA-256 digest so any later alteration is detectable.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from cdos.agents.models import (
    ActorId,
    DefinitionRef,
    RiskTier,
    Sha256,
    SideEffectClass,
    canonical_bytes,
)
from cdos.domain.identity import Role

# Contract-level P1 ceiling chosen for ENG-034 (not a measured operating value).
P1_MAX_APPROVAL_TTL_SECONDS = 3600
P1_MAX_EVIDENCE_REFS = 20

UtcDatetime = Annotated[AwareDatetime, AfterValidator(lambda value: value.astimezone(UTC))]
EvidenceRef = Annotated[str, Field(pattern=r"^evidence:[a-z0-9][a-z0-9_.:-]{0,118}$")]
Target = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_.:/-]{0,199}$", max_length=200)]
Nonce = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]


class ActionClass(StrEnum):
    READ = "read"
    ENRICH = "enrich"
    NOTIFY = "notify"
    CONTAIN = "contain"
    REMEDIATE = "remediate"


class AutonomyOutcome(StrEnum):
    AUTO = "auto"
    REQUIRE_APPROVAL = "require_approval"
    FORBID = "forbid"


# P1 rule: these classes are never automatic and never executable (execution stays disabled).
P1_NEVER_EXECUTABLE = frozenset({ActionClass.CONTAIN, ActionClass.REMEDIATE})

SIDE_EFFECT_ACTION: dict[SideEffectClass, ActionClass] = {
    SideEffectClass.NONE: ActionClass.READ,
    SideEffectClass.READ: ActionClass.READ,
    SideEffectClass.NOTIFY: ActionClass.NOTIFY,
    SideEffectClass.CONTAIN: ActionClass.CONTAIN,
    SideEffectClass.REMEDIATE: ActionClass.REMEDIATE,
}

ACTION_RISK_FLOOR: dict[ActionClass, RiskTier] = {
    ActionClass.READ: RiskTier.LOW,
    ActionClass.ENRICH: RiskTier.MODERATE,
    ActionClass.NOTIFY: RiskTier.MODERATE,
    ActionClass.CONTAIN: RiskTier.HIGH,
    ActionClass.REMEDIATE: RiskTier.CRITICAL,
}
RISK_RANK = {RiskTier.LOW: 0, RiskTier.MODERATE: 1, RiskTier.HIGH: 2, RiskTier.CRITICAL: 3}

# Strictness order: forbid beats require_approval, which beats auto.
OUTCOME_STRICTNESS = {
    AutonomyOutcome.AUTO: 0,
    AutonomyOutcome.REQUIRE_APPROVAL: 1,
    AutonomyOutcome.FORBID: 2,
}

APPROVER_ROLE = Role.ACTION_APPROVER
REQUESTER_ROLES = frozenset({Role.ANALYST, Role.FIXTURE_TENANT_ADMIN, Role.RUNTIME_WORKER})
NON_HUMAN_ROLES = frozenset({Role.RUNTIME_WORKER})


class AutonomyPolicy(BaseModel):
    """One immutable version of a tenant's autonomy policy; outcomes cover every class."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    version: int = Field(ge=1)
    read: AutonomyOutcome
    enrich: AutonomyOutcome
    notify: AutonomyOutcome
    contain: AutonomyOutcome
    remediate: AutonomyOutcome
    two_person_classes: frozenset[ActionClass] = frozenset({ActionClass.REMEDIATE})
    max_approval_ttl_seconds: int = Field(default=900, ge=1, le=P1_MAX_APPROVAL_TTL_SECONDS)

    @model_validator(mode="after")
    def _p1_rule(self) -> Self:
        for action in P1_NEVER_EXECUTABLE:
            if self.outcome(action) is AutonomyOutcome.AUTO:
                raise ValueError("contain and remediate cannot be automatic in P1")
        return self

    def outcome(self, action: ActionClass) -> AutonomyOutcome:
        value: AutonomyOutcome = getattr(self, action.value)
        return value

    def digest(self) -> str:
        return hashlib.sha256(canonical_bytes(self)).hexdigest()


def stricter(first: AutonomyOutcome, second: AutonomyOutcome) -> AutonomyOutcome:
    return first if OUTCOME_STRICTNESS[first] >= OUTCOME_STRICTNESS[second] else second


def effective_outcome(
    policy: AutonomyPolicy | None, action: ActionClass, agent_requires_approval: bool
) -> AutonomyOutcome:
    """The stricter of the tenant policy outcome and the agent's own approval requirement.
    With no tenant policy only the agent requirement applies."""
    agent = AutonomyOutcome.REQUIRE_APPROVAL if agent_requires_approval else AutonomyOutcome.AUTO
    return agent if policy is None else stricter(policy.outcome(action), agent)


def agent_requires_approval(
    approval_required_for: frozenset[SideEffectClass], side_effect: SideEffectClass
) -> bool:
    """The agent's own requirement for the tool's exact side-effect class (ENG-033 semantics)."""
    return side_effect in approval_required_for


def p1_default_policy(tenant_id: UUID, version: int = 1) -> AutonomyPolicy:
    return AutonomyPolicy(
        tenant_id=tenant_id,
        version=version,
        read=AutonomyOutcome.AUTO,
        enrich=AutonomyOutcome.REQUIRE_APPROVAL,
        notify=AutonomyOutcome.REQUIRE_APPROVAL,
        contain=AutonomyOutcome.FORBID,
        remediate=AutonomyOutcome.FORBID,
    )


class PolicyPublishError(ValueError):
    pass


class AutonomyPolicyRegistry:
    """Append-only per-tenant policy history: versions are consecutive and never replaced."""

    def __init__(self) -> None:
        self._history: dict[UUID, list[AutonomyPolicy]] = {}

    def publish(self, policy: AutonomyPolicy) -> AutonomyPolicy:
        history = self._history.setdefault(policy.tenant_id, [])
        if policy.version != len(history) + 1:
            raise PolicyPublishError("policy_version_not_next")
        history.append(policy)
        return policy

    def current(self, tenant_id: UUID) -> AutonomyPolicy | None:
        history = self._history.get(tenant_id)
        return history[-1] if history else None

    def get(self, tenant_id: UUID, version: int) -> AutonomyPolicy | None:
        history = self._history.get(tenant_id, [])
        return history[version - 1] if 1 <= version <= len(history) else None


class RequesterKind(StrEnum):
    HUMAN = "human"
    AGENT = "agent"


class Requester(BaseModel):
    """The exact actor: the authenticated principal, plus the pinned agent version if any."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: RequesterKind
    actor_id: UUID
    agent: DefinitionRef | None = None
    agent_digest: Sha256 | None = None

    @model_validator(mode="after")
    def _agent_binding(self) -> Self:
        has_agent = self.agent is not None and self.agent_digest is not None
        if (self.kind is RequesterKind.AGENT) != has_agent:
            raise ValueError("agent requesters need a pinned agent ref and digest")
        if self.kind is RequesterKind.HUMAN and (self.agent or self.agent_digest):
            raise ValueError("human requesters carry no agent binding")
        return self


def arguments_hash(arguments: BaseModel | Mapping[str, Any]) -> str:
    """Canonical SHA-256 of tool arguments. Models sort set-valued fields; mappings keep list
    order. Non-JSON values and NaN/Infinity are rejected."""
    if isinstance(arguments, BaseModel):
        body = canonical_bytes(arguments)
    else:
        body = json.dumps(
            dict(arguments),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode()
    return hashlib.sha256(b"cdos.approval.arguments.v1\n" + body).hexdigest()


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: UUID
    tenant_id: UUID
    requester: Requester
    agent_owner_id: ActorId | None = None
    agent_author_id: ActorId | None = None
    agent_requires_approval: bool = False
    action_class: ActionClass
    tool: DefinitionRef
    tool_digest: Sha256
    target: Target
    arguments_hash: Sha256
    evidence_refs: frozenset[EvidenceRef] = Field(min_length=1, max_length=P1_MAX_EVIDENCE_REFS)
    risk_tier: RiskTier
    policy_version: int = Field(ge=1)
    policy_digest: Sha256
    nonce: Nonce
    created_at: UtcDatetime
    expires_at: UtcDatetime
    request_digest: Sha256

    @model_validator(mode="after")
    def _window(self) -> Self:
        lifetime = (self.expires_at - self.created_at).total_seconds()
        if not 0 < lifetime <= P1_MAX_APPROVAL_TTL_SECONDS:
            raise ValueError("approval expiry outside the P1 window")
        if self.agent_requires_approval and self.requester.kind is not RequesterKind.AGENT:
            raise ValueError("only agent requesters carry an agent approval requirement")
        return self

    @property
    def lifetime_seconds(self) -> float:
        return (self.expires_at - self.created_at).total_seconds()

    def computed_digest(self) -> str:
        return hashlib.sha256(canonical_bytes(self, exclude={"request_digest"})).hexdigest()


def seal_request(request: ApprovalRequest) -> ApprovalRequest:
    return request.model_copy(update={"request_digest": request.computed_digest()})


class ApprovalVerdict(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"
    REVOKE = "revoke"


class ApprovalDecision(BaseModel):
    """Append-only human decision bound to the sealed request digest."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    decision_id: UUID
    approval_id: UUID
    tenant_id: UUID
    approver_actor_id: UUID
    approver_membership_id: UUID
    approver_roles: frozenset[Role] = Field(min_length=1)
    verdict: ApprovalVerdict
    decided_at: UtcDatetime
    request_digest: Sha256


class ApprovalConsumption(BaseModel):
    """Single-use consumption; unique per approval in storage. Execution stays disabled."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: UUID
    tenant_id: UUID
    nonce: Nonce
    consumer_actor_id: UUID
    action_hash: Sha256
    consumed_at: UtcDatetime
    execution: Literal["execution_disabled"] = "execution_disabled"


class PresentedAction(BaseModel):
    """The action as presented at use time; must match the approved request exactly."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: UUID
    tenant_id: UUID
    requester: Requester
    action_class: ActionClass
    tool: DefinitionRef
    tool_digest: Sha256
    target: Target
    arguments_hash: Sha256
    nonce: Nonce

    def digest(self) -> str:
        return hashlib.sha256(canonical_bytes(self)).hexdigest()


def as_utc(value: datetime) -> datetime:
    if value.utcoffset() is None:
        raise ValueError("approval clock must be timezone-aware")
    return value.astimezone(UTC)
