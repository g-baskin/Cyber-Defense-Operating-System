"""PostgreSQL approval service: every request, decision, consumption and denial is audited.

Trust boundary: callers pass a server-derived ``PrincipalContext``; tenant scope comes only
from that principal and is enforced again by forced RLS. Records are append-only (the runtime
role has SELECT and INSERT only, and a trigger rejects UPDATE/DELETE). Audit rows go through
``cdos_append_approval_audit`` on the same connection, so a failed audit insert rolls the
record back (fail closed); denials stay denied when audit is unavailable. Consumption is
unique per approval in storage, so concurrent use has exactly one winner. Nothing executes.
"""

from __future__ import annotations

import logging
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import NoReturn, Protocol, TypeVar
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection, RowMapping

from cdos.agents.models import (
    AgentDefinition,
    DefinitionKind,
    DefinitionRef,
    ReviewStatus,
    RiskTier,
    Sha256,
    ToolDefinition,
)
from cdos.agents.registry import AgentRegistry
from cdos.approvals.models import (
    ACTION_RISK_FLOOR,
    APPROVER_ROLE,
    P1_MAX_APPROVAL_TTL_SECONDS,
    P1_MAX_EVIDENCE_REFS,
    REQUESTER_ROLES,
    RISK_RANK,
    SIDE_EFFECT_ACTION,
    ApprovalConsumption,
    ApprovalDecision,
    ApprovalRequest,
    ApprovalVerdict,
    AutonomyOutcome,
    AutonomyPolicyRegistry,
    EvidenceRef,
    PresentedAction,
    Requester,
    RequesterKind,
    Target,
    agent_requires_approval,
    as_utc,
    effective_outcome,
    seal_request,
)
from cdos.approvals.reasons import ApprovalReason as AR
from cdos.approvals.verify import approver_denial, verify_approval
from cdos.audit.service import AuditPhase, AuditRecord, AuditResult
from cdos.domain.identity import PrincipalContext
from cdos.identity.development import IdentityError
from cdos.persistence.database import tenant_transaction
from cdos.policy.engine import Operation, PrincipalValidator

_LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")
_PURPOSE = "synthetic telemetry assessment"
_POLICY_VERSION = "p1-evaluation-v1"
_AUDIT_SQL = text(
    "SELECT cdos_append_approval_audit(CAST(:tenant_id AS uuid), CAST(:event_id AS uuid), "
    "CAST(:actor_id AS uuid), CAST(:membership_id AS uuid), :membership_version, "
    "CAST(:session_id AS uuid), CAST(:request_id AS uuid), CAST(:decision_id AS uuid), "
    "CAST(:run_id AS uuid), :phase, :result, :operation, :resource_type, "
    "CAST(:resource_id AS uuid), :purpose, :policy_version, :reason, "
    "CAST(:event_at AS timestamptz), :classification, :record_digest)"
)


class ApprovalDraft(BaseModel):
    """Caller-supplied part of a request; everything else is server-derived."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agent: DefinitionRef | None = None
    tool: DefinitionRef
    target: Target
    arguments_hash: Sha256
    evidence_refs: frozenset[EvidenceRef] = Field(min_length=1, max_length=P1_MAX_EVIDENCE_REFS)
    ttl_seconds: int = Field(ge=1, le=P1_MAX_APPROVAL_TTL_SECONDS)


class ApprovalState(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    request: ApprovalRequest
    decisions: tuple[ApprovalDecision, ...]
    consumption: ApprovalConsumption | None


class ApprovalDenied(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__("Approval operation denied.")


class ApprovalAuditUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Protected audit is unavailable.")


class ApprovalServiceUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Approval service is unavailable.")


class _AuditWriteFailed(Exception):
    pass


class _Denied(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason


class ApprovalAuditWriter(Protocol):
    def write(self, connection: Connection, record: AuditRecord) -> None:
        """Append inside the caller's transaction; raise on failure."""
        ...


class PostgresApprovalAuditWriter:
    """Append through the narrow definer function; the runtime role has no audit grant."""

    def write(self, connection: Connection, record: AuditRecord) -> None:
        record = AuditRecord.model_validate(record.model_dump())
        if record.resource_type not in {"approval", "redacted"}:
            raise ValueError("approval audit is limited to approval resources")
        values = record.model_dump(mode="json")
        values["record_digest"] = record.digest()
        connection.execute(_AUDIT_SQL, values)


@dataclass
class _Ctx:
    connection: Connection
    tenant_id: UUID
    principal: PrincipalContext
    operation: Operation
    now: datetime
    denial: str | None = None


class ApprovalService:
    def __init__(
        self,
        engine: Engine,
        *,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
        registry: AgentRegistry,
        policies: AutonomyPolicyRegistry,
        audit_writer: ApprovalAuditWriter | None = None,
    ) -> None:
        self._engine = engine
        self._validator = validator
        self._clock = clock
        self._registry = registry
        self._policies = policies
        self._writer = audit_writer or PostgresApprovalAuditWriter()
        self._degraded = False

    @property
    def degraded(self) -> bool:
        return self._degraded

    # ----------------------------------------------------------------- public API

    def request_approval(
        self, principal: PrincipalContext, draft: ApprovalDraft
    ) -> ApprovalRequest:
        approval_id = uuid4()

        def body(ctx: _Ctx) -> ApprovalRequest:
            self._authenticate(ctx)
            if not principal.roles & REQUESTER_ROLES:
                self._deny(ctx, None, AR.REQUESTER_ROLE_REQUIRED)
            policy = self._policies.current(ctx.tenant_id)
            if policy is None:
                self._deny(ctx, None, "policy_unavailable")
            tool = self._registry.approved_tool(draft.tool)
            if tool is None:
                self._deny(ctx, None, AR.TOOL_NOT_ELIGIBLE)
            action = SIDE_EFFECT_ACTION[tool.side_effect]
            if policy.outcome(action) is AutonomyOutcome.FORBID:
                self._deny(ctx, None, AR.FORBIDDEN_BY_POLICY)
            actor = UUID(principal.actor_id)
            agent_requirement = False
            requester = Requester(kind=RequesterKind.HUMAN, actor_id=actor)
            owner = author = None
            tier = ACTION_RISK_FLOOR[action]
            if draft.agent is not None:
                agent = self._registry.latest(DefinitionKind.AGENT, draft.agent)
                if (
                    not isinstance(agent, AgentDefinition)
                    or agent.review.status is not ReviewStatus.APPROVED
                ):
                    self._deny(ctx, None, AR.AGENT_NOT_ELIGIBLE)
                if str(ctx.tenant_id) not in agent.tenant_scope:
                    self._deny(ctx, None, AR.CROSS_TENANT_DENIED)
                if draft.tool not in agent.tool_refs:
                    self._deny(ctx, None, AR.TOOL_NOT_ELIGIBLE)
                requester = Requester(
                    kind=RequesterKind.AGENT,
                    actor_id=actor,
                    agent=draft.agent,
                    agent_digest=agent.content_digest,
                )
                owner, author = agent.owner_id, agent.review.author
                agent_requirement = agent_requires_approval(
                    agent.approval_required_for, tool.side_effect
                )
                if RISK_RANK[agent.risk_tier] > RISK_RANK[tier]:
                    tier = agent.risk_tier
            # Effective requirement: the stricter of the agent's and the tenant policy's.
            if effective_outcome(policy, action, agent_requirement) is AutonomyOutcome.AUTO:
                self._deny(ctx, None, AR.APPROVAL_NOT_REQUIRED)
            if draft.ttl_seconds > policy.max_approval_ttl_seconds:
                self._deny(ctx, None, AR.EXPIRY_OUT_OF_BOUNDS)
            request = seal_request(
                ApprovalRequest(
                    approval_id=approval_id,
                    tenant_id=ctx.tenant_id,
                    requester=requester,
                    agent_owner_id=owner,
                    agent_author_id=author,
                    agent_requires_approval=agent_requirement,
                    action_class=action,
                    tool=draft.tool,
                    tool_digest=tool.content_digest,
                    target=draft.target,
                    arguments_hash=draft.arguments_hash,
                    evidence_refs=draft.evidence_refs,
                    risk_tier=RiskTier(tier),
                    policy_version=policy.version,
                    policy_digest=policy.digest(),
                    nonce=secrets.token_hex(16),
                    created_at=ctx.now,
                    expires_at=ctx.now + timedelta(seconds=draft.ttl_seconds),
                    request_digest="0" * 64,
                )
            )
            self._insert_request(ctx, request)
            self._allow(ctx, approval_id, AR.APPROVAL_REQUESTED)
            return request

        return self._transact(principal, Operation.APPROVAL_REQUEST, body)

    def decide(
        self, principal: PrincipalContext, approval_id: UUID, verdict: ApprovalVerdict
    ) -> ApprovalDecision:
        def body(ctx: _Ctx) -> ApprovalDecision:
            self._authenticate(ctx)
            state = self._state(ctx, approval_id)
            request = state.request
            actor = UUID(principal.actor_id)
            if state.consumption is not None:
                self._deny(ctx, approval_id, AR.APPROVAL_ALREADY_CONSUMED)
            if any(d.verdict is not ApprovalVerdict.APPROVE for d in state.decisions):
                self._deny(ctx, approval_id, AR.APPROVAL_NOT_PENDING)
            if verdict is ApprovalVerdict.REVOKE:
                # Withdrawal by the requester or revocation by an approver; never a grant.
                if APPROVER_ROLE not in principal.roles and actor != request.requester.actor_id:
                    self._deny(ctx, approval_id, AR.APPROVER_ROLE_REQUIRED)
            else:
                denial = approver_denial(request, actor, principal.roles)
                if denial is not None:
                    self._deny(ctx, approval_id, denial)
                if ctx.now >= request.expires_at:
                    self._deny(ctx, approval_id, AR.APPROVAL_EXPIRED)
                if any(d.approver_actor_id == actor for d in state.decisions):
                    self._deny(ctx, approval_id, AR.DUPLICATE_APPROVER)
            decision = ApprovalDecision(
                decision_id=uuid4(),
                approval_id=approval_id,
                tenant_id=ctx.tenant_id,
                approver_actor_id=actor,
                approver_membership_id=UUID(principal.membership_id),
                approver_roles=principal.roles,
                verdict=verdict,
                decided_at=ctx.now,
                request_digest=request.request_digest,
            )
            self._insert_decision(ctx, decision)
            self._allow(ctx, approval_id, _OUTCOME[verdict])
            return decision

        return self._transact(principal, Operation.APPROVAL_DECIDE, body)

    def consume(
        self, principal: PrincipalContext, presented: PresentedAction
    ) -> ApprovalConsumption:
        """Verify and consume once. Returns a record only; execution remains disabled."""
        approval_id = presented.approval_id

        def body(ctx: _Ctx) -> ApprovalConsumption:
            self._authenticate(ctx)
            if presented.tenant_id != ctx.tenant_id:
                self._deny(ctx, None, AR.CROSS_TENANT_DENIED)
            state = self._state(ctx, approval_id)
            if UUID(principal.actor_id) != state.request.requester.actor_id:
                self._deny(ctx, approval_id, AR.ACTOR_MISMATCH)
            # Re-check against the tenant's CURRENT policy, not only the pinned version.
            policy = self._policies.current(ctx.tenant_id)
            if policy is None:
                self._deny(ctx, approval_id, AR.POLICY_UNAVAILABLE)
            check = verify_approval(
                state.request,
                presented,
                decisions=state.decisions,
                consumption=state.consumption,
                policy=policy,
                now=ctx.now,
                agent_requires_approval=self._live_agent_requirement(state.request),
            )
            if not check.valid:
                self._deny(ctx, approval_id, check.reason)
            consumption = ApprovalConsumption(
                approval_id=approval_id,
                tenant_id=ctx.tenant_id,
                nonce=presented.nonce,
                consumer_actor_id=UUID(principal.actor_id),
                action_hash=presented.digest(),
                consumed_at=ctx.now,
            )
            if not self._insert_consumption(ctx, consumption):
                self._deny(ctx, approval_id, AR.APPROVAL_ALREADY_CONSUMED)
            self._allow(ctx, approval_id, AR.APPROVAL_CONSUMED)
            return consumption

        return self._transact(principal, Operation.APPROVAL_CONSUME, body)

    def load(self, principal: PrincipalContext, approval_id: UUID) -> ApprovalState:
        """Read stored state for verification; the read is audited in the same transaction
        (decision plus outcome), and a failed audit fails the read closed."""

        def body(ctx: _Ctx) -> ApprovalState:
            self._authenticate(ctx)
            state = self._state(ctx, approval_id)
            self._allow(ctx, approval_id, AR.APPROVAL_READ)
            return state

        return self._transact(principal, Operation.READ, body)

    # ----------------------------------------------------------------- internals

    def _transact(
        self,
        principal: PrincipalContext,
        operation: Operation,
        body: Callable[[_Ctx], _T],
    ) -> _T:
        try:
            tenant_id = UUID(principal.tenant_id)
        except ValueError:
            raise ApprovalDenied("identity_invalid") from None
        ctx: _Ctx | None = None
        denied: str | None = None
        try:
            with tenant_transaction(self._engine, tenant_id) as connection:
                ctx = _Ctx(connection, tenant_id, principal, operation, as_utc(self._clock()))
                try:
                    return body(ctx)
                except _Denied as denial:
                    denied = denial.reason  # commit the audited denial
        except _AuditWriteFailed:
            self._degraded = True
            _LOGGER.warning("protected_audit_unavailable")
            if ctx is not None and ctx.denial is not None:
                raise ApprovalDenied(ctx.denial) from None
            raise ApprovalAuditUnavailable() from None
        except Exception:
            # No SQL, identifiers or exception text leave the boundary.
            _LOGGER.warning("approval_store_unavailable")
            raise ApprovalServiceUnavailable() from None
        if denied is None:
            raise ApprovalServiceUnavailable()
        raise ApprovalDenied(denied)

    def _live_agent_requirement(self, request: ApprovalRequest) -> bool:
        """The agent's current approval requirement (stricter-wins with the sealed one)."""
        agent_ref = request.requester.agent
        if agent_ref is None:
            return False
        agent = self._registry.latest(DefinitionKind.AGENT, agent_ref)
        tool = self._registry.latest(DefinitionKind.TOOL, request.tool)
        if not isinstance(agent, AgentDefinition) or not isinstance(tool, ToolDefinition):
            return True  # unknown now: fail toward requiring approval
        return agent_requires_approval(agent.approval_required_for, tool.side_effect)

    def _authenticate(self, ctx: _Ctx) -> None:
        if self._validator is None:
            self._deny(ctx, None, "policy_unavailable")
        try:
            self._validator.revalidate(ctx.principal, ctx.now)
        except IdentityError as error:
            self._deny(ctx, None, error.code.value)
        except Exception:
            self._deny(ctx, None, "identity_unavailable")

    def _allow(self, ctx: _Ctx, approval_id: UUID, outcome: AR) -> None:
        decision_id = uuid4()
        self._audit(
            ctx, decision_id, AuditPhase.DECISION, AuditResult.ALLOWED, approval_id, "authorized"
        )
        self._audit(
            ctx, decision_id, AuditPhase.OUTCOME, AuditResult.SUCCEEDED, approval_id, outcome.value
        )

    def _deny(self, ctx: _Ctx, approval_id: UUID | None, reason: str) -> NoReturn:
        ctx.denial = str(reason)
        self._audit(ctx, uuid4(), AuditPhase.DECISION, AuditResult.DENIED, approval_id, str(reason))
        raise _Denied(str(reason))

    def _audit(
        self,
        ctx: _Ctx,
        decision_id: UUID,
        phase: AuditPhase,
        result: AuditResult,
        approval_id: UUID | None,
        reason: str,
    ) -> None:
        principal = ctx.principal
        try:
            record = AuditRecord.model_validate(
                {
                    "event_id": uuid4(),
                    "tenant_id": ctx.tenant_id,
                    "actor_id": UUID(principal.actor_id),
                    "membership_id": UUID(principal.membership_id),
                    "membership_version": principal.membership_version,
                    "session_id": UUID(principal.session_id),
                    "request_id": UUID(principal.request_id),
                    "decision_id": decision_id,
                    "run_id": None,
                    "phase": phase,
                    "result": result,
                    "operation": ctx.operation,
                    "resource_type": "approval" if approval_id is not None else "redacted",
                    "resource_id": approval_id,
                    "purpose": principal.purpose
                    if principal.purpose == _PURPOSE
                    else "unrecognized",
                    "policy_version": (
                        principal.policy_version
                        if principal.policy_version == _POLICY_VERSION
                        else "unrecognized"
                    ),
                    "reason": reason,
                    "event_at": ctx.now,
                }
            )
            self._writer.write(ctx.connection, record)
        except Exception:
            raise _AuditWriteFailed() from None

    def _state(self, ctx: _Ctx, approval_id: UUID) -> ApprovalState:
        # Serialize decide/consume per approval (the runtime role has no UPDATE, so no FOR UPDATE).
        ctx.connection.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"cdos.approval:{ctx.tenant_id}:{approval_id}"},
        )
        ctx.now = max(ctx.now, as_utc(self._clock()))
        params = {"tenant_id": ctx.tenant_id, "approval_id": approval_id}
        row = (
            ctx.connection.execute(
                text(
                    "SELECT * FROM approval_request "
                    "WHERE tenant_id = :tenant_id AND approval_id = :approval_id"
                ),
                params,
            )
            .mappings()
            .first()
        )
        if row is None:
            self._deny(ctx, None, AR.UNKNOWN_APPROVAL)
        decisions = tuple(
            _decision(item)
            for item in ctx.connection.execute(
                text(
                    "SELECT * FROM approval_decision WHERE tenant_id = :tenant_id "
                    "AND approval_id = :approval_id ORDER BY decided_at, decision_id"
                ),
                params,
            ).mappings()
        )
        used = (
            ctx.connection.execute(
                text(
                    "SELECT * FROM approval_consumption "
                    "WHERE tenant_id = :tenant_id AND approval_id = :approval_id"
                ),
                params,
            )
            .mappings()
            .first()
        )
        return ApprovalState(
            request=_request(row),
            decisions=decisions,
            consumption=_consumption(used) if used is not None else None,
        )

    def _insert_request(self, ctx: _Ctx, request: ApprovalRequest) -> None:
        requester = request.requester
        ctx.connection.execute(
            text(
                "INSERT INTO approval_request (tenant_id, approval_id, requester_kind, "
                "requester_actor_id, agent_id, agent_version, agent_digest, agent_owner_id, "
                "agent_author_id, agent_requires_approval, action_class, tool_id, tool_version, "
                "tool_digest, target, "
                "arguments_hash, evidence_refs, risk_tier, policy_version, policy_digest, nonce, "
                "created_at, expires_at, request_digest) VALUES (:tenant_id, :approval_id, "
                ":requester_kind, :requester_actor_id, :agent_id, :agent_version, :agent_digest, "
                ":agent_owner_id, :agent_author_id, :agent_requires_approval, :action_class, "
                ":tool_id, :tool_version, "
                ":tool_digest, :target, :arguments_hash, :evidence_refs, :risk_tier, "
                ":policy_version, :policy_digest, :nonce, :created_at, :expires_at, "
                ":request_digest)"
            ),
            {
                "tenant_id": request.tenant_id,
                "approval_id": request.approval_id,
                "requester_kind": requester.kind.value,
                "requester_actor_id": requester.actor_id,
                "agent_id": requester.agent.definition_id if requester.agent else None,
                "agent_version": requester.agent.version if requester.agent else None,
                "agent_digest": requester.agent_digest,
                "agent_owner_id": request.agent_owner_id,
                "agent_author_id": request.agent_author_id,
                "agent_requires_approval": request.agent_requires_approval,
                "action_class": request.action_class.value,
                "tool_id": request.tool.definition_id,
                "tool_version": request.tool.version,
                "tool_digest": request.tool_digest,
                "target": request.target,
                "arguments_hash": request.arguments_hash,
                "evidence_refs": sorted(request.evidence_refs),
                "risk_tier": request.risk_tier.value,
                "policy_version": request.policy_version,
                "policy_digest": request.policy_digest,
                "nonce": request.nonce,
                "created_at": request.created_at,
                "expires_at": request.expires_at,
                "request_digest": request.request_digest,
            },
        )

    def _insert_decision(self, ctx: _Ctx, decision: ApprovalDecision) -> None:
        values = decision.model_dump()
        values["verdict"] = decision.verdict.value
        values["approver_roles"] = sorted(role.value for role in decision.approver_roles)
        ctx.connection.execute(
            text(
                "INSERT INTO approval_decision (tenant_id, decision_id, approval_id, "
                "approver_actor_id, approver_membership_id, approver_roles, verdict, decided_at, "
                "request_digest) VALUES (:tenant_id, :decision_id, :approval_id, "
                ":approver_actor_id, :approver_membership_id, :approver_roles, :verdict, "
                ":decided_at, :request_digest)"
            ),
            values,
        )

    def _insert_consumption(self, ctx: _Ctx, consumption: ApprovalConsumption) -> bool:
        values = consumption.model_dump(exclude={"execution"})
        row = ctx.connection.execute(
            text(
                "INSERT INTO approval_consumption (tenant_id, approval_id, nonce, "
                "consumer_actor_id, action_hash, consumed_at) VALUES (:tenant_id, :approval_id, "
                ":nonce, :consumer_actor_id, :action_hash, :consumed_at) "
                "ON CONFLICT DO NOTHING RETURNING approval_id"
            ),
            values,
        ).first()
        return row is not None


_OUTCOME = {
    ApprovalVerdict.APPROVE: AR.APPROVAL_GRANTED,
    ApprovalVerdict.REJECT: AR.REJECTION_RECORDED,
    ApprovalVerdict.REVOKE: AR.REVOCATION_RECORDED,
}


def _request(row: RowMapping) -> ApprovalRequest:
    agent = (
        DefinitionRef(definition_id=row["agent_id"], version=row["agent_version"])
        if row["agent_id"] is not None
        else None
    )
    return ApprovalRequest(
        approval_id=row["approval_id"],
        tenant_id=row["tenant_id"],
        requester=Requester(
            kind=RequesterKind(row["requester_kind"]),
            actor_id=row["requester_actor_id"],
            agent=agent,
            agent_digest=row["agent_digest"],
        ),
        agent_owner_id=row["agent_owner_id"],
        agent_author_id=row["agent_author_id"],
        agent_requires_approval=row["agent_requires_approval"],
        action_class=row["action_class"],
        tool=DefinitionRef(definition_id=row["tool_id"], version=row["tool_version"]),
        tool_digest=row["tool_digest"],
        target=row["target"],
        arguments_hash=row["arguments_hash"],
        evidence_refs=frozenset(row["evidence_refs"]),
        risk_tier=row["risk_tier"],
        policy_version=row["policy_version"],
        policy_digest=row["policy_digest"],
        nonce=row["nonce"],
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        request_digest=row["request_digest"],
    )


def _decision(row: RowMapping) -> ApprovalDecision:
    values = dict(row)
    values["approver_roles"] = frozenset(values["approver_roles"])
    return ApprovalDecision.model_validate(values)


def _consumption(row: RowMapping) -> ApprovalConsumption:
    return ApprovalConsumption.model_validate(dict(row))
