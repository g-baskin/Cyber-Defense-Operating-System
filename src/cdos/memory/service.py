"""PostgreSQL context-memory service: every proposal, review, revocation, retrieval and denial
is audited through protected audit in the same transaction (ENG-037).

Trust boundary: callers pass a server-derived ``PrincipalContext``; tenant scope comes only from
that principal and is enforced again by forced RLS. Versions and reviews are append-only. Only
humans approve, reject or revoke; a principal acting as an agent may only propose, and the
proposal stays inert until a different human approves it. Retrieved content is untrusted data:
nothing in this module or in any policy/capability check reads fact text as an instruction.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, NoReturn, Protocol, TypeVar
from uuid import UUID, uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, ValidationError
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection, RowMapping

from cdos.agents.models import AgentDefinition, DefinitionKind, DefinitionRef, ReviewStatus
from cdos.agents.registry import AgentRegistry
from cdos.audit.service import AuditPhase, AuditRecord, AuditResult
from cdos.domain.identity import PrincipalContext, Role
from cdos.identity.development import IdentityError
from cdos.memory.models import (
    ContextQuery,
    DerivedFromVerdict,
    FactKind,
    FactReview,
    FactScope,
    FactValue,
    FactVersion,
    HumanAuthored,
    InertDescription,
    Lifecycle,
    Proposer,
    RetrievedContext,
    ReviewState,
    ReviewVerdict,
    as_utc,
    seal_fact,
    select_retrievable,
    version_status,
)
from cdos.memory.reasons import MemoryReason as MR
from cdos.persistence.database import tenant_transaction
from cdos.policy.engine import Operation, PrincipalValidator

_LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")
_PURPOSE = "synthetic telemetry assessment"
_POLICY_VERSION = "p1-evaluation-v1"
P1_MAX_CANDIDATE_FACTS = 500
PROPOSER_ROLES = frozenset(
    {Role.ANALYST, Role.CONTEXT_STEWARD, Role.FIXTURE_TENANT_ADMIN, Role.RUNTIME_WORKER}
)
READER_ROLES = PROPOSER_ROLES
REVIEWER_ROLE = Role.CONTEXT_STEWARD
_AUDIT_SQL = text(
    "SELECT cdos_append_memory_audit(CAST(:tenant_id AS uuid), CAST(:event_id AS uuid), "
    "CAST(:actor_id AS uuid), CAST(:membership_id AS uuid), :membership_version, "
    "CAST(:session_id AS uuid), CAST(:request_id AS uuid), CAST(:decision_id AS uuid), "
    "CAST(:run_id AS uuid), :phase, :result, :operation, :resource_type, "
    "CAST(:resource_id AS uuid), :purpose, :policy_version, :reason, "
    "CAST(:event_at AS timestamptz), :classification, :record_digest)"
)
_OUTCOME = {
    ReviewVerdict.APPROVE: MR.FACT_APPROVED,
    ReviewVerdict.REJECT: MR.FACT_REJECTED,
    ReviewVerdict.REVOKE: MR.FACT_REVOCATION_RECORDED,
}


class FactDraft(BaseModel):
    """Caller-supplied part of a version; tenant, version, proposer and times are server-derived.
    ``derived_from`` is required when proposing as an agent; otherwise the human is the author."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    fact_id: UUID | None = None  # set to edit an existing fact (creates a new version)
    kind: FactKind
    value: FactValue
    scope: FactScope
    derived_from: DerivedFromVerdict | None = None
    description: InertDescription | None = None
    expires_at: AwareDatetime | None = None


class MemoryDenied(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__("Context memory operation denied.")


class MemoryAuditUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Protected audit is unavailable.")


class MemoryServiceUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Context memory service is unavailable.")


class _AuditWriteFailed(Exception):
    pass


class _Denied(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason


class MemoryAuditWriter(Protocol):
    def write(self, connection: Connection, record: AuditRecord) -> None:
        """Append inside the caller's transaction; raise on failure."""
        ...


class PostgresMemoryAuditWriter:
    """Append through the narrow definer function; the runtime role has no audit grant."""

    def write(self, connection: Connection, record: AuditRecord) -> None:
        record = AuditRecord.model_validate(record.model_dump())
        if record.resource_type not in {"context_fact", "redacted"}:
            raise ValueError("memory audit is limited to context fact resources")
        values = record.model_dump(mode="json")
        values["record_digest"] = record.digest()
        connection.execute(_AUDIT_SQL, values)


def memory_audit_record(
    principal: PrincipalContext,
    *,
    tenant_id: UUID,
    operation: Operation,
    decision_id: UUID,
    phase: AuditPhase,
    result: AuditResult,
    fact_id: UUID | None,
    reason: str,
    now: datetime,
) -> AuditRecord:
    """Minimized envelope: identifiers and a fixed reason only, never fact values or text."""
    return AuditRecord.model_validate(
        {
            "event_id": uuid4(),
            "tenant_id": tenant_id,
            "actor_id": UUID(principal.actor_id),
            "membership_id": UUID(principal.membership_id),
            "membership_version": principal.membership_version,
            "session_id": UUID(principal.session_id),
            "request_id": UUID(principal.request_id),
            "decision_id": decision_id,
            "run_id": None,
            "phase": phase,
            "result": result,
            "operation": operation,
            "resource_type": "context_fact" if fact_id is not None else "redacted",
            "resource_id": fact_id,
            "purpose": principal.purpose if principal.purpose == _PURPOSE else "unrecognized",
            "policy_version": (
                principal.policy_version
                if principal.policy_version == _POLICY_VERSION
                else "unrecognized"
            ),
            "reason": reason,
            "event_at": now,
        }
    )


@dataclass
class _Ctx:
    connection: Connection
    tenant_id: UUID
    principal: PrincipalContext
    operation: Operation
    now: datetime
    denial: str | None = None


@dataclass(frozen=True)
class FactHistory:
    versions: tuple[FactVersion, ...]
    reviews: tuple[FactReview, ...]

    @property
    def revoked(self) -> bool:
        return any(r.verdict is ReviewVerdict.REVOKE for r in self.reviews)

    def latest_approved(self, now: datetime) -> int | None:
        approved = [
            v.version
            for v in self.versions
            if version_status(v, self.reviews, latest_approved_version=None, now=now).review
            is ReviewState.APPROVED
        ]
        return max(approved) if approved else None


class ContextMemoryService:
    def __init__(
        self,
        engine: Engine,
        *,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
        registry: AgentRegistry,
        audit_writer: MemoryAuditWriter | None = None,
    ) -> None:
        self._engine = engine
        self._validator = validator
        self._clock = clock
        self._registry = registry
        self._writer = audit_writer or PostgresMemoryAuditWriter()
        self._degraded = False

    @property
    def degraded(self) -> bool:
        return self._degraded

    # ----------------------------------------------------------------- public API

    def propose(
        self, principal: PrincipalContext, draft: FactDraft, *, agent: DefinitionRef | None = None
    ) -> FactVersion:
        """Record a new fact (version 1) or a new version of an existing fact. Always proposed;
        nothing is retrievable until a different human approves this exact version."""

        def body(ctx: _Ctx) -> FactVersion:
            self._authenticate(ctx)
            if not principal.roles & PROPOSER_ROLES:
                self._deny(ctx, None, MR.PROPOSER_ROLE_REQUIRED)
            if agent is not None:
                definition = self._registry.latest(DefinitionKind.AGENT, agent)
                if (
                    not isinstance(definition, AgentDefinition)
                    or definition.review.status is not ReviewStatus.APPROVED
                ):
                    self._deny(ctx, None, MR.AGENT_NOT_ELIGIBLE)
                if str(ctx.tenant_id) not in definition.tenant_scope:
                    self._deny(ctx, None, MR.CROSS_TENANT_DENIED)
                if draft.derived_from is None:
                    self._deny(ctx, None, MR.PROVENANCE_REQUIRED)
            actor = UUID(principal.actor_id)
            fact_id, version = draft.fact_id or uuid4(), 1
            if draft.fact_id is not None:
                history = self._history(ctx, draft.fact_id)
                if not history.versions:
                    self._deny(ctx, None, MR.UNKNOWN_FACT)
                if history.revoked:
                    self._deny(ctx, fact_id, MR.FACT_REVOKED)
                if history.versions[0].kind is not draft.kind:
                    self._deny(ctx, fact_id, MR.KIND_CHANGE_DENIED)
                version = max(v.version for v in history.versions) + 1
            provenance = draft.derived_from or HumanAuthored(author_actor_id=actor)
            try:
                fact = seal_fact(
                    FactVersion(
                        tenant_id=ctx.tenant_id,
                        fact_id=fact_id,
                        version=version,
                        kind=draft.kind,
                        value=draft.value,
                        scope=draft.scope,
                        provenance=provenance,
                        proposer=Proposer(actor_id=actor, agent=agent),
                        description=draft.description,
                        created_at=ctx.now,
                        expires_at=as_utc(draft.expires_at) if draft.expires_at else None,
                        content_digest="0" * 64,
                    )
                )
            except (ValidationError, ValueError):
                self._deny(ctx, None, MR.INVALID_FACT)
            self._insert_version(ctx, fact)
            self._allow(ctx, fact_id, MR.FACT_PROPOSED)
            return fact

        return self._transact(principal, Operation.MEMORY_PROPOSE, body)

    def review(
        self,
        principal: PrincipalContext,
        fact_id: UUID,
        version: int,
        verdict: ReviewVerdict,
        *,
        agent: DefinitionRef | None = None,
    ) -> FactReview:
        """Approve, reject or revoke. Human context stewards only; never the proposer, never
        the owner of a proposing agent, and never a principal acting as an agent."""
        operation = (
            Operation.MEMORY_REVOKE
            if verdict is ReviewVerdict.REVOKE
            else (Operation.MEMORY_REVIEW)
        )

        def body(ctx: _Ctx) -> FactReview:
            self._authenticate(ctx)
            if agent is not None:
                self._deny(ctx, None, MR.AGENT_CANNOT_REVIEW)
            if REVIEWER_ROLE not in principal.roles:
                self._deny(ctx, None, MR.REVIEWER_ROLE_REQUIRED)
            history = self._history(ctx, fact_id)
            target = next((v for v in history.versions if v.version == version), None)
            if target is None:
                self._deny(ctx, None, MR.UNKNOWN_FACT)
            if history.revoked:
                self._deny(ctx, fact_id, MR.FACT_REVOKED)
            actor = UUID(principal.actor_id)
            if verdict is not ReviewVerdict.REVOKE:
                status = version_status(
                    target, history.reviews, latest_approved_version=None, now=ctx.now
                )
                if status.review is not ReviewState.PROPOSED:
                    self._deny(ctx, fact_id, MR.FACT_NOT_PENDING)
                if actor == target.proposer.actor_id:
                    self._deny(ctx, fact_id, MR.SELF_APPROVAL_DENIED)
                if target.proposer.agent is not None:
                    owner = self._registry.latest(DefinitionKind.AGENT, target.proposer.agent)
                    if not isinstance(owner, AgentDefinition) or principal.actor_id in {
                        owner.owner_id,
                        owner.review.author,
                    }:
                        self._deny(ctx, fact_id, MR.AGENT_OWNER_APPROVAL_DENIED)
                if verdict is ReviewVerdict.APPROVE:
                    latest = history.latest_approved(ctx.now)
                    if latest is not None and latest > version:
                        self._deny(ctx, fact_id, MR.FACT_SUPERSEDED)
                    if target.expires_at is not None and ctx.now >= target.expires_at:
                        self._deny(ctx, fact_id, MR.FACT_EXPIRED)
            review = FactReview(
                review_id=uuid4(),
                tenant_id=ctx.tenant_id,
                fact_id=fact_id,
                version=version,
                verdict=verdict,
                reviewer_actor_id=actor,
                reviewed_at=ctx.now,
                content_digest=target.content_digest,
            )
            self._insert_review(ctx, review)
            self._allow(ctx, fact_id, _OUTCOME[verdict])
            return review

        return self._transact(principal, operation, body)

    def retrieve(self, principal: PrincipalContext, query: ContextQuery) -> RetrievedContext:
        """Bounded, deterministic lookup by kind and scope for the caller's own tenant. Returns
        only approved, active or expiring (unexpired), unrevoked, current versions, labelled as
        untrusted data. The read is audited; a failed audit fails the read closed."""

        def body(ctx: _Ctx) -> RetrievedContext:
            self._authenticate(ctx)
            if not principal.roles & READER_ROLES:
                self._deny(ctx, None, MR.READER_ROLE_REQUIRED)
            ids = [
                row[0]
                for row in ctx.connection.execute(
                    text(
                        "SELECT DISTINCT fact_id FROM context_fact_version "
                        "WHERE tenant_id = :tenant_id AND kind = :kind "
                        "AND scope_refs && CAST(:refs AS varchar(128)[]) "
                        "ORDER BY fact_id LIMIT :limit"
                    ),
                    {
                        "tenant_id": ctx.tenant_id,
                        "kind": query.kind.value,
                        "refs": sorted(query.scope_refs),
                        "limit": P1_MAX_CANDIDATE_FACTS + 1,
                    },
                )
            ]
            capped = len(ids) > P1_MAX_CANDIDATE_FACTS
            versions: list[FactVersion] = []
            reviews: list[FactReview] = []
            for fact_id in ids[:P1_MAX_CANDIDATE_FACTS]:
                history = self._history(ctx, fact_id, lock=False)
                versions.extend(history.versions)
                reviews.extend(history.reviews)
            result = select_retrievable(
                query, ctx.tenant_id, tuple(versions), tuple(reviews), now=ctx.now
            )
            if capped and not result.truncated:
                result = result.model_copy(update={"truncated": True})
            self._allow(ctx, None, MR.CONTEXT_RETRIEVED)
            return result

        return self._transact(principal, Operation.READ, body)

    # ----------------------------------------------------------------- internals

    def _transact(
        self, principal: PrincipalContext, operation: Operation, body: Callable[[_Ctx], _T]
    ) -> _T:
        try:
            tenant_id = UUID(principal.tenant_id)
        except ValueError:
            raise MemoryDenied("identity_invalid") from None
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
                raise MemoryDenied(ctx.denial) from None
            raise MemoryAuditUnavailable() from None
        except Exception:
            # No SQL, identifiers, fact content or exception text leave the boundary.
            _LOGGER.warning("context_memory_store_unavailable")
            raise MemoryServiceUnavailable() from None
        if denied is None:
            raise MemoryServiceUnavailable()
        raise MemoryDenied(denied)

    def _authenticate(self, ctx: _Ctx) -> None:
        if self._validator is None:
            self._deny(ctx, None, "policy_unavailable")
        try:
            self._validator.revalidate(ctx.principal, ctx.now)
        except IdentityError as error:
            self._deny(ctx, None, error.code.value)
        except Exception:
            self._deny(ctx, None, "identity_unavailable")

    def _allow(self, ctx: _Ctx, fact_id: UUID | None, outcome: MR) -> None:
        decision_id = uuid4()
        self._audit(
            ctx, decision_id, AuditPhase.DECISION, AuditResult.ALLOWED, fact_id, "authorized"
        )
        self._audit(ctx, decision_id, AuditPhase.OUTCOME, AuditResult.SUCCEEDED, fact_id, outcome)

    def _deny(self, ctx: _Ctx, fact_id: UUID | None, reason: str) -> NoReturn:
        ctx.denial = str(reason)
        self._audit(ctx, uuid4(), AuditPhase.DECISION, AuditResult.DENIED, fact_id, str(reason))
        raise _Denied(str(reason))

    def _audit(
        self,
        ctx: _Ctx,
        decision_id: UUID,
        phase: AuditPhase,
        result: AuditResult,
        fact_id: UUID | None,
        reason: str,
    ) -> None:
        try:
            record = memory_audit_record(
                ctx.principal,
                tenant_id=ctx.tenant_id,
                operation=ctx.operation,
                decision_id=decision_id,
                phase=phase,
                result=result,
                fact_id=fact_id,
                reason=str(reason),
                now=ctx.now,
            )
            self._writer.write(ctx.connection, record)
        except Exception:
            raise _AuditWriteFailed() from None

    def _history(self, ctx: _Ctx, fact_id: UUID, *, lock: bool = True) -> FactHistory:
        if lock:
            # Serialize writes per fact (the runtime role has no UPDATE, so no FOR UPDATE).
            ctx.connection.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                {"key": f"cdos.memory:{ctx.tenant_id}:{fact_id}"},
            )
            ctx.now = max(ctx.now, as_utc(self._clock()))
        params = {"tenant_id": ctx.tenant_id, "fact_id": fact_id}
        versions = tuple(
            _version(row)
            for row in ctx.connection.execute(
                text(
                    "SELECT * FROM context_fact_version WHERE tenant_id = :tenant_id "
                    "AND fact_id = :fact_id ORDER BY version"
                ),
                params,
            ).mappings()
        )
        reviews = tuple(
            _review(row)
            for row in ctx.connection.execute(
                text(
                    "SELECT * FROM context_fact_review WHERE tenant_id = :tenant_id "
                    "AND fact_id = :fact_id ORDER BY reviewed_at, review_id"
                ),
                params,
            ).mappings()
        )
        return FactHistory(versions, reviews)

    def _insert_version(self, ctx: _Ctx, fact: FactVersion) -> None:
        provenance = fact.provenance
        derived = isinstance(provenance, DerivedFromVerdict)
        agent = fact.proposer.agent
        ctx.connection.execute(
            text(
                "INSERT INTO context_fact_version (tenant_id, fact_id, version, kind, value, "
                "scope_refs, provenance_kind, author_actor_id, case_ref, evidence_refs, "
                "proposer_actor_id, agent_id, agent_version, description, created_at, "
                "expires_at, content_digest) VALUES (:tenant_id, :fact_id, :version, :kind, "
                "CAST(:value AS jsonb), :scope_refs, :provenance_kind, :author_actor_id, "
                ":case_ref, :evidence_refs, :proposer_actor_id, :agent_id, :agent_version, "
                ":description, :created_at, :expires_at, :content_digest)"
            ),
            {
                "tenant_id": fact.tenant_id,
                "fact_id": fact.fact_id,
                "version": fact.version,
                "kind": fact.kind.value,
                "value": json.dumps(fact.value.model_dump(mode="json"), sort_keys=True),
                "scope_refs": sorted(fact.scope.refs),
                "provenance_kind": provenance.kind,
                "author_actor_id": None if derived else provenance.author_actor_id,  # type: ignore[union-attr]
                "case_ref": provenance.case_ref if derived else None,  # type: ignore[union-attr]
                "evidence_refs": sorted(provenance.evidence_refs) if derived else [],  # type: ignore[union-attr]
                "proposer_actor_id": fact.proposer.actor_id,
                "agent_id": agent.definition_id if agent else None,
                "agent_version": agent.version if agent else None,
                "description": fact.description,
                "created_at": fact.created_at,
                "expires_at": fact.expires_at,
                "content_digest": fact.content_digest,
            },
        )

    def _insert_review(self, ctx: _Ctx, review: FactReview) -> None:
        ctx.connection.execute(
            text(
                "INSERT INTO context_fact_review (tenant_id, review_id, fact_id, version, "
                "verdict, reviewer_actor_id, reviewed_at, content_digest) VALUES (:tenant_id, "
                ":review_id, :fact_id, :version, :verdict, :reviewer_actor_id, :reviewed_at, "
                ":content_digest)"
            ),
            review.model_dump(mode="python") | {"verdict": review.verdict.value},
        )


def _version(row: RowMapping) -> FactVersion:
    provenance: Any
    if row["provenance_kind"] == "derived_from_verdict":
        provenance = DerivedFromVerdict(
            case_ref=row["case_ref"], evidence_refs=frozenset(row["evidence_refs"])
        )
    else:
        provenance = HumanAuthored(author_actor_id=row["author_actor_id"])
    agent = (
        DefinitionRef(definition_id=row["agent_id"], version=row["agent_version"])
        if row["agent_id"] is not None
        else None
    )
    return FactVersion.model_validate(
        {
            "tenant_id": row["tenant_id"],
            "fact_id": row["fact_id"],
            "version": row["version"],
            "kind": row["kind"],
            "value": row["value"],
            "scope": {"refs": frozenset(row["scope_refs"])},
            "provenance": provenance,
            "proposer": Proposer(actor_id=row["proposer_actor_id"], agent=agent),
            "description": row["description"],
            "created_at": as_utc(row["created_at"]),
            "expires_at": as_utc(row["expires_at"]) if row["expires_at"] else None,
            "content_digest": row["content_digest"],
        }
    )


def _review(row: RowMapping) -> FactReview:
    return FactReview.model_validate({**dict(row), "reviewed_at": as_utc(row["reviewed_at"])})


__all__ = [
    "ContextMemoryService",
    "FactDraft",
    "Lifecycle",
    "MemoryAuditUnavailable",
    "MemoryDenied",
    "MemoryServiceUnavailable",
]
