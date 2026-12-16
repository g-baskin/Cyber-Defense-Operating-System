"""Retention policy, legal hold, disposition and export service (ENG-024).

Trust boundary: callers pass a server-derived ``PrincipalContext``; tenant scope comes only from
that principal, is checked against the request, and is enforced again by forced RLS. Every call,
including denials, is audited through a narrow definer function inside the same transaction, so
a failed audit write rolls the whole operation back. Policy proposals, approvals, holds and
disposition are for human records custodians only and never depend on a model.

Hold precedence: disposition locks each record FOR UPDATE and re-reads hold state after the lock;
hold placement locks its targets FOR KEY SHARE. Whichever commits first is seen by the other, so
a hold committed while a disposition run is in progress keeps the record. The database deletion
guard re-checks the tombstone and hold state for every role that fires triggers. Audit records
are not reachable through this path. Synthetic evaluation only; not a regulatory recordkeeper.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, NoReturn, Protocol, TypeVar
from uuid import UUID, uuid4

from pydantic import ValidationError
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection, RowMapping

from cdos.audit.service import AuditPhase, AuditRecord, AuditResult
from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.evidence.models import (
    Classification,
    EvidenceKind,
    EvidenceReason,
    SealedEvidence,
    clearance_for,
    verify_integrity,
)
from cdos.identity.development import IdentityError
from cdos.persistence.database import tenant_transaction
from cdos.policy.engine import Operation, PolicyRequest, PrincipalValidator, authorize
from cdos.retention.models import (
    MAX_PLAN_ITEMS,
    ApprovedPolicy,
    DispositionPlan,
    DispositionRequest,
    DispositionResult,
    DispositionStatus,
    ExportSelection,
    HoldEvent,
    HoldRequest,
    ItemFacts,
    ItemOutcome,
    LegalHold,
    PlanItem,
    PlanRequest,
    PolicyApproval,
    RecordClass,
    ReleaseReason,
    RetentionExportDisposed,
    RetentionExportExcluded,
    RetentionExportItem,
    RetentionExportManifest,
    RetentionPolicy,
    RetentionPolicyDraft,
    Tombstone,
    effective_policies,
    evaluate,
    policy_ref,
    record_class_for,
    seal_tombstone,
)
from cdos.retention.reasons import RetentionReason as RR

_LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")
_PURPOSE = "synthetic telemetry assessment"
_POLICY_VERSION = "p1-evaluation-v1"
_LOCK_CHUNK = 500
CUSTODIAN_ROLE = Role.RECORDS_CUSTODIAN
_NON_HUMAN_ROLES = frozenset({Role.RUNTIME_WORKER})
_AUDIT_SQL = text(
    "SELECT cdos_append_retention_audit(CAST(:tenant_id AS uuid), CAST(:event_id AS uuid), "
    "CAST(:actor_id AS uuid), CAST(:membership_id AS uuid), :membership_version, "
    "CAST(:session_id AS uuid), CAST(:request_id AS uuid), CAST(:decision_id AS uuid), "
    "CAST(:run_id AS uuid), :phase, :result, :operation, :resource_type, "
    "CAST(:resource_id AS uuid), :purpose, :policy_version, :reason, "
    "CAST(:event_at AS timestamptz), :classification, :record_digest)"
)
# Literal SQL (no string building). "held" is the migration's single hold definition.
_PLAN_SQL = text(
    "SELECT r.evidence_id, r.kind, r.retention_class, r.sealed_at, r.record_digest, "
    "cdos_evidence_held(r.tenant_id, r.evidence_id, r.kind, r.job_id, r.sealed_at, "
    "r.legal_hold) AS held, EXISTS (SELECT 1 FROM evidence_record s "
    "WHERE s.tenant_id = r.tenant_id AND s.supersedes_id = r.evidence_id) AS has_successor "
    "FROM evidence_record r ORDER BY r.evidence_id LIMIT :limit"
)
_ITEMS_SQL = text(
    "SELECT r.*, cdos_evidence_held(r.tenant_id, r.evidence_id, r.kind, r.job_id, "
    "r.sealed_at, r.legal_hold) AS held, EXISTS (SELECT 1 FROM evidence_record s "
    "WHERE s.tenant_id = r.tenant_id AND s.supersedes_id = r.evidence_id) AS has_successor "
    "FROM evidence_record r WHERE r.evidence_id = ANY(CAST(:ids AS uuid[])) "
    "ORDER BY r.evidence_id"
)
_APPROVED_SQL = text(
    "SELECT p.record_class, p.version, p.retention_days FROM retention_policy p "
    "JOIN retention_policy_approval a ON a.tenant_id = p.tenant_id "
    "AND a.record_class = p.record_class AND a.version = p.version "
    "AND a.policy_digest = p.policy_digest"
)


class RetentionDenied(Exception):
    """Fixed reason code only; no submitted values are echoed."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__("Retention operation denied.")


class RetentionAuditUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Protected audit is unavailable.")


class RetentionUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Retention service is unavailable.")


class _AuditWriteFailed(Exception):
    pass


class _Denied(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason


class RetentionAuditWriter(Protocol):
    def write(self, connection: Connection, record: AuditRecord) -> None:
        """Append inside the caller's transaction; raise on failure."""
        ...


class PostgresRetentionAuditWriter:
    """Append through the narrow definer function; the runtime role has no audit grant."""

    def write(self, connection: Connection, record: AuditRecord) -> None:
        record = AuditRecord.model_validate(record.model_dump())
        values = record.model_dump(mode="json")
        values["record_digest"] = record.digest()
        connection.execute(_AUDIT_SQL, values)


_RESOURCE_TYPE = {
    Operation.RETENTION_PROPOSE: "retention_policy",
    Operation.RETENTION_APPROVE: "retention_policy",
    Operation.HOLD_PLACE: "legal_hold",
    Operation.HOLD_RELEASE: "legal_hold",
    Operation.DISPOSITION_PLAN: "disposition_run",
    Operation.DISPOSITION_EXECUTE: "disposition_run",
    Operation.EXPORT: "evidence_export",
}


@dataclass
class _Ctx:
    connection: Connection
    tenant_id: UUID
    principal: PrincipalContext
    operation: Operation
    now: datetime
    run_id: UUID | None = None
    decision_id: UUID | None = None
    denial: str | None = None


class RetentionService:
    def __init__(
        self,
        engine: Engine,
        *,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
        audit_writer: RetentionAuditWriter | None = None,
    ) -> None:
        self._engine = engine
        self._validator = validator
        self._clock = clock
        self._writer = audit_writer or PostgresRetentionAuditWriter()
        self._degraded = False

    @property
    def degraded(self) -> bool:
        return self._degraded

    # ----------------------------------------------------------------- retention policies

    def propose_policy(
        self, principal: PrincipalContext, draft: RetentionPolicyDraft
    ) -> RetentionPolicy:
        """Record a candidate policy version; it has no effect until approved by another
        custodian."""

        def body(ctx: _Ctx) -> RetentionPolicy:
            self._custodian(ctx, draft.tenant_id)
            self._lock_policy(ctx, draft.record_class)
            current = ctx.connection.scalar(
                text("SELECT max(version) FROM retention_policy WHERE record_class = :c"),
                {"c": draft.record_class.value},
            )
            version = int(current or 0) + 1
            values: dict[str, Any] = {
                "tenant_id": ctx.tenant_id,
                "record_class": draft.record_class,
                "version": version,
                "retention_days": draft.retention_days,
                "proposed_by": UUID(principal.actor_id),
                "proposed_membership_id": UUID(principal.membership_id),
                "proposed_at": ctx.now,
                "policy_digest": "0" * 64,
            }
            unsigned = RetentionPolicy.model_validate(values)
            policy = unsigned.model_copy(update={"policy_digest": unsigned.compute_digest()})
            resource = policy_ref(ctx.tenant_id, draft.record_class, version)
            self._decision(ctx, resource)
            ctx.connection.execute(
                text(
                    "INSERT INTO retention_policy (tenant_id, record_class, version, "
                    "retention_days, proposed_by, proposed_membership_id, proposed_at, "
                    "policy_digest) VALUES (:tenant_id, :record_class, :version, "
                    ":retention_days, :proposed_by, :proposed_membership_id, :proposed_at, "
                    ":policy_digest)"
                ),
                policy.model_dump() | {"record_class": policy.record_class.value},
            )
            self._outcome(ctx, resource, RR.POLICY_PROPOSED)
            return policy

        return self._transact(principal, Operation.RETENTION_PROPOSE, body)

    def approve_policy(
        self,
        principal: PrincipalContext,
        *,
        tenant_id: UUID,
        record_class: RecordClass,
        version: int,
        policy_digest: str,
    ) -> PolicyApproval:
        """Approve the exact proposed digest. Never by the proposer (checked here and by a
        database trigger)."""

        def body(ctx: _Ctx) -> PolicyApproval:
            self._custodian(ctx, tenant_id)
            # Serialize with disposition of this class: a run in progress either finishes
            # before this approval commits, or re-reads policy after it.
            self._lock_policy(ctx, record_class)
            resource = policy_ref(ctx.tenant_id, record_class, version)
            row = (
                ctx.connection.execute(
                    text(
                        "SELECT proposed_by, policy_digest FROM retention_policy "
                        "WHERE record_class = :c AND version = :v"
                    ),
                    {"c": record_class.value, "v": version},
                )
                .mappings()
                .first()
            )
            if row is None:
                self._deny(ctx, RR.POLICY_NOT_FOUND)
            if row["proposed_by"] == UUID(principal.actor_id):
                self._deny(ctx, RR.SELF_APPROVAL_DENIED, resource)
            if row["policy_digest"] != policy_digest:
                self._deny(ctx, RR.POLICY_DIGEST_MISMATCH, resource)
            approved = ctx.connection.scalar(
                text(
                    "SELECT 1 FROM retention_policy_approval "
                    "WHERE record_class = :c AND version = :v"
                ),
                {"c": record_class.value, "v": version},
            )
            if approved is not None:
                self._deny(ctx, RR.POLICY_ALREADY_APPROVED, resource)
            approval = PolicyApproval(
                tenant_id=ctx.tenant_id,
                record_class=record_class,
                version=version,
                approved_by=UUID(principal.actor_id),
                approved_membership_id=UUID(principal.membership_id),
                approved_at=ctx.now,
                policy_digest=policy_digest,
            )
            self._decision(ctx, resource)
            ctx.connection.execute(
                text(
                    "INSERT INTO retention_policy_approval (tenant_id, record_class, version, "
                    "approved_by, approved_membership_id, approved_at, policy_digest) VALUES "
                    "(:tenant_id, :record_class, :version, :approved_by, "
                    ":approved_membership_id, :approved_at, :policy_digest)"
                ),
                approval.model_dump() | {"record_class": record_class.value},
            )
            self._outcome(ctx, resource, RR.POLICY_APPROVED)
            return approval

        return self._transact(principal, Operation.RETENTION_APPROVE, body)

    # ----------------------------------------------------------------- legal holds

    def place_hold(self, principal: PrincipalContext, request: HoldRequest) -> LegalHold:
        """Place an item or query-scoped hold within the caller's tenant. Targets are locked
        FOR KEY SHARE first, so an in-progress disposition of them waits for this hold."""

        def body(ctx: _Ctx) -> LegalHold:
            self._custodian(ctx, request.tenant_id)
            scope = request.scope
            hold_id = uuid4()
            if scope.kind == "items":
                targets = sorted(scope.evidence_ids, key=str)
                locked = self._lock(ctx, targets, exclusive=False)
                if len(locked) != len(targets):
                    self._deny(ctx, RR.HOLD_TARGET_NOT_FOUND)
            else:
                self._lock(ctx, self._scope_matches(ctx, request), exclusive=False)
            hold = LegalHold(
                tenant_id=ctx.tenant_id,
                hold_id=hold_id,
                scope=scope,
                reason=request.reason,
                matter_ref=request.matter_ref,
                placed_by=UUID(principal.actor_id),
                placed_membership_id=UUID(principal.membership_id),
                placed_at=ctx.now,
            )
            self._decision(ctx, hold_id)
            ctx.connection.execute(
                text(
                    "INSERT INTO legal_hold (tenant_id, hold_id, scope_kind, evidence_ids, "
                    "record_class, job_id, sealed_from, sealed_to, reason_code, matter_ref, "
                    "placed_by, placed_membership_id, placed_at) VALUES (:tenant_id, :hold_id, "
                    ":scope_kind, CAST(:evidence_ids AS uuid[]), :record_class, :job_id, "
                    ":sealed_from, :sealed_to, :reason_code, :matter_ref, :placed_by, "
                    ":placed_membership_id, :placed_at)"
                ),
                {
                    "tenant_id": ctx.tenant_id,
                    "hold_id": hold_id,
                    "scope_kind": scope.kind,
                    "evidence_ids": [str(value) for value in scope.evidence_ids],
                    "record_class": scope.record_class.value if scope.record_class else None,
                    "job_id": scope.job_id,
                    "sealed_from": scope.sealed_from,
                    "sealed_to": scope.sealed_to,
                    "reason_code": request.reason.value,
                    "matter_ref": request.matter_ref,
                    "placed_by": hold.placed_by,
                    "placed_membership_id": hold.placed_membership_id,
                    "placed_at": ctx.now,
                },
            )
            self._hold_event(ctx, hold_id, 1, "placed", request.reason.value)
            self._outcome(ctx, hold_id, RR.HOLD_PLACED)
            return hold

        return self._transact(principal, Operation.HOLD_PLACE, body)

    def release_hold(
        self,
        principal: PrincipalContext,
        *,
        tenant_id: UUID,
        hold_id: UUID,
        reason: ReleaseReason,
    ) -> HoldEvent:
        """Append a release event. Released holds stay on record; a new hold is a new ID."""

        def body(ctx: _Ctx) -> HoldEvent:
            self._custodian(ctx, tenant_id)
            sequences = [
                int(value)
                for value in ctx.connection.scalars(
                    text("SELECT sequence FROM legal_hold_event WHERE hold_id = :h"),
                    {"h": hold_id},
                )
            ]
            if not sequences:
                self._deny(ctx, RR.HOLD_NOT_FOUND)
            if 2 in sequences:
                self._deny(ctx, RR.HOLD_ALREADY_RELEASED, hold_id)
            self._decision(ctx, hold_id)
            # A concurrent release fails on the event primary key; nothing partial commits.
            event = self._hold_event(ctx, hold_id, 2, "released", reason.value)
            self._outcome(ctx, hold_id, RR.HOLD_RELEASED)
            return event

        return self._transact(principal, Operation.HOLD_RELEASE, body)

    # ----------------------------------------------------------------- disposition

    def plan_disposition(
        self, principal: PrincipalContext, request: PlanRequest
    ) -> DispositionPlan:
        """Dry run: classify each evidence record as eligible, held, not yet eligible, unknown
        class or chain dependency. Nothing is changed."""

        def body(ctx: _Ctx) -> DispositionPlan:
            self._custodian(ctx, request.tenant_id)
            classes = request.record_classes
            if classes is not None and RecordClass.AUDIT_EVENT in classes:
                self._deny(ctx, RR.AUDIT_NOT_DISPOSABLE)
            plan_id = uuid4()
            self._decision(ctx, plan_id)
            policies = self._policies(ctx)
            rows = (
                ctx.connection.execute(
                    _PLAN_SQL,
                    {"limit": MAX_PLAN_ITEMS + 1},
                )
                .mappings()
                .all()
            )
            items: list[PlanItem] = []
            for row in rows[:MAX_PLAN_ITEMS]:
                facts = _facts(row)
                result = evaluate(facts, policies, ctx.now)
                if classes is not None and result.record_class not in classes:
                    continue
                items.append(
                    PlanItem(
                        evidence_id=facts.evidence_id,
                        record_class=result.record_class,
                        status=result.status,
                        policy_version=result.policy_version,
                        retention_days=result.retention_days,
                        eligible_at=result.eligible_at,
                        record_digest=row["record_digest"],
                    )
                )
            unsigned = DispositionPlan(
                plan_id=plan_id,
                tenant_id=ctx.tenant_id,
                generated_at=ctx.now,
                items=tuple(items),
                truncated=len(rows) > MAX_PLAN_ITEMS,
                plan_digest="0" * 64,
            )
            self._outcome(ctx, plan_id, RR.DISPOSITION_PLANNED)
            return unsigned.model_copy(update={"plan_digest": unsigned.recompute_digest()})

        return self._transact(principal, Operation.DISPOSITION_PLAN, body)

    def execute_disposition(
        self, principal: PrincipalContext, request: DispositionRequest
    ) -> DispositionResult:
        """Delete only items that are eligible after an exclusive row lock and a fresh hold
        check. Each deletion writes a tombstone and an audit outcome in the same transaction;
        any failure (including audit) rolls back every deletion in the run."""

        def body(ctx: _Ctx) -> DispositionResult:
            self._custodian(ctx, request.tenant_id)
            run_id = uuid4()
            ctx.run_id = run_id
            self._decision(ctx, run_id)
            outcomes: list[tuple[UUID, ItemOutcome]] = []
            tombstones: list[Tombstone] = []
            for evidence_id in sorted(request.evidence_ids, key=str):
                if not self._lock(ctx, [evidence_id], exclusive=True):
                    outcomes.append((evidence_id, ItemOutcome.NOT_FOUND))
                    continue
                # Read after the lock: a hold that committed while we waited is visible here.
                row = (
                    ctx.connection.execute(
                        _ITEMS_SQL,
                        {"ids": [str(evidence_id)]},
                    )
                    .mappings()
                    .one()
                )
                # Lock order: record row, then the class policy lock (approval takes only the
                # latter, so no cycle). Policy is re-read after both locks are held, so an
                # approval that committed while we waited is applied before any deletion.
                facts = _facts(row)
                self._lock_policy(ctx, record_class_for(facts.kind))
                result = evaluate(facts, self._policies(ctx), ctx.now)
                if result.status is not DispositionStatus.ELIGIBLE:
                    outcome = ItemOutcome(result.status.value)
                    if outcome is ItemOutcome.HELD:
                        self._audit(
                            ctx,
                            uuid4(),
                            AuditPhase.DECISION,
                            AuditResult.DENIED,
                            EvidenceReason.LEGAL_HOLD_ACTIVE.value,
                            evidence_id,
                            "evidence",
                        )
                    outcomes.append((evidence_id, outcome))
                    continue
                record = _record(row)
                if not verify_integrity(record):
                    outcomes.append((evidence_id, ItemOutcome.INTEGRITY_MISMATCH))
                    continue
                if (
                    result.policy_version is None
                    or result.retention_days is None
                    or result.eligible_at is None
                ):
                    raise RetentionUnavailable()  # unreachable: eligible implies a policy
                tombstone = seal_tombstone(
                    {
                        "tenant_id": ctx.tenant_id,
                        "evidence_id": evidence_id,
                        "version": record.version,
                        "kind": record.kind,
                        "record_class": result.record_class,
                        "classification": record.classification,
                        "content_digest": record.content_digest,
                        "record_digest": record.record_digest,
                        "sealed_at": record.sealed_at,
                        "policy_version": result.policy_version,
                        "retention_days": result.retention_days,
                        "eligible_at": result.eligible_at,
                        "run_id": run_id,
                        "reason_code": request.reason,
                        "disposed_by": UUID(principal.actor_id),
                        "disposed_membership_id": UUID(principal.membership_id),
                        "disposed_at": ctx.now,
                    }
                )
                self._insert_tombstone(ctx, tombstone)
                ctx.connection.execute(
                    text("SELECT cdos_dispose_evidence(CAST(:e AS uuid))"), {"e": evidence_id}
                )
                # Each deletion is its own audited decision/outcome pair (one outcome per
                # decision), correlated to the run through run_id.
                item_decision = uuid4()
                self._audit(
                    ctx,
                    item_decision,
                    AuditPhase.DECISION,
                    AuditResult.ALLOWED,
                    "authorized",
                    evidence_id,
                    "evidence",
                )
                self._audit(
                    ctx,
                    item_decision,
                    AuditPhase.OUTCOME,
                    AuditResult.SUCCEEDED,
                    RR.EVIDENCE_DISPOSED.value,
                    evidence_id,
                    "evidence",
                )
                outcomes.append((evidence_id, ItemOutcome.DISPOSED))
                tombstones.append(tombstone)
            self._outcome(ctx, run_id, RR.DISPOSITION_COMPLETED)
            return DispositionResult(
                run_id=run_id,
                tenant_id=ctx.tenant_id,
                outcomes=tuple(outcomes),
                tombstones=tuple(tombstones),
            )

        return self._transact(principal, Operation.DISPOSITION_EXECUTE, body)

    # ----------------------------------------------------------------- export

    def export_manifest(
        self, principal: PrincipalContext, selection: ExportSelection
    ) -> RetentionExportManifest:
        """Tenant-scoped manifest of selected evidence: digests, record class, hold and policy
        state. Items above the requester's clearance (always restricted in P1) are excluded;
        disposed items are listed with their tombstone digest. No content, no file."""

        def body(ctx: _Ctx) -> RetentionExportManifest:
            self._authenticate(ctx)
            manifest_id = uuid4()
            decision = authorize(
                PolicyRequest(
                    principal=principal,
                    resource=TenantResource(
                        tenant_id=str(selection.tenant_id),
                        resource_id=str(manifest_id),
                        resource_type="evidence",
                    ),
                    operation=Operation.EXPORT,
                ),
                validator=self._validator,
                now=ctx.now,
                decision_id=str(uuid4()),
            )
            if not decision.allowed:
                self._deny(ctx, decision.reason)
            clearance = clearance_for(principal.roles)
            if clearance is None:
                self._deny(ctx, EvidenceReason.CLASSIFICATION_NOT_ALLOWED.value)
            ids = [str(value) for value in selection.evidence_ids]
            rows = (
                ctx.connection.execute(
                    _ITEMS_SQL,
                    {"ids": ids},
                )
                .mappings()
                .all()
            )
            found = {row["evidence_id"] for row in rows}
            missing = [value for value in selection.evidence_ids if value not in found]
            disposed_rows = (
                ctx.connection.execute(
                    text(
                        "SELECT evidence_id, classification, record_digest, tombstone_digest, "
                        "disposed_at "
                        "FROM disposition_tombstone WHERE evidence_id = ANY("
                        "CAST(:ids AS uuid[])) ORDER BY evidence_id"
                    ),
                    {"ids": [str(value) for value in missing]},
                )
                .mappings()
                .all()
            )
            if len(disposed_rows) != len(missing):
                self._deny(ctx, RR.EXPORT_TARGET_NOT_FOUND)
            policies = self._policies(ctx)
            items: list[RetentionExportItem] = []
            excluded: list[RetentionExportExcluded] = []
            disposed: list[RetentionExportDisposed] = []
            for row in disposed_rows:
                # Tombstones keep the record's classification; the same clearance rule applies.
                if Classification(row["classification"]).rank > clearance.rank:
                    excluded.append(
                        RetentionExportExcluded(
                            evidence_id=row["evidence_id"], reason="above_clearance"
                        )
                    )
                    continue
                disposed.append(
                    RetentionExportDisposed.model_validate(
                        {key: row[key] for key in RetentionExportDisposed.model_fields}
                    )
                )
            for row in rows:
                record = _record(row)
                if record.classification.rank > clearance.rank:
                    excluded.append(
                        RetentionExportExcluded(
                            evidence_id=record.evidence_id, reason="above_clearance"
                        )
                    )
                    continue
                if not verify_integrity(record):
                    self._deny(ctx, RR.EXPORT_INTEGRITY_MISMATCH)
                result = evaluate(_facts(row), policies, ctx.now)
                items.append(
                    RetentionExportItem(
                        evidence_id=record.evidence_id,
                        version=record.version,
                        kind=record.kind,
                        record_class=record_class_for(record.kind),
                        classification=record.classification,
                        content_digest=record.content_digest,
                        record_digest=record.record_digest,
                        retention_class=record.retention_class,
                        held=bool(row["held"]),
                        policy_version=result.policy_version,
                        eligible_at=result.eligible_at,
                    )
                )
            self._decision(ctx, manifest_id)
            unsigned = RetentionExportManifest(
                manifest_id=manifest_id,
                tenant_id=ctx.tenant_id,
                requester_actor_id=UUID(principal.actor_id),
                requester_membership_id=UUID(principal.membership_id),
                clearance=clearance,
                generated_at=ctx.now,
                items=tuple(items),
                excluded=tuple(excluded),
                disposed=tuple(disposed),
                manifest_digest="0" * 64,
            )
            self._outcome(ctx, manifest_id, RR.EXPORT_MANIFEST_BUILT)
            return unsigned.model_copy(update={"manifest_digest": unsigned.recompute_digest()})

        return self._transact(principal, Operation.EXPORT, body)

    # ----------------------------------------------------------------- internals

    def _transact(
        self, principal: PrincipalContext, operation: Operation, body: Callable[[_Ctx], _T]
    ) -> _T:
        try:
            tenant_id = UUID(principal.tenant_id)
        except ValueError:
            raise RetentionDenied("identity_invalid") from None
        ctx: _Ctx | None = None
        denied: str | None = None
        try:
            with tenant_transaction(self._engine, tenant_id) as connection:
                ctx = _Ctx(connection, tenant_id, principal, operation, self._now())
                try:
                    return body(ctx)
                except _Denied as denial:
                    denied = denial.reason  # commit only the audited denial
        except _AuditWriteFailed:
            self._degraded = True
            _LOGGER.warning("protected_audit_unavailable")
            if ctx is not None and ctx.denial is not None:
                raise RetentionDenied(ctx.denial) from None
            raise RetentionAuditUnavailable() from None
        except (ValidationError, ValueError):
            _LOGGER.warning("retention_request_invalid")
            raise RetentionUnavailable() from None
        except Exception:
            # No SQL, identifiers or exception text leave the boundary.
            _LOGGER.warning("retention_store_unavailable")
            raise RetentionUnavailable() from None
        if denied is None:
            raise RetentionUnavailable()
        raise RetentionDenied(denied)

    def _now(self) -> datetime:
        now = self._clock()
        if now.utcoffset() is None:
            raise ValueError("retention clock must be timezone-aware")
        return now.astimezone(UTC)

    def _authenticate(self, ctx: _Ctx) -> None:
        if self._validator is None:
            self._deny(ctx, "policy_unavailable")
        try:
            self._validator.revalidate(ctx.principal, ctx.now)
        except IdentityError as error:
            self._deny(ctx, error.code.value)
        except Exception:
            self._deny(ctx, "identity_unavailable")
        if ctx.principal.policy_version != _POLICY_VERSION:
            self._deny(ctx, "policy_version_mismatch")

    def _custodian(self, ctx: _Ctx, request_tenant: UUID) -> None:
        """Human records custodian of the request's tenant; never a runtime/agent principal."""
        self._authenticate(ctx)
        if request_tenant != ctx.tenant_id:
            self._deny(ctx, "cross_tenant_scope")
        if CUSTODIAN_ROLE not in ctx.principal.roles:
            self._deny(ctx, RR.RECORDS_CUSTODIAN_REQUIRED)
        if ctx.principal.roles & _NON_HUMAN_ROLES:
            self._deny(ctx, RR.HUMAN_CUSTODIAN_REQUIRED)

    def _decision(self, ctx: _Ctx, resource_id: UUID) -> None:
        ctx.decision_id = uuid4()
        self._audit(
            ctx, ctx.decision_id, AuditPhase.DECISION, AuditResult.ALLOWED, "authorized",
            resource_id, _RESOURCE_TYPE[ctx.operation],
        )  # fmt: skip

    def _outcome(self, ctx: _Ctx, resource_id: UUID, reason: RR) -> None:
        self._audit(
            ctx, ctx.decision_id or uuid4(), AuditPhase.OUTCOME, AuditResult.SUCCEEDED,
            reason.value, resource_id, _RESOURCE_TYPE[ctx.operation],
        )  # fmt: skip

    def _deny(self, ctx: _Ctx, reason: str, resource_id: UUID | None = None) -> NoReturn:
        reason = str(reason)
        ctx.denial = reason
        resource_type = _RESOURCE_TYPE[ctx.operation] if resource_id is not None else "redacted"
        self._audit(
            ctx, uuid4(), AuditPhase.DECISION, AuditResult.DENIED, reason, resource_id,
            resource_type,
        )  # fmt: skip
        raise _Denied(reason)

    def _audit(
        self,
        ctx: _Ctx,
        decision_id: UUID,
        phase: AuditPhase,
        result: AuditResult,
        reason: str,
        resource_id: UUID | None,
        resource_type: str,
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
                    "run_id": ctx.run_id,
                    "phase": phase,
                    "result": result,
                    "operation": ctx.operation,
                    "resource_type": resource_type,
                    "resource_id": resource_id,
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

    def _lock(self, ctx: _Ctx, evidence_ids: list[UUID], *, exclusive: bool) -> list[UUID]:
        locked: list[UUID] = []
        for start in range(0, len(evidence_ids), _LOCK_CHUNK):
            chunk = [str(value) for value in evidence_ids[start : start + _LOCK_CHUNK]]
            locked.extend(
                ctx.connection.scalars(
                    text("SELECT cdos_lock_evidence(CAST(:ids AS uuid[]), :exclusive)"),
                    {"ids": chunk, "exclusive": exclusive},
                )
            )
        return locked

    def _scope_matches(self, ctx: _Ctx, request: HoldRequest) -> list[UUID]:
        scope = request.scope
        kinds = (
            [kind.value for kind in EvidenceKind if record_class_for(kind) is scope.record_class]
            if scope.record_class is not None
            else None
        )
        return list(
            ctx.connection.scalars(
                text(
                    "SELECT evidence_id FROM evidence_record WHERE "
                    "(CAST(:kinds AS text[]) IS NULL OR kind = ANY(CAST(:kinds AS text[]))) "
                    "AND (CAST(:job AS uuid) IS NULL OR job_id = CAST(:job AS uuid)) "
                    "AND (CAST(:f AS timestamptz) IS NULL OR sealed_at >= CAST(:f AS timestamptz)) "
                    "AND (CAST(:t AS timestamptz) IS NULL OR sealed_at < CAST(:t AS timestamptz)) "
                    "ORDER BY evidence_id"
                ),
                {"kinds": kinds, "job": scope.job_id, "f": scope.sealed_from, "t": scope.sealed_to},
            )
        )

    def _lock_policy(self, ctx: _Ctx, record_class: RecordClass) -> None:
        ctx.connection.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": policy_lock_key(ctx.tenant_id, record_class)},
        )

    def _policies(self, ctx: _Ctx) -> dict[RecordClass, ApprovedPolicy]:
        return effective_policies(
            [
                ApprovedPolicy.model_validate(dict(row))
                for row in ctx.connection.execute(_APPROVED_SQL).mappings()
            ]
        )

    def _hold_event(
        self, ctx: _Ctx, hold_id: UUID, sequence: int, action: str, reason_code: str
    ) -> HoldEvent:
        event = HoldEvent.model_validate(
            {
                "tenant_id": ctx.tenant_id,
                "hold_id": hold_id,
                "sequence": sequence,
                "action": action,
                "reason_code": reason_code,
                "actor_id": UUID(ctx.principal.actor_id),
                "membership_id": UUID(ctx.principal.membership_id),
                "recorded_at": ctx.now,
            }
        )
        ctx.connection.execute(
            text(
                "INSERT INTO legal_hold_event (tenant_id, hold_id, sequence, action, "
                "reason_code, actor_id, membership_id, recorded_at) VALUES (:tenant_id, "
                ":hold_id, :sequence, :action, :reason_code, :actor_id, :membership_id, "
                ":recorded_at)"
            ),
            event.model_dump(),
        )
        return event

    def _insert_tombstone(self, ctx: _Ctx, tombstone: Tombstone) -> None:
        values = tombstone.model_dump(mode="json")
        ctx.connection.execute(
            text(
                "INSERT INTO disposition_tombstone (tenant_id, evidence_id, version, kind, "
                "record_class, classification, content_digest, record_digest, sealed_at, "
                "policy_version, retention_days, eligible_at, run_id, reason_code, "
                "disposed_by, disposed_membership_id, disposed_at, tombstone_digest) VALUES "
                "(:tenant_id, :evidence_id, :version, :kind, :record_class, :classification, "
                ":content_digest, :record_digest, CAST(:sealed_at AS timestamptz), "
                ":policy_version, :retention_days, CAST(:eligible_at AS timestamptz), :run_id, "
                ":reason_code, :disposed_by, :disposed_membership_id, "
                "CAST(:disposed_at AS timestamptz), :tombstone_digest)"
            ),
            values,
        )


def policy_lock_key(tenant_id: UUID, record_class: RecordClass) -> str:
    """Transaction-scoped advisory lock key for a tenant's policy set of one record class."""
    return f"cdos.retention:{tenant_id}:{record_class.value}"


def _facts(row: RowMapping) -> ItemFacts:
    return ItemFacts.model_validate(
        {
            "evidence_id": row["evidence_id"],
            "kind": row["kind"],
            "retention_class": row["retention_class"],
            "sealed_at": row["sealed_at"],
            "held": bool(row["held"]),
            "has_successor": bool(row["has_successor"]),
        }
    )


def _record(row: RowMapping) -> SealedEvidence:
    values = {key: row[key] for key in SealedEvidence.model_fields}
    return SealedEvidence.model_validate(values)


def load_tombstones(engine: Engine, tenant_id: UUID) -> tuple[Tombstone, ...]:
    """Runtime-role read of a tenant's tombstones (for verification); RLS-scoped."""
    with tenant_transaction(engine, tenant_id) as connection:
        rows = connection.execute(
            text("SELECT * FROM disposition_tombstone ORDER BY evidence_id")
        ).mappings()
        return tuple(Tombstone.model_validate(dict(row)) for row in rows)
