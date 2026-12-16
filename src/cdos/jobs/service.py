"""Durable job service: every transition and denial is audited in the same transaction.

Trust boundary: callers pass a server-derived ``PrincipalContext``; tenant scope comes only
from that principal and is enforced again by PostgreSQL forced RLS. The job audit record is
appended through ``cdos_append_job_audit`` on the same connection, so a failed audit insert
rolls back the job transition (fail closed). Denials stay denied even when audit is unavailable.
No connector or external execution happens here: the ENG-012 worker runs the fixture adapter
and records only a bounded, row-free ``QueryResultSummary`` through ``record_query_result``.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any, NoReturn, Protocol, TypeVar, cast
from uuid import UUID, uuid4

from pydantic import TypeAdapter
from sqlalchemy import Engine, func, insert, select, text, update
from sqlalchemy.engine import Connection, RowMapping

from cdos.audit.service import AuditPhase, AuditRecord, AuditResult
from cdos.collection.batch import BatchContractError, BatchSource, CollectionBatch
from cdos.connectors.capabilities import QueryOperation
from cdos.connectors.results import QueryScope, QueryState
from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.evidence.models import seal_unredacted
from cdos.jobs.models import (
    ACTIVE_STATUSES,
    ENABLED_JOB_TYPES,
    EXPIRY_BATCH_SIZE,
    NON_RETRYABLE_ERROR_CODES,
    P1_MAX_ACTIVE_PER_TENANT,
    P1_MAX_LEASE_SECONDS,
    P1_MAX_QUEUED_PER_TENANT,
    TERMINAL_STATUSES,
    WORKER_ERROR_CODES,
    FixtureQueryParameters,
    JobErrorCode,
    JobLease,
    JobParameters,
    JobRecord,
    JobStatus,
    JobSubmission,
    JobTransition,
    JobType,
    QueryResultSummary,
)
from cdos.persistence.database import tenant_transaction
from cdos.persistence.schema import evidence_record, job_run
from cdos.policy.engine import (
    Operation,
    PolicyDecision,
    PolicyRequest,
    PrincipalValidator,
    authorize,
)

_LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")
# The discriminated union is not a ``type`` for every checker version; widen it explicitly.
_PARAMETERS: TypeAdapter[Any] = TypeAdapter(cast(Any, JobParameters))
_PURPOSE = "synthetic telemetry assessment"
_POLICY_VERSION = "p1-evaluation-v1"
_AUDIT_SQL = text(
    "SELECT cdos_append_job_audit(CAST(:tenant_id AS uuid), CAST(:event_id AS uuid), "
    "CAST(:actor_id AS uuid), CAST(:membership_id AS uuid), :membership_version, "
    "CAST(:session_id AS uuid), CAST(:request_id AS uuid), CAST(:decision_id AS uuid), "
    "CAST(:run_id AS uuid), :phase, :result, :operation, :resource_type, "
    "CAST(:resource_id AS uuid), :purpose, :policy_version, :reason, "
    "CAST(:event_at AS timestamptz), :classification, :record_digest)"
)


class JobDenied(Exception):
    """Stable denial; ``reason`` is a bounded code, never caller input."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__("Job operation denied.")


class JobAuditUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Protected audit is unavailable.")


class JobServiceUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Job service is unavailable.")


class _AuditWriteFailed(Exception):
    pass


class _Denied(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class JobAuditWriter(Protocol):
    def write(self, connection: Connection, record: AuditRecord) -> None:
        """Append inside the caller's transaction; raise on failure."""
        ...


class PostgresJobAuditWriter:
    """Append through the narrow definer function; the runtime role has no audit table grant."""

    def write(self, connection: Connection, record: AuditRecord) -> None:
        record = AuditRecord.model_validate(record.model_dump())
        if record.resource_type not in {"job", "redacted"}:
            raise ValueError("job audit is limited to job resources")
        values = record.model_dump(mode="json")
        values["record_digest"] = record.digest()
        connection.execute(_AUDIT_SQL, values)


@dataclass
class _Ctx:
    connection: Connection
    tenant_id: UUID
    now: datetime
    denial: str | None = None


class JobService:
    def __init__(
        self,
        engine: Engine,
        *,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
        catalog_version: str,
        policy_version: str = _POLICY_VERSION,
        audit_writer: JobAuditWriter | None = None,
        lease_seconds: int = P1_MAX_LEASE_SECONDS,
    ) -> None:
        if not 1 <= lease_seconds <= P1_MAX_LEASE_SECONDS:
            raise ValueError("lease duration outside the P1 bound")
        self._engine = engine
        self._validator = validator
        self._clock = clock
        self._catalog_version = catalog_version
        self._policy_version = policy_version
        self._writer = audit_writer or PostgresJobAuditWriter()
        self._lease = timedelta(seconds=lease_seconds)
        self._degraded = False

    @property
    def degraded(self) -> bool:
        return self._degraded

    # ----------------------------------------------------------------- public API

    def submit(self, principal: PrincipalContext, submission: JobSubmission) -> JobRecord:
        """Idempotent per tenant and key; a replay with different content is denied."""
        job_id = uuid4()

        def body(ctx: _Ctx) -> JobRecord:
            self._require(ctx, principal, Operation.ASSESS, job_id, audit_id=job_id)
            if submission.job_type not in ENABLED_JOB_TYPES:
                self._deny(ctx, principal, Operation.ASSESS, job_id, "job_type_not_enabled")
            try:
                identity = {
                    "submitter_actor_id": UUID(principal.actor_id),
                    "submitter_membership_id": UUID(principal.membership_id),
                    "submitter_session_id": UUID(principal.session_id),
                }
            except ValueError:
                self._deny(ctx, principal, Operation.ASSESS, job_id, "identity_invalid")
            self._tenant_lock(ctx)
            digest = submission.parameters_digest()
            existing = (
                ctx.connection.execute(
                    select(job_run).where(
                        job_run.c.tenant_id == ctx.tenant_id,
                        job_run.c.idempotency_key == submission.idempotency_key,
                    )
                )
                .mappings()
                .first()
            )
            if existing is not None:
                if (
                    existing["job_type"] == submission.job_type.value
                    and existing["parameters_digest"] == digest
                    and existing["max_attempts"] == submission.max_attempts
                    and existing["deadline_at"] - existing["created_at"]
                    == timedelta(seconds=submission.deadline_seconds)
                ):
                    self._allow(
                        ctx,
                        principal,
                        Operation.ASSESS,
                        existing["job_id"],
                        JobTransition.JOB_SUBMIT_REPLAYED,
                    )
                    return _record(existing)
                self._deny(
                    ctx, principal, Operation.ASSESS, existing["job_id"], "idempotency_conflict"
                )
            if self._count(ctx, {JobStatus.QUEUED}) >= P1_MAX_QUEUED_PER_TENANT:
                self._deny(ctx, principal, Operation.ASSESS, None, "queue_quota_exceeded")
            ctx.connection.execute(
                insert(job_run).values(
                    tenant_id=ctx.tenant_id,
                    job_id=job_id,
                    job_type=submission.job_type.value,
                    status=JobStatus.QUEUED.value,
                    idempotency_key=submission.idempotency_key,
                    parameters=json.loads(submission.canonical_parameters()),
                    parameters_digest=digest,
                    policy_version=principal.policy_version,
                    catalog_version=self._catalog_version,
                    attempt_count=0,
                    max_attempts=submission.max_attempts,
                    fencing_token=0,
                    deadline_at=ctx.now + timedelta(seconds=submission.deadline_seconds),
                    submitter_membership_version=principal.membership_version,
                    submitter_roles=sorted(role.value for role in principal.roles),
                    submitter_purpose=principal.purpose,
                    submitter_issued_at=principal.issued_at,
                    submitter_expires_at=principal.expires_at,
                    created_at=ctx.now,
                    updated_at=ctx.now,
                    **identity,
                )
            )
            self._allow(ctx, principal, Operation.ASSESS, job_id, JobTransition.JOB_QUEUED)
            return _record(self._row(ctx, job_id))

        return self._transact(principal, body)

    def get(self, principal: PrincipalContext, job_id: UUID) -> JobRecord:
        def body(ctx: _Ctx) -> JobRecord:
            row = self._find(ctx, job_id, lock=False)
            self._require(ctx, principal, Operation.READ, job_id, audit_id=_id(row))
            if row is None:
                self._deny(ctx, principal, Operation.READ, None, "job_not_found")
            self._allow(ctx, principal, Operation.READ, job_id, JobTransition.JOB_READ)
            return _record(row)

        return self._transact(principal, body)

    def lease(self, worker: PrincipalContext, *, worker_id: UUID) -> JobLease | None:
        """Claim the oldest queued tenant job (SKIP LOCKED) within the active quota."""

        def body(ctx: _Ctx) -> JobLease | None:
            self._tenant_lock(ctx)
            if self._count(ctx, ACTIVE_STATUSES) >= P1_MAX_ACTIVE_PER_TENANT:
                return None
            row = (
                ctx.connection.execute(
                    select(job_run)
                    .where(
                        job_run.c.tenant_id == ctx.tenant_id,
                        job_run.c.status == JobStatus.QUEUED.value,
                    )
                    .order_by(job_run.c.created_at, job_run.c.job_id)
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
                .mappings()
                .first()
            )
            if row is None:
                return None
            job_id = row["job_id"]
            self._require(ctx, worker, Operation.ASSESS, job_id, audit_id=job_id)
            if ctx.now >= row["deadline_at"]:
                self._time_out(ctx, worker, row, JobErrorCode.DEADLINE_EXCEEDED, deny=True)
            if row["attempt_count"] >= row["max_attempts"]:
                self._deny(ctx, worker, Operation.ASSESS, job_id, "retry_limit_reached")
            self._recheck(ctx, worker, row)
            expires = min(ctx.now + self._lease, row["deadline_at"])
            self._update(
                ctx,
                job_id,
                status=JobStatus.LEASED.value,
                lease_owner=worker_id,
                lease_expires_at=expires,
                fencing_token=job_run.c.fencing_token + 1,
                attempt_count=job_run.c.attempt_count + 1,
                error_code=None,
            )
            self._allow(ctx, worker, Operation.ASSESS, job_id, JobTransition.JOB_LEASED)
            return _lease(self._row(ctx, job_id))

        return self._transact(worker, body)

    def start(self, worker: PrincipalContext, lease: JobLease) -> JobLease:
        """Recheck authorization and versions before running."""

        def body(ctx: _Ctx) -> JobLease:
            row = self._leased_row(ctx, worker, lease, {JobStatus.LEASED})
            self._recheck(ctx, worker, row)
            self._update(ctx, lease.job_id, status=JobStatus.RUNNING.value)
            self._allow(ctx, worker, Operation.ASSESS, lease.job_id, JobTransition.JOB_RUNNING)
            return lease

        return self._transact(worker, body)

    def heartbeat(self, worker: PrincipalContext, lease: JobLease) -> JobLease:
        def body(ctx: _Ctx) -> JobLease:
            row = self._leased_row(ctx, worker, lease, ACTIVE_STATUSES)
            expires = min(ctx.now + self._lease, row["deadline_at"])
            self._update(ctx, lease.job_id, lease_expires_at=expires)
            self._allow(ctx, worker, Operation.ASSESS, lease.job_id, JobTransition.LEASE_RENEWED)
            return lease.model_copy(update={"lease_expires_at": expires})

        return self._transact(worker, body)

    def complete(self, worker: PrincipalContext, lease: JobLease) -> JobRecord:
        """Recheck on completion; a stale fencing token can never overwrite the job."""

        def body(ctx: _Ctx) -> JobRecord:
            row = self._leased_row(ctx, worker, lease, {JobStatus.RUNNING})
            self._recheck(ctx, worker, row)
            self._update(
                ctx,
                lease.job_id,
                status=JobStatus.SUCCEEDED.value,
                lease_owner=None,
                lease_expires_at=None,
                fencing_token=job_run.c.fencing_token + 1,
                error_code=None,
            )
            self._allow(ctx, worker, Operation.ASSESS, lease.job_id, JobTransition.JOB_SUCCEEDED)
            return _record(self._row(ctx, lease.job_id))

        return self._transact(worker, body)

    def on_behalf_of(self, worker: PrincipalContext, lease: JobLease) -> PrincipalContext:
        """Return the submitter snapshot for a running job after the worker recheck.

        The snapshot is not trusted by itself: callers must authorize the query with it, which
        revalidates the identity against the current provider.
        """

        def body(ctx: _Ctx) -> PrincipalContext:
            row = self._leased_row(ctx, worker, lease, {JobStatus.RUNNING})
            self._recheck(ctx, worker, row)
            self._allow(ctx, worker, Operation.ASSESS, lease.job_id, JobTransition.JOB_CONTEXT_READ)
            return _submitter(row)

        return self._transact(worker, body)

    def record_query_result(
        self,
        worker: PrincipalContext,
        lease: JobLease,
        summary: QueryResultSummary,
        *,
        collection: BatchSource | None = None,
    ) -> JobRecord:
        """Finish a running fixture query job; status and error code derive from the state.

        complete/partial -> succeeded; cancelled -> cancelled; denied -> failed
        (authorization_revoked); invalid -> failed (query_invalid); unavailable -> failed
        (source_unavailable, retryable); failed -> failed (executor_timeout/executor_failed).

        ENG-016b: a succeeded sample may carry its full verified result (``collection``). The
        result must reproduce the summary exactly (row digest, counts, state, retrieval time and
        source-time bounds) and describe the job's own query scope. The service then derives
        the capped batch itself and seals it as ``collection_batch`` evidence referenced from
        the job in this same transaction, so the job succeeds with its batch or not at all.
        Non-data outcomes never carry a batch.
        """
        status, code, transition, result = _query_outcome(summary)

        def body(ctx: _Ctx) -> JobRecord:
            row = self._leased_row(ctx, worker, lease, {JobStatus.RUNNING})
            if row["job_type"] != JobType.FIXTURE_QUERY.value:
                self._deny(ctx, worker, Operation.ASSESS, lease.job_id, "invalid_transition")
            self._recheck(ctx, worker, row)
            batch_values: dict[str, Any] = {}
            if collection is not None:
                batch = _derive_batch(collection, row, summary, ctx.tenant_id)
                if status is not JobStatus.SUCCEEDED or batch is None:
                    self._deny(
                        ctx, worker, Operation.ASSESS, lease.job_id, "collection_batch_invalid"
                    )
                sealed = seal_unredacted(
                    batch.draft(lease.job_id),
                    tenant_id=ctx.tenant_id,
                    evidence_id=uuid4(),
                    sealed_by=UUID(worker.actor_id),
                    sealed_at=ctx.now,
                )
                values = {
                    key: value.value if isinstance(value, Enum) else value
                    for key, value in sealed.model_dump(exclude={"redactions"}).items()
                }
                values["redactions"] = []
                ctx.connection.execute(insert(evidence_record).values(**values))
                batch_values = {
                    "batch_evidence_id": sealed.evidence_id,
                    "batch_digest": sealed.content_digest,
                }
            self._update(
                ctx,
                lease.job_id,
                status=status.value,
                lease_owner=None,
                lease_expires_at=None,
                fencing_token=job_run.c.fencing_token + 1,
                error_code=None if code is None else code.value,
                result_summary=json.loads(summary.model_dump_json()),
                **batch_values,
            )
            self._allow(ctx, worker, Operation.ASSESS, lease.job_id, transition, result=result)
            if batch_values:
                sealed_transition = JobTransition.COLLECTION_BATCH_SEALED
                self._allow(ctx, worker, Operation.ASSESS, lease.job_id, sealed_transition)
            return _record(self._row(ctx, lease.job_id))

        return self._transact(worker, body)

    def fail(
        self, worker: PrincipalContext, lease: JobLease, error_code: JobErrorCode
    ) -> JobRecord:
        def body(ctx: _Ctx) -> JobRecord:
            self._leased_row(ctx, worker, lease, ACTIVE_STATUSES)
            if error_code not in WORKER_ERROR_CODES:
                self._deny(ctx, worker, Operation.ASSESS, lease.job_id, "error_code_not_allowed")
            self._update(
                ctx,
                lease.job_id,
                status=JobStatus.FAILED.value,
                lease_owner=None,
                lease_expires_at=None,
                fencing_token=job_run.c.fencing_token + 1,
                error_code=error_code.value,
            )
            self._allow(
                ctx,
                worker,
                Operation.ASSESS,
                lease.job_id,
                JobTransition.JOB_FAILED,
                result=AuditResult.FAILED,
            )
            return _record(self._row(ctx, lease.job_id))

        return self._transact(worker, body)

    def cancel(self, principal: PrincipalContext, job_id: UUID) -> JobRecord:
        def body(ctx: _Ctx) -> JobRecord:
            row = self._find(ctx, job_id, lock=True)
            self._require(ctx, principal, Operation.CANCEL, job_id, audit_id=_id(row))
            if row is None:
                self._deny(ctx, principal, Operation.CANCEL, None, "job_not_found")
            if row["status"] in TERMINAL_STATUSES:
                self._deny(ctx, principal, Operation.CANCEL, job_id, "invalid_transition")
            self._update(
                ctx,
                job_id,
                status=JobStatus.CANCELLED.value,
                lease_owner=None,
                lease_expires_at=None,
                fencing_token=job_run.c.fencing_token + 1,
            )
            self._allow(ctx, principal, Operation.CANCEL, job_id, JobTransition.JOB_CANCELLED)
            return _record(self._row(ctx, job_id))

        return self._transact(principal, body)

    def retry(self, principal: PrincipalContext, job_id: UUID) -> JobRecord:
        """Requeue a failed or timed-out job within its attempt cap and original deadline."""

        def body(ctx: _Ctx) -> JobRecord:
            self._tenant_lock(ctx)
            row = self._find(ctx, job_id, lock=True)
            self._require(ctx, principal, Operation.UPDATE, job_id, audit_id=_id(row))
            if row is None:
                self._deny(ctx, principal, Operation.UPDATE, None, "job_not_found")
            reason: str | None = None
            if row["status"] not in {JobStatus.FAILED, JobStatus.TIMED_OUT}:
                reason = "invalid_transition"
            elif row["error_code"] in NON_RETRYABLE_ERROR_CODES:
                reason = "not_retryable"
            elif row["attempt_count"] >= row["max_attempts"]:
                reason = "retry_limit_reached"
            elif ctx.now >= row["deadline_at"]:
                reason = "deadline_exceeded"
            elif self._count(ctx, {JobStatus.QUEUED}) >= P1_MAX_QUEUED_PER_TENANT:
                reason = "queue_quota_exceeded"
            if reason is not None:
                self._deny(ctx, principal, Operation.UPDATE, job_id, reason)
            self._update(
                ctx,
                job_id,
                status=JobStatus.QUEUED.value,
                fencing_token=job_run.c.fencing_token + 1,
                error_code=None,
                result_summary=None,
            )
            self._allow(ctx, principal, Operation.UPDATE, job_id, JobTransition.JOB_REQUEUED)
            return _record(self._row(ctx, job_id))

        return self._transact(principal, body)

    def expire_stale_leases(self, worker: PrincipalContext) -> int:
        """Requeue expired leases within the attempt cap; time out the rest. Bounded batch."""

        def body(ctx: _Ctx) -> int:
            self._tenant_lock(ctx)
            active = [status.value for status in ACTIVE_STATUSES]
            rows = (
                ctx.connection.execute(
                    select(job_run)
                    .where(
                        job_run.c.tenant_id == ctx.tenant_id,
                        (job_run.c.status.in_(active) & (job_run.c.lease_expires_at <= ctx.now))
                        | (
                            (job_run.c.status == JobStatus.QUEUED.value)
                            & (job_run.c.deadline_at <= ctx.now)
                        ),
                    )
                    .order_by(job_run.c.created_at, job_run.c.job_id)
                    .limit(EXPIRY_BATCH_SIZE)
                    .with_for_update(skip_locked=True)
                )
                .mappings()
                .all()
            )
            for row in rows:
                job_id = row["job_id"]
                self._require(ctx, worker, Operation.ASSESS, job_id, audit_id=job_id)
                if ctx.now >= row["deadline_at"]:
                    self._time_out(ctx, worker, row, JobErrorCode.DEADLINE_EXCEEDED, deny=False)
                elif (
                    row["attempt_count"] >= row["max_attempts"]
                    or self._count(ctx, {JobStatus.QUEUED}) >= P1_MAX_QUEUED_PER_TENANT
                ):
                    # Bounded policy: never requeue past the attempt cap or a full tenant queue.
                    self._time_out(ctx, worker, row, JobErrorCode.LEASE_EXPIRED, deny=False)
                else:
                    self._update(
                        ctx,
                        job_id,
                        status=JobStatus.QUEUED.value,
                        lease_owner=None,
                        lease_expires_at=None,
                        fencing_token=job_run.c.fencing_token + 1,
                        error_code=JobErrorCode.LEASE_EXPIRED.value,
                    )
                    self._allow(ctx, worker, Operation.ASSESS, job_id, JobTransition.JOB_REQUEUED)
            return len(rows)

        return self._transact(worker, body)

    # ----------------------------------------------------------------- internals

    def _transact(self, principal: PrincipalContext, body: Callable[[_Ctx], _T]) -> _T:
        try:
            tenant_id = UUID(principal.tenant_id)
        except ValueError:
            raise JobDenied("identity_invalid") from None
        ctx: _Ctx | None = None
        denied: str | None = None
        try:
            with tenant_transaction(self._engine, tenant_id) as connection:
                ctx = _Ctx(connection, tenant_id, self._now())
                try:
                    return body(ctx)
                except _Denied as denial:
                    denied = denial.reason  # commit the audited denial (and any transition)
        except _AuditWriteFailed:
            self._degraded = True
            _LOGGER.warning("protected_audit_unavailable")
            if ctx is not None and ctx.denial is not None:
                raise JobDenied(ctx.denial) from None
            raise JobAuditUnavailable() from None
        except Exception:
            # No SQL, identifiers or exception text leave the boundary.
            _LOGGER.warning("job_store_unavailable")
            raise JobServiceUnavailable() from None
        if denied is None:
            raise JobServiceUnavailable()
        raise JobDenied(denied)

    def _now(self) -> datetime:
        now = self._clock()
        if now.utcoffset() is None:
            raise ValueError("job clock must be timezone-aware")
        return now.astimezone(UTC)

    def _decide(
        self, ctx: _Ctx, principal: PrincipalContext, operation: Operation, job_id: UUID
    ) -> PolicyDecision:
        decision_id = str(uuid4())
        try:
            request = PolicyRequest(
                principal=principal,
                resource=TenantResource(
                    tenant_id=str(ctx.tenant_id), resource_id=str(job_id), resource_type="job"
                ),
                operation=operation,
            )
            return authorize(
                request, validator=self._validator, now=ctx.now, decision_id=decision_id
            )
        except Exception:
            return PolicyDecision(
                allowed=False,
                reason="policy_unavailable",
                policy_version=principal.policy_version,
                decision_id=decision_id,
                expires_at=principal.expires_at,
            )

    def _require(
        self,
        ctx: _Ctx,
        principal: PrincipalContext,
        operation: Operation,
        job_id: UUID,
        *,
        audit_id: UUID | None,
    ) -> None:
        decision = self._decide(ctx, principal, operation, job_id)
        if not decision.allowed:
            self._deny(ctx, principal, operation, audit_id, decision.reason)

    def _recheck(self, ctx: _Ctx, worker: PrincipalContext, row: RowMapping) -> None:
        """Worker path: on-behalf-of identity, policy and captured versions must still hold."""
        job_id: UUID = row["job_id"]
        reason: str | None = None
        code = JobErrorCode.AUTHORIZATION_REVOKED
        audited = worker
        if row["policy_version"] != self._policy_version:
            reason, code = "policy_version_mismatch", JobErrorCode.VERSION_CHANGED
        elif row["catalog_version"] != self._catalog_version:
            reason, code = "catalog_version_mismatch", JobErrorCode.VERSION_CHANGED
        else:
            try:
                submitter = _submitter(row)
            except ValueError:
                reason = "identity_invalid"
            else:
                decision = self._decide(ctx, submitter, Operation.ASSESS, job_id)
                if not decision.allowed:
                    reason, audited = decision.reason, submitter
        if reason is None:
            return
        self._update(
            ctx,
            job_id,
            status=JobStatus.FAILED.value,
            lease_owner=None,
            lease_expires_at=None,
            fencing_token=job_run.c.fencing_token + 1,
            error_code=code.value,
        )
        self._deny(
            ctx,
            audited,
            Operation.ASSESS,
            job_id,
            reason,
            outcome=(JobTransition.JOB_FAILED, AuditResult.FAILED),
        )

    def _leased_row(
        self,
        ctx: _Ctx,
        worker: PrincipalContext,
        lease: JobLease,
        statuses: frozenset[JobStatus] | set[JobStatus],
    ) -> RowMapping:
        row = self._find(ctx, lease.job_id, lock=True) if lease.tenant_id == ctx.tenant_id else None
        self._require(ctx, worker, Operation.ASSESS, lease.job_id, audit_id=_id(row))
        if row is None:
            self._deny(ctx, worker, Operation.ASSESS, None, "job_not_found")
        if row["fencing_token"] != lease.fencing_token or row["lease_owner"] != lease.worker_id:
            self._deny(ctx, worker, Operation.ASSESS, lease.job_id, "stale_fencing_token")
        if row["status"] not in statuses:
            self._deny(ctx, worker, Operation.ASSESS, lease.job_id, "invalid_transition")
        if ctx.now >= row["deadline_at"]:
            self._time_out(ctx, worker, row, JobErrorCode.DEADLINE_EXCEEDED, deny=True)
        if ctx.now >= row["lease_expires_at"]:
            self._deny(ctx, worker, Operation.ASSESS, lease.job_id, "lease_expired")
        return row

    def _time_out(
        self,
        ctx: _Ctx,
        principal: PrincipalContext,
        row: RowMapping,
        code: JobErrorCode,
        *,
        deny: bool,
    ) -> None:
        job_id: UUID = row["job_id"]
        self._update(
            ctx,
            job_id,
            status=JobStatus.TIMED_OUT.value,
            lease_owner=None,
            lease_expires_at=None,
            fencing_token=job_run.c.fencing_token + 1,
            error_code=code.value,
        )
        if deny:
            self._deny(
                ctx,
                principal,
                Operation.ASSESS,
                job_id,
                code.value,
                outcome=(JobTransition.JOB_TIMED_OUT, AuditResult.FAILED),
            )
        self._allow(
            ctx,
            principal,
            Operation.ASSESS,
            job_id,
            JobTransition.JOB_TIMED_OUT,
            result=AuditResult.FAILED,
        )

    def _allow(
        self,
        ctx: _Ctx,
        principal: PrincipalContext,
        operation: Operation,
        job_id: UUID,
        transition: JobTransition,
        *,
        result: AuditResult = AuditResult.SUCCEEDED,
    ) -> None:
        decision_id = uuid4()
        self._audit(
            ctx,
            principal,
            decision_id,
            AuditPhase.DECISION,
            AuditResult.ALLOWED,
            operation,
            job_id,
            "authorized",
        )
        self._audit(
            ctx,
            principal,
            decision_id,
            AuditPhase.OUTCOME,
            result,
            operation,
            job_id,
            transition.value,
        )

    def _deny(
        self,
        ctx: _Ctx,
        principal: PrincipalContext,
        operation: Operation,
        job_id: UUID | None,
        reason: str,
        *,
        outcome: tuple[JobTransition, AuditResult] | None = None,
    ) -> NoReturn:
        ctx.denial = reason
        decision_id = uuid4()
        self._audit(
            ctx,
            principal,
            decision_id,
            AuditPhase.DECISION,
            AuditResult.DENIED,
            operation,
            job_id,
            reason,
        )
        if outcome is not None:
            self._audit(
                ctx,
                principal,
                decision_id,
                AuditPhase.OUTCOME,
                outcome[1],
                operation,
                job_id,
                outcome[0].value,
            )
        raise _Denied(reason)

    def _audit(
        self,
        ctx: _Ctx,
        principal: PrincipalContext,
        decision_id: UUID,
        phase: AuditPhase,
        result: AuditResult,
        operation: Operation,
        job_id: UUID | None,
        reason: str,
    ) -> None:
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
                    "run_id": job_id,
                    "phase": phase,
                    "result": result,
                    "operation": operation,
                    "resource_type": "job" if job_id is not None else "redacted",
                    "resource_id": job_id,
                    "purpose": (
                        principal.purpose if principal.purpose == _PURPOSE else "unrecognized"
                    ),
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

    def _tenant_lock(self, ctx: _Ctx) -> None:
        """Serialize quota checks and claims per tenant within the transaction."""
        ctx.connection.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"cdos.job_run:{ctx.tenant_id}"},
        )
        self._refresh(ctx)

    def _refresh(self, ctx: _Ctx) -> None:
        """Re-read the trusted clock after a possibly blocking lock, before any time check."""
        ctx.now = max(ctx.now, self._now())

    def _count(self, ctx: _Ctx, statuses: frozenset[JobStatus] | set[JobStatus]) -> int:
        value = ctx.connection.scalar(
            select(func.count())
            .select_from(job_run)
            .where(
                job_run.c.tenant_id == ctx.tenant_id,
                job_run.c.status.in_([status.value for status in statuses]),
            )
        )
        return int(value or 0)

    def _find(self, ctx: _Ctx, job_id: UUID, *, lock: bool) -> RowMapping | None:
        statement = select(job_run).where(
            job_run.c.tenant_id == ctx.tenant_id, job_run.c.job_id == job_id
        )
        if not lock:
            return ctx.connection.execute(statement).mappings().first()
        row = ctx.connection.execute(statement.with_for_update()).mappings().first()
        self._refresh(ctx)
        return row

    def _row(self, ctx: _Ctx, job_id: UUID) -> RowMapping:
        row = self._find(ctx, job_id, lock=False)
        if row is None:
            raise RuntimeError("job row disappeared inside its transaction")
        return row

    def _update(self, ctx: _Ctx, job_id: UUID, **values: Any) -> None:
        ctx.connection.execute(
            update(job_run)
            .where(job_run.c.tenant_id == ctx.tenant_id, job_run.c.job_id == job_id)
            .values(updated_at=ctx.now, **values)
        )


def _query_outcome(
    summary: QueryResultSummary,
) -> tuple[JobStatus, JobErrorCode | None, JobTransition, AuditResult]:
    failed = (JobStatus.FAILED, JobTransition.JOB_FAILED, AuditResult.FAILED)
    if summary.state in {QueryState.COMPLETE, QueryState.PARTIAL}:
        return JobStatus.SUCCEEDED, None, JobTransition.JOB_SUCCEEDED, AuditResult.SUCCEEDED
    if summary.state is QueryState.CANCELLED:
        return JobStatus.CANCELLED, None, JobTransition.JOB_CANCELLED, AuditResult.FAILED
    code = {
        QueryState.DENIED: JobErrorCode.AUTHORIZATION_REVOKED,
        QueryState.INVALID: JobErrorCode.QUERY_INVALID,
        QueryState.UNAVAILABLE: JobErrorCode.SOURCE_UNAVAILABLE,
    }.get(summary.state)
    if code is None:
        timeout = summary.reason in {"source_timeout", "deadline_exceeded"}
        code = JobErrorCode.EXECUTOR_TIMEOUT if timeout else JobErrorCode.EXECUTOR_FAILED
    return failed[0], code, failed[1], failed[2]


def _id(row: RowMapping | None) -> UUID | None:
    return None if row is None else row["job_id"]


def _derive_batch(
    collection: BatchSource, row: RowMapping, summary: QueryResultSummary, tenant_id: UUID
) -> CollectionBatch | None:
    """Bind the full result to this job and its summary, then derive the capped batch."""
    try:
        parameters = _PARAMETERS.validate_python(row["parameters"])
    except ValueError:
        return None
    if not isinstance(parameters, FixtureQueryParameters):
        return None
    result = collection.result
    scope = QueryScope.from_spec(parameters.query)
    times = result.source_times
    if (
        scope.operation is not QueryOperation.SAMPLE
        or result.scope != scope
        or summary.state not in (QueryState.COMPLETE, QueryState.PARTIAL)
        or result.retrieved_at != summary.retrieved_at
        or (times.earliest_event_at if times else None) != summary.earliest_event_at
        or (times.latest_event_at if times else None) != summary.latest_event_at
        or QueryResultSummary.from_result(result) != summary
    ):
        return None
    try:
        batch = CollectionBatch.from_result(
            result, tenant_id=tenant_id, capability=collection.capability
        )
    except BatchContractError:
        return None
    if batch.result_sha256 != summary.result_sha256 or batch.returned_count != (
        summary.returned_count
    ):
        return None
    return batch


def _record(row: RowMapping) -> JobRecord:
    return JobRecord.model_validate({name: row[name] for name in JobRecord.model_fields})


def _lease(row: RowMapping) -> JobLease:
    return JobLease(
        tenant_id=row["tenant_id"],
        job_id=row["job_id"],
        worker_id=row["lease_owner"],
        fencing_token=row["fencing_token"],
        attempt=row["attempt_count"],
        lease_expires_at=row["lease_expires_at"],
        deadline_at=row["deadline_at"],
        job_type=row["job_type"],
        parameters=_PARAMETERS.validate_python(row["parameters"]),
    )


def _submitter(row: RowMapping) -> PrincipalContext:
    """Rebuild the on-behalf-of identity snapshot; revalidation decides whether it is current."""
    return PrincipalContext(
        actor_id=str(row["submitter_actor_id"]),
        tenant_id=str(row["tenant_id"]),
        membership_id=str(row["submitter_membership_id"]),
        membership_version=row["submitter_membership_version"],
        session_id=str(row["submitter_session_id"]),
        request_id=str(uuid4()),
        roles=frozenset(Role(role) for role in row["submitter_roles"]),
        purpose=row["submitter_purpose"],
        policy_version=row["policy_version"],
        issued_at=row["submitter_issued_at"],
        expires_at=row["submitter_expires_at"],
    )
