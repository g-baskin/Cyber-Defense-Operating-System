"""ENG-007 durable job integration tests against PostgreSQL (synthetic tenants A and B).

Trace: V04 (bounded state), S01b/S01d, S04a/S04c, S09a/S09b, F10 job/audit cases.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg.rows import dict_row
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import DBAPIError

from cdos.audit.service import AuditRecord
from cdos.domain.identity import PrincipalContext, Role
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    TenantMembership,
)
from cdos.jobs.models import JobErrorCode, JobLease, JobStatus, parse_job_submission
from cdos.jobs.service import (
    JobAuditUnavailable,
    JobDenied,
    JobService,
    PostgresJobAuditWriter,
)
from cdos.persistence.database import tenant_transaction
from cdos.settings import Settings

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TENANT_A = UUID("00000000-0000-4000-8000-0000000000a7")
TENANT_B = UUID("00000000-0000-4000-8000-0000000000b7")
NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
PURPOSE = "synthetic telemetry assessment"
CATALOG = "2026.12.15-1"
START = datetime(2026, 12, 1, tzinfo=UTC)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not ADMIN_URL, reason="PostgreSQL integration URLs are not configured"
    ),
]


@dataclass
class Clock:
    now: datetime = NOW

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += timedelta(seconds=seconds)


@dataclass
class Identities:
    provider: DevelopmentIdentityProvider
    credentials: dict[str, str] = field(default_factory=dict)
    memberships: dict[str, str] = field(default_factory=dict)
    sessions: dict[str, str] = field(default_factory=dict)

    def principal(self, key: str, clock: Clock) -> PrincipalContext:
        return self.provider.authenticate(
            credential=self.credentials[key],
            required_purpose=PURPOSE,
            request_id=str(uuid4()),
            now=clock(),
        )


SPECS = {
    "a_analyst": (TENANT_A, Role.ANALYST),
    "a_worker": (TENANT_A, Role.RUNTIME_WORKER),
    "a_admin": (TENANT_A, Role.FIXTURE_TENANT_ADMIN),
    "b_analyst": (TENANT_B, Role.ANALYST),
    "b_worker": (TENANT_B, Role.RUNTIME_WORKER),
}


@pytest.fixture
def ids() -> Identities:
    actors, memberships, sessions = [], [], []
    credentials, membership_ids, session_ids = {}, {}, {}
    for key, (tenant, role) in SPECS.items():
        actor_id, membership_id, session_id = map(str, (uuid4(), uuid4(), uuid4()))
        credential = f"synthetic-eng007-{key}-credential-{uuid4().hex}"
        actors.append(Actor(actor_id=actor_id))
        memberships.append(
            TenantMembership(
                membership_id=membership_id,
                actor_id=actor_id,
                tenant_id=str(tenant),
                roles=frozenset({role}),
                allowed_purposes=frozenset({PURPOSE}),
            )
        )
        sessions.append(
            DevelopmentSession.from_credential(
                credential=credential,
                session_id=session_id,
                actor_id=actor_id,
                membership_id=membership_id,
                membership_version=1,
                issued_at=NOW - timedelta(minutes=1),
                expires_at=NOW + timedelta(hours=1),
            )
        )
        credentials[key], membership_ids[key], session_ids[key] = (
            credential,
            membership_id,
            session_id,
        )
    provider = DevelopmentIdentityProvider(
        Settings(), actors=tuple(actors), memberships=tuple(memberships), sessions=tuple(sessions)
    )
    return Identities(provider, credentials, membership_ids, session_ids)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def engine() -> Iterator[Engine]:
    assert RUNTIME_URL is not None
    value = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=4, max_overflow=0)
    yield value
    value.dispose()


@pytest.fixture(autouse=True)
def clean() -> Iterator[None]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute("TRUNCATE job_run, audit_event")
    yield
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute("TRUNCATE job_run, audit_event")


def service(engine: Engine, ids: Identities, clock: Clock, **kwargs: Any) -> JobService:
    kwargs.setdefault("catalog_version", CATALOG)
    return JobService(engine, validator=ids.provider, clock=clock, **kwargs)


def submission(key: str = "job-key-0001", source: str = "source-a", **overrides: Any) -> Any:
    raw: dict[str, Any] = {
        "job_type": "synthetic_noop",
        "idempotency_key": key,
        "parameters": {
            "kind": "synthetic_noop",
            "query": {
                "source_id": source,
                "operation": "sample",
                "interval": {
                    "start": START.isoformat(),
                    "end": (START + timedelta(days=1)).isoformat(),
                },
                "fields": ["time"],
                "budget": {"max_rows": 10, "max_bytes": 1024, "deadline_seconds": 5},
            },
        },
    }
    raw.update(overrides)
    return parse_job_submission(raw)


def admin(query: str, *params: Any) -> list[dict[str, Any]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute(query, params).fetchall())  # type: ignore[arg-type]


def audit(tenant: UUID) -> list[dict[str, Any]]:
    return admin(
        "SELECT * FROM audit_event WHERE tenant_id = %s ORDER BY event_at, phase, ingested_at",
        tenant,
    )


def job_row(job_id: UUID) -> dict[str, Any]:
    (row,) = admin("SELECT * FROM job_run WHERE job_id = %s", job_id)
    return row


def denied(tenant: UUID, reason: str) -> list[dict[str, Any]]:
    return [
        row
        for row in audit(tenant)
        if row["phase"] == "decision" and row["result"] == "denied" and row["reason"] == reason
    ]


class CorruptingWriter(PostgresJobAuditWriter):
    """Real DB audit insert that violates the digest constraint (simulated audit outage)."""

    def write(self, connection: Connection, record: AuditRecord) -> None:
        connection.execute(text("SAVEPOINT eng007"))  # prove we are in the caller transaction
        values = record.model_dump(mode="json") | {"record_digest": "not-a-digest"}
        from cdos.jobs.service import _AUDIT_SQL

        connection.execute(_AUDIT_SQL, values)


def test_schema_rls_grants_and_definer_function_boundary() -> None:
    (table,) = admin(
        "SELECT relrowsecurity, relforcerowsecurity, pg_get_userbyid(relowner) AS owner "
        "FROM pg_class WHERE oid = 'job_run'::regclass"
    )
    assert (table["relrowsecurity"], table["relforcerowsecurity"], table["owner"]) == (
        True,
        True,
        "cdos_schema_owner",
    )
    rows = admin(
        "SELECT r AS role, p AS privilege, has_table_privilege(r, t, p) AS granted "
        "FROM unnest(ARRAY['cdos_runtime','cdos_audit_append']) r "
        "CROSS JOIN unnest(ARRAY['job_run','audit_event']) t "
        "CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES',"
        "'TRIGGER']) p"
    )
    granted = {(row["role"], row["privilege"]) for row in rows if row["granted"]}
    assert granted == {
        ("cdos_runtime", "SELECT"),
        ("cdos_runtime", "INSERT"),
        ("cdos_runtime", "UPDATE"),
        ("cdos_audit_append", "INSERT"),  # audit_event only, unchanged from ENG-005
    }
    assert not any(
        row["granted"]
        for row in rows
        if row["role"] == "cdos_audit_append" and row["privilege"] != "INSERT"
    )
    (function,) = admin(
        "SELECT prosecdef, proconfig, pg_get_userbyid(proowner) AS owner, "
        "has_function_privilege('cdos_runtime', oid, 'EXECUTE') AS runtime, "
        "has_function_privilege('cdos_audit_append', oid, 'EXECUTE') AS append "
        "FROM pg_proc WHERE proname = 'cdos_append_job_audit'"
    )
    assert function["prosecdef"] is True and function["owner"] == "cdos_schema_owner"
    assert function["proconfig"] == ["search_path=pg_catalog, pg_temp"]
    assert function["runtime"] is True and function["append"] is False


def test_runtime_cannot_insert_audit_directly_or_misuse_definer_function(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    record = jobs.submit(ids.principal("a_analyst", clock), submission())
    before = audit(TENANT_A)
    with tenant_transaction(engine, TENANT_A) as connection, pytest.raises(DBAPIError):
        connection.execute(
            text("INSERT INTO audit_event (tenant_id, event_id) VALUES (:t, :e)"),
            {"t": TENANT_A, "e": uuid4()},
        )
    for statement in ("SELECT * FROM audit_event", "DELETE FROM job_run", "TRUNCATE job_run"):
        with tenant_transaction(engine, TENANT_A) as connection, pytest.raises(DBAPIError):
            connection.execute(text(statement))

    def values(**overrides: Any) -> dict[str, Any]:
        stored = {k: v for k, v in before[0].items() if k not in {"ingested_at", "record_digest"}}
        base = AuditRecord.model_validate(
            stored
            | {
                "event_id": uuid4(),
                "decision_id": uuid4(),
                "phase": "decision",
                "result": "allowed",
                "reason": "authorized",
            }
        )
        return base.model_dump(mode="json") | {"record_digest": base.digest()} | overrides

    from cdos.jobs.service import _AUDIT_SQL

    for overrides in (
        {"tenant_id": str(TENANT_B)},
        {"resource_type": "source"},
        {"resource_type": "evidence"},
    ):
        with tenant_transaction(engine, TENANT_A) as connection, pytest.raises(DBAPIError):
            connection.execute(_AUDIT_SQL, values(**overrides))
    with engine.begin() as connection, pytest.raises(DBAPIError):  # no tenant context
        connection.execute(_AUDIT_SQL, values())
    assert audit(TENANT_A) == before and audit(TENANT_B) == []
    assert job_row(record.job_id)["status"] == "queued"


def test_trigger_blocks_immutable_changes_and_counter_rollback(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    record = service(engine, ids, clock).submit(ids.principal("a_analyst", clock), submission())
    for statement in (
        "UPDATE job_run SET parameters = '{}'::jsonb",
        "UPDATE job_run SET deadline_at = deadline_at + interval '1 second'",
        "UPDATE job_run SET fencing_token = fencing_token - 1",
        "UPDATE job_run SET catalog_version = 'other'",
        "UPDATE job_run SET tenant_id = '00000000-0000-4000-8000-0000000000b7'",
    ):
        with tenant_transaction(engine, TENANT_A) as connection, pytest.raises(DBAPIError):
            connection.execute(text(statement))
    assert job_row(record.job_id)["fencing_token"] == 0


def test_submit_is_idempotent_and_conflicting_reuse_is_denied(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    analyst = ids.principal("a_analyst", clock)
    first = jobs.submit(analyst, submission())
    clock.advance(1)
    replay = jobs.submit(analyst, submission(deadline_seconds=30))
    assert replay.job_id == first.job_id and replay.deadline_at == first.deadline_at
    with pytest.raises(JobDenied) as error:
        jobs.submit(analyst, submission(source="source-b"))
    assert error.value.reason == "idempotency_conflict"
    with pytest.raises(JobDenied) as error:
        jobs.submit(analyst, submission(deadline_seconds=10))  # deadline is part of identity
    assert error.value.reason == "idempotency_conflict"
    assert len(admin("SELECT job_id FROM job_run")) == 1
    outcomes = [row["reason"] for row in audit(TENANT_A) if row["phase"] == "outcome"]
    assert outcomes == ["job_queued", "job_submit_replayed"]
    assert len(denied(TENANT_A, "idempotency_conflict")) == 2
    # Same key in tenant B is an independent job.
    other = jobs.submit(ids.principal("b_analyst", clock), submission())
    assert other.job_id != first.job_id and other.tenant_id == TENANT_B


def test_disabled_type_and_queue_quota_are_denied(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    analyst = ids.principal("a_analyst", clock)
    raw = submission().model_dump(mode="json")
    raw["job_type"] = "fixture_query"
    raw["parameters"]["kind"] = "fixture_query"
    # ENG-012 enabled fixture_query; it is accepted and counts toward the queue quota.
    assert jobs.submit(analyst, parse_job_submission(raw)).status is JobStatus.QUEUED
    for index in range(4):
        jobs.submit(analyst, submission(key=f"quota-key-{index:04d}"))
    with pytest.raises(JobDenied) as error:
        jobs.submit(analyst, submission(key="quota-key-0005"))
    assert error.value.reason == "queue_quota_exceeded"
    assert len(admin("SELECT job_id FROM job_run")) == 5


def test_two_concurrent_workers_only_one_wins_the_lease(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    jobs.submit(ids.principal("a_analyst", clock), submission())
    worker = ids.principal("a_worker", clock)
    barrier = threading.Barrier(2)
    results: list[JobLease | None] = []
    lock = threading.Lock()

    def claim() -> None:
        barrier.wait()
        value = jobs.lease(worker, worker_id=uuid4())
        with lock:
            results.append(value)

    threads = [threading.Thread(target=claim) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    winners = [value for value in results if value is not None]
    assert len(results) == 2 and len(winners) == 1
    assert winners[0].fencing_token == 1 and winners[0].attempt == 1
    assert [row["reason"] for row in audit(TENANT_A) if row["phase"] == "outcome"].count(
        "job_leased"
    ) == 1


def test_lease_skips_a_row_locked_by_another_transaction(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    record = jobs.submit(ids.principal("a_analyst", clock), submission())
    worker = ids.principal("a_worker", clock)
    with tenant_transaction(engine, TENANT_A) as holder:
        holder.execute(
            text("SELECT 1 FROM job_run WHERE job_id = :j FOR UPDATE"), {"j": record.job_id}
        )
        assert jobs.lease(worker, worker_id=uuid4()) is None  # SKIP LOCKED: no blocking
    assert jobs.lease(worker, worker_id=uuid4()) is not None


def test_full_lifecycle_and_stale_fencing_token_rejected(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    record = jobs.submit(ids.principal("a_analyst", clock), submission())
    worker = ids.principal("a_worker", clock)
    lease = jobs.lease(worker, worker_id=uuid4())
    assert lease is not None
    jobs.start(worker, lease)
    clock.advance(5)
    lease = jobs.heartbeat(worker, lease)
    assert lease.lease_expires_at == NOW + timedelta(seconds=15)
    forged = lease.model_copy(update={"fencing_token": lease.fencing_token - 1})
    with pytest.raises(JobDenied) as error:
        jobs.complete(worker, forged)
    assert error.value.reason == "stale_fencing_token"
    assert job_row(record.job_id)["status"] == "running"
    done = jobs.complete(worker, lease)
    assert done.status is JobStatus.SUCCEEDED and done.fencing_token == 2
    with pytest.raises(JobDenied) as error:
        jobs.complete(worker, lease)  # replayed completion after the token moved on
    assert error.value.reason == "stale_fencing_token"
    assert len(denied(TENANT_A, "stale_fencing_token")) == 2
    outcomes = [row["reason"] for row in audit(TENANT_A) if row["phase"] == "outcome"]
    assert outcomes == [
        "job_queued",
        "job_leased",
        "job_running",
        "lease_renewed",
        "job_succeeded",
    ]


def test_lease_expiry_then_reclaim_and_old_attempt_cannot_overwrite(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    record = jobs.submit(ids.principal("a_analyst", clock), submission())
    worker = ids.principal("a_worker", clock)
    first = jobs.lease(worker, worker_id=uuid4())
    assert first is not None
    jobs.start(worker, first)
    clock.advance(11)
    with pytest.raises(JobDenied) as error:
        jobs.heartbeat(worker, first)
    assert error.value.reason == "lease_expired"
    assert jobs.expire_stale_leases(worker) == 1
    row = job_row(record.job_id)
    assert (row["status"], row["error_code"], row["lease_owner"]) == (
        "queued",
        "lease_expired",
        None,
    )
    second = jobs.lease(worker, worker_id=uuid4())
    assert second is not None and second.attempt == 2 and second.fencing_token == 3
    with pytest.raises(JobDenied) as error:
        jobs.complete(worker, first)
    assert error.value.reason == "stale_fencing_token"
    jobs.start(worker, second)
    assert jobs.complete(worker, second).status is JobStatus.SUCCEEDED
    # Expiry at the attempt cap times out instead of requeueing.
    capped = jobs.submit(
        ids.principal("a_analyst", clock), submission(key="cap-key-0001", max_attempts=1)
    )
    lease = jobs.lease(worker, worker_id=uuid4())
    assert lease is not None and lease.job_id == capped.job_id
    clock.advance(11)
    assert jobs.expire_stale_leases(worker) == 1
    assert job_row(capped.job_id)["status"] == "timed_out"


def test_deadline_is_not_extended_and_times_out(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    record = jobs.submit(ids.principal("a_analyst", clock), submission(deadline_seconds=5))
    clock.advance(6)
    with pytest.raises(JobDenied) as error:
        jobs.lease(ids.principal("a_worker", clock), worker_id=uuid4())
    assert error.value.reason == "deadline_exceeded"
    row = job_row(record.job_id)
    assert (row["status"], row["error_code"]) == ("timed_out", "deadline_exceeded")


def test_cancel_is_authorized_audited_and_fences_the_running_worker(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    record = jobs.submit(ids.principal("a_analyst", clock), submission())
    with pytest.raises(JobDenied) as error:
        jobs.cancel(ids.principal("a_analyst", clock), record.job_id)
    assert error.value.reason == "operation_not_allowed"
    worker = ids.principal("a_worker", clock)
    lease = jobs.lease(worker, worker_id=uuid4())
    assert lease is not None
    jobs.start(worker, lease)
    cancelled = jobs.cancel(ids.principal("a_admin", clock), record.job_id)
    assert cancelled.status is JobStatus.CANCELLED and cancelled.lease_owner is None
    with pytest.raises(JobDenied) as error:
        jobs.complete(worker, lease)
    assert error.value.reason == "stale_fencing_token"
    with pytest.raises(JobDenied) as error:
        jobs.cancel(ids.principal("a_admin", clock), record.job_id)
    assert error.value.reason == "invalid_transition"
    assert job_row(record.job_id)["status"] == "cancelled"
    assert "job_cancelled" in [row["reason"] for row in audit(TENANT_A)]


def test_retry_is_capped(engine: Engine, ids: Identities, clock: Clock) -> None:
    jobs = service(engine, ids, clock)
    record = jobs.submit(ids.principal("a_analyst", clock), submission())
    worker = ids.principal("a_worker", clock)
    admin_principal = ids.principal("a_admin", clock)
    for attempt in (1, 2):
        lease = jobs.lease(worker, worker_id=uuid4())
        assert lease is not None and lease.attempt == attempt
        jobs.start(worker, lease)
        failed = jobs.fail(worker, lease, JobErrorCode.EXECUTOR_FAILED)
        assert (
            failed.status is JobStatus.FAILED and failed.error_code is JobErrorCode.EXECUTOR_FAILED
        )
        if attempt == 1:
            assert jobs.retry(admin_principal, record.job_id).status is JobStatus.QUEUED
    with pytest.raises(JobDenied) as error:
        jobs.retry(admin_principal, record.job_id)
    assert error.value.reason == "retry_limit_reached"
    row = job_row(record.job_id)
    assert (row["status"], row["attempt_count"]) == ("failed", 2)
    assert len(denied(TENANT_A, "retry_limit_reached")) == 1


def test_fail_rejects_codes_reserved_for_the_service(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    jobs.submit(ids.principal("a_analyst", clock), submission())
    worker = ids.principal("a_worker", clock)
    lease = jobs.lease(worker, worker_id=uuid4())
    assert lease is not None
    with pytest.raises(JobDenied) as error:
        jobs.fail(worker, lease, JobErrorCode.AUTHORIZATION_REVOKED)
    assert error.value.reason == "error_code_not_allowed"


def test_revoked_submitter_on_lease_recheck_is_denied_failed_and_audited(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    analyst = ids.principal("a_analyst", clock)
    record = jobs.submit(analyst, submission())
    ids.provider.revoke_membership(ids.memberships["a_analyst"])
    with pytest.raises(JobDenied) as error:
        jobs.lease(ids.principal("a_worker", clock), worker_id=uuid4())
    assert error.value.reason == "identity_revoked"
    row = job_row(record.job_id)
    assert (row["status"], row["error_code"], row["attempt_count"]) == (
        "failed",
        "authorization_revoked",
        0,
    )
    (decision,) = denied(TENANT_A, "identity_revoked")
    assert str(decision["actor_id"]) == analyst.actor_id
    assert decision["resource_id"] == record.job_id
    outcome = [r for r in audit(TENANT_A) if r["decision_id"] == decision["decision_id"]]
    assert {(r["phase"], r["result"], r["reason"]) for r in outcome} == {
        ("decision", "denied", "identity_revoked"),
        ("outcome", "failed", "job_failed"),
    }
    with pytest.raises(JobDenied) as error:
        jobs.retry(ids.principal("a_admin", clock), record.job_id)
    assert error.value.reason == "not_retryable"


def test_revoked_session_before_completion_blocks_success(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    record = jobs.submit(ids.principal("a_analyst", clock), submission())
    worker = ids.principal("a_worker", clock)
    lease = jobs.lease(worker, worker_id=uuid4())
    assert lease is not None
    jobs.start(worker, lease)
    ids.provider.revoke_session(ids.sessions["a_analyst"])
    with pytest.raises(JobDenied) as error:
        jobs.complete(worker, lease)
    assert error.value.reason == "identity_revoked"
    assert job_row(record.job_id)["status"] == "failed"


def test_revoked_worker_cannot_claim_and_job_stays_queued(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    record = jobs.submit(ids.principal("a_analyst", clock), submission())
    worker = ids.principal("a_worker", clock)
    ids.provider.revoke_session(ids.sessions["a_worker"])
    with pytest.raises(JobDenied) as error:
        jobs.lease(worker, worker_id=uuid4())
    assert error.value.reason == "identity_revoked"
    assert job_row(record.job_id)["status"] == "queued"
    assert len(denied(TENANT_A, "identity_revoked")) == 1


def test_catalog_version_change_fails_closed_on_recheck(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    record = service(engine, ids, clock).submit(ids.principal("a_analyst", clock), submission())
    changed = service(engine, ids, clock, catalog_version="2026.12.16-1")
    with pytest.raises(JobDenied) as error:
        changed.lease(ids.principal("a_worker", clock), worker_id=uuid4())
    assert error.value.reason == "catalog_version_mismatch"
    row = job_row(record.job_id)
    assert (row["status"], row["error_code"], row["catalog_version"]) == (
        "failed",
        "version_changed",
        CATALOG,
    )


def test_cross_tenant_read_and_claim_are_denied_without_leaking_ids(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    record = jobs.submit(ids.principal("a_analyst", clock), submission())
    a_worker = ids.principal("a_worker", clock)
    lease = jobs.lease(a_worker, worker_id=uuid4())
    assert lease is not None
    before = job_row(record.job_id)
    b_worker = ids.principal("b_worker", clock)
    with pytest.raises(JobDenied) as error:
        jobs.get(ids.principal("b_analyst", clock), record.job_id)
    assert error.value.reason == "job_not_found"
    assert jobs.lease(b_worker, worker_id=uuid4()) is None
    for forged in (lease, lease.model_copy(update={"tenant_id": TENANT_B})):
        for operation in (jobs.start, jobs.complete, jobs.heartbeat):
            with pytest.raises(JobDenied) as error:
                operation(b_worker, forged)
            assert error.value.reason == "job_not_found"
    with pytest.raises(JobDenied):
        jobs.cancel(ids.principal("b_analyst", clock), record.job_id)
    assert job_row(record.job_id) == before
    tenant_b_audit = audit(TENANT_B)
    assert tenant_b_audit and all(
        row["resource_type"] == "redacted" and row["resource_id"] is None for row in tenant_b_audit
    )
    assert str(record.job_id) not in str(tenant_b_audit)
    assert jobs.get(ids.principal("a_analyst", clock), record.job_id).status is JobStatus.LEASED


def test_audit_failure_rolls_back_the_transition(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    broken = service(engine, ids, clock, audit_writer=CorruptingWriter())
    analyst = ids.principal("a_analyst", clock)
    with pytest.raises(JobAuditUnavailable):
        broken.submit(analyst, submission())
    assert admin("SELECT job_id FROM job_run") == [] and audit(TENANT_A) == []
    assert broken.degraded
    record = service(engine, ids, clock).submit(analyst, submission())
    before_audit = audit(TENANT_A)
    worker = ids.principal("a_worker", clock)
    with pytest.raises(JobAuditUnavailable):
        broken.lease(worker, worker_id=uuid4())
    row = job_row(record.job_id)
    assert (row["status"], row["attempt_count"], row["fencing_token"], row["lease_owner"]) == (
        "queued",
        0,
        0,
        None,
    )
    with pytest.raises(JobAuditUnavailable):
        broken.cancel(ids.principal("a_admin", clock), record.job_id)
    assert job_row(record.job_id)["status"] == "queued"
    # A denial stays denied even when its audit record cannot be written.
    with pytest.raises(JobDenied) as error:
        broken.cancel(analyst, record.job_id)
    assert error.value.reason == "operation_not_allowed"
    assert audit(TENANT_A) == before_audit


def wait_for_lock_waiter(timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if admin(
            "SELECT 1 FROM pg_stat_activity WHERE usename = 'cdos_runtime' "
            "AND wait_event_type = 'Lock'"
        ):
            return
        time.sleep(0.05)
    raise AssertionError("worker never blocked on the job row lock")


@pytest.mark.parametrize("advance", [11, 31])
def test_clock_is_refreshed_after_blocking_lock_so_resumed_complete_is_rejected(
    engine: Engine, ids: Identities, clock: Clock, advance: int
) -> None:
    jobs = service(engine, ids, clock)
    record = jobs.submit(ids.principal("a_analyst", clock), submission())
    worker = ids.principal("a_worker", clock)
    lease = jobs.lease(worker, worker_id=uuid4())
    assert lease is not None
    jobs.start(worker, lease)
    outcome: list[BaseException | object] = []

    def finish() -> None:
        try:
            outcome.append(jobs.complete(worker, lease))
        except BaseException as error:  # noqa: BLE001 - recorded for the assertion
            outcome.append(error)

    with tenant_transaction(engine, TENANT_A) as holder:
        holder.execute(
            text("SELECT 1 FROM job_run WHERE job_id = :j FOR UPDATE"), {"j": record.job_id}
        )
        thread = threading.Thread(target=finish)
        thread.start()  # complete() reads the clock, then blocks on the row lock
        wait_for_lock_waiter()
        clock.advance(advance)  # lease (10 s) or deadline (30 s) passes while blocked
    thread.join(timeout=10)
    (result,) = outcome
    assert isinstance(result, JobDenied)
    expected = "lease_expired" if advance == 11 else "deadline_exceeded"
    assert result.reason == expected
    row = job_row(record.job_id)
    assert row["status"] == ("running" if advance == 11 else "timed_out")
    assert row["status"] != "succeeded"


def test_expiry_does_not_requeue_past_the_tenant_queue_quota(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    jobs = service(engine, ids, clock)
    analyst = ids.principal("a_analyst", clock)
    first = jobs.submit(analyst, submission(key="active-key-0001"))
    worker = ids.principal("a_worker", clock)
    lease = jobs.lease(worker, worker_id=uuid4())
    assert lease is not None and lease.job_id == first.job_id
    for index in range(5):
        jobs.submit(analyst, submission(key=f"queued-key-{index:04d}"))
    clock.advance(11)
    assert jobs.expire_stale_leases(worker) == 1
    row = job_row(first.job_id)
    assert (row["status"], row["error_code"], row["attempt_count"]) == (
        "timed_out",
        "lease_expired",
        1,
    )
    queued = admin("SELECT count(*) AS n FROM job_run WHERE status = 'queued'")
    assert queued[0]["n"] == 5
