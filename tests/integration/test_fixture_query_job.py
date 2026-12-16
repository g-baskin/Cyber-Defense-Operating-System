"""ENG-012 end-to-end fixture_query job path on PostgreSQL (synthetic tenants A and B).

Submit -> lease -> start -> on-behalf-of recheck -> authorize -> fixture adapter -> bounded
summary -> audited completion. Trace: V04, S02a/S02c, S06d, S09a, F06.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg.rows import dict_row
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError

from cdos.adapters.fixture import (
    FIXTURE_CAPABILITY,
    TENANT_A,
    TENANT_B,
    FixtureAdapter,
    FixtureBinding,
    FixtureBindingSet,
)
from cdos.adapters.worker import FixtureQueryWorker
from cdos.connectors.authorization import QueryGrant, QueryGrantSet
from cdos.connectors.capabilities import (
    CapabilityRegistry,
    QueryOperation,
    SourceFormat,
    SourceInventory,
    SourceRegistration,
)
from cdos.domain.identity import PrincipalContext, Role
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    TenantMembership,
)
from cdos.inventory.models import QueryInventoryResult
from cdos.jobs.models import JobStatus, parse_job_submission
from cdos.jobs.service import JobDenied, JobService
from cdos.persistence.database import tenant_transaction
from cdos.settings import Settings

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
PURPOSE = "synthetic telemetry assessment"
CATALOG = "2026.12.15-1"
REGISTRY = CapabilityRegistry((FIXTURE_CAPABILITY,))
SOURCES = {
    TENANT_A: ("fixture-a", "fixture-a-throttled", "fixture-a-cross"),
    TENANT_B: ("fixture-b",),
}
BINDINGS = FixtureBindingSet(
    (
        FixtureBinding(
            tenant_id=TENANT_A, source_id="fixture-a", fixture_id="network-sample-tenant-a-v1"
        ),
        FixtureBinding(
            tenant_id=TENANT_A,
            source_id="fixture-a-throttled",
            fixture_id="fault-throttled-tenant-a-v1",
        ),
        # Misconfigured binding to another tenant's fixture: must be denied at execution.
        FixtureBinding(
            tenant_id=TENANT_A, source_id="fixture-a-cross", fixture_id="network-sample-tenant-b-v1"
        ),
        FixtureBinding(
            tenant_id=TENANT_B, source_id="fixture-b", fixture_id="network-sample-tenant-b-v1"
        ),
    )
)
SPECS = {
    "a_analyst": (TENANT_A, Role.ANALYST),
    "a_worker": (TENANT_A, Role.RUNTIME_WORKER),
    "a_admin": (TENANT_A, Role.FIXTURE_TENANT_ADMIN),
    "b_analyst": (TENANT_B, Role.ANALYST),
    "b_worker": (TENANT_B, Role.RUNTIME_WORKER),
}

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not ADMIN_URL, reason="PostgreSQL integration URLs are not configured"
    ),
]


class Env:
    def __init__(self) -> None:
        actors, memberships, sessions = [], [], []
        self.credentials: dict[str, str] = {}
        for key, (tenant, role) in SPECS.items():
            actor_id, membership_id, session_id = map(str, (uuid4(), uuid4(), uuid4()))
            credential = f"synthetic-eng012-{key}-credential-{uuid4().hex}"
            actors.append(Actor(actor_id=actor_id))
            memberships.append(
                TenantMembership(
                    membership_id=membership_id,
                    actor_id=actor_id,
                    tenant_id=tenant,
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
            self.credentials[key] = credential
        self.provider = DevelopmentIdentityProvider(
            Settings(),
            actors=tuple(actors),
            memberships=tuple(memberships),
            sessions=tuple(sessions),
        )

    def principal(self, key: str) -> PrincipalContext:
        return self.provider.authenticate(
            credential=self.credentials[key],
            required_purpose=PURPOSE,
            request_id=str(uuid4()),
            now=NOW,
        )


def inventory(principal: PrincipalContext) -> QueryInventoryResult:
    registrations = [
        SourceRegistration(
            tenant_id=principal.tenant_id,
            source_id=source,
            connector_id=FIXTURE_CAPABILITY.connector_id,
            source_format=SourceFormat.JSON,
            profile_ref=FIXTURE_CAPABILITY.profile_ref,
        )
        for source in SOURCES.get(principal.tenant_id, ())
    ]
    return QueryInventoryResult(
        inventory=SourceInventory(registrations, REGISTRY),
        exported=len(registrations),
        truncated=False,
    )


def grants(policy_version: str) -> Any:
    # Only tenant A has a grant; tenant B queries are denied by authorization.
    def lookup(tenant_id: str) -> QueryGrantSet | None:
        if tenant_id != TENANT_A:
            return None
        return QueryGrantSet(
            tenant_id=TENANT_A,
            policy_version=policy_version,
            grants=(
                QueryGrant(
                    grant_id="grant-a-analyst-fixture",
                    role=Role.ANALYST,
                    operations=frozenset(QueryOperation),
                    source_ids=frozenset(SOURCES[TENANT_A]),
                    fields=frozenset({"time", "disposition", "dst_endpoint.port"}),
                ),
            ),
        )

    return lookup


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


@pytest.fixture
def env() -> Env:
    return Env()


def admin(query: str, *params: Any) -> list[dict[str, Any]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute(query, params).fetchall())  # type: ignore[arg-type]


def reasons(tenant: str, job_id: UUID) -> list[tuple[str, str, str]]:
    rows = admin(
        "SELECT phase, result, reason FROM audit_event WHERE tenant_id = %s AND run_id = %s "
        "ORDER BY event_at, ingested_at, phase",
        UUID(tenant),
        job_id,
    )
    return [(row["phase"], row["result"], row["reason"]) for row in rows]


def build(engine: Engine, env: Env) -> tuple[JobService, FixtureQueryWorker]:
    jobs = JobService(engine, validator=env.provider, clock=lambda: NOW, catalog_version=CATALOG)
    worker = FixtureQueryWorker(
        jobs=jobs,
        adapter=FixtureAdapter(bindings=BINDINGS, clock=lambda: NOW),
        registry=REGISTRY,
        inventory=inventory,
        grants=grants(env.principal("a_analyst").policy_version),
        validator=env.provider,
        clock=lambda: NOW,
    )
    return jobs, worker


def submission(source: str, key: str = "fixture-key-0001", **query: Any) -> Any:
    spec: dict[str, Any] = {
        "source_id": source,
        "operation": "aggregate",
        "interval": {"start": "2026-01-15T00:00:00Z", "end": "2026-01-16T00:00:00Z"},
        "group_by": ["disposition"],
        "budget": {"max_rows": 10, "max_bytes": 1024, "deadline_seconds": 5},
    }
    spec.update(query)
    return parse_job_submission(
        {
            "job_type": "fixture_query",
            "idempotency_key": key,
            "parameters": {"kind": "fixture_query", "query": spec},
        }
    )


def test_end_to_end_fixture_job_completes_with_bounded_audited_summary(
    engine: Engine, env: Env
) -> None:
    jobs, worker = build(engine, env)
    queued = jobs.submit(env.principal("a_analyst"), submission("fixture-a"))
    assert queued.status is JobStatus.QUEUED and queued.result_summary is None
    # Tenant B's worker cannot see or run tenant A's job.
    assert worker.run_once(env.principal("b_worker"), worker_id=uuid4()) is None
    done = worker.run_once(env.principal("a_worker"), worker_id=uuid4())
    assert done is not None and done.job_id == queued.job_id
    assert done.status is JobStatus.SUCCEEDED and done.error_code is None
    summary = done.result_summary
    assert summary is not None
    # Record a-7 has no source time and matches (no filter): count unknown, partial.
    assert (summary.state.value, summary.matched_count, summary.returned_count) == (
        "partial",
        None,
        2,
    )
    assert [reason.value for reason in summary.partial_reasons] == ["source_partial"]
    assert not summary.supports_no_matches
    (row,) = admin("SELECT result_summary FROM job_run WHERE job_id = %s", done.job_id)
    stored = json.dumps(row["result_summary"])
    assert "allowed" not in stored and "denied" not in stored  # no bucket values stored
    assert len(stored.encode()) <= 4096
    outcomes = [reason for phase, _, reason in reasons(TENANT_A, done.job_id) if phase == "outcome"]
    assert outcomes == [
        "job_queued",
        "job_leased",
        "job_running",
        "job_context_read",
        "job_succeeded",
    ]
    assert admin("SELECT count(*) AS n FROM audit_event WHERE tenant_id = %s", UUID(TENANT_B)) == [
        {"n": 0}
    ]
    # Summary is immutable once recorded (trigger), even for the runtime role.
    with tenant_transaction(engine, UUID(TENANT_A)) as connection, pytest.raises(DBAPIError):
        connection.execute(text("UPDATE job_run SET result_summary = '{}'::jsonb"))


def test_complete_zero_is_the_only_no_matches_job_result(engine: Engine, env: Env) -> None:
    jobs, worker = build(engine, env)
    no_match = {"kind": "predicate", "field": "dst_endpoint.port", "operator": "eq", "value": 9}
    jobs.submit(env.principal("a_analyst"), submission("fixture-a", filter=no_match))
    done = worker.run_once(env.principal("a_worker"), worker_id=uuid4())
    assert done is not None and done.result_summary is not None
    assert done.result_summary.supports_no_matches and done.result_summary.matched_count == 0


def test_throttled_fixture_fails_retryably_and_retry_clears_summary(
    engine: Engine, env: Env
) -> None:
    jobs, worker = build(engine, env)
    jobs.submit(env.principal("a_analyst"), submission("fixture-a-throttled"))
    failed = worker.run_once(env.principal("a_worker"), worker_id=uuid4())
    assert failed is not None and failed.status is JobStatus.FAILED
    assert failed.error_code is not None and failed.error_code.value == "source_unavailable"
    assert failed.result_summary is not None
    assert (failed.result_summary.state.value, failed.result_summary.reason) == (
        "unavailable",
        "throttled",
    )
    assert failed.result_summary.matched_count is None
    requeued = jobs.retry(env.principal("a_admin"), failed.job_id)
    assert requeued.status is JobStatus.QUEUED and requeued.result_summary is None


def test_cross_tenant_fixture_binding_is_denied_and_not_retryable(engine: Engine, env: Env) -> None:
    jobs, worker = build(engine, env)
    jobs.submit(env.principal("a_analyst"), submission("fixture-a-cross"))
    done = worker.run_once(env.principal("a_worker"), worker_id=uuid4())
    assert done is not None and done.status is JobStatus.FAILED
    assert done.error_code is not None and done.error_code.value == "authorization_revoked"
    assert done.result_summary is not None
    assert (done.result_summary.state.value, done.result_summary.reason) == (
        "denied",
        "fixture_not_authorized",
    )
    with pytest.raises(JobDenied) as error:
        jobs.retry(env.principal("a_admin"), done.job_id)
    assert error.value.reason == "not_retryable"


def test_tenant_b_query_without_grant_is_denied_and_audited(engine: Engine, env: Env) -> None:
    jobs, worker = build(engine, env)
    queued = jobs.submit(env.principal("b_analyst"), submission("fixture-b"))
    done = worker.run_once(env.principal("b_worker"), worker_id=uuid4())
    assert done is not None and done.job_id == queued.job_id
    assert done.status is JobStatus.FAILED
    assert done.error_code is not None and done.error_code.value == "authorization_revoked"
    assert done.result_summary is not None
    assert (done.result_summary.state.value, done.result_summary.reason) == (
        "denied",
        "grants_unavailable",
    )
    assert ("outcome", "failed", "job_failed") in reasons(TENANT_B, done.job_id)
    assert admin("SELECT count(*) AS n FROM audit_event WHERE tenant_id = %s", UUID(TENANT_A)) == [
        {"n": 0}
    ]
