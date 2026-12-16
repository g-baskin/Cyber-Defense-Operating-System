from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from psycopg.rows import dict_row
from sqlalchemy import create_engine, insert, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError

from cdos.api.app import create_app
from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditPhase, AuditRecord, AuditResult, AuditService
from cdos.domain.identity import Role
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    TenantMembership,
)
from cdos.persistence.database import tenant_transaction
from cdos.persistence.schema import audit_event
from cdos.policy.engine import Operation
from cdos.settings import Settings

AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TENANT_A = UUID("00000000-0000-4000-8000-00000000000a")
TENANT_B = UUID("00000000-0000-4000-8000-00000000000b")
NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not AUDIT_URL or not RUNTIME_URL or not ADMIN_URL,
        reason="PostgreSQL audit integration URLs are not configured",
    ),
]


@pytest.fixture
def append_engine() -> Iterator[Engine]:
    assert AUDIT_URL is not None
    engine = create_engine(AUDIT_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    yield engine
    engine.dispose()


@pytest.fixture
def runtime_engine() -> Iterator[Engine]:
    assert RUNTIME_URL is not None
    engine = create_engine(RUNTIME_URL, hide_parameters=True)
    yield engine
    engine.dispose()


@pytest.fixture(autouse=True)
def clean_audit() -> Iterator[None]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute("TRUNCATE audit_event")
    yield
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute("TRUNCATE audit_event")


def record(tenant_id: UUID = TENANT_A) -> AuditRecord:
    return AuditRecord(
        event_id=uuid4(),
        tenant_id=tenant_id,
        actor_id=uuid4(),
        membership_id=uuid4(),
        membership_version=1,
        session_id=uuid4(),
        request_id=uuid4(),
        decision_id=uuid4(),
        phase=AuditPhase.DECISION,
        result=AuditResult.ALLOWED,
        operation=Operation.READ,
        resource_type="source",
        resource_id=uuid4(),
        purpose="synthetic telemetry assessment",
        policy_version="p1-evaluation-v1",
        reason="authorized",
        event_at=NOW,
    )


def admin_records() -> list[dict[str, object]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute("SELECT * FROM audit_event ORDER BY event_id").fetchall())


def test_audit_role_and_forced_rls_are_separated() -> None:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL) as connection:
        role = connection.execute(
            "SELECT rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, "
            "rolreplication, rolbypassrls FROM pg_roles WHERE rolname = 'cdos_audit_append'"
        ).fetchone()
        boundary = connection.execute(
            "SELECT relrowsecurity, relforcerowsecurity, pg_get_userbyid(relowner) "
            "FROM pg_class WHERE oid = 'audit_event'::regclass"
        ).fetchone()
        privilege_rows = connection.execute(
            "SELECT role_name, privilege, has_table_privilege(role_name, 'audit_event', privilege) "
            "FROM unnest(ARRAY['cdos_runtime', 'cdos_audit_append']) AS r(role_name) "
            "CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE',"
            "'REFERENCES','TRIGGER']) AS p(privilege)"
        ).fetchall()
    assert role == (False, False, False, False, True, False, False)
    assert boundary == (True, True, "cdos_schema_owner")
    assert {
        (role_name, privilege) for role_name, privilege, granted in privilege_rows if granted
    } == {("cdos_audit_append", "INSERT")}


def test_append_commits_and_digest_matches_protected_record(append_engine: Engine) -> None:
    original = record()
    PostgresAuditAppender(append_engine).append(original)
    (row,) = admin_records()
    digest = row.pop("record_digest")
    ingested_at = row.pop("ingested_at")
    assert isinstance(ingested_at, datetime) and ingested_at.utcoffset() is not None
    stored = AuditRecord.model_validate(row)
    assert stored == original
    assert stored.digest() == digest == original.digest()


def test_missing_and_cross_tenant_audit_insert_are_rejected(append_engine: Engine) -> None:
    candidate = record(TENANT_B)
    statement = insert(audit_event).values(
        **candidate.model_dump(), record_digest=candidate.digest()
    )
    with append_engine.begin() as connection, pytest.raises(DBAPIError):
        connection.execute(statement)
    with tenant_transaction(append_engine, TENANT_A) as connection, pytest.raises(DBAPIError):
        connection.execute(statement)
    assert admin_records() == []


def test_runtime_and_append_role_cannot_read_or_mutate_audit_records(
    append_engine: Engine,
    runtime_engine: Engine,
) -> None:
    PostgresAuditAppender(append_engine).append(record())
    before = admin_records()
    for engine in (append_engine, runtime_engine):
        for statement in (
            "SELECT * FROM audit_event",
            "UPDATE audit_event SET reason = 'tampered'",
            "DELETE FROM audit_event",
            "TRUNCATE audit_event",
            "ALTER TABLE audit_event DISABLE ROW LEVEL SECURITY",
        ):
            with tenant_transaction(engine, TENANT_A) as connection, pytest.raises(DBAPIError):
                connection.execute(text(statement))
    assert admin_records() == before
    with pytest.raises(RuntimeError, match="dedicated database role"):
        PostgresAuditAppender(runtime_engine).append(record())


def test_duplicate_decision_phase_cannot_overwrite_audit_record(append_engine: Engine) -> None:
    original = record()
    appender = PostgresAuditAppender(append_engine)
    appender.append(original)
    before = admin_records()
    duplicate = original.model_copy(update={"event_id": uuid4()})
    with pytest.raises(DBAPIError):
        appender.append(duplicate)
    assert admin_records() == before


def test_append_pool_context_clears_and_role_cannot_access_runtime_data(
    append_engine: Engine,
) -> None:
    appender = PostgresAuditAppender(append_engine)
    appender.append(record(TENANT_A))
    appender.append(record(TENANT_B))
    with append_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT NULLIF(current_setting('cdos.tenant_id', true), '')"))
            is None
        )
        with pytest.raises(DBAPIError):
            connection.execute(text("SELECT * FROM tenant_resource"))
    assert {row["tenant_id"] for row in admin_records()} == {TENANT_A, TENANT_B}


@pytest.mark.asyncio
@pytest.mark.parametrize("valid_appender", [True, False])
async def test_protected_api_has_real_postgres_audit_boundary(
    append_engine: Engine,
    runtime_engine: Engine,
    valid_appender: bool,
) -> None:
    from datetime import timedelta

    actor_id, membership_id, session_id = map(str, (uuid4(), uuid4(), uuid4()))
    credential = "synthetic-audit-integration-credential-0000000000"
    provider = DevelopmentIdentityProvider(
        Settings(),
        actors=(Actor(actor_id=actor_id),),
        memberships=(
            TenantMembership(
                membership_id=membership_id,
                actor_id=actor_id,
                tenant_id=str(TENANT_A),
                roles=frozenset({Role.ANALYST}),
                allowed_purposes=frozenset({"synthetic telemetry assessment"}),
            ),
        ),
        sessions=(
            DevelopmentSession.from_credential(
                credential=credential,
                session_id=session_id,
                actor_id=actor_id,
                membership_id=membership_id,
                membership_version=1,
                issued_at=NOW,
                expires_at=NOW + timedelta(hours=1),
            ),
        ),
    )
    service = AuditService(
        PostgresAuditAppender(append_engine if valid_appender else runtime_engine),
        clock=lambda: NOW,
    )
    app = create_app(
        Settings(), identity_provider=provider, audit_service=service, clock=lambda: NOW
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get(
            "/api/v1/whoami", headers={"Authorization": f"Bearer {credential}"}
        )
        ready = await client.get("/health/ready")
    rows = admin_records()
    if valid_appender:
        assert response.status_code == 200 and ready.status_code == 200
        assert len(rows) == 2
        assert {row["phase"] for row in rows} == {"decision", "outcome"}
        assert {row["result"] for row in rows} == {"allowed", "succeeded"}
        assert {str(row["request_id"]) for row in rows} == {response.json()["request_id"]}
        assert len({row["decision_id"] for row in rows}) == 1
        assert {row["tenant_id"] for row in rows} == {TENANT_A}
        assert credential not in str(rows)
    else:
        assert response.status_code == 503 and ready.status_code == 503
        assert response.json()["error"]["code"] == "audit_unavailable"
        assert actor_id not in response.text and credential not in response.text
        assert not rows
