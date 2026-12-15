from __future__ import annotations

import os
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from uuid import UUID

import psycopg
import pytest
from sqlalchemy import create_engine, delete, func, insert, select, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, IntegrityError

from cdos.persistence.database import tenant_transaction
from cdos.persistence.repositories import TenantResourceRepository
from cdos.persistence.schema import resource_link, tenant_resource

TENANT_A = UUID("00000000-0000-4000-8000-00000000000a")
TENANT_B = UUID("00000000-0000-4000-8000-00000000000b")
RESOURCE_A = UUID("10000000-0000-4000-8000-00000000000a")
RESOURCE_B = UUID("10000000-0000-4000-8000-00000000000b")

TEST_DATABASE_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
ADMIN_DATABASE_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not TEST_DATABASE_URL or not ADMIN_DATABASE_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


@pytest.fixture(scope="session")
def engine() -> Iterator[Engine]:
    assert TEST_DATABASE_URL is not None
    value = create_engine(TEST_DATABASE_URL, pool_size=2, max_overflow=0, pool_pre_ping=True)
    yield value
    value.dispose()


@pytest.fixture(autouse=True)
def clean_database() -> Iterator[None]:
    assert ADMIN_DATABASE_URL is not None
    with psycopg.connect(ADMIN_DATABASE_URL, autocommit=True) as connection:
        connection.execute("TRUNCATE resource_link, tenant_resource")
    yield
    with psycopg.connect(ADMIN_DATABASE_URL, autocommit=True) as connection:
        connection.execute("TRUNCATE resource_link, tenant_resource")


def add_resource(engine: Engine, tenant_id: UUID, resource_id: UUID) -> None:
    with tenant_transaction(engine, tenant_id) as connection:
        TenantResourceRepository(connection, tenant_id).add(resource_id, "synthetic-source")


def test_runtime_role_is_restricted_and_schema_owner_is_separate() -> None:
    assert ADMIN_DATABASE_URL is not None
    with psycopg.connect(ADMIN_DATABASE_URL) as connection:
        roles = connection.execute(
            "SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb, "
            "rolcanlogin, rolreplication, rolbypassrls "
            "FROM pg_roles WHERE rolname LIKE 'cdos_%' ORDER BY rolname"
        ).fetchall()
        owners = connection.execute(
            "SELECT tablename, tableowner FROM pg_tables "
            "WHERE schemaname = 'public' AND tablename IN "
            "('tenant_resource', 'resource_link') ORDER BY tablename"
        ).fetchall()

    by_name = {row[0]: row[1:] for row in roles}
    assert by_name["cdos_runtime"] == (False, False, False, False, True, False, False)
    assert by_name["cdos_schema_owner"] == (False, False, False, False, False, False, False)
    assert owners == [
        ("resource_link", "cdos_schema_owner"),
        ("tenant_resource", "cdos_schema_owner"),
    ]


def test_every_tenant_table_has_enabled_and_forced_rls() -> None:
    assert ADMIN_DATABASE_URL is not None
    with psycopg.connect(ADMIN_DATABASE_URL) as connection:
        rows = connection.execute(
            "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
            "WHERE relnamespace = 'public'::regnamespace "
            "AND relname IN ('tenant_resource', 'resource_link') ORDER BY relname"
        ).fetchall()
    assert rows == [
        ("resource_link", True, True),
        ("tenant_resource", True, True),
    ]


def test_missing_and_wrong_tenant_context_deny_reads_and_writes(engine: Engine) -> None:
    add_resource(engine, TENANT_A, RESOURCE_A)

    with engine.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(tenant_resource)) == 0
        with pytest.raises(DBAPIError):
            connection.execute(
                insert(tenant_resource).values(
                    tenant_id=TENANT_A,
                    resource_id=RESOURCE_B,
                    resource_type="denied",
                )
            )

    with tenant_transaction(engine, TENANT_B) as connection:
        assert TenantResourceRepository(connection, TENANT_B).list() == ()

    with tenant_transaction(engine, TENANT_A) as connection:
        with pytest.raises(DBAPIError):
            connection.execute(
                insert(tenant_resource).values(
                    tenant_id=TENANT_B,
                    resource_id=RESOURCE_B,
                    resource_type="cross-tenant",
                )
            )


def test_tenant_crud_is_scoped_by_database_policy(engine: Engine) -> None:
    add_resource(engine, TENANT_A, RESOURCE_A)
    add_resource(engine, TENANT_B, RESOURCE_B)

    with tenant_transaction(engine, TENANT_A) as connection:
        repository = TenantResourceRepository(connection, TENANT_A)
        assert [item.resource_id for item in repository.list()] == [RESOURCE_A]
        assert connection.execute(
            update(tenant_resource)
            .where(tenant_resource.c.resource_id == RESOURCE_A)
            .values(resource_type="updated")
        ).rowcount == 1
        assert connection.execute(
            update(tenant_resource)
            .where(tenant_resource.c.resource_id == RESOURCE_B)
            .values(resource_type="not-visible")
        ).rowcount == 0
        assert connection.execute(
            delete(tenant_resource).where(tenant_resource.c.resource_id == RESOURCE_A)
        ).rowcount == 1

    with tenant_transaction(engine, TENANT_B) as connection:
        tenant_b_resources = TenantResourceRepository(connection, TENANT_B).list()
        assert [item.resource_id for item in tenant_b_resources] == [RESOURCE_B]


def test_composite_foreign_key_rejects_cross_tenant_reference(engine: Engine) -> None:
    add_resource(engine, TENANT_B, RESOURCE_B)
    with tenant_transaction(engine, TENANT_A) as connection:
        with pytest.raises(IntegrityError):
            connection.execute(
                insert(resource_link).values(
                    tenant_id=TENANT_A,
                    link_id=UUID("20000000-0000-4000-8000-00000000000a"),
                    parent_resource_id=RESOURCE_B,
                    relationship="observes",
                )
            )


def test_pool_reuse_and_rollback_clear_tenant_context() -> None:
    assert TEST_DATABASE_URL is not None
    single_connection_engine = create_engine(TEST_DATABASE_URL, pool_size=1, max_overflow=0)
    try:
        add_resource(single_connection_engine, TENANT_A, RESOURCE_A)
        with pytest.raises(RuntimeError, match="synthetic rollback"):
            with tenant_transaction(single_connection_engine, TENANT_A):
                raise RuntimeError("synthetic rollback")

        with single_connection_engine.connect() as connection:
            assert connection.scalar(select(func.count()).select_from(tenant_resource)) == 0

        with tenant_transaction(single_connection_engine, TENANT_B) as connection:
            assert TenantResourceRepository(connection, TENANT_B).list() == ()
    finally:
        single_connection_engine.dispose()


def test_concurrent_tenants_remain_isolated(engine: Engine) -> None:
    def create_and_read(tenant_id: UUID, resource_id: UUID) -> tuple[UUID, ...]:
        with tenant_transaction(engine, tenant_id) as connection:
            repository = TenantResourceRepository(connection, tenant_id)
            repository.add(resource_id, "concurrent")
            return tuple(item.resource_id for item in repository.list())

    with ThreadPoolExecutor(max_workers=2) as executor:
        future_a = executor.submit(create_and_read, TENANT_A, RESOURCE_A)
        future_b = executor.submit(create_and_read, TENANT_B, RESOURCE_B)
    assert future_a.result() == (RESOURCE_A,)
    assert future_b.result() == (RESOURCE_B,)


def test_runtime_cannot_perform_ddl_or_truncate(engine: Engine) -> None:
    with engine.connect() as connection:
        with pytest.raises(DBAPIError):
            connection.execute(text("TRUNCATE tenant_resource"))
    with engine.connect() as connection:
        with pytest.raises(DBAPIError):
            connection.execute(text("ALTER TABLE tenant_resource ADD COLUMN forbidden text"))
