"""PostgreSQL fixtures that seed the ENG-009 synthetic tenants through the runtime role."""

from __future__ import annotations

import os
from collections.abc import Iterator
from uuid import UUID

import psycopg
import pytest
from harness import FixtureCatalog
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from cdos.persistence.database import tenant_transaction
from cdos.persistence.repositories import TenantResourceRepository

HARNESS_RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
HARNESS_ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")


def _truncate() -> None:
    assert HARNESS_ADMIN_URL is not None
    with psycopg.connect(HARNESS_ADMIN_URL, autocommit=True) as connection:
        connection.execute("TRUNCATE resource_link, tenant_resource")


@pytest.fixture
def harness_runtime_engine() -> Iterator[Engine]:
    if not HARNESS_RUNTIME_URL or not HARNESS_ADMIN_URL:
        pytest.skip("PostgreSQL integration URLs are not configured")
    engine = create_engine(HARNESS_RUNTIME_URL, hide_parameters=True, pool_size=2, max_overflow=0)
    yield engine
    engine.dispose()


@pytest.fixture
def seeded_harness_database(
    harness_runtime_engine: Engine, fixture_catalog: FixtureCatalog
) -> Iterator[dict[UUID, tuple[UUID, ...]]]:
    """Insert each fixture's source resource under its own tenant context.

    Yields tenant UUID -> seeded resource UUIDs. Tables are truncated before and after.
    """

    _truncate()
    seeded: dict[UUID, list[UUID]] = {}
    for _, fixture in sorted(fixture_catalog.fixtures.items()):
        tenant_id = UUID(fixture.manifest.tenant_id)
        with tenant_transaction(harness_runtime_engine, tenant_id) as connection:
            TenantResourceRepository(connection, tenant_id).add(
                fixture.manifest.source_resource_id, "source"
            )
        seeded.setdefault(tenant_id, []).append(fixture.manifest.source_resource_id)
    yield {key: tuple(sorted(value)) for key, value in seeded.items()}
    _truncate()
