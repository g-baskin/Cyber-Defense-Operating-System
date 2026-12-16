"""ENG-009 / S01c, S02c: harness tenants stay isolated at the PostgreSQL boundary."""

from __future__ import annotations

from uuid import UUID

import pytest
from harness import TENANT_A, TENANT_B, FixtureCatalog, IdentityHarness
from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, IntegrityError

from cdos.persistence.database import tenant_transaction
from cdos.persistence.repositories import TenantResourceRepository
from cdos.persistence.schema import resource_link, tenant_resource

pytestmark = pytest.mark.integration


def test_principal_derived_context_sees_only_own_tenant(
    harness_runtime_engine: Engine,
    seeded_harness_database: dict[UUID, tuple[UUID, ...]],
    identity_harness: IdentityHarness,
) -> None:
    resource_a = seeded_harness_database[TENANT_A.tenant_id]
    resource_b = seeded_harness_database[TENANT_B.tenant_id]
    assert resource_a and resource_b and set(resource_a).isdisjoint(resource_b)

    for key, own, other in (
        ("a.analyst", resource_a, resource_b),
        ("b.worker", resource_b, resource_a),
    ):
        principal = identity_harness.authenticate(key)
        tenant_id = UUID(principal.tenant_id)
        with tenant_transaction(harness_runtime_engine, tenant_id) as connection:
            listed = TenantResourceRepository(connection, tenant_id).list()
            assert tuple(item.resource_id for item in listed) == own
            assert (
                connection.execute(
                    select(func.count())
                    .select_from(tenant_resource)
                    .where(tenant_resource.c.resource_id.in_(other))
                ).scalar_one()
                == 0
            )
            assert (
                connection.execute(
                    update(tenant_resource)
                    .where(tenant_resource.c.resource_id.in_(other))
                    .values(resource_type="tampered")
                ).rowcount
                == 0
            )
            assert (
                connection.execute(
                    delete(tenant_resource).where(tenant_resource.c.resource_id.in_(other))
                ).rowcount
                == 0
            )


def _manifest_sources(catalog: FixtureCatalog, tenant_ref: str) -> tuple[UUID, ...]:
    """Expected source resources, derived from the harness manifests, not from the seeding."""
    return tuple(sorted(f.manifest.source_resource_id for f in catalog.for_tenant(tenant_ref)))


def test_no_context_and_cross_tenant_writes_are_denied(
    harness_runtime_engine: Engine,
    seeded_harness_database: dict[UUID, tuple[UUID, ...]],
    fixture_catalog: FixtureCatalog,
) -> None:
    expected_a = _manifest_sources(fixture_catalog, TENANT_A.tenant_ref)
    expected_b = _manifest_sources(fixture_catalog, TENANT_B.tenant_ref)
    assert expected_a and expected_b and set(expected_a).isdisjoint(expected_b)
    assert seeded_harness_database[TENANT_A.tenant_id] == expected_a
    assert seeded_harness_database[TENANT_B.tenant_id] == expected_b
    resource_b = expected_b[0]
    with harness_runtime_engine.connect() as connection:
        assert connection.scalar(select(func.count()).select_from(tenant_resource)) == 0
    with pytest.raises(DBAPIError):
        with tenant_transaction(harness_runtime_engine, TENANT_A.tenant_id) as connection:
            connection.execute(
                insert(tenant_resource).values(
                    tenant_id=TENANT_B.tenant_id,
                    resource_id=UUID("50000000-0000-4000-8000-00000000009b"),
                    resource_type="cross-tenant",
                )
            )
    with pytest.raises(IntegrityError):
        with tenant_transaction(harness_runtime_engine, TENANT_A.tenant_id) as connection:
            connection.execute(
                insert(resource_link).values(
                    tenant_id=TENANT_A.tenant_id,
                    link_id=UUID("50000000-0000-4000-8000-00000000009a"),
                    parent_resource_id=resource_b,
                    relationship="observes",
                )
            )
    with tenant_transaction(harness_runtime_engine, TENANT_B.tenant_id) as connection:
        stored = TenantResourceRepository(connection, TENANT_B.tenant_id).list()
        # Exactly the manifest-declared tenant-B sources: no injected cross-tenant row and
        # nothing from tenant A. Every row read back carries tenant B's identifier.
        assert all(item.tenant_id == TENANT_B.tenant_id for item in stored)
        assert [(item.resource_id, item.resource_type) for item in stored] == [
            (resource_id, "source") for resource_id in expected_b
        ]
        assert {item.resource_id for item in stored}.isdisjoint(expected_a)
