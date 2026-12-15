from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import insert, select
from sqlalchemy.engine import Connection

from cdos.persistence.schema import tenant_resource


@dataclass(frozen=True)
class StoredTenantResource:
    tenant_id: UUID
    resource_id: UUID
    resource_type: str


class TenantResourceRepository:
    def __init__(self, connection: Connection, tenant_id: UUID) -> None:
        self._connection = connection
        self._tenant_id = tenant_id

    def add(self, resource_id: UUID, resource_type: str) -> StoredTenantResource:
        self._connection.execute(
            insert(tenant_resource).values(
                tenant_id=self._tenant_id,
                resource_id=resource_id,
                resource_type=resource_type,
            )
        )
        return StoredTenantResource(
            tenant_id=self._tenant_id,
            resource_id=resource_id,
            resource_type=resource_type,
        )

    def list(self) -> tuple[StoredTenantResource, ...]:
        rows = self._connection.execute(
            select(
                tenant_resource.c.tenant_id,
                tenant_resource.c.resource_id,
                tenant_resource.c.resource_type,
            ).order_by(tenant_resource.c.resource_id)
        )
        return tuple(StoredTenantResource(**row._mapping) for row in rows)
