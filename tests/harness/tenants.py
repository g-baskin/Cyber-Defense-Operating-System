"""Two invented synthetic tenants (ENG-009, S01, S02). No real organisation is represented."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from uuid import UUID


@dataclass(frozen=True)
class SyntheticTenant:
    key: str
    tenant_id: UUID
    slug: str
    display_name: str
    domain: str

    @property
    def tenant_ref(self) -> str:
        """Canonical string form used by ``PrincipalContext`` and ``TenantResource``."""

        return str(self.tenant_id)


# UUIDs match the tenant constants already used by the ENG-003/004/005 tests.
TENANT_A = SyntheticTenant(
    key="A",
    tenant_id=UUID("00000000-0000-4000-8000-00000000000a"),
    slug="synthetic-tenant-a",
    display_name="Synthetic Tenant A",
    domain="tenant-a.example",
)
TENANT_B = SyntheticTenant(
    key="B",
    tenant_id=UUID("00000000-0000-4000-8000-00000000000b"),
    slug="synthetic-tenant-b",
    display_name="Synthetic Tenant B",
    domain="tenant-b.test",
)

TENANTS = MappingProxyType({TENANT_A.key: TENANT_A, TENANT_B.key: TENANT_B})
TENANTS_BY_ID = MappingProxyType({tenant.tenant_ref: tenant for tenant in TENANTS.values()})
