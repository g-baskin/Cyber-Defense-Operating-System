"""Synthetic development principals built on ``cdos.identity.development`` (ENG-009, S01, S03).

Credentials are generated per harness instance and never written to the repository. All other
identity values (UUIDs, roles, session windows) are deterministic so runs are reproducible.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Any
from uuid import UUID, uuid5

from cdos.domain.identity import PrincipalContext, Role
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    IdentityErrorCode,
    TenantMembership,
)
from cdos.settings import Settings

from .clock import REFERENCE_CLOCK, FixedClock
from .tenants import TENANTS, SyntheticTenant

DEFAULT_PURPOSE = "synthetic telemetry assessment"
# Fixed, invented namespace for deterministic harness identifiers.
HARNESS_NAMESPACE = UUID("6a0c9e1e-0009-4e09-8009-000000000009")


class PrincipalState(StrEnum):
    ACTIVE = "active"
    REVOKED_MEMBERSHIP = "revoked_membership"
    REVOKED_SESSION = "revoked_session"
    EXPIRED = "expired"
    UNVERIFIED = "unverified"


EXPECTED_ERROR: Mapping[PrincipalState, IdentityErrorCode | None] = MappingProxyType(
    {
        PrincipalState.ACTIVE: None,
        PrincipalState.REVOKED_MEMBERSHIP: IdentityErrorCode.IDENTITY_REVOKED,
        PrincipalState.REVOKED_SESSION: IdentityErrorCode.IDENTITY_REVOKED,
        PrincipalState.EXPIRED: IdentityErrorCode.IDENTITY_EXPIRED,
        PrincipalState.UNVERIFIED: IdentityErrorCode.IDENTITY_INVALID,
    }
)

# Active role sets differ per tenant so role-scoped tests can tell the tenants apart.
ACTIVE_ROLES: Mapping[str, Mapping[str, frozenset[Role]]] = MappingProxyType(
    {
        "A": MappingProxyType(
            {
                "admin": frozenset({Role.FIXTURE_TENANT_ADMIN}),
                "analyst": frozenset({Role.ANALYST}),
                "reviewer": frozenset({Role.EVIDENCE_REVIEWER}),
            }
        ),
        "B": MappingProxyType(
            {
                "admin": frozenset({Role.FIXTURE_TENANT_ADMIN}),
                "analyst": frozenset({Role.ANALYST}),
                "worker": frozenset({Role.RUNTIME_WORKER}),
            }
        ),
    }
)
VARIANT_STATES: tuple[PrincipalState, ...] = (
    PrincipalState.REVOKED_MEMBERSHIP,
    PrincipalState.REVOKED_SESSION,
    PrincipalState.EXPIRED,
    PrincipalState.UNVERIFIED,
)


def _harness_uuid(kind: str, key: str) -> UUID:
    return uuid5(HARNESS_NAMESPACE, f"{kind}:{key}")


def generate_credential(_principal_key: str) -> str:
    """Generate an unpredictable, in-memory-only development credential."""

    return "cdos-dev-" + secrets.token_urlsafe(32)


@dataclass(frozen=True)
class PrincipalSpec:
    key: str
    tenant: SyntheticTenant
    roles: frozenset[Role]
    state: PrincipalState
    actor_id: str
    membership_id: str
    session_id: str

    @property
    def expected_error(self) -> IdentityErrorCode | None:
        return EXPECTED_ERROR[self.state]

    def snapshot(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "tenant_id": self.tenant.tenant_ref,
            "roles": sorted(role.value for role in self.roles),
            "state": self.state.value,
            "actor_id": self.actor_id,
            "membership_id": self.membership_id,
            "session_id": self.session_id,
        }


def principal_specs() -> tuple[PrincipalSpec, ...]:
    specs: list[PrincipalSpec] = []
    for tenant_key, tenant in sorted(TENANTS.items()):
        prefix = tenant_key.lower()
        named: list[tuple[str, frozenset[Role], PrincipalState]] = [
            (name, roles, PrincipalState.ACTIVE)
            for name, roles in sorted(ACTIVE_ROLES[tenant_key].items())
        ]
        named.extend((state.value, frozenset({Role.ANALYST}), state) for state in VARIANT_STATES)
        for name, roles, state in named:
            key = f"{prefix}.{name}"
            specs.append(
                PrincipalSpec(
                    key=key,
                    tenant=tenant,
                    roles=roles,
                    state=state,
                    actor_id=str(_harness_uuid("actor", key)),
                    membership_id=str(_harness_uuid("membership", key)),
                    session_id=str(_harness_uuid("session", key)),
                )
            )
    return tuple(specs)


@dataclass
class IdentityHarness:
    """Development identity provider seeded with every synthetic principal."""

    clock: FixedClock
    specs: Mapping[str, PrincipalSpec]
    provider: DevelopmentIdentityProvider
    _credentials: Mapping[str, str] = field(repr=False)

    def credential(self, key: str) -> str:
        return self._credentials[key]

    def authenticate(
        self,
        key: str,
        *,
        purpose: str = DEFAULT_PURPOSE,
        request_id: str | None = None,
    ) -> PrincipalContext:
        return self.provider.authenticate(
            credential=self._credentials[key],
            required_purpose=purpose,
            request_id=request_id or str(_harness_uuid("request", key)),
            now=self.clock.now(),
        )

    def active_keys(self, tenant_key: str | None = None) -> tuple[str, ...]:
        return tuple(
            key
            for key, spec in sorted(self.specs.items())
            if spec.state is PrincipalState.ACTIVE
            and (tenant_key is None or spec.tenant.key == tenant_key)
        )

    def snapshot(self) -> list[dict[str, Any]]:
        return [spec.snapshot() for _, spec in sorted(self.specs.items())]


def build_identity_harness(
    *,
    clock: FixedClock = REFERENCE_CLOCK,
    credential_factory: Callable[[str], str] = generate_credential,
) -> IdentityHarness:
    now = clock.now()
    specs = principal_specs()
    credentials = {spec.key: credential_factory(spec.key) for spec in specs}
    if len(set(credentials.values())) != len(credentials):
        raise ValueError("synthetic credentials must be unique")

    actors: list[Actor] = []
    memberships: list[TenantMembership] = []
    sessions: list[DevelopmentSession] = []
    for spec in specs:
        actors.append(Actor(actor_id=spec.actor_id))
        memberships.append(
            TenantMembership(
                membership_id=spec.membership_id,
                actor_id=spec.actor_id,
                tenant_id=spec.tenant.tenant_ref,
                roles=spec.roles,
                allowed_purposes=frozenset({DEFAULT_PURPOSE}),
                active=spec.state is not PrincipalState.REVOKED_MEMBERSHIP,
            )
        )
        if spec.state is PrincipalState.UNVERIFIED:
            # The credential exists but no session was provisioned for it.
            continue
        if spec.state is PrincipalState.EXPIRED:
            issued_at, expires_at = now - timedelta(hours=2), now - timedelta(hours=1)
        else:
            issued_at, expires_at = now - timedelta(minutes=30), now + timedelta(hours=1)
        session = DevelopmentSession.from_credential(
            credential=credentials[spec.key],
            session_id=spec.session_id,
            actor_id=spec.actor_id,
            membership_id=spec.membership_id,
            membership_version=1,
            issued_at=issued_at,
            expires_at=expires_at,
        )
        if spec.state is PrincipalState.REVOKED_SESSION:
            session = session.model_copy(update={"active": False})
        sessions.append(session)

    provider = DevelopmentIdentityProvider(
        Settings(mode="evaluation", development_identity_enabled=True),
        actors=tuple(actors),
        memberships=tuple(memberships),
        sessions=tuple(sessions),
    )
    return IdentityHarness(
        clock=clock,
        specs=MappingProxyType({spec.key: spec for spec in specs}),
        provider=provider,
        _credentials=MappingProxyType(credentials),
    )
