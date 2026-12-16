from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from cdos.domain.identity import Role
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    IdentityError,
    IdentityErrorCode,
    TenantMembership,
)
from cdos.settings import Settings

NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
TOKEN_A = "tenant-a-development-token-000000000000"


def provider(*, expires_at: datetime | None = None) -> DevelopmentIdentityProvider:
    membership = TenantMembership(
        membership_id="membership-a",
        actor_id="analyst-a",
        tenant_id="tenant-a",
        roles=frozenset({Role.ANALYST}),
        allowed_purposes=frozenset({"synthetic telemetry assessment"}),
    )
    session = DevelopmentSession.from_credential(
        credential=TOKEN_A,
        session_id="session-a",
        actor_id="analyst-a",
        membership_id=membership.membership_id,
        membership_version=membership.version,
        issued_at=NOW,
        expires_at=expires_at or NOW + timedelta(hours=1),
    )
    return DevelopmentIdentityProvider(
        Settings(),
        actors=(Actor(actor_id="analyst-a"),),
        memberships=(membership,),
        sessions=(session,),
    )


def authenticate(identity_provider: DevelopmentIdentityProvider, now: datetime = NOW):
    return identity_provider.authenticate(
        credential=TOKEN_A,
        required_purpose="synthetic telemetry assessment",
        request_id="request-a",
        now=now,
    )


def test_session_resolves_server_owned_tenant_roles_and_purpose() -> None:
    principal = authenticate(provider())
    assert principal.actor_id == "analyst-a"
    assert principal.tenant_id == "tenant-a"
    assert principal.roles == frozenset({Role.ANALYST})
    assert principal.purpose == "synthetic telemetry assessment"


@pytest.mark.parametrize("credential", [None, "forged-development-token-000000000000"])
def test_missing_or_forged_credential_denies(credential: str | None) -> None:
    with pytest.raises(IdentityError) as error:
        provider().authenticate(
            credential=credential,
            required_purpose="synthetic telemetry assessment",
            request_id="request-a",
            now=NOW,
        )
    expected = (
        IdentityErrorCode.IDENTITY_MISSING
        if credential is None
        else IdentityErrorCode.IDENTITY_INVALID
    )
    assert error.value.code is expected


def test_fixed_clock_expiry_denies() -> None:
    identity_provider = provider(expires_at=NOW + timedelta(minutes=5))
    with pytest.raises(IdentityError) as error:
        authenticate(identity_provider, now=NOW + timedelta(minutes=5))
    assert error.value.code is IdentityErrorCode.IDENTITY_EXPIRED


def test_membership_revocation_invalidates_cached_principal() -> None:
    identity_provider = provider()
    principal = authenticate(identity_provider)
    identity_provider.revoke_membership(principal.membership_id)
    with pytest.raises(IdentityError) as error:
        identity_provider.revalidate(principal, NOW)
    assert error.value.code is IdentityErrorCode.IDENTITY_REVOKED


def test_session_revocation_denies_next_authentication() -> None:
    identity_provider = provider()
    identity_provider.revoke_session("session-a")
    with pytest.raises(IdentityError) as error:
        authenticate(identity_provider)
    assert error.value.code is IdentityErrorCode.IDENTITY_REVOKED


def test_unapproved_purpose_denies() -> None:
    with pytest.raises(IdentityError) as error:
        provider().authenticate(
            credential=TOKEN_A,
            required_purpose="unapproved purpose",
            request_id="request-a",
            now=NOW,
        )
    assert error.value.code is IdentityErrorCode.PURPOSE_NOT_ALLOWED


def test_unknown_role_is_rejected_by_contract() -> None:
    with pytest.raises(ValidationError):
        TenantMembership.model_validate(
            {
                "membership_id": "membership-a",
                "actor_id": "analyst-a",
                "tenant_id": "tenant-a",
                "roles": ["unknown-role"],
                "allowed_purposes": ["synthetic telemetry assessment"],
            }
        )


@pytest.mark.parametrize(
    "settings",
    [
        Settings(development_identity_enabled=False),
    ],
)
def test_provider_refuses_disabled_development_identity(settings: Settings) -> None:
    with pytest.raises(IdentityError) as error:
        DevelopmentIdentityProvider(settings, actors=(), memberships=(), sessions=())
    assert error.value.code is IdentityErrorCode.IDENTITY_UNAVAILABLE
