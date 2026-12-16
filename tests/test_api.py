from datetime import UTC, datetime, timedelta

import httpx
import pytest

from cdos.api.app import create_app
from cdos.domain.identity import Role
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    TenantMembership,
)
from cdos.settings import Settings

NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
TOKEN_A = "tenant-a-development-token-000000000000"


def identity_provider() -> DevelopmentIdentityProvider:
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
        expires_at=NOW + timedelta(hours=1),
    )
    return DevelopmentIdentityProvider(
        Settings(),
        actors=(Actor(actor_id="analyst-a"),),
        memberships=(membership,),
        sessions=(session,),
    )


@pytest.mark.asyncio
async def test_health_is_minimal() -> None:
    transport = httpx.ASGITransport(app=create_app(Settings()))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/health/live")).json() == {"status": "ok"}
        assert (await client.get("/health/ready")).json() == {"status": "ready"}


@pytest.mark.asyncio
async def test_capabilities_disclose_disabled_boundaries() -> None:
    transport = httpx.ASGITransport(app=create_app(Settings()))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/v1/system/capabilities")
    assert response.status_code == 200
    assert response.json() == {
        "version": "0.1.0",
        "mode": "evaluation",
        "external_model_enabled": False,
        "source_write_enabled": False,
        "live_connectors_enabled": False,
    }


@pytest.mark.asyncio
async def test_protected_api_resolves_tenant_from_session_not_caller_header() -> None:
    app = create_app(Settings(), identity_provider=identity_provider(), clock=lambda: NOW)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(
            "/api/v1/whoami",
            headers={
                "Authorization": f"Bearer {TOKEN_A}",
                "X-Tenant-ID": "forged-tenant",
                "X-Role": "fixture_tenant_admin",
            },
        )
    assert response.status_code == 200
    payload = response.json()
    assert payload["tenant_id"] == "tenant-a"
    assert payload["roles"] == ["analyst"]
    assert payload["request_id"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("authorization", "expected_code"),
    [
        (None, "identity_missing"),
        ("Basic not-supported", "identity_invalid"),
        ("Bearer forged-development-token-000000000000", "identity_invalid"),
    ],
)
async def test_identity_errors_use_safe_stable_envelope(
    authorization: str | None, expected_code: str
) -> None:
    app = create_app(Settings(), identity_provider=identity_provider(), clock=lambda: NOW)
    transport = httpx.ASGITransport(app=app)
    headers = {"Authorization": authorization} if authorization else {}
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/v1/whoami", headers=headers)
    assert response.status_code == 401
    payload = response.json()
    assert payload["error"]["code"] == expected_code
    assert payload["error"]["request_id"]
    serialized = response.text.lower()
    assert TOKEN_A.lower() not in serialized
    assert "traceback" not in serialized
    assert "membership-a" not in serialized


@pytest.mark.asyncio
async def test_missing_identity_service_fails_closed() -> None:
    transport = httpx.ASGITransport(app=create_app(Settings(), clock=lambda: NOW))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/v1/whoami")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "identity_unavailable"


@pytest.mark.asyncio
async def test_membership_is_rechecked_on_every_protected_request() -> None:
    provider = identity_provider()
    app = create_app(Settings(), identity_provider=provider, clock=lambda: NOW)
    transport = httpx.ASGITransport(app=app)
    headers = {"Authorization": f"Bearer {TOKEN_A}"}
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        first = await client.get("/api/v1/whoami", headers=headers)
        provider.revoke_membership("membership-a")
        second = await client.get("/api/v1/whoami", headers=headers)
    assert first.status_code == 200
    assert second.status_code == 401
    assert second.json()["error"]["code"] == "identity_revoked"
