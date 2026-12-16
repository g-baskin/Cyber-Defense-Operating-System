from datetime import UTC, datetime, timedelta

import httpx
import pytest

from cdos.api.app import create_app
from cdos.audit.service import AuditRecord, AuditService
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
ACTOR_A = "10000000-0000-4000-8000-00000000000a"
TENANT_A = "00000000-0000-4000-8000-00000000000a"
MEMBERSHIP_A = "20000000-0000-4000-8000-00000000000a"
SESSION_A = "30000000-0000-4000-8000-00000000000a"


class RecordingAppender:
    def __init__(self, fail_on: int | None = None) -> None:
        self.records: list[AuditRecord] = []
        self.fail_on = fail_on

    def append(self, record: AuditRecord) -> None:
        if self.fail_on == len(self.records) + 1:
            raise RuntimeError("synthetic-sensitive-sentinel")
        self.records.append(record)


def audit_service() -> AuditService:
    return AuditService(RecordingAppender(), clock=lambda: NOW)


def identity_provider() -> DevelopmentIdentityProvider:
    membership = TenantMembership(
        membership_id=MEMBERSHIP_A,
        actor_id=ACTOR_A,
        tenant_id=TENANT_A,
        roles=frozenset({Role.ANALYST}),
        allowed_purposes=frozenset({"synthetic telemetry assessment"}),
    )
    session = DevelopmentSession.from_credential(
        credential=TOKEN_A,
        session_id=SESSION_A,
        actor_id=ACTOR_A,
        membership_id=membership.membership_id,
        membership_version=membership.version,
        issued_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )
    return DevelopmentIdentityProvider(
        Settings(),
        actors=(Actor(actor_id=ACTOR_A),),
        memberships=(membership,),
        sessions=(session,),
    )


@pytest.mark.asyncio
async def test_health_is_minimal() -> None:
    transport = httpx.ASGITransport(app=create_app(Settings()))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/health/live")).json() == {"status": "ok"}
        ready = await client.get("/health/ready")
        assert ready.status_code == 503
        assert ready.json() == {"status": "not_ready"}


@pytest.mark.asyncio
async def test_capabilities_disclose_disabled_boundaries() -> None:
    transport = httpx.ASGITransport(app=create_app(Settings()))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/api/v1/system/capabilities")
    assert response.status_code == 200
    assert response.json() == {
        "version": "0.6.0",
        "mode": "evaluation",
        "external_model_enabled": False,
        "source_write_enabled": False,
        "live_connectors_enabled": False,
    }


@pytest.mark.asyncio
async def test_protected_api_resolves_tenant_from_session_not_caller_header() -> None:
    app = create_app(
        Settings(),
        identity_provider=identity_provider(),
        audit_service=audit_service(),
        clock=lambda: NOW,
    )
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
    assert payload["tenant_id"] == TENANT_A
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
    app = create_app(
        Settings(),
        identity_provider=identity_provider(),
        audit_service=audit_service(),
        clock=lambda: NOW,
    )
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
    assert MEMBERSHIP_A not in serialized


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
    app = create_app(
        Settings(), identity_provider=provider, audit_service=audit_service(), clock=lambda: NOW
    )
    transport = httpx.ASGITransport(app=app)
    headers = {"Authorization": f"Bearer {TOKEN_A}"}
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        first = await client.get("/api/v1/whoami", headers=headers)
        provider.revoke_membership(MEMBERSHIP_A)
        second = await client.get("/api/v1/whoami", headers=headers)
    assert first.status_code == 200
    assert second.status_code == 401
    assert second.json()["error"]["code"] == "identity_revoked"


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_on", [1, 2])
async def test_audit_outage_blocks_identity_disclosure(fail_on: int) -> None:
    appender = RecordingAppender(fail_on=fail_on)
    service = AuditService(appender, clock=lambda: NOW)
    app = create_app(
        Settings(), identity_provider=identity_provider(), audit_service=service, clock=lambda: NOW
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/health/ready")).status_code == 200
        response = await client.get(
            "/api/v1/whoami", headers={"Authorization": f"Bearer {TOKEN_A}"}
        )
        ready = await client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "audit_unavailable"
    assert ACTOR_A not in response.text
    assert "synthetic-sensitive-sentinel" not in response.text
    assert len(appender.records) == fail_on - 1
    assert ready.status_code == 503
    assert ready.json() == {"status": "not_ready"}


@pytest.mark.asyncio
async def test_missing_audit_service_blocks_identity_disclosure() -> None:
    app = create_app(Settings(), identity_provider=identity_provider(), clock=lambda: NOW)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.get(
            "/api/v1/whoami", headers={"Authorization": f"Bearer {TOKEN_A}"}
        )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "audit_unavailable"
