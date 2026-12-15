import httpx
import pytest

from cdos.api.app import create_app
from cdos.settings import Settings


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
