"""ENG-025B: the container app is ready only when both runtime and audit roles answer."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from sqlalchemy.engine import Engine

import cdos.api.serve as serve
from cdos.ops.database import DatabaseProbe
from cdos.settings import get_settings

GOOD = "postgresql+psycopg://synthetic:synthetic@127.0.0.1:5432/cdos"
BAD = "postgresql+psycopg://synthetic:synthetic@127.0.0.1:1/cdos"


def probes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Port 1 gets the real bounded probe (connection refused); other URLs answer True."""

    def factory(engine: Engine, **kw: Any) -> Any:
        if engine.url.port == 1:
            return DatabaseProbe(engine, **kw)
        return lambda: True

    monkeypatch.setattr(serve, "DatabaseProbe", factory)


async def ready(monkeypatch: pytest.MonkeyPatch, runtime: str, audit: str) -> httpx.Response:
    monkeypatch.setenv("CDOS_RUNTIME_DATABASE_URL", runtime)
    monkeypatch.setenv("CDOS_AUDIT_DATABASE_URL", audit)
    get_settings.cache_clear()
    transport = httpx.ASGITransport(app=serve.create_configured_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get("/health/ready")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("runtime", "audit", "status"),
    [(GOOD, GOOD, 200), (GOOD, BAD, 503), (BAD, GOOD, 503)],
)
async def test_readiness_requires_runtime_and_audit(
    monkeypatch: pytest.MonkeyPatch, runtime: str, audit: str, status: int
) -> None:
    probes(monkeypatch)
    response = await ready(monkeypatch, runtime, audit)
    assert response.status_code == status
    assert response.json() == {"status": "ready" if status == 200 else "not_ready"}
    assert "synthetic" not in response.text


@pytest.mark.asyncio
async def test_missing_urls_are_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CDOS_RUNTIME_DATABASE_URL", raising=False)
    monkeypatch.delenv("CDOS_AUDIT_DATABASE_URL", raising=False)
    get_settings.cache_clear()
    transport = httpx.ASGITransport(app=serve.create_configured_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/health/ready")).status_code == 503
