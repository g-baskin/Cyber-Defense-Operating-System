"""ENG-025 unit tests: safe health and errors, loopback metrics, caps and no outbound runtime.

Trace: V15 (partial), S02b (in-process), S09a (caps), S12b/c (safe errors, no internals);
POL-07, POL-08. Synthetic only.
"""

from __future__ import annotations

import socket
from collections.abc import Mapping
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import create_engine

from cdos.api.app import create_app
from cdos.api.routes.common import MAX_PAGE_SIZE
from cdos.audit.service import AuditService
from cdos.jobs.models import (
    P1_MAX_ATTEMPTS,
    P1_MAX_JOB_SECONDS,
    P1_MAX_QUEUED_PER_TENANT,
    parse_job_submission,
)
from cdos.ops.database import P1_LIMITS, ConnectionLimits, DatabaseProbe
from cdos.ops.metrics import MAX_REQUEST_SERIES, MAX_ROUTE_SERIES, Metrics
from cdos.settings import Settings

SENTINEL = "synthetic-secret-sentinel-eng025"
LOOPBACK = ("127.0.0.1", 50000)
REMOTE = ("203.0.113.7", 50000)


class Appender:
    def append(self, _record: Any) -> None:
        return None


def ready_app(probe: Any = None, **kw: Any) -> FastAPI:
    from test_api import NOW, identity_provider  # reuse the synthetic provider

    return create_app(
        Settings(),
        identity_provider=identity_provider(),
        audit_service=AuditService(Appender(), clock=lambda: NOW),
        database_probe=probe,
        **kw,
    )


async def get(app: FastAPI, path: str, client: tuple[str, int] = LOOPBACK, **kw: Any) -> Any:
    transport = httpx.ASGITransport(app=app, client=client, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        return await http.get(path, **kw)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("probe", "status", "body"),
    [
        (lambda: True, 200, {"status": "ready"}),
        (lambda: False, 503, {"status": "not_ready"}),
        (lambda: (_ for _ in ()).throw(RuntimeError(SENTINEL)), 503, {"status": "not_ready"}),
    ],
)
async def test_readiness_checks_database_and_reveals_nothing(
    probe: Any, status: int, body: dict[str, str]
) -> None:
    response = await get(ready_app(probe), "/health/ready")
    assert (response.status_code, response.json()) == (status, body)
    assert SENTINEL not in response.text


@pytest.mark.asyncio
async def test_unhandled_error_has_no_stack_trace() -> None:
    app = create_app(Settings())

    def boom() -> None:
        raise RuntimeError("Traceback-like detail " + SENTINEL + " SELECT audit rows")

    app.router.routes.insert(0, app.router.routes[0].__class__("/api/v1/boom", boom))
    response = await get(app, "/api/v1/boom")
    assert response.status_code == 500
    body = response.json()
    assert body["error"]["code"] == "internal_error"
    assert set(body["error"]) == {"code", "message", "request_id"}
    for leak in (SENTINEL, "Traceback", "RuntimeError", "SELECT", 'File "'):
        assert leak not in response.text


@pytest.mark.asyncio
async def test_metrics_are_loopback_only_and_bounded() -> None:
    depth: Mapping[str, int] = {"queued": 2, "leased": 0, "running": 1}
    app = create_app(Settings(), queue_depth=lambda: depth)
    await get(app, "/health/live")
    secret_id = str(uuid4())
    await get(app, f"/no/such/{secret_id}")
    response = await get(app, "/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain; version=0.0.4")
    text = response.text
    assert 'cdos_http_requests_total{route="/health/live",method="GET",status="2xx"} 1' in text
    assert 'route="unmatched"' in text and secret_id not in text
    assert "cdos_http_request_duration_seconds_bucket" in text
    assert 'cdos_job_queue_depth{status="queued"} 2' in text
    assert "cdos_process_cpu_seconds_total" in text
    for client, headers in ((REMOTE, {}), (LOOPBACK, {"X-Forwarded-For": "198.51.100.1"})):
        denied = await get(app, "/metrics", client=client, headers=headers)
        assert denied.status_code == 404 and "cdos_" not in denied.text


@pytest.mark.asyncio
async def test_metrics_survive_queue_depth_failure() -> None:
    def broken() -> Mapping[str, int]:
        raise RuntimeError(SENTINEL)

    response = await get(create_app(Settings(), queue_depth=broken), "/metrics")
    assert response.status_code == 200
    assert "cdos_job_queue_depth" not in response.text and SENTINEL not in response.text


def test_metric_route_series_are_capped() -> None:
    metrics = Metrics()
    for index in range(MAX_ROUTE_SERIES + 50):
        metrics.observe(f"/r/{index}", "GET", 200, 0.01)
    routes = {
        line.split('route="')[1].split('"')[0]
        for line in metrics.render().splitlines()
        if line.startswith("cdos_http_requests_total")
    }
    assert len(routes) == MAX_ROUTE_SERIES + 1 and "other" in routes


def test_connection_limits_are_bounded_and_server_side() -> None:
    args = P1_LIMITS.connect_args()
    assert args["connect_timeout"] == 5
    assert "-c statement_timeout=5000" in args["options"]
    assert "-c lock_timeout=2000" in args["options"]
    assert "-c idle_in_transaction_session_timeout=15000" in args["options"]
    for bad in ({"statement_timeout_ms": 0}, {"statement_timeout_ms": 600_000}, {"pool_size": 50}):
        with pytest.raises(ValueError):
            ConnectionLimits(**bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        DatabaseProbe(create_engine("postgresql+psycopg://x@127.0.0.1:1/x"), timeout_ms=10)


def test_probe_fails_closed_without_detail(caplog: pytest.LogCaptureFixture) -> None:
    engine = create_engine(
        f"postgresql+psycopg://probe:{SENTINEL}@127.0.0.1:1/cdos",
        connect_args={"connect_timeout": 1},
    )
    assert DatabaseProbe(engine)() is False
    assert SENTINEL not in caplog.text
    engine.dispose()


def test_retry_queue_and_page_caps() -> None:
    assert (P1_MAX_ATTEMPTS, P1_MAX_JOB_SECONDS, P1_MAX_QUEUED_PER_TENANT) == (2, 30, 5)
    assert MAX_PAGE_SIZE == 100
    from cdos.jobs.models import JobContractError

    with pytest.raises(JobContractError):
        parse_job_submission(
            {
                "job_type": "synthetic_noop",
                "idempotency_key": "eng025-cap-0001",
                "max_attempts": P1_MAX_ATTEMPTS + 1,
                "parameters": {"kind": "synthetic_noop"},
            }
        )


def test_runtime_external_network_cannot_be_enabled() -> None:
    assert Settings().external_network_enabled is False
    with pytest.raises(ValueError):
        Settings(external_network_enabled=True)


@pytest.mark.asyncio
async def test_default_app_makes_no_outbound_connections(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts: list[Any] = []

    def refuse(self: socket.socket, address: Any) -> None:
        attempts.append(address)
        raise OSError("outbound connection refused by test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    app = create_app(Settings())
    for path in ("/health/live", "/health/ready", "/metrics", "/api/v1/system/capabilities"):
        assert (await get(app, path)).status_code in {200, 503}
    assert attempts == []


def _request_series(metrics: Metrics) -> list[str]:
    return [
        line
        for line in metrics.render().splitlines()
        if line.startswith("cdos_http_requests_total")
    ]


def test_custom_methods_fold_to_bounded_series() -> None:
    metrics = Metrics()
    for index in range(1000):
        metrics.observe("/health/live", f"X-CUSTOM-{index}", 200, 0.01)
    metrics.observe("/health/live", "GET", 200, 0.01)
    series = _request_series(metrics)
    assert len(series) == 2
    assert any('method="other"' in line and line.endswith(" 1000") for line in series)
    assert "X-CUSTOM" not in metrics.render()


def test_total_request_series_are_capped() -> None:
    metrics = Metrics()
    for route in range(MAX_ROUTE_SERIES):
        for method in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            for status in (200, 301, 404, 500):
                metrics.observe(f"/r/{route}", method, status, 0.01)
    # Overflow folds into route/method "other"; only the status class (at most 6) remains.
    assert MAX_REQUEST_SERIES < len(_request_series(metrics)) <= MAX_REQUEST_SERIES + 6
