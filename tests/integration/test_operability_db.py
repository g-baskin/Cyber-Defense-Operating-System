"""ENG-025 integration: server-side connection limits, readiness probe and queue depth.

Trace: S09a (statement/lock/idle caps), V15 (readiness). Synthetic only.
"""

from __future__ import annotations

import os

import pytest
from harness import TENANT_A, TENANT_B
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from cdos.ops.database import ConnectionLimits, DatabaseProbe, create_runtime_engine
from cdos.ops.queue import PostgresQueueDepth

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not RUNTIME_URL, reason="PostgreSQL integration URLs are not configured"),
]


def test_runtime_connections_carry_server_side_timeouts() -> None:
    assert RUNTIME_URL is not None
    engine = create_runtime_engine(RUNTIME_URL, ConnectionLimits(statement_timeout_ms=200))
    try:
        with engine.connect() as connection:
            assert connection.scalar(text("SHOW statement_timeout")) == "200ms"
            assert connection.scalar(text("SHOW lock_timeout")) == "2s"
            assert connection.scalar(text("SHOW idle_in_transaction_session_timeout")) == "15s"
        with pytest.raises(DBAPIError) as cancelled:
            with engine.connect() as connection:
                connection.execute(text("SELECT pg_sleep(2)"))
        assert "statement timeout" in str(cancelled.value.orig)
        assert DatabaseProbe(engine)() is True
        depth = PostgresQueueDepth(engine, [TENANT_A.tenant_id, TENANT_B.tenant_id])()
        assert set(depth) == {"queued", "leased", "running"}
        assert all(isinstance(value, int) and value >= 0 for value in depth.values())
    finally:
        engine.dispose()
