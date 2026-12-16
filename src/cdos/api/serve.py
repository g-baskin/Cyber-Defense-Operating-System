"""Configured API process for the container (ENG-025B).

Wires the evaluation app to PostgreSQL from environment variables only: a bounded runtime engine
for the readiness probe, and the protected audit appender on its own role. Development identity
is attached with no sessions, so readiness can report ready while every authenticated request is
still refused. Without both database URLs the app starts but stays ``not_ready``. Binds loopback
inside the container; the container itself has no published port and no egress.
"""

from __future__ import annotations

import os

from fastapi import FastAPI

from cdos.api.app import create_app, utc_now
from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditService
from cdos.identity.development import DevelopmentIdentityProvider
from cdos.ops.database import ConnectionLimits, DatabaseProbe, create_runtime_engine
from cdos.settings import get_settings

AUDIT_LIMITS = ConnectionLimits(pool_size=2, max_overflow=0)


def create_configured_app() -> FastAPI:
    settings = get_settings()
    runtime_url = os.environ.get("CDOS_RUNTIME_DATABASE_URL", "")
    audit_url = os.environ.get("CDOS_AUDIT_DATABASE_URL", "")
    if not runtime_url or not audit_url:
        return create_app(settings)
    runtime = create_runtime_engine(runtime_url)
    audit = create_runtime_engine(audit_url, AUDIT_LIMITS)
    runtime_probe, audit_probe = DatabaseProbe(runtime), DatabaseProbe(audit)

    def probe() -> bool:
        # Both roles must answer a bounded SELECT 1: the app is not ready if it can read but
        # cannot write protected audit.
        return runtime_probe() and audit_probe()

    return create_app(
        settings,
        identity_provider=DevelopmentIdentityProvider(
            settings, actors=(), memberships=(), sessions=()
        ),
        audit_service=AuditService(PostgresAuditAppender(audit), clock=utc_now),
        clock=utc_now,
        database_probe=probe,
    )


def run() -> None:
    import uvicorn

    uvicorn.run(
        "cdos.api.serve:create_configured_app",
        factory=True,
        host="127.0.0.1",
        port=8080,
        reload=False,
        server_header=False,
    )


if __name__ == "__main__":
    run()
