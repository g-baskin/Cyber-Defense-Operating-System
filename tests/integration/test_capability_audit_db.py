"""V19/S04 integration: capability decisions land in the protected ``audit_event`` table through
the INSERT-only audit role; a wrong-role appender fails closed. Synthetic registry only."""

from __future__ import annotations

import os
from collections.abc import Iterator

import psycopg
import pytest
import test_agent_registry as tr
from harness import FixedClock, IdentityHarness
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from cdos.agents.audited import (
    AuditedCapabilityChecker,
    CapabilityAuditUnavailable,
    capability_decision_id,
)
from cdos.agents.check import CapabilityReason as R
from cdos.agents.synthetic import SYNTHETIC_TENANT_A, SYNTHETIC_TENANT_B
from cdos.audit.persistence import PostgresAuditAppender

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


def _truncate() -> None:
    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute("TRUNCATE audit_event")


@pytest.fixture
def engines() -> Iterator[tuple[Engine, Engine]]:
    assert RUNTIME_URL and AUDIT_URL
    _truncate()
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    yield runtime, audit
    runtime.dispose()
    audit.dispose()
    _truncate()


def rows() -> list[tuple[str, str, str, str, str, str]]:
    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL) as connection:
        return [
            tuple(str(v) for v in r)  # type: ignore[misc]
            for r in connection.execute(
                "SELECT tenant_id, phase, result, operation, resource_type, reason "
                "FROM audit_event ORDER BY event_at, reason"
            ).fetchall()
        ]


def test_allowed_and_denied_decisions_are_persisted(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    _, audit = engines
    principal = identity_harness.authenticate("a.admin")
    check = AuditedCapabilityChecker(
        PostgresAuditAppender(audit),
        principal,
        validator=identity_harness.provider,
        clock=reference_clock.now,
    )
    registry = tr.approved_registry()
    allowed = check(registry, tr.request())
    denied = check(registry, tr.request(tenant_id=SYNTHETIC_TENANT_B))
    assert allowed.allowed and (denied.allowed, denied.reason) == (False, R.CROSS_TENANT_DENIED)
    assert sorted(rows()) == sorted(
        [
            (
                SYNTHETIC_TENANT_A,
                "decision",
                "allowed",
                "tool_execute",
                "agent_definition",
                R.ALLOWED.value,
            ),
            (
                SYNTHETIC_TENANT_A,
                "decision",
                "denied",
                "tool_execute",
                "redacted",
                R.CROSS_TENANT_DENIED.value,
            ),
        ]
    )
    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL) as connection:
        stored = {
            str(r[0]) for r in connection.execute("SELECT decision_id FROM audit_event").fetchall()
        }
    assert str(capability_decision_id(allowed)) in stored


def test_wrong_role_appender_fails_closed(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    runtime, _ = engines
    check = AuditedCapabilityChecker(
        PostgresAuditAppender(runtime),  # runtime role: refused by the appender and the grants
        identity_harness.authenticate("a.admin"),
        validator=identity_harness.provider,
        clock=reference_clock.now,
    )
    with pytest.raises(CapabilityAuditUnavailable):
        check(tr.approved_registry(), tr.request())
    denied = check(tr.approved_registry(), tr.request(tenant_id=SYNTHETIC_TENANT_B))
    assert not denied.allowed
    assert rows() == []
