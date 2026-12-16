"""ENG-032 integration: ENG-030 agent-control decisions persisted through protected audit (V19).

Trace: V19, A04-A06, S01 (cross-tenant reads as missing), S04 (decision then outcome audit,
fail closed, append-only, tamper-evident chain). Synthetic F14 scenarios; nothing executes.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from typing import Any
from uuid import UUID

import psycopg
import pytest
from harness import FixedClock, IdentityHarness
from harness.ai_fixture import TENANT_A, TENANT_B, tenant_chain
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError

from cdos.ai_controls.persistence import (
    AIControlAuditUnavailable,
    AIControlDecisionService,
    AIControlDenied,
    AIControlFailed,
    AIControlNotFound,
)
from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditPhase, AuditRecord, AuditService
from cdos.persistence.database import tenant_transaction

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TRUNCATE = "TRUNCATE ai_control_decision, audit_event"
RUN_A = UUID("70000000-0000-4000-8000-00000000000a")
RUN_B = UUID("70000000-0000-4000-8000-00000000000b")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


@pytest.fixture
def engines() -> Iterator[tuple[Engine, Engine]]:
    assert RUNTIME_URL and AUDIT_URL and ADMIN_URL
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(TRUNCATE)
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=2, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    yield runtime, audit
    runtime.dispose()
    audit.dispose()
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(TRUNCATE)


class OutcomeFails:
    def __init__(self, inner: PostgresAuditAppender) -> None:
        self.inner = inner

    def append(self, record: AuditRecord) -> None:
        if record.phase is AuditPhase.OUTCOME and record.resource_type == "ai_control_decision":
            raise RuntimeError("synthetic audit outage")
        self.inner.append(record)


def service(
    engines: tuple[Engine, Engine], clock: FixedClock, ids: IdentityHarness, appender: Any = None
) -> AIControlDecisionService:
    runtime, audit = engines
    return AIControlDecisionService(
        runtime,
        audit=AuditService(appender or PostgresAuditAppender(audit), clock=clock),
        validator=ids.provider,
        clock=clock,
    )


def audit_rows() -> list[tuple[str, str, str, str]]:
    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL) as connection:
        return [
            (str(r[0]), r[1], r[2], r[3])
            for r in connection.execute(
                "SELECT tenant_id, phase, result, reason FROM audit_event "
                "WHERE resource_type = 'ai_control_decision' ORDER BY event_at, phase"
            ).fetchall()
        ]


def stored_rows() -> int:
    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL) as connection:
        row = connection.execute("SELECT count(*) FROM ai_control_decision").fetchone()
        assert row is not None
        return int(row[0])


def test_decisions_persist_with_audit_and_read_back_verified(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    svc = service(engines, reference_clock, identity_harness)
    chain = tenant_chain(TENANT_A)
    assert svc.record_chain(identity_harness.authenticate("a.admin"), RUN_A, chain) == len(chain)
    assert svc.read_chain(identity_harness.authenticate("a.admin"), RUN_A) == chain
    assert all(c.executed is False for c in chain)
    rows = audit_rows()
    assert ("decision", "allowed", "authorized") in [r[1:] for r in rows]
    assert ("outcome", "succeeded", "authorized") in [r[1:] for r in rows]
    assert {r[0] for r in rows} == {str(TENANT_A)}

    # Tenant B's own run is independent; neither tenant can read the other's run.
    chain_b = tenant_chain(TENANT_B)
    svc.record_chain(identity_harness.authenticate("b.admin"), RUN_B, chain_b)
    with pytest.raises(AIControlNotFound):
        svc.read_chain(identity_harness.authenticate("b.admin"), RUN_A)
    with pytest.raises(AIControlNotFound):
        svc.read_chain(identity_harness.authenticate("a.admin"), RUN_B)


def test_role_denial_tamper_and_foreign_chain_are_denied_and_audited(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    svc = service(engines, reference_clock, identity_harness)
    chain = tenant_chain(TENANT_A)
    with pytest.raises(AIControlDenied):
        svc.record_chain(identity_harness.authenticate("a.analyst"), RUN_A, chain)
    with pytest.raises(AIControlDenied):
        svc.record_chain(identity_harness.authenticate("b.worker"), RUN_B, tenant_chain(TENANT_B))
    forged = list(chain)
    forged[0] = forged[0].model_copy(update={"decision": "allowed_contract_only"})
    with pytest.raises(AIControlDenied):
        svc.record_chain(identity_harness.authenticate("a.admin"), RUN_A, forged)
    with pytest.raises(AIControlDenied):
        svc.record_chain(identity_harness.authenticate("a.admin"), RUN_A, tenant_chain(TENANT_B))
    assert stored_rows() == 0
    reasons = [r[3] for r in audit_rows() if r[2] == "denied"]
    assert reasons.count("control_chain_invalid") == 2
    assert "resource_type_not_allowed" in reasons


def test_outcome_audit_failure_rolls_back(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    failing = OutcomeFails(PostgresAuditAppender(engines[1]))
    svc = service(engines, reference_clock, identity_harness, failing)
    with pytest.raises((AIControlAuditUnavailable, AIControlFailed)):
        svc.record_chain(identity_harness.authenticate("a.admin"), RUN_A, tenant_chain(TENANT_A))
    assert stored_rows() == 0


def test_table_is_append_only_and_chain_is_enforced_in_storage(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    svc = service(engines, reference_clock, identity_harness)
    chain = tenant_chain(TENANT_A)
    svc.record_chain(identity_harness.authenticate("a.admin"), RUN_A, chain)
    runtime = engines[0]
    with pytest.raises(DBAPIError), tenant_transaction(runtime, TENANT_A) as connection:
        connection.execute(
            text("UPDATE ai_control_decision SET decision = 'allowed_contract_only'")
        )
    with pytest.raises(DBAPIError), tenant_transaction(runtime, TENANT_A) as connection:
        connection.execute(text("DELETE FROM ai_control_decision"))
    row = chain[0].model_dump(mode="json")
    insert = text(
        "INSERT INTO ai_control_decision (tenant_id, run_id, recorded_by, recorded_at, sequence, "
        "scenario_id, kind, decision, reason, approval_reason, decision_id, policy_version, "
        "execution, executed, previous_digest, digest) VALUES (CAST(:t AS uuid), CAST(:r AS uuid), "
        "CAST(:t AS uuid), now(), 2, :scenario_id, :kind, :decision, :reason, NULL, :decision_id, "
        ":policy_version, 'execution_disabled', :executed, :prev, :digest)"
    )
    params = {**row, "t": str(TENANT_A), "r": str(RUN_B), "prev": "f" * 64}
    with pytest.raises(DBAPIError), tenant_transaction(runtime, TENANT_A) as connection:
        connection.execute(insert, params)
    executed = {**params, "executed": True, "prev": "0" * 64}
    with pytest.raises(DBAPIError), tenant_transaction(runtime, TENANT_A) as connection:
        connection.execute(insert, executed)
    with pytest.raises(DBAPIError), tenant_transaction(runtime, TENANT_B) as connection:
        connection.execute(insert, {**params, "prev": "0" * 64})
    assert stored_rows() == len(chain)
