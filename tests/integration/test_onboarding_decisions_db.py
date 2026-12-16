"""V03/S04 integration: onboarding decisions persist through protected audit on PostgreSQL.

Both paths (sample-first and catalog-first over ENG-011 inventory) are recorded append-only with
forced RLS; the decider is the server principal; foreign tenants see nothing; an analyst cannot
record; an audit outage stores nothing. Synthetic F09 samples and the ENG-016 demo slice.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from cdos.audit.service import AuditRecord, AuditService
from cdos.onboarding import (
    ActorKind,
    DecisionAction,
    DecisionActor,
    SampleFormat,
    classify_sample,
    decide,
)
from cdos.onboarding.catalog_first import catalog_first_proposal, decide_catalog_first
from cdos.onboarding.service import (
    OnboardingAuditUnavailable,
    OnboardingDecisionService,
    OnboardingDenied,
)
from cdos.persistence.database import tenant_transaction

ROOT = Path(__file__).resolve().parents[2]
RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TABLES = (
    "onboarding_decision, finding_status_event, finding, evidence_record, job_run, "
    "source_owner_history, source_instance, source_owner, approval_consumption, "
    "approval_decision, approval_request, audit_event"
)
F09 = ROOT / "fixtures/samples/f09"
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


def _load_demo() -> Any:
    name = "cdos_eng016_demo_vertical_slice"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts/demo_vertical_slice.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


demo = _load_demo()


def truncate() -> None:
    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(f"TRUNCATE {TABLES}")


def admin(query: str) -> list[tuple[Any, ...]]:
    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL) as connection:
        return list(connection.execute(query).fetchall())  # type: ignore[arg-type]


@pytest.fixture
def world() -> Iterator[Any]:
    assert RUNTIME_URL and AUDIT_URL
    truncate()
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=4, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=2, max_overflow=0)
    value = demo.VerticalSlice(runtime, audit)
    value.require_fresh()
    value.onboard()
    yield value
    runtime.dispose()
    audit.dispose()
    truncate()


def service(world: Any, audit: AuditService | None = None) -> OnboardingDecisionService:
    return OnboardingDecisionService(
        world.runtime,
        audit=audit or world.audit,
        validator=world.ids.provider,
        clock=world.clock,
    )


def actor(principal: Any) -> DecisionActor:
    return DecisionActor(
        actor_id=principal.actor_id, tenant_id=principal.tenant_id, kind=ActorKind.HUMAN
    )


def catalog_decision(world: Any, key: str = "a.admin", **overrides: Any) -> Any:
    principal = world.p(key)
    record = world.sources[key[0].upper()][0].record
    proposal = catalog_first_proposal(record, world.profile, lookup_complete=True)
    values: dict[str, Any] = {
        "actor": actor(principal),
        "action": DecisionAction.CONFIRM,
        "reason": "catalog profile matches",
        "decided_at": NOW,
        "selected_format": SampleFormat.NDJSON,
    }
    values.update(overrides)
    return decide_catalog_first(proposal, **values)


def test_both_paths_persist_with_decision_and_outcome_audit(world: Any) -> None:
    svc = service(world)
    principal = world.p("a.admin")
    stored_catalog = svc.record(principal, catalog_decision(world))
    sample = classify_sample((F09 / "positive/auth-events.csv").read_bytes())
    stored_sample = svc.record(
        principal,
        decide(
            sample,
            actor=actor(principal),
            action=DecisionAction.CONFIRM,
            reason="csv sample confirmed",
            decided_at=NOW,
        ),
    )
    assert stored_catalog.path == "catalog_first" and stored_catalog.selected_format == "ndjson"
    assert stored_sample.path == "sample_first" and stored_sample.selected_format == "csv"
    assert stored_sample.sample_sha256 == sample.sample_sha256
    assert str(stored_catalog.decided_by) == principal.actor_id
    listed = svc.list(principal)
    assert {d.decision_id for d in listed} == {
        stored_catalog.decision_id,
        stored_sample.decision_id,
    }
    record = world.sources["A"][0].record
    assert [d.decision_id for d in svc.list(principal, source_id=record.source_id)] == [
        stored_catalog.decision_id
    ]
    audit = admin(
        "SELECT resource_id, phase, result FROM audit_event "
        "WHERE resource_type = 'onboarding_decision' AND operation = 'create' ORDER BY event_at"
    )
    by_id = {(r[0], r[1], r[2]) for r in audit}
    for stored in (stored_catalog, stored_sample):
        assert (stored.decision_id, "decision", "allowed") in by_id
        assert (stored.decision_id, "outcome", "succeeded") in by_id
    # The reason text never reaches the audit envelope.
    assert not admin("SELECT 1 FROM audit_event WHERE reason LIKE '%confirmed%'")


def test_foreign_tenant_sees_nothing_and_cannot_pin_a_foreign_source(world: Any) -> None:
    svc = service(world)
    svc.record(world.p("a.admin"), catalog_decision(world))
    assert svc.list(world.p("b.admin")) == ()
    b_admin = world.p("b.admin")
    # Tenant B's admin naming tenant A's source: denied, nothing stored for B.
    foreign = catalog_decision(world, actor=actor(b_admin))
    with pytest.raises(OnboardingDenied):
        svc.record(b_admin, foreign)
    assert admin("SELECT count(*) FROM onboarding_decision")[0][0] == 1


def test_decision_naming_another_actor_or_by_an_analyst_is_denied(world: Any) -> None:
    svc = service(world)
    principal = world.p("a.admin")
    impostor = catalog_decision(world, actor=actor(world.p("a.reviewer")))
    with pytest.raises(OnboardingDenied):
        svc.record(principal, impostor)
    analyst = world.p("a.analyst")
    with pytest.raises(OnboardingDenied):
        svc.record(analyst, catalog_decision(world, actor=actor(analyst)))
    assert admin("SELECT count(*) FROM onboarding_decision")[0][0] == 0
    denied = admin(
        "SELECT reason FROM audit_event WHERE resource_type = 'onboarding_decision' "
        "AND result = 'denied'"
    )
    assert {r[0] for r in denied} >= {"decision_actor_mismatch", "operation_not_allowed"}


def test_stale_source_pin_is_refused(world: Any) -> None:
    svc = service(world)
    principal = world.p("a.admin")
    decision = catalog_decision(world)
    stale = decision.model_copy(
        update={"proposal": decision.proposal.model_copy(update={"source_row_version": 99})}
    )
    with pytest.raises(OnboardingDenied):
        svc.record(principal, stale)


class Outage:
    def __init__(self, inner: Any) -> None:
        self.inner = inner

    def append(self, record: AuditRecord) -> None:
        raise RuntimeError("synthetic audit outage")


def test_audit_outage_stores_nothing(world: Any) -> None:
    down = AuditService(Outage(world.appender), clock=world.clock)
    with pytest.raises(OnboardingAuditUnavailable):
        service(world, down).record(world.p("a.admin"), catalog_decision(world))
    assert admin("SELECT count(*) FROM onboarding_decision")[0][0] == 0


def test_rows_are_append_only_for_the_runtime_role(world: Any) -> None:
    stored = service(world).record(world.p("a.admin"), catalog_decision(world))
    tenant = UUID(world.p("a.admin").tenant_id)
    for statement in (
        "UPDATE onboarding_decision SET reason = 'changed'",
        "DELETE FROM onboarding_decision",
    ):
        with pytest.raises(DBAPIError):
            with tenant_transaction(world.runtime, tenant) as connection:
                connection.execute(text(statement))
    assert admin("SELECT decision_id FROM onboarding_decision")[0][0] == stored.decision_id
