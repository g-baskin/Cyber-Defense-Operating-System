"""ENG-029 PostgreSQL integration: A01-A04 for the versioned AI inventory and snapshots."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import date, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from harness import TENANT_A, TENANT_B, FixedClock, IdentityHarness
from psycopg.rows import dict_row
from sqlalchemy import create_engine, insert, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError

from cdos.agents.registry import AgentRegistry
from cdos.agents.synthetic import COVERAGE_REVIEWER, synthetic_candidates, synthetic_registry
from cdos.ai_assurance.inventory import (
    AIAssetDeclaration,
    AIInventoryError,
    AIInventoryErrorCode,
    AssetKind,
    InventoryState,
    UnknownField,
)
from cdos.ai_assurance.service import AIInventoryService, parse_declaration
from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditedAuthorizationDenied, AuditService
from cdos.domain.identity import PrincipalContext
from cdos.evidence.models import (
    MAX_CONTENT_BYTES,
    EvidenceKind,
    EvidenceRef,
    canonical_json,
    verify_integrity,
)
from cdos.evidence.service import EvidenceService
from cdos.jobs.models import parse_job_submission
from cdos.jobs.service import JobService
from cdos.persistence.database import tenant_transaction
from cdos.persistence.schema import ai_asset_relation, ai_asset_version

AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TABLES = ("ai_asset", "ai_asset_version", "ai_asset_relation")
E = AIInventoryErrorCode

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not AUDIT_URL or not RUNTIME_URL or not ADMIN_URL,
        reason="PostgreSQL AI inventory integration URLs are not configured",
    ),
]


def admin_rows(query: str) -> list[dict[str, Any]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute(query).fetchall())  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def clean() -> Iterator[None]:
    assert ADMIN_URL is not None
    statement = (
        "TRUNCATE ai_asset_relation, ai_asset_version, ai_asset, evidence_record, job_run, "
        "audit_event"
    )
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(statement)
    yield
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(statement)


@pytest.fixture
def runtime_engine() -> Iterator[Engine]:
    assert RUNTIME_URL is not None
    engine = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=2, max_overflow=0)
    yield engine
    engine.dispose()


@pytest.fixture
def audit_engine() -> Iterator[Engine]:
    assert AUDIT_URL is not None
    engine = create_engine(AUDIT_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    yield engine
    engine.dispose()


def approved_registry() -> AgentRegistry:
    registry = synthetic_registry()
    for record in synthetic_candidates():
        registry.validate(record.kind, record.ref, "maintainer:validator", date(2026, 12, 16))
        registry.approve(record.kind, record.ref, "maintainer:reviewer", date(2026, 12, 16))
    return registry


class Env:
    def __init__(
        self, runtime: Engine, audit: Engine, ids: IdentityHarness, clock: FixedClock
    ) -> None:
        self.runtime, self.ids, self.clock = runtime, ids, clock
        self.audit = AuditService(PostgresAuditAppender(audit), clock=clock)
        self.service = AIInventoryService(
            engine=runtime,
            audit=self.audit,
            validator=ids.provider,
            clock=clock,
            registry=approved_registry(),
        )
        self.evidence = EvidenceService(
            runtime, audit=self.audit, validator=ids.provider, clock=clock
        )

    def p(self, key: str) -> PrincipalContext:
        return self.ids.authenticate(key, request_id=str(uuid4()))

    def job(self, key: str) -> UUID:
        start = self.clock.now() - timedelta(days=2)
        submission = parse_job_submission(
            {
                "job_type": "synthetic_noop",
                "idempotency_key": f"eng029-{uuid4().hex[:12]}",
                "parameters": {
                    "kind": "synthetic_noop",
                    "query": {
                        "source_id": "source-a",
                        "operation": "sample",
                        "interval": {
                            "start": start.isoformat(),
                            "end": (start + timedelta(days=1)).isoformat(),
                        },
                        "fields": ["time"],
                        "budget": {"max_rows": 10, "max_bytes": 1024, "deadline_seconds": 5},
                    },
                },
            }
        )
        jobs = JobService(
            self.runtime,
            validator=self.ids.provider,
            clock=self.clock,
            catalog_version="2026.12.15-1",
        )
        return jobs.submit(self.p(key), submission).job_id


@pytest.fixture
def env(
    runtime_engine: Engine,
    audit_engine: Engine,
    identity_harness: IdentityHarness,
    reference_clock: FixedClock,
) -> Env:
    return Env(runtime_engine, audit_engine, identity_harness, reference_clock)


def decl(kind: str = "use_case", **changes: Any) -> AIAssetDeclaration:
    data: dict[str, Any] = {
        "kind": kind,
        "display_name": f"Synthetic {kind}",
        "attributes": {"kind": kind},
    }
    data.update(changes)
    return parse_declaration(data)


def expect(code: AIInventoryErrorCode, call: Any) -> None:
    with pytest.raises(AIInventoryError) as raised:
        call()
    assert raised.value.code is code


def test_tables_force_rls_and_runtime_privileges(runtime_engine: Engine) -> None:
    rows = admin_rows(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
        "WHERE relname IN ('ai_asset','ai_asset_version','ai_asset_relation') ORDER BY relname"
    )
    assert [(r["relrowsecurity"], r["relforcerowsecurity"]) for r in rows] == [(True, True)] * 3
    privileges = {
        (r["t"], r["p"])
        for r in admin_rows(
            "SELECT t, p FROM unnest(ARRAY['ai_asset','ai_asset_version','ai_asset_relation']) t "
            "CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES',"
            "'TRIGGER']) p WHERE has_table_privilege('cdos_runtime', t, p)"
        )
    }
    assert privileges == {(t, p) for t in TABLES for p in ("SELECT", "INSERT")}
    audit_privileges = admin_rows(
        "SELECT t FROM unnest(ARRAY['ai_asset','ai_asset_version','ai_asset_relation']) t "
        "WHERE has_table_privilege('cdos_audit_append', t, 'SELECT')"
    )
    assert audit_privileges == []


def test_a01_register_scope_owner_unknown_and_shadow(env: Env) -> None:
    admin = env.p("a.admin")
    shadow = env.service.register(admin, decl(inventory_state="shadow"))
    assert shadow.inventory_state is InventoryState.SHADOW
    assert UnknownField.OWNER in shadow.unknowns and shadow.owner_ref is None
    expect(
        E.DECLARED_REQUIRES_OWNER,
        lambda: env.service.register(admin, decl(inventory_state="declared")),
    )
    system = env.service.register(
        admin,
        decl(
            "ai_system",
            inventory_state="declared",
            owner_ref="team:secops",
            purpose="Synthetic AI triage platform for evaluation.",
            data_classes=["security_telemetry", "internal"],
            risk_tier="moderate",
            lifecycle="evaluation",
            agent_definition_ids=[COVERAGE_REVIEWER.definition_id],
        ),
    )
    assert system.unknowns == ()
    use_case = env.service.register(
        admin,
        decl(relations=[{"relation": "part_of", "target_asset_id": str(system.asset_id)}]),
    )
    assert env.service.get(env.p("a.analyst"), use_case.asset_id).relations == use_case.relations
    expect(
        E.RELATION_NOT_ALLOWED,
        lambda: env.service.register(
            admin,
            decl(
                "provider",
                relations=[{"relation": "part_of", "target_asset_id": str(system.asset_id)}],
            ),
        ),
    )
    expect(
        E.UNRESOLVED_REGISTRY_REFERENCE,
        lambda: env.service.register(admin, decl(tool_definition_ids=["ghost-tool"])),
    )
    page = env.service.list(env.p("a.analyst"), kind=AssetKind.USE_CASE)
    assert {r.asset_id for r in page.items} == {shadow.asset_id, use_case.asset_id}
    with pytest.raises(AuditedAuthorizationDenied):
        env.service.register(env.p("a.analyst"), decl())


def test_a01_cross_tenant_denied_in_service_and_database(env: Env, runtime_engine: Engine) -> None:
    system_a = env.service.register(env.p("a.admin"), decl("ai_system"))
    b = env.p("b.admin")
    expect(E.ASSET_NOT_FOUND, lambda: env.service.get(b, system_a.asset_id))
    expect(E.ASSET_NOT_FOUND, lambda: env.service.history(b, system_a.asset_id))
    expect(
        E.ASSET_NOT_FOUND,
        lambda: env.service.update(b, system_a.asset_id, decl("ai_system"), expected_version=1),
    )
    expect(
        E.TARGET_NOT_FOUND,
        lambda: env.service.register(
            b, decl(relations=[{"relation": "part_of", "target_asset_id": str(system_a.asset_id)}])
        ),
    )
    # Tenant B's agent scope excludes it: registry reference unresolved for tenant B.
    expect(
        E.UNRESOLVED_REGISTRY_REFERENCE,
        lambda: env.service.register(
            b, decl(agent_definition_ids=[COVERAGE_REVIEWER.definition_id])
        ),
    )
    assert env.service.list(b).items == ()
    use_b = env.service.register(b, decl())
    tenant_b = TENANT_B.tenant_id
    # Composite FK: a tenant-B relation cannot reference a tenant-A asset.
    with tenant_transaction(runtime_engine, tenant_b) as connection, pytest.raises(DBAPIError):
        connection.execute(
            insert(ai_asset_relation).values(
                tenant_id=tenant_b,
                asset_id=use_b.asset_id,
                version=1,
                relation="part_of",
                target_asset_id=system_a.asset_id,
            )
        )
    # RLS WITH CHECK: tenant B context cannot write a tenant-A row.
    with tenant_transaction(runtime_engine, tenant_b) as connection, pytest.raises(DBAPIError):
        connection.execute(
            insert(ai_asset_relation).values(
                tenant_id=TENANT_A.tenant_id,
                asset_id=system_a.asset_id,
                version=1,
                relation="part_of",
                target_asset_id=system_a.asset_id,
            )
        )
    with tenant_transaction(runtime_engine, tenant_b) as connection:
        assert connection.execute(text("SELECT count(*) FROM ai_asset_version")).scalar() == 1


def test_a02_versions_append_only_and_preserved(env: Env, runtime_engine: Engine) -> None:
    admin = env.p("a.admin")
    v1 = env.service.register(admin, decl("model", attributes={"kind": "model", "revision": "r1"}))
    v2 = env.service.update(
        admin,
        v1.asset_id,
        decl("model", owner_ref="team:ml", attributes={"kind": "model", "revision": "r2"}),
        expected_version=1,
    )
    assert v2.version == 2 and v2.content_digest != v1.content_digest
    expect(
        E.VERSION_CONFLICT,
        lambda: env.service.update(admin, v1.asset_id, decl("model"), expected_version=1),
    )
    expect(
        E.NO_CHANGE,
        lambda: env.service.update(
            admin,
            v1.asset_id,
            decl("model", owner_ref="team:ml", attributes={"kind": "model", "revision": "r2"}),
            expected_version=2,
        ),
    )
    expect(
        E.KIND_MISMATCH, lambda: env.service.update(admin, v1.asset_id, decl(), expected_version=2)
    )
    history = env.service.history(env.p("a.analyst"), v1.asset_id)
    assert [h.version for h in history] == [1, 2]
    assert history[0] == v1 and history[1] == v2
    assert env.service.get(admin, v1.asset_id).version == 2
    assert env.service.get(admin, v1.asset_id, version=1).attributes["revision"] == "r1"
    tenant = TENANT_A.tenant_id
    with tenant_transaction(runtime_engine, tenant) as connection, pytest.raises(DBAPIError):
        connection.execute(update(ai_asset_version).values(display_name="changed"))
    with tenant_transaction(runtime_engine, tenant) as connection, pytest.raises(DBAPIError):
        connection.execute(text("DELETE FROM ai_asset_version"))
    with tenant_transaction(runtime_engine, tenant) as connection, pytest.raises(DBAPIError):
        connection.execute(text("UPDATE ai_asset SET current_version = 1"))
    assert [h.version for h in env.service.history(admin, v1.asset_id)] == [1, 2]


def test_a03_database_rejects_sensitive_attributes_and_hidden_unknowns(
    env: Env, runtime_engine: Engine
) -> None:
    record = env.service.register(env.p("a.admin"), decl())
    row = record.model_dump(mode="json", exclude={"relations"})
    row.update(
        version=2,
        tenant_id=record.tenant_id,
        asset_id=record.asset_id,
        recorded_by=record.recorded_by,
        request_id=record.request_id,
        recorded_at=record.recorded_at,
    )
    for bad in (
        {"attributes": {"kind": "use_case", "raw_prompt": "x"}},
        {"attributes": {"kind": "use_case", "chain_of_thought": "x"}},
        {"unknowns": []},  # owner/purpose missing but not declared unknown
        {"inventory_state": "declared"},  # declared without an owner
    ):
        with tenant_transaction(runtime_engine, record.tenant_id) as connection:
            with pytest.raises(DBAPIError):
                connection.execute(insert(ai_asset_version).values(**(row | bad)))


def test_a04_model_requested_mutation_denied_and_audited(env: Env) -> None:
    admin = env.p("a.admin")
    with pytest.raises(AuditedAuthorizationDenied):
        env.service.register(admin, decl(), model_requested=True)
    existing = env.service.register(admin, decl())
    with pytest.raises(AuditedAuthorizationDenied):
        env.service.update(
            admin,
            existing.asset_id,
            decl(owner_ref="team:x"),
            expected_version=1,
            model_requested=True,
        )
    rows = admin_rows("SELECT phase, result, reason, resource_type FROM audit_event")
    denials = [r for r in rows if r["reason"] == "model_execution_disabled"]
    assert len(denials) == 2 and all(r["resource_type"] == "ai_inventory" for r in denials)
    assert [h.version for h in env.service.history(admin, existing.asset_id)] == [1]


def test_snapshot_sealed_as_ai_inventory_snapshot(env: Env) -> None:
    admin = env.p("a.admin")
    env.service.register(admin, decl(purpose="Confidential purpose line kept out of evidence."))
    env.service.register(admin, decl("provider", inventory_state="shadow"))
    job_id = env.job("a.admin")
    start = env.clock.now() - timedelta(days=1)
    sealed = env.service.snapshot(
        admin, env.evidence, job_id=job_id, window_start=start, window_end=env.clock.now()
    )
    assert sealed.kind is EvidenceKind.AI_INVENTORY_SNAPSHOT and verify_integrity(sealed)
    assert sealed.content["asset_count"] == 2 and sealed.content["unknown_or_shadow_count"] == 2
    assert "Confidential purpose" not in str(sealed.content)
    read = env.evidence.read(
        env.p("a.analyst"), EvidenceRef(tenant_id=sealed.tenant_id, evidence_id=sealed.evidence_id)
    )
    assert read.record_digest == sealed.record_digest


def test_relation_insert_into_committed_version_rejected(env: Env, runtime_engine: Engine) -> None:
    admin = env.p("a.admin")
    model = env.service.register(admin, decl("model"))
    other = env.service.register(admin, decl("model"))
    use_case = env.service.register(
        admin, decl(relations=[{"relation": "uses_model", "target_asset_id": str(model.asset_id)}])
    )
    v2 = env.service.update(admin, use_case.asset_id, decl(owner_ref="team:x"), expected_version=1)
    tenant = TENANT_A.tenant_id
    for version in (1, v2.version):
        with tenant_transaction(runtime_engine, tenant) as connection, pytest.raises(DBAPIError):
            connection.execute(
                insert(ai_asset_relation).values(
                    tenant_id=tenant,
                    asset_id=use_case.asset_id,
                    version=version,
                    relation="uses_model",
                    target_asset_id=other.asset_id,
                )
            )
    history = env.service.history(admin, use_case.asset_id)
    assert [len(h.relations) for h in history] == [1, 0]
    # The service path still writes relations together with a new version.
    v3 = env.service.update(
        admin,
        use_case.asset_id,
        decl(relations=[{"relation": "uses_model", "target_asset_id": str(other.asset_id)}]),
        expected_version=2,
    )
    assert env.service.get(admin, use_case.asset_id, version=3).relations == v3.relations


def test_snapshot_size_bounded_for_relation_heavy_inventory(env: Env) -> None:
    admin = env.p("a.admin")
    models = [env.service.register(admin, decl("model")) for _ in range(20)]
    relations = [{"relation": "uses_model", "target_asset_id": str(m.asset_id)} for m in models]
    for _ in range(20):
        env.service.register(admin, decl(relations=relations))
    job_id = env.job("a.admin")
    sealed = env.service.snapshot(
        admin,
        env.evidence,
        job_id=job_id,
        window_start=env.clock.now() - timedelta(days=1),
        window_end=env.clock.now(),
    )
    content = sealed.content
    assert verify_integrity(sealed) and content["truncated"] is True
    assert len(canonical_json(content)) <= MAX_CONTENT_BYTES
    assert content["asset_count"] + content["omitted_for_size_count"] == 40
    assert content["more_available"] is False
