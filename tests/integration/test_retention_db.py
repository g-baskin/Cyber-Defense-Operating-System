"""ENG-024 integration: retention policies, holds, disposition, tombstones and export.

Trace: S05a/b/c (records lifecycle, hold/deletion conflict, scoped export), S12a/d (restricted
scope, unauthorized export), S01 (cross-tenant), S04 (audit in the same transaction); TM-02,
TM-13, TM-14; POL-02, POL-04, POL-08, POL-10; REG-05, REG-12. Synthetic records only.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import DBAPIError

from cdos.agents.synthetic import SYNTHETIC_TENANT_A, SYNTHETIC_TENANT_B
from cdos.audit.service import AuditRecord
from cdos.domain.identity import PrincipalContext, Role
from cdos.evidence.models import (
    Classification,
    EvidenceKind,
    RedactionState,
    RetentionClass,
    SealedEvidence,
    compute_record_digest,
    sha256_hex,
)
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    TenantMembership,
)
from cdos.persistence.database import tenant_transaction
from cdos.retention.models import (
    DispositionRequest,
    DispositionStatus,
    ExportSelection,
    HoldReason,
    HoldRequest,
    HoldScope,
    ItemOutcome,
    PlanRequest,
    RecordClass,
    ReleaseReason,
    RetentionPolicyDraft,
    verify_tombstone,
)
from cdos.retention.service import (
    PostgresRetentionAuditWriter,
    RetentionAuditUnavailable,
    RetentionDenied,
    RetentionService,
    load_tombstones,
    policy_lock_key,
)
from cdos.settings import Settings

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TA, TB = UUID(SYNTHETIC_TENANT_A), UUID(SYNTHETIC_TENANT_B)
NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
PURPOSE = "synthetic telemetry assessment"
TABLES = (
    "disposition_tombstone, legal_hold_event, legal_hold, retention_policy_approval, "
    "retention_policy, evidence_record, audit_event"
)
RETENTION_TABLES = (
    "retention_policy",
    "retention_policy_approval",
    "legal_hold",
    "legal_hold_event",
    "disposition_tombstone",
)
AO = RecordClass.EVIDENCE_ASSESSMENT_OUTPUT

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not ADMIN_URL, reason="PostgreSQL integration URLs are not configured"
    ),
]

SPECS: dict[str, tuple[UUID, frozenset[Role]]] = {
    "custodian": (TA, frozenset({Role.RECORDS_CUSTODIAN})),
    "custodian2": (TA, frozenset({Role.RECORDS_CUSTODIAN})),
    "admin": (TA, frozenset({Role.FIXTURE_TENANT_ADMIN})),
    "analyst": (TA, frozenset({Role.ANALYST})),
    "worker_custodian": (TA, frozenset({Role.RECORDS_CUSTODIAN, Role.RUNTIME_WORKER})),
    "b_custodian": (TB, frozenset({Role.RECORDS_CUSTODIAN})),
    "b_admin": (TB, frozenset({Role.FIXTURE_TENANT_ADMIN})),
}


class Ids:
    def __init__(self) -> None:
        actors, memberships, sessions = [], [], []
        self.credentials: dict[str, str] = {}
        for key, (tenant, roles) in SPECS.items():
            actor_id, membership_id, session_id = map(str, (uuid4(), uuid4(), uuid4()))
            credential = f"synthetic-eng024-{key}-credential-{uuid4().hex}"
            actors.append(Actor(actor_id=actor_id))
            memberships.append(
                TenantMembership(
                    membership_id=membership_id,
                    actor_id=actor_id,
                    tenant_id=str(tenant),
                    roles=roles,
                    allowed_purposes=frozenset({PURPOSE}),
                )
            )
            sessions.append(
                DevelopmentSession.from_credential(
                    credential=credential,
                    session_id=session_id,
                    actor_id=actor_id,
                    membership_id=membership_id,
                    membership_version=1,
                    issued_at=NOW - timedelta(minutes=1),
                    expires_at=NOW + timedelta(days=3),
                )
            )
            self.credentials[key] = credential
        self.provider = DevelopmentIdentityProvider(
            Settings(),
            actors=tuple(actors),
            memberships=tuple(memberships),
            sessions=tuple(sessions),
        )

    def __call__(self, key: str) -> PrincipalContext:
        return self.provider.authenticate(
            credential=self.credentials[key],
            required_purpose=PURPOSE,
            request_id=str(uuid4()),
            now=NOW,
        )


def admin(sql: str, params: Any = None) -> list[dict[str, Any]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, autocommit=True, row_factory=dict_row) as connection:
        cursor = connection.execute(sql, params)
        return list(cursor.fetchall()) if cursor.description else []


@pytest.fixture(autouse=True)
def clean() -> Iterator[None]:
    admin(f"TRUNCATE {TABLES}")
    yield
    admin(f"TRUNCATE {TABLES}")


@pytest.fixture
def engine() -> Iterator[Engine]:
    assert RUNTIME_URL is not None
    value = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=4, max_overflow=2)
    yield value
    value.dispose()


@pytest.fixture
def ids() -> Ids:
    return Ids()


def service(engine: Engine, ids: Ids, writer: Any = None) -> RetentionService:
    return RetentionService(engine, validator=ids.provider, clock=lambda: NOW, audit_writer=writer)


def seed(
    tenant: UUID = TA,
    *,
    kind: EvidenceKind = EvidenceKind.ASSESSMENT_OUTPUT,
    classification: Classification = Classification.INTERNAL,
    age_days: int = 400,
    legal_hold: bool = False,
    job_id: UUID | None = None,
) -> SealedEvidence:
    """Insert a synthetic sealed record directly (admin), with valid digests."""
    sealed_at = NOW - timedelta(days=age_days)
    content = {"summary": "synthetic-eng024", "count": 3}
    values: dict[str, Any] = {
        "tenant_id": tenant,
        "evidence_id": uuid4(),
        "version": 1,
        "supersedes_id": None,
        "kind": kind,
        "classification": classification,
        "job_id": job_id or uuid4(),
        "profile_version": "p1",
        "mapping_version": "m1",
        "schema_version": "s1",
        "source_ref": "synthetic:eng024",
        "window_start": sealed_at - timedelta(hours=2),
        "window_end": sealed_at - timedelta(hours=1),
        "redaction_state": RedactionState.NOT_REDACTED,
        "redaction_ruleset": None,
        "redactions": (),
        "legal_hold": legal_hold,
        "retention_class": RetentionClass.EVAL_30D,
        "content": content,
        "content_digest": sha256_hex(content),
        "sealed_by": uuid4(),
        "sealed_at": sealed_at,
        "record_digest": "0" * 64,
    }
    unsigned = SealedEvidence.model_validate(values)
    record = unsigned.model_copy(update={"record_digest": compute_record_digest(unsigned.label())})
    row = record.model_dump(mode="json")
    row["content"], row["redactions"] = Jsonb(record.content), Jsonb([])
    columns = ", ".join(row)
    placeholders = ", ".join(f"%({key})s" for key in row)
    admin(f"INSERT INTO evidence_record ({columns}) VALUES ({placeholders})", row)  # noqa: S608
    return record


def approve(
    svc: RetentionService, ids: Ids, record_class: RecordClass = AO, days: int = 60
) -> None:
    policy = svc.propose_policy(
        ids("custodian"),
        RetentionPolicyDraft(tenant_id=TA, record_class=record_class, retention_days=days),
    )
    svc.approve_policy(
        ids("custodian2"),
        tenant_id=TA,
        record_class=record_class,
        version=policy.version,
        policy_digest=policy.policy_digest,
    )


def hold(svc: RetentionService, ids: Ids, key: str = "custodian", tenant: UUID = TA, **scope: Any):  # type: ignore[no-untyped-def]
    return svc.place_hold(
        ids(key),
        HoldRequest(
            tenant_id=tenant,
            scope=HoldScope(**scope),
            reason=HoldReason.INVESTIGATION,
            matter_ref="synthetic-matter-001",
        ),
    )


def execute(
    svc: RetentionService, ids: Ids, *evidence_ids: UUID, key: str = "custodian", tenant: UUID = TA
):  # type: ignore[no-untyped-def]
    return svc.execute_disposition(
        ids(key), DispositionRequest(tenant_id=tenant, evidence_ids=evidence_ids)
    )


def exists(evidence_id: UUID) -> bool:
    return bool(admin("SELECT 1 FROM evidence_record WHERE evidence_id = %s", (evidence_id,)))


def audit_reasons() -> list[tuple[str, str, str]]:
    return [
        (r["operation"], r["result"], r["reason"])
        for r in admin("SELECT operation, result, reason FROM audit_event ORDER BY event_at")
    ]


# ------------------------------------------------------------------------- hold vs deletion


def test_hold_blocks_deletion_and_release_allows_it(engine: Engine, ids: Ids) -> None:
    svc = service(engine, ids)
    held, free, flagged, unknown = (
        seed(),
        seed(),
        seed(legal_hold=True),
        seed(kind=EvidenceKind.REPORT),
    )
    young = seed(age_days=10)
    approve(svc, ids)
    placed = hold(svc, ids, evidence_ids=(held.evidence_id,))
    plan = svc.plan_disposition(ids("custodian"), PlanRequest(tenant_id=TA))
    status = {item.evidence_id: item.status for item in plan.items}
    assert status == {
        held.evidence_id: DispositionStatus.HELD,
        free.evidence_id: DispositionStatus.ELIGIBLE,
        flagged.evidence_id: DispositionStatus.HELD,
        unknown.evidence_id: DispositionStatus.UNKNOWN_CLASS,
        young.evidence_id: DispositionStatus.NOT_YET_ELIGIBLE,
    }
    assert plan.plan_digest == plan.recompute_digest()
    assert all(exists(r.evidence_id) for r in (held, free, flagged, unknown, young))  # dry run

    ids_all = tuple(r.evidence_id for r in (held, free, flagged, unknown, young))
    result = execute(svc, ids, *ids_all)
    outcomes = dict(result.outcomes)
    assert outcomes[held.evidence_id] is ItemOutcome.HELD
    assert outcomes[flagged.evidence_id] is ItemOutcome.HELD
    assert outcomes[unknown.evidence_id] is ItemOutcome.UNKNOWN_CLASS
    assert outcomes[young.evidence_id] is ItemOutcome.NOT_YET_ELIGIBLE
    assert outcomes[free.evidence_id] is ItemOutcome.DISPOSED
    assert not exists(free.evidence_id)
    assert all(exists(r.evidence_id) for r in (held, flagged, unknown, young))
    assert ("disposition_execute", "denied", "legal_hold_active") in audit_reasons()
    assert ("disposition_execute", "succeeded", "evidence_disposed") in audit_reasons()

    # Even a superuser cannot delete without a tombstone, or a tombstoned-but-held record.
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        admin("DELETE FROM evidence_record WHERE evidence_id = %s", (held.evidence_id,))

    svc.release_hold(
        ids("custodian"), tenant_id=TA, hold_id=placed.hold_id, reason=ReleaseReason.MATTER_CLOSED
    )
    with pytest.raises(RetentionDenied) as again:
        svc.release_hold(
            ids("custodian"),
            tenant_id=TA,
            hold_id=placed.hold_id,
            reason=ReleaseReason.MATTER_CLOSED,
        )
    assert again.value.reason == "hold_already_released"
    assert dict(execute(svc, ids, held.evidence_id).outcomes) == {
        held.evidence_id: ItemOutcome.DISPOSED
    }


def test_query_scoped_hold_covers_matching_and_later_records(engine: Engine, ids: Ids) -> None:
    svc = service(engine, ids)
    job = uuid4()
    first, other = seed(job_id=job), seed()
    approve(svc, ids)
    hold(svc, ids, job_id=job)
    later = seed(job_id=job)  # sealed after the hold: still covered by the query scope
    outcomes = dict(
        execute(svc, ids, first.evidence_id, other.evidence_id, later.evidence_id).outcomes
    )
    assert outcomes == {
        first.evidence_id: ItemOutcome.HELD,
        other.evidence_id: ItemOutcome.DISPOSED,
        later.evidence_id: ItemOutcome.HELD,
    }


def test_hold_placed_after_plan_wins(engine: Engine, ids: Ids) -> None:
    svc = service(engine, ids)
    record = seed()
    approve(svc, ids)
    plan = svc.plan_disposition(ids("custodian"), PlanRequest(tenant_id=TA))
    assert plan.items[0].status is DispositionStatus.ELIGIBLE
    hold(svc, ids, evidence_ids=(record.evidence_id,))
    assert dict(execute(svc, ids, record.evidence_id).outcomes) == {
        record.evidence_id: ItemOutcome.HELD
    }
    assert exists(record.evidence_id)


def _place_hold_raw(connection: Connection, evidence_id: UUID) -> None:
    hold_id = uuid4()
    connection.execute(
        text("SELECT cdos_lock_evidence(CAST(:ids AS uuid[]), false)"),
        {"ids": [str(evidence_id)]},
    )
    connection.execute(
        text(
            "INSERT INTO legal_hold (tenant_id, hold_id, scope_kind, evidence_ids, reason_code, "
            "matter_ref, placed_by, placed_membership_id, placed_at) VALUES (:t, :h, 'items', "
            "CAST(:ids AS uuid[]), 'legal_matter', 'synthetic-race', :a, :a, :now)"
        ),
        {"t": TA, "h": hold_id, "ids": [str(evidence_id)], "a": uuid4(), "now": NOW},
    )
    connection.execute(
        text(
            "INSERT INTO legal_hold_event (tenant_id, hold_id, sequence, action, reason_code, "
            "actor_id, membership_id, recorded_at) VALUES (:t, :h, 1, 'placed', "
            "'legal_matter', :a, :a, :now)"
        ),
        {"t": TA, "h": hold_id, "a": uuid4(), "now": NOW},
    )


def test_hold_placed_mid_disposition_wins(engine: Engine, ids: Ids) -> None:
    """A hold transaction holds the row lock; the disposition run blocks on it and, once the
    hold commits, re-reads hold state under its own lock and keeps the record."""
    svc = service(engine, ids)
    raced, free = seed(), seed()
    approve(svc, ids)
    results: list[Any] = []

    with engine.connect() as connection:
        transaction = connection.begin()
        connection.execute(text("SELECT set_config('cdos.tenant_id', :t, true)"), {"t": str(TA)})
        _place_hold_raw(connection, raced.evidence_id)
        worker = threading.Thread(
            target=lambda: results.append(execute(svc, ids, raced.evidence_id, free.evidence_id))
        )
        worker.start()
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            waiting = admin(
                "SELECT count(*) AS n FROM pg_stat_activity "
                "WHERE wait_event_type = 'Lock' AND datname = 'cdos'"
            )
            if waiting[0]["n"] > 0:
                break
            time.sleep(0.05)
        else:
            transaction.rollback()
            worker.join(30)
            pytest.fail("disposition did not block on the hold's row lock")
        transaction.commit()
    worker.join(30)
    assert not worker.is_alive()
    (result,) = results
    assert dict(result.outcomes) == {
        raced.evidence_id: ItemOutcome.HELD,
        free.evidence_id: ItemOutcome.DISPOSED,
    }
    assert exists(raced.evidence_id) and not exists(free.evidence_id)
    assert [t.evidence_id for t in load_tombstones(engine, TA)] == [free.evidence_id]


# ------------------------------------------------------------------------- audit records


def test_audit_records_are_not_disposable(engine: Engine, ids: Ids) -> None:
    svc = service(engine, ids)
    approve(svc, ids, RecordClass.AUDIT_EVENT, 1)  # documenting audit retention is allowed
    with pytest.raises(RetentionDenied) as denied:
        svc.plan_disposition(
            ids("custodian"),
            PlanRequest(tenant_id=TA, record_classes=frozenset({RecordClass.AUDIT_EVENT})),
        )
    assert denied.value.reason == "audit_not_disposable"
    event_id = admin("SELECT event_id FROM audit_event LIMIT 1")[0]["event_id"]
    before = admin("SELECT count(*) AS n FROM audit_event")[0]["n"]
    result = execute(svc, ids, event_id)
    assert dict(result.outcomes) == {event_id: ItemOutcome.NOT_FOUND}
    assert admin("SELECT 1 FROM audit_event WHERE event_id = %s", (event_id,))
    assert admin("SELECT count(*) AS n FROM audit_event")[0]["n"] > before
    for statement in (
        "DELETE FROM audit_event",
        "SELECT cdos_dispose_evidence(CAST(:e AS uuid))",
    ):
        with pytest.raises(DBAPIError):
            with tenant_transaction(engine, TA) as connection:
                connection.execute(text(statement), {"e": str(event_id)})


# ------------------------------------------------------------------------- scope and roles


def test_cross_tenant_requests_are_denied(engine: Engine, ids: Ids) -> None:
    svc = service(engine, ids)
    record = seed(TA)
    approve(svc, ids)
    with pytest.raises(RetentionDenied) as scope:
        hold(svc, ids, key="b_custodian", tenant=TA, evidence_ids=(record.evidence_id,))
    assert scope.value.reason == "cross_tenant_scope"
    with pytest.raises(RetentionDenied) as hidden:
        hold(svc, ids, key="b_custodian", tenant=TB, evidence_ids=(record.evidence_id,))
    assert hidden.value.reason == "hold_target_not_found"  # RLS hides tenant A's record
    result = execute(svc, ids, record.evidence_id, key="b_custodian", tenant=TB)
    assert dict(result.outcomes) == {record.evidence_id: ItemOutcome.NOT_FOUND}
    assert exists(record.evidence_id)
    for tenant, reason in ((TA, "cross_tenant_scope"), (TB, "export_target_not_found")):
        with pytest.raises(RetentionDenied) as export:
            svc.export_manifest(
                ids("b_admin"),
                ExportSelection(tenant_id=tenant, evidence_ids=(record.evidence_id,)),
            )
        assert export.value.reason == reason


@pytest.mark.parametrize(
    ("key", "reason"),
    [
        ("analyst", "records_custodian_required"),
        ("admin", "records_custodian_required"),
        ("worker_custodian", "human_custodian_required"),
    ],
)
def test_unauthorized_roles_are_denied_and_audited(
    engine: Engine, ids: Ids, key: str, reason: str
) -> None:
    svc = service(engine, ids)
    record = seed()
    with pytest.raises(RetentionDenied) as placed:
        hold(svc, ids, key=key, evidence_ids=(record.evidence_id,))
    assert placed.value.reason == reason
    with pytest.raises(RetentionDenied):
        execute(svc, ids, record.evidence_id, key=key)
    with pytest.raises(RetentionDenied):
        svc.propose_policy(
            ids(key), RetentionPolicyDraft(tenant_id=TA, record_class=AO, retention_days=1)
        )
    assert exists(record.evidence_id)
    assert not admin("SELECT 1 FROM legal_hold") and not admin("SELECT 1 FROM retention_policy")
    assert ("hold_place", "denied", reason) in audit_reasons()


def test_analyst_cannot_export(engine: Engine, ids: Ids) -> None:
    record = seed()
    with pytest.raises(RetentionDenied) as denied:
        service(engine, ids).export_manifest(
            ids("analyst"), ExportSelection(tenant_id=TA, evidence_ids=(record.evidence_id,))
        )
    assert denied.value.reason == "operation_not_allowed"


def test_self_approval_is_denied_in_service_and_database(engine: Engine, ids: Ids) -> None:
    svc = service(engine, ids)
    policy = svc.propose_policy(
        ids("custodian"), RetentionPolicyDraft(tenant_id=TA, record_class=AO, retention_days=60)
    )
    args = {"tenant_id": TA, "record_class": AO, "version": policy.version}
    with pytest.raises(RetentionDenied) as own:
        svc.approve_policy(ids("custodian"), policy_digest=policy.policy_digest, **args)
    assert own.value.reason == "self_approval_denied"
    with pytest.raises(RetentionDenied) as digest:
        svc.approve_policy(ids("custodian2"), policy_digest="f" * 64, **args)
    assert digest.value.reason == "retention_policy_digest_mismatch"
    with pytest.raises(DBAPIError):
        with tenant_transaction(engine, TA) as connection:
            connection.execute(
                text("INSERT INTO retention_policy_approval VALUES (:t, :c, :v, :a, :a, :now, :d)"),
                {
                    "t": TA,
                    "c": AO.value,
                    "v": policy.version,
                    "a": policy.proposed_by,
                    "now": NOW,
                    "d": policy.policy_digest,
                },
            )
    # Unapproved candidate has no effect: the record stays unknown_class.
    record = seed()
    assert dict(execute(svc, ids, record.evidence_id).outcomes) == {
        record.evidence_id: ItemOutcome.UNKNOWN_CLASS
    }
    svc.approve_policy(ids("custodian2"), policy_digest=policy.policy_digest, **args)
    with pytest.raises(RetentionDenied) as twice:
        svc.approve_policy(ids("custodian2"), policy_digest=policy.policy_digest, **args)
    assert twice.value.reason == "retention_policy_already_approved"


# ------------------------------------------------------------------------- export, tombstones


def test_export_excludes_restricted_and_lists_disposed(engine: Engine, ids: Ids) -> None:
    svc = service(engine, ids)
    internal = seed(classification=Classification.INTERNAL, age_days=10)
    confidential = seed(classification=Classification.CONFIDENTIAL, age_days=10)
    restricted = seed(classification=Classification.RESTRICTED, age_days=10)
    gone = seed()
    approve(svc, ids)
    hold(svc, ids, evidence_ids=(internal.evidence_id,))
    (tombstone,) = execute(svc, ids, gone.evidence_id).tombstones
    selection = (internal, confidential, restricted, gone)
    manifest = svc.export_manifest(
        ids("admin"),
        ExportSelection(tenant_id=TA, evidence_ids=tuple(r.evidence_id for r in selection)),
    )
    assert manifest.clearance is Classification.CONFIDENTIAL
    assert {i.evidence_id for i in manifest.items} == {
        internal.evidence_id,
        confidential.evidence_id,
    }
    assert [(e.evidence_id, e.reason) for e in manifest.excluded] == [
        (restricted.evidence_id, "above_clearance")
    ]
    assert [(d.evidence_id, d.tombstone_digest) for d in manifest.disposed] == [
        (gone.evidence_id, tombstone.tombstone_digest)
    ]
    by_id = {i.evidence_id: i for i in manifest.items}
    assert by_id[internal.evidence_id].held and not by_id[confidential.evidence_id].held
    assert by_id[internal.evidence_id].record_digest == internal.record_digest
    assert manifest.manifest_digest == manifest.recompute_digest()
    assert "synthetic-eng024" not in manifest.model_dump_json()  # references only, no content
    assert ("export", "succeeded", "export_manifest_built") in audit_reasons()


def test_tombstones_verify_and_are_append_only(engine: Engine, ids: Ids) -> None:
    svc = service(engine, ids)
    record = seed(classification=Classification.CONFIDENTIAL)
    approve(svc, ids)
    result = execute(svc, ids, record.evidence_id)
    (returned,) = result.tombstones
    (stored,) = load_tombstones(engine, TA)
    assert stored == returned and verify_tombstone(stored)
    assert (stored.record_digest, stored.content_digest) == (
        record.record_digest,
        record.content_digest,
    )
    assert stored.reason_code == "retention_expired" and stored.run_id == result.run_id
    assert stored.eligible_at == record.sealed_at + timedelta(days=60)
    assert not verify_tombstone(stored.model_copy(update={"retention_days": 1}))
    for statement in ("UPDATE disposition_tombstone SET retention_days = 1",
                      "DELETE FROM disposition_tombstone"):  # fmt: skip
        with pytest.raises(DBAPIError):
            with tenant_transaction(engine, TA) as connection:
                connection.execute(text(statement))
    assert load_tombstones(engine, TB) == ()


# ------------------------------------------------------------------------- RLS and grants


def test_retention_tables_force_rls_and_restrict_grants(engine: Engine, ids: Ids) -> None:
    svc = service(engine, ids)
    approve(svc, ids)
    hold(svc, ids, record_class=AO)
    rows = admin(
        "SELECT relname, relrowsecurity, relforcerowsecurity, pg_get_userbyid(relowner) AS o "
        "FROM pg_class WHERE relname = ANY(%s)",
        (list(RETENTION_TABLES),),
    )
    assert len(rows) == len(RETENTION_TABLES)
    assert all(r["relrowsecurity"] and r["relforcerowsecurity"] for r in rows)
    assert {r["o"] for r in rows} == {"cdos_schema_owner"}
    privileges = admin(
        "SELECT role_name, tbl, privilege FROM "
        "unnest(ARRAY['cdos_runtime','cdos_audit_append']) r(role_name) "
        "CROSS JOIN unnest(%s::text[]) t(tbl) "
        "CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE']) p(privilege) "
        "WHERE has_table_privilege(role_name, tbl, privilege)",
        (list(RETENTION_TABLES),),
    )
    assert {(r["role_name"], r["privilege"]) for r in privileges} == {
        ("cdos_runtime", "SELECT"),
        ("cdos_runtime", "INSERT"),
    }
    for table in ("retention_policy", "retention_policy_approval", "legal_hold"):
        with tenant_transaction(engine, TA) as connection:
            assert connection.scalar(text(f"SELECT count(*) FROM {table}")) == 1  # noqa: S608
        with tenant_transaction(engine, TB) as connection:
            assert connection.scalar(text(f"SELECT count(*) FROM {table}")) == 0  # noqa: S608
    with pytest.raises(DBAPIError):
        with tenant_transaction(engine, TB) as connection:
            connection.execute(
                text(
                    "INSERT INTO retention_policy VALUES (:t, 'findings_report', 1, 5, :a, :a, "
                    ":now, :d)"
                ),
                {"t": TA, "a": uuid4(), "now": NOW, "d": "a" * 64},
            )


# ------------------------------------------------------------------------- failure rollback


class FailOn:
    def __init__(self, reason: str) -> None:
        self.reason = reason
        self.inner = PostgresRetentionAuditWriter()

    def write(self, connection: Connection, record: AuditRecord) -> None:
        if record.reason == self.reason:
            raise RuntimeError("synthetic audit outage")
        self.inner.write(connection, record)


def test_audit_failure_rolls_back_disposition_and_hold(engine: Engine, ids: Ids) -> None:
    approve(service(engine, ids), ids)
    record = seed()
    broken = service(engine, ids, FailOn("disposition_completed"))
    with pytest.raises(RetentionAuditUnavailable):
        execute(broken, ids, record.evidence_id)
    assert broken.degraded
    assert exists(record.evidence_id)
    assert load_tombstones(engine, TA) == ()
    assert not admin("SELECT 1 FROM audit_event WHERE operation = 'disposition_execute'")

    with pytest.raises(RetentionAuditUnavailable):
        hold(service(engine, ids, FailOn("hold_placed")), ids, evidence_ids=(record.evidence_id,))
    assert not admin("SELECT 1 FROM legal_hold") and not admin("SELECT 1 FROM legal_hold_event")


def _wait_for_lock_waiter(transaction: Any, worker: threading.Thread) -> None:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        waiting = admin(
            "SELECT count(*) AS n FROM pg_stat_activity "
            "WHERE wait_event_type = 'Lock' AND datname = 'cdos'"
        )
        if waiting[0]["n"] > 0:
            return
        time.sleep(0.05)
    transaction.rollback()
    worker.join(30)
    pytest.fail("disposition did not block on the policy lock")


def test_policy_approved_mid_disposition_is_applied(engine: Engine, ids: Ids) -> None:
    """An approval holding the class policy lock blocks the run; once it commits, the run
    re-reads policy under the lock and the longer period keeps the record."""
    svc = service(engine, ids)
    record = seed()  # 400 days old: eligible under 60 days, not under 3650
    approve(svc, ids, days=60)
    results: list[Any] = []
    proposer, approver, digest = uuid4(), uuid4(), "e" * 64
    with engine.connect() as connection:
        transaction = connection.begin()
        connection.execute(text("SELECT set_config('cdos.tenant_id', :t, true)"), {"t": str(TA)})
        connection.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"),
            {"k": policy_lock_key(TA, AO)},
        )
        connection.execute(
            text("INSERT INTO retention_policy VALUES (:t, :c, 2, 3650, :p, :p, :now, :d)"),
            {"t": TA, "c": AO.value, "p": proposer, "now": NOW, "d": digest},
        )
        connection.execute(
            text("INSERT INTO retention_policy_approval VALUES (:t, :c, 2, :a, :a, :now, :d)"),
            {"t": TA, "c": AO.value, "a": approver, "now": NOW, "d": digest},
        )
        worker = threading.Thread(
            target=lambda: results.append(execute(svc, ids, record.evidence_id))
        )
        worker.start()
        _wait_for_lock_waiter(transaction, worker)
        transaction.commit()
    worker.join(30)
    assert not worker.is_alive()
    (result,) = results
    assert dict(result.outcomes) == {record.evidence_id: ItemOutcome.NOT_YET_ELIGIBLE}
    assert exists(record.evidence_id) and load_tombstones(engine, TA) == ()


def test_export_excludes_disposed_entries_above_clearance(engine: Engine, ids: Ids) -> None:
    svc = service(engine, ids)
    restricted, internal = seed(classification=Classification.RESTRICTED), seed()
    approve(svc, ids)
    disposed = execute(svc, ids, restricted.evidence_id, internal.evidence_id)
    assert {o for _, o in disposed.outcomes} == {ItemOutcome.DISPOSED}
    manifest = svc.export_manifest(
        ids("admin"),
        ExportSelection(tenant_id=TA, evidence_ids=(restricted.evidence_id, internal.evidence_id)),
    )
    assert [d.evidence_id for d in manifest.disposed] == [internal.evidence_id]
    assert [(e.evidence_id, e.reason) for e in manifest.excluded] == [
        (restricted.evidence_id, "above_clearance")
    ]
    assert manifest.items == ()
    assert manifest.manifest_digest == manifest.recompute_digest()
