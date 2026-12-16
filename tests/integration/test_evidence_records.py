"""ENG-008 evidence record integration tests against PostgreSQL (synthetic tenants A and B).

Trace: V10 (contract), S04b/S04c, S05a-c, S07d, S12a/S12d, F11; REG-04/05/07/12.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from harness import TENANT_A, TENANT_B, FixedClock, IdentityHarness
from psycopg.rows import dict_row
from sqlalchemy import create_engine, insert, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError

from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditRecord, AuditService
from cdos.evidence.models import (
    MAX_CONTENT_BYTES,
    EvidenceRef,
    ExportRequest,
    SealedEvidence,
    canonical_json,
    parse_evidence_draft,
    verify_integrity,
)
from cdos.evidence.redaction import RedactionRule, RedactionRuleSet
from cdos.evidence.service import EvidenceAuditUnavailable, EvidenceDenied, EvidenceService
from cdos.jobs.models import parse_job_submission
from cdos.jobs.service import JobService
from cdos.persistence.database import tenant_transaction
from cdos.persistence.schema import evidence_record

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

RULES = RedactionRuleSet(
    version="net-redaction-1",
    salt_ref="synthetic-v1",
    rules=(
        RedactionRule(path="events.*.src_ip", classification="confidential", transform="hash"),
        RedactionRule(path="events.*.user", classification="confidential", transform="drop"),
    ),
)


class Salts:
    def salt(self, tenant_id: UUID, salt_ref: str) -> bytes:
        return b"synthetic-integration-salt-0001" + tenant_id.bytes


class FlakyAppender:
    """Real protected appender that fails from the Nth append on (simulated audit outage)."""

    def __init__(self, engine: Engine, fail_from: int) -> None:
        self.inner = PostgresAuditAppender(engine)
        self.calls = 0
        self.fail_from = fail_from

    def append(self, record: AuditRecord) -> None:
        self.calls += 1
        if self.calls >= self.fail_from:
            raise RuntimeError("audit outage")
        self.inner.append(record)


def admin(query: str, *params: Any) -> list[dict[str, Any]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute(query, params).fetchall())  # type: ignore[arg-type]


def audit_rows(tenant: UUID) -> list[dict[str, Any]]:
    return admin(
        "SELECT * FROM audit_event WHERE tenant_id = %s ORDER BY event_at, ingested_at", tenant
    )


def reasons(tenant: UUID) -> list[str]:
    return [row["reason"] for row in audit_rows(tenant) if row["phase"] == "decision"]


def evidence_count() -> int:
    return int(admin("SELECT count(*) AS n FROM evidence_record")[0]["n"])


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


@pytest.fixture(autouse=True)
def clean() -> Iterator[None]:
    assert ADMIN_URL is not None
    statement = "TRUNCATE evidence_record, job_run, audit_event"
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(statement)
    yield
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(statement)


class Env:
    def __init__(
        self, runtime: Engine, audit: Engine, ids: IdentityHarness, clock: FixedClock
    ) -> None:
        self.runtime, self.audit, self.ids, self.clock = runtime, audit, ids, clock
        self.jobs: dict[UUID, UUID] = {}

    def service(self, appender: Any = None) -> EvidenceService:
        return EvidenceService(
            self.runtime,
            audit=AuditService(appender or PostgresAuditAppender(self.audit), clock=self.clock),
            validator=self.ids.provider,
            clock=self.clock,
            salts=Salts(),
        )

    def job(self, tenant: UUID, analyst: str) -> UUID:
        if tenant not in self.jobs:
            start = self.clock.now() - timedelta(days=2)
            submission = parse_job_submission(
                {
                    "job_type": "synthetic_noop",
                    "idempotency_key": "eng008-job-0001",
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
            self.jobs[tenant] = jobs.submit(self.ids.authenticate(analyst), submission).job_id
        return self.jobs[tenant]

    def draft(self, tenant: UUID = TENANT_A.tenant_id, **overrides: Any) -> Any:
        values: dict[str, Any] = {
            "kind": "normalized_event_sample",
            "classification": "internal",
            "job_id": str(
                self.job(tenant, "a.analyst" if tenant == TENANT_A.tenant_id else "b.analyst")
            ),
            "profile_version": "network-traffic-1",
            "mapping_version": "ocsf-1.10.0-net-1",
            "schema_version": "1.10.0",
            "source_ref": "fixture:network:sample-01",
            "window_start": "2026-01-01T00:00:00Z",
            "window_end": "2026-01-02T00:00:00Z",
            "retention_class": "eval_90d",
            "content": {
                "row_count": 1,
                "events": [{"src_ip": "192.0.2.10", "user": "synthetic-user-1", "action": "allow"}],
            },
        }
        values.update(overrides)
        return parse_evidence_draft(values)

    def seal(self, key: str = "a.admin", ruleset: Any = RULES, **overrides: Any) -> SealedEvidence:
        tenant = TENANT_A.tenant_id if key.startswith("a.") else TENANT_B.tenant_id
        return self.service().seal(
            self.ids.authenticate(key), self.draft(tenant, **overrides), ruleset=ruleset
        )


@pytest.fixture
def env(
    runtime_engine: Engine,
    audit_engine: Engine,
    identity_harness: IdentityHarness,
    reference_clock: FixedClock,
) -> Env:
    return Env(runtime_engine, audit_engine, identity_harness, reference_clock)


def ref(record: SealedEvidence, tenant: UUID | None = None) -> EvidenceRef:
    return EvidenceRef(tenant_id=tenant or record.tenant_id, evidence_id=record.evidence_id)


def test_seal_read_and_verify_round_trip(env: Env) -> None:
    sealed = env.seal(classification="confidential")
    assert sealed.version == 1 and verify_integrity(sealed)
    assert "192.0.2.10" not in str(sealed.content) and "user" not in sealed.content["events"][0]
    read = env.service().read(env.ids.authenticate("a.reviewer"), ref(sealed))
    assert read == sealed and verify_integrity(read)
    (row,) = admin("SELECT content_digest, record_digest, kind FROM evidence_record")
    assert (row["content_digest"], row["record_digest"], row["kind"]) == (
        sealed.content_digest,
        sealed.record_digest,
        "normalized_event_sample",
    )
    rows = audit_rows(TENANT_A.tenant_id)
    create = [r for r in rows if r["operation"] == "create" and r["resource_type"] == "evidence"]
    assert {(r["phase"], r["result"]) for r in create} == {
        ("decision", "allowed"),
        ("outcome", "succeeded"),
    }
    assert all(
        r["run_id"] == sealed.job_id and r["resource_id"] == sealed.evidence_id for r in create
    )
    assert [r["result"] for r in rows if r["operation"] == "evidence_read"] == [
        "allowed",
        "succeeded",
    ]


def test_grants_forced_rls_and_audit_evidence_separation() -> None:
    privileges = admin(
        "SELECT role_name, tbl, privilege FROM "
        "unnest(ARRAY['cdos_runtime','cdos_audit_append']) r(role_name) "
        "CROSS JOIN unnest(ARRAY['evidence_record','audit_event']) t(tbl) "
        "CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE',"
        "'REFERENCES','TRIGGER']) p(privilege) "
        "WHERE has_table_privilege(role_name, tbl, privilege)"
    )
    assert {(r["role_name"], r["tbl"], r["privilege"]) for r in privileges} == {
        ("cdos_runtime", "evidence_record", "SELECT"),
        ("cdos_runtime", "evidence_record", "INSERT"),
        ("cdos_audit_append", "audit_event", "INSERT"),
    }
    (boundary,) = admin(
        "SELECT relrowsecurity, relforcerowsecurity, pg_get_userbyid(relowner) AS owner "
        "FROM pg_class WHERE oid = 'evidence_record'::regclass"
    )
    assert boundary == {
        "relrowsecurity": True,
        "relforcerowsecurity": True,
        "owner": "cdos_schema_owner",
    }


def test_evidence_reader_cannot_read_audit_and_auditor_cannot_read_evidence(
    env: Env, runtime_engine: Engine, audit_engine: Engine
) -> None:
    env.seal()
    with pytest.raises(DBAPIError):
        with tenant_transaction(runtime_engine, TENANT_A.tenant_id) as connection:
            connection.execute(text("SELECT * FROM audit_event"))
    with pytest.raises(DBAPIError):
        with tenant_transaction(audit_engine, TENANT_A.tenant_id) as connection:
            connection.execute(text("SELECT * FROM evidence_record"))


@pytest.mark.parametrize(
    "statement", ["UPDATE evidence_record SET legal_hold = true", "DELETE FROM evidence_record"]
)
def test_sealed_evidence_is_immutable(env: Env, runtime_engine: Engine, statement: str) -> None:
    sealed = env.seal()
    with pytest.raises(DBAPIError):
        with tenant_transaction(runtime_engine, TENANT_A.tenant_id) as connection:
            connection.execute(text(statement))
    assert ADMIN_URL is not None
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with psycopg.connect(ADMIN_URL) as connection:  # superuser: blocked by the trigger
            connection.execute(statement)
    (row,) = admin("SELECT legal_hold, record_digest FROM evidence_record")
    assert row == {"legal_hold": False, "record_digest": sealed.record_digest}


def test_tampered_record_is_detected_and_not_returned(env: Env) -> None:
    sealed = env.seal()
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL) as connection:  # out-of-band superuser tamper, triggers off
        connection.execute("SET session_replication_role = replica")
        connection.execute("""UPDATE evidence_record SET content = '{"row_count": 9}'""")
    with pytest.raises(EvidenceDenied):
        env.service().read(env.ids.authenticate("a.reviewer"), ref(sealed))
    assert reasons(TENANT_A.tenant_id)[-1] == "integrity_mismatch"


def test_classification_ceiling_on_seal_and_read(env: Env) -> None:
    confidential = env.seal(classification="confidential")
    with pytest.raises(EvidenceDenied):
        env.service().read(env.ids.authenticate("a.analyst"), ref(confidential))
    assert reasons(TENANT_A.tenant_id)[-1] == "classification_not_allowed"
    with pytest.raises(EvidenceDenied):
        env.seal(classification="restricted")
    assert reasons(TENANT_A.tenant_id)[-1] == "classification_not_allowed"
    assert evidence_count() == 1


def test_cross_tenant_read_and_export_are_denied(env: Env, runtime_engine: Engine) -> None:
    sealed = env.seal()
    other = env.ids.authenticate("b.admin")
    service = env.service()
    with pytest.raises(EvidenceDenied):
        service.read(other, ref(sealed))
    with pytest.raises(EvidenceDenied):
        service.read(other, ref(sealed, TENANT_B.tenant_id))
    with pytest.raises(EvidenceDenied):
        service.export_manifest(
            other,
            ExportRequest(
                tenant_id=TENANT_A.tenant_id,
                evidence_ids=(sealed.evidence_id,),
                classification_ceiling="internal",
            ),
        )
    b_rows = [r for r in audit_rows(TENANT_B.tenant_id) if r["phase"] == "decision"]
    assert [r["reason"] for r in b_rows] == [
        "cross_tenant_scope",
        "evidence_not_found",
        "cross_tenant_scope",
    ]
    assert b_rows[0]["resource_type"] == "redacted" and b_rows[0]["resource_id"] is None
    # Tenant B's attempts never land in tenant A's audit trail.
    assert not [
        r for r in audit_rows(TENANT_A.tenant_id) if r["operation"] in {"evidence_read", "export"}
    ]
    with tenant_transaction(runtime_engine, TENANT_B.tenant_id) as connection:
        assert connection.scalar(text("SELECT count(*) FROM evidence_record")) == 0


def test_job_scope_and_version_chain(env: Env) -> None:
    with pytest.raises(EvidenceDenied):
        env.service().seal(
            env.ids.authenticate("a.admin"), env.draft(job_id=str(uuid4())), ruleset=RULES
        )
    assert reasons(TENANT_A.tenant_id)[-1] == "job_not_found"
    first = env.seal()
    second = env.seal(supersedes_id=str(first.evidence_id), content={"row_count": 2})
    assert (second.version, second.supersedes_id) == (2, first.evidence_id)
    with pytest.raises(EvidenceDenied):
        env.seal(supersedes_id=str(first.evidence_id))
    with pytest.raises(EvidenceDenied):
        env.seal(supersedes_id=str(second.evidence_id), kind="report")
    assert reasons(TENANT_A.tenant_id)[-2:] == ["supersession_invalid", "supersession_invalid"]
    assert env.service().read(env.ids.authenticate("a.reviewer"), ref(first)) == first


def test_hold_conflicts_with_deletion_and_delete_after_export(env: Env) -> None:
    held = env.seal(legal_hold=True)
    service = env.service()
    with pytest.raises(EvidenceDenied):
        service.request_deletion(env.ids.authenticate("a.admin"), ref(held))
    with pytest.raises(EvidenceDenied):
        service.export_manifest(
            env.ids.authenticate("a.reviewer"),
            ExportRequest(
                tenant_id=TENANT_A.tenant_id,
                evidence_ids=(held.evidence_id,),
                classification_ceiling="internal",
                delete_after_export=True,
            ),
        )
    assert reasons(TENANT_A.tenant_id)[-2:] == ["legal_hold_active", "legal_hold_active"]
    assert evidence_count() == 1


def test_audit_failure_denies_read_and_rolls_back_seal(env: Env) -> None:
    sealed = env.seal()
    with pytest.raises(EvidenceAuditUnavailable):
        env.service(FlakyAppender(env.audit, fail_from=1)).read(
            env.ids.authenticate("a.reviewer"), ref(sealed)
        )
    before = len(audit_rows(TENANT_A.tenant_id))
    with pytest.raises(EvidenceAuditUnavailable):  # decision appended, outcome append fails
        env.service(FlakyAppender(env.audit, fail_from=2)).seal(
            env.ids.authenticate("a.admin"), env.draft(), ruleset=RULES
        )
    assert evidence_count() == 1
    assert len(audit_rows(TENANT_A.tenant_id)) == before + 1


def test_export_manifest_lists_only_allowed_items(env: Env) -> None:
    records = [env.seal(classification=c) for c in ("public", "internal", "confidential")]
    manifest = env.service().export_manifest(
        env.ids.authenticate("a.reviewer"),
        ExportRequest(
            tenant_id=TENANT_A.tenant_id,
            evidence_ids=tuple(r.evidence_id for r in records),
            classification_ceiling="internal",
        ),
    )
    assert sorted(str(i.evidence_id) for i in manifest.items) == sorted(
        str(r.evidence_id) for r in records[:2]
    )
    assert [e.evidence_id for e in manifest.excluded] == [records[2].evidence_id]
    assert {i.content_digest for i in manifest.items} == {r.content_digest for r in records[:2]}
    assert manifest.manifest_digest == manifest.recompute_digest()
    export_rows = [r for r in audit_rows(TENANT_A.tenant_id) if r["operation"] == "export"]
    assert [r["result"] for r in export_rows] == ["allowed", "succeeded"]
    assert export_rows[0]["resource_id"] == manifest.manifest_id


def content_at_canonical_limit() -> dict[str, Any]:
    """k0-k31 string values padded so the canonical JSON is exactly MAX_CONTENT_BYTES."""

    content = {f"k{i}": "x" * 500 for i in range(32)}
    shortfall = MAX_CONTENT_BYTES - len(canonical_json(content))
    for i in range(32):
        if shortfall <= 0:
            break
        grow = min(12, shortfall)
        content[f"k{i}"] += "x" * grow
        shortfall -= grow
    assert len(canonical_json(content)) == MAX_CONTENT_BYTES
    return content


def test_content_at_canonical_limit_seals_despite_jsonb_spacing(env: Env) -> None:
    content = content_at_canonical_limit()
    sealed = env.seal(ruleset=None, content=content)
    (row,) = admin(
        "SELECT octet_length(content::text) AS stored, content_digest FROM evidence_record"
    )
    assert row["stored"] > MAX_CONTENT_BYTES  # jsonb rendering adds separator spacing
    assert row["content_digest"] == sealed.content_digest
    assert env.service().read(env.ids.authenticate("a.reviewer"), ref(sealed)) == sealed


def test_database_rejects_content_far_above_ceiling(env: Env, runtime_engine: Engine) -> None:
    sealed = env.seal(ruleset=None)
    row = {
        key: value.value if hasattr(value, "value") else value
        for key, value in sealed.model_dump(exclude={"redactions"}).items()
    }
    row |= {
        "evidence_id": uuid4(),
        "redactions": [],
        "content": {f"k{i}": "x" * 512 for i in range(80)},  # ~42 KiB, bypassing Python checks
    }
    with pytest.raises(DBAPIError) as error:
        with tenant_transaction(runtime_engine, TENANT_A.tenant_id) as connection:
            connection.execute(insert(evidence_record).values(**row))
    assert error.value.orig.diag.constraint_name == ("ck_evidence_record_content_bounded")
    assert evidence_count() == 1
