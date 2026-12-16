"""ENG-015 integration: findings, status events, sealed reports and export in PostgreSQL.

Trace: V10, V11, S01 (cross-tenant), S04 (audit, append-only, rollback), S05/S12 (redaction),
S07 (provenance). Synthetic only.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID

import psycopg
import pytest
from harness import TENANT_A, TENANT_B, FixedClock, IdentityHarness
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError

from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditPhase, AuditRecord, AuditService
from cdos.connectors.results import QueryState
from cdos.evidence.models import Classification, EvidenceRef, ExportRequest, RedactionState
from cdos.evidence.service import EvidenceService, PostgresEvidenceStore
from cdos.findings.generator import FindingScope
from cdos.findings.models import FindingStatus, StatusChange, StatusReason
from cdos.findings.persistence import PostgresFindingRepository
from cdos.findings.report import ReportError, canonical_digest_of
from cdos.findings.service import (
    FindingAuditUnavailable,
    FindingDenied,
    FindingService,
)
from cdos.health import seal_assessment
from cdos.jobs.models import parse_job_submission
from cdos.jobs.service import JobService
from cdos.persistence.database import tenant_transaction

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from findings_support import (  # noqa: E402
    MAPPING_STATUS,
    OWNER,
    SRC1,
    SRC2,
    WINDOW,
    assess,
    f05_records,
    scope,
    src,
)

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TA, TB = TENANT_A.tenant_id, TENANT_B.tenant_id
TRUNCATE = "TRUNCATE finding_status_event, finding, evidence_record, job_run, audit_event"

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
        if record.phase is AuditPhase.OUTCOME and record.resource_type == "finding":
            raise RuntimeError("synthetic audit outage")
        self.inner.append(record)


class Env:
    def __init__(self, runtime: Engine, audit: Engine, ids: IdentityHarness, clock: FixedClock):
        self.runtime, self.ids, self.clock = runtime, ids, clock
        self.appender = PostgresAuditAppender(audit)
        self.evidence = EvidenceService(
            runtime,
            audit=AuditService(self.appender, clock=clock),
            validator=ids.provider,
            clock=clock,
        )
        self.findings = self.service(self.appender)
        self.job = self._job()
        self.inventory = [src(TA, SRC1, assigned=True), src(TA, SRC2)]

    def service(self, appender: Any) -> FindingService:
        return FindingService(
            self.runtime,
            audit=AuditService(appender, clock=self.clock),
            validator=self.ids.provider,
            clock=self.clock,
            evidence=self.evidence,
            evidence_store=PostgresEvidenceStore(self.runtime),
            repository=PostgresFindingRepository(self.runtime),
        )

    def _job(self) -> UUID:
        submission = parse_job_submission(
            {
                "job_type": "synthetic_noop",
                "idempotency_key": "eng015-findings-0001",
                "parameters": {
                    "kind": "synthetic_noop",
                    "query": {
                        "source_id": "source-f05",
                        "operation": "sample",
                        "interval": {
                            "start": WINDOW.start.isoformat(),
                            "end": WINDOW.end.isoformat(),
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
        return jobs.submit(self.ids.authenticate("a.analyst"), submission).job_id

    def p(self, key: str) -> Any:
        return self.ids.authenticate(key)

    def seal_all(self) -> list[UUID]:
        first, second = self.inventory
        admin = self.p("a.admin")
        return [
            seal_assessment(
                self.evidence,
                admin,
                assess(first, QueryState.COMPLETE, f05_records()),
                job_id=self.job,
            ).evidence_id,
            seal_assessment(
                self.evidence, admin, assess(second, QueryState.DENIED), job_id=self.job
            ).evidence_id,
        ]

    def generate(self, ids: list[UUID]) -> Any:
        return self.findings.generate_and_record(
            self.p("a.admin"),
            scope(TA),
            ids,
            inventory=self.inventory,
            mapping_status=MAPPING_STATUS,
        )

    def report(
        self,
        ids: list[UUID],
        classification: Classification,
        key: str = "a.admin",
        the_scope: Any = None,
    ) -> Any:
        return self.findings.generate_report(
            self.p(key),
            the_scope or scope(TA),
            ids,
            classification=classification,
            job_id=self.job,
            inventory=self.inventory,
            owner_labels={OWNER: "team-network-a"},
        )


@pytest.fixture
def env(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness, reference_clock: FixedClock
) -> Env:
    return Env(*engines, identity_harness, reference_clock)


def audit_rows(resource_id: UUID | None = None) -> list[tuple[str, str, str, str]]:
    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL) as connection:
        query = (
            "SELECT operation, phase, result, reason FROM audit_event "
            "WHERE resource_type = 'finding'"
        )
        params: tuple[Any, ...] = ()
        if resource_id is not None:
            query += " AND resource_id = %s"
            params = (resource_id,)
        return [
            tuple(row) for row in connection.execute(query + " ORDER BY event_at, phase", params)
        ]


def test_persisted_findings_report_replay_redaction_and_export(env: Env) -> None:
    ids1 = env.seal_all()
    found = env.generate(ids1)
    assert found and all(f.tenant_id == TA for f in found)
    assert len(env.findings.list_findings(env.p("a.analyst"), TA, scope(TA))) == len(found)
    assert env.findings.list_findings(env.p("b.admin"), TB) == ()
    with pytest.raises(FindingDenied):
        env.findings.list_findings(env.p("b.admin"), TA)

    first = env.report(ids1, Classification.CONFIDENTIAL)
    assert first.evidence.kind.value == "report" and "team-network-a" in first.markdown
    assert canonical_digest_of(first.evidence.content) == first.canonical_digest

    ids2 = env.seal_all()
    again = env.generate(ids2)
    assert [f.finding_id for f in again] == [f.finding_id for f in found]
    assert len(env.findings.list_findings(env.p("a.admin"), TA)) == len(found)  # no duplicates
    replay = env.report(ids2, Classification.CONFIDENTIAL)
    assert replay.canonical_digest == first.canonical_digest
    assert replay.evidence.evidence_id != first.evidence.evidence_id

    internal = env.report(ids2, Classification.INTERNAL)
    assert internal.evidence.redaction_state is RedactionState.REDACTED
    assert "team-network-a" not in json.dumps(internal.evidence.content)
    assert internal.canonical_digest == canonical_digest_of(internal.evidence.content)
    read = env.evidence.read(
        env.p("a.analyst"), EvidenceRef(tenant_id=TA, evidence_id=internal.evidence.evidence_id)
    )
    assert read.content_digest == internal.evidence.content_digest
    with pytest.raises(FindingDenied):
        env.report(ids2, Classification.INTERNAL, key="a.analyst")  # analysts cannot seal
    with pytest.raises(FindingDenied):
        env.report(ids2, Classification.INTERNAL, key="b.admin")  # cross-tenant report

    reports = (first.evidence.evidence_id, internal.evidence.evidence_id)
    exported = env.findings.export_report(
        env.p("a.reviewer"),
        ExportRequest(
            tenant_id=TA, evidence_ids=reports, classification_ceiling=Classification.CONFIDENTIAL
        ),
    )
    assert exported.manifest.tenant_id == TA and len(exported.reports) == 2
    assert {r[0] for r in exported.reports} == set(reports)
    for key, tenant in (("b.admin", TA), ("b.admin", TB), ("a.analyst", TA)):
        with pytest.raises(FindingDenied):
            env.findings.export_report(
                env.p(key),
                ExportRequest(
                    tenant_id=tenant,
                    evidence_ids=reports,
                    classification_ceiling=Classification.INTERNAL,
                ),
            )
    with tenant_transaction(env.runtime, TB) as connection:
        assert connection.scalar(text("SELECT count(*) FROM finding")) == 0


def test_status_change_audit_append_only_and_resolved_evidence(env: Env) -> None:
    ids = env.seal_all()
    found = env.generate(ids)
    target, other = found[0], found[1]
    event = env.findings.change_status(
        env.p("a.admin"),
        StatusChange(
            finding_id=target.finding_id,
            to_status=FindingStatus.ACCEPTED_RISK,
            reason=StatusReason.RISK_ACCEPTED_BY_OWNER,
            note="synthetic acceptance",
            expected_sequence=0,
        ),
    )
    assert event.sequence == 1
    assert audit_rows(target.finding_id) == [
        ("update", "decision", "allowed", "authorized"),
        ("update", "outcome", "succeeded", "authorized"),
    ]
    resolve = StatusChange(
        finding_id=other.finding_id,
        to_status=FindingStatus.RESOLVED,
        reason=StatusReason.REMEDIATION_VERIFIED,
        expected_sequence=0,
    )
    for key in ("a.analyst", "a.admin"):
        with pytest.raises(FindingDenied):
            env.findings.change_status(env.p(key), resolve)
    reasons = [row[3] for row in audit_rows(other.finding_id)]
    assert reasons == ["operation_not_allowed", "evidence_required"]
    done = env.findings.change_status(
        env.p("a.admin"), resolve.model_copy(update={"evidence_id": ids[0]})
    )
    assert done.to_status is FindingStatus.RESOLVED
    views = {v.finding.finding_id: v for v in env.findings.list_findings(env.p("a.admin"), TA)}
    assert views[other.finding_id].status is FindingStatus.RESOLVED
    assert any(r[0] == "list" for r in audit_rows())
    analyst_view = {
        v.finding.finding_id: v for v in env.findings.list_findings(env.p("a.analyst"), TA)
    }
    hidden = analyst_view[target.finding_id].events
    assert hidden[0].redacted and hidden[0].note is None and hidden[0].actor_id is None
    assert views[target.finding_id].events[0].note == "synthetic acceptance"

    with pytest.raises(DBAPIError):
        with tenant_transaction(env.runtime, TA) as connection:
            connection.execute(text("UPDATE finding_status_event SET note = 'changed'"))
    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        for statement in (
            "UPDATE finding SET severity = 'low'",
            "DELETE FROM finding_status_event",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                connection.execute(statement)
        with pytest.raises(psycopg.errors.CheckViolation):
            connection.execute(
                "INSERT INTO finding_status_event VALUES (%s, %s, 9, 'open', 'resolved', "
                "'remediation_verified', NULL, NULL, %s, %s, now())",
                (TA, other.finding_id, TA, TA),
            )


def test_audit_failure_rolls_back_status_change(env: Env) -> None:
    found = env.generate(env.seal_all())
    failing = env.service(OutcomeFails(env.appender))
    with pytest.raises(FindingAuditUnavailable):
        failing.change_status(
            env.p("a.admin"),
            StatusChange(
                finding_id=found[0].finding_id,
                to_status=FindingStatus.NOT_APPLICABLE,
                reason=StatusReason.OUT_OF_SCOPE_CONFIRMED,
                expected_sequence=0,
            ),
        )
    views = env.findings.list_findings(env.p("a.admin"), TA)
    assert all(v.events == () for v in views)


def test_narrow_report_after_wider_findings_excludes_wider_coverage(env: Env) -> None:
    ids = env.seal_all()
    wide = env.generate(ids)  # A+B scope
    gap = next(f for f in wide if f.kind.value == "coverage_gap")
    narrow = FindingScope(tenant_id=TA, window=WINDOW, source_ids=(UUID(SRC1),))
    report = env.report(ids[:1], Classification.CONFIDENTIAL, the_scope=narrow)
    body = report.evidence.content["canonical"]
    assert str(gap.finding_id) not in json.dumps(body)
    assert body["findings"] and all(f["source_id"] == SRC1 for f in body["findings"])
    assert body["scope"]["source_ids"] == [SRC1]
    with pytest.raises(ReportError):  # B's assessment is outside the narrow scope
        env.report(ids, Classification.CONFIDENTIAL, the_scope=narrow)
