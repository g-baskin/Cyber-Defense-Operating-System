"""ENG-039 PostgreSQL integration: OSCAL export over real sealed evidence and protected audit.

Trace: ENG-039, GRC-001, S01 (cross-tenant uniform 404), S04/S12 (audited reads). Synthetic only.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from harness import TENANT_A, TENANT_B, IdentityHarness
from oscal_schema import errors
from psycopg.rows import dict_row
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from cdos.api.app import create_app
from cdos.api.routes import WorkspaceServices
from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditService
from cdos.compliance import load_candidate_mapping
from cdos.compliance.evidence_links import EvidenceLink
from cdos.compliance.export import ComplianceAssessmentConfig, ComplianceExportService
from cdos.evidence.models import SealedEvidence, parse_evidence_draft
from cdos.evidence.redaction import RedactionRule, RedactionRuleSet
from cdos.evidence.service import EvidenceService, PostgresEvidenceStore
from cdos.jobs.models import parse_job_submission
from cdos.jobs.service import JobService
from cdos.settings import Settings

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TABLES = "evidence_record, job_run, audit_event"
AT = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
RULES = RedactionRuleSet(
    version="net-redaction-1",
    salt_ref="synthetic-v1",
    rules=(RedactionRule(path="events.*.user", classification="confidential", transform="drop"),),
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


class Salts:
    def salt(self, tenant_id: UUID, salt_ref: str) -> bytes:
        return b"synthetic-eng039-salt-000000001" + tenant_id.bytes


def admin_rows(query: str, *params: Any) -> list[dict[str, Any]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute(query, params).fetchall())  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def clean() -> Iterator[None]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(f"TRUNCATE {TABLES}")
    yield
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(f"TRUNCATE {TABLES}")


@pytest.fixture
def engines() -> Iterator[tuple[Engine, Engine]]:
    assert RUNTIME_URL is not None and AUDIT_URL is not None
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=2, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    yield runtime, audit
    runtime.dispose()
    audit.dispose()


def seal(runtime: Engine, audit: AuditService, ids: IdentityHarness, prefix: str) -> SealedEvidence:
    start = ids.clock.now() - timedelta(days=2)
    submission = parse_job_submission(
        {
            "job_type": "synthetic_noop",
            "idempotency_key": f"eng039-job-{prefix}01",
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
        runtime, validator=ids.provider, clock=ids.clock, catalog_version="2026.12.15-1"
    )
    job_id = jobs.submit(ids.authenticate(f"{prefix}.analyst"), submission).job_id
    draft = parse_evidence_draft(
        {
            "kind": "assessment_output",
            "classification": "internal",
            "job_id": str(job_id),
            "profile_version": "controls-test-1",
            "mapping_version": "cdos-evidence-controls-1",
            "schema_version": "1.0.0",
            "source_ref": "fixture:controls:tenant-isolation",
            "window_start": "2026-12-01T00:00:00Z",
            "window_end": "2026-12-02T00:00:00Z",
            "retention_class": "eval_90d",
            "content": {"cases": 12, "passed": 12, "events": [{"user": "synthetic-user-1"}]},
        }
    )
    service = EvidenceService(
        runtime, audit=audit, validator=ids.provider, clock=ids.clock, salts=Salts()
    )
    return service.seal(ids.authenticate(f"{prefix}.admin"), draft, ruleset=RULES)


def test_export_is_tenant_scoped_and_audited(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness
) -> None:
    runtime, audit_engine = engines
    ids = identity_harness
    audit = AuditService(PostgresAuditAppender(audit_engine), clock=ids.clock)
    own, foreign = seal(runtime, audit, ids, "a"), seal(runtime, audit, ids, "b")
    assessment_a, cross_link = uuid4(), uuid4()

    def config(assessment_id: UUID, record: SealedEvidence) -> ComplianceAssessmentConfig:
        return ComplianceAssessmentConfig(
            assessment_id=assessment_id,
            tenant_id=TENANT_A.tenant_id,
            title="Synthetic tenant A evidence",
            evaluated_at=AT,
            links=(
                EvidenceLink(
                    evidence_id=record.evidence_id,
                    record_digest=record.record_digest,
                    evidence_type="tenant_isolation_test",
                ),
            ),
            allow_candidate=True,
        )

    service = ComplianceExportService(
        mapping=load_candidate_mapping(),
        store=PostgresEvidenceStore(runtime),
        assessments=[config(assessment_a, own), config(cross_link, foreign)],
    )
    client = TestClient(
        create_app(
            Settings(),
            identity_provider=ids.provider,
            audit_service=audit,
            clock=ids.clock,
            workspace=WorkspaceServices(compliance_export=service),
        )
    )
    with psycopg.connect(ADMIN_URL or "", autocommit=True) as connection:
        connection.execute("TRUNCATE audit_event")

    def get(key: str, assessment_id: UUID) -> Any:
        return client.get(
            f"/api/v1/compliance/assessment-results?assessment_id={assessment_id}",
            headers={"Authorization": f"Bearer {ids.credential(key)}"},
        )

    allowed = get("a.reviewer", assessment_a)
    assert allowed.status_code == 200 and errors(allowed.json()) == []
    assert f"urn:uuid:{own.evidence_id}" in allowed.text and "synthetic-user-1" not in allowed.text

    # Another tenant asking for A's assessment gets exactly the missing-ID answer.
    other = get("b.admin", assessment_a)
    absent = get("b.admin", uuid4())
    assert other.status_code == absent.status_code == 404
    bodies = [dict(r.json()["error"]) for r in (other, absent)]
    for body in bodies:
        assert body.pop("request_id")
    assert bodies[0] == bodies[1] == {"code": "not_found", "message": "The resource was not found."}

    # A's assessment linking B's evidence is rejected under real RLS, without echoing it.
    cross = get("a.admin", cross_link)
    assert (cross.status_code, cross.json()["error"]["code"]) == (409, "evidence_link_rejected")
    assert str(foreign.evidence_id) not in cross.text

    role = get("a.analyst", assessment_a)
    assert (role.status_code, role.json()["error"]["code"]) == (403, "authorization_denied")

    rows = admin_rows(
        "SELECT tenant_id, phase, result, operation, resource_type, resource_id, reason "
        "FROM audit_event WHERE resource_type = 'compliance_assessment' "
        "ORDER BY event_at, ingested_at"
    )
    summary = {
        (r["tenant_id"], r["resource_id"], r["phase"], r["result"], r["reason"]) for r in rows
    }
    a, b = TENANT_A.tenant_id, TENANT_B.tenant_id
    assert (a, assessment_a, "decision", "allowed", "authorized") in summary
    assert (a, assessment_a, "outcome", "succeeded", "authorized") in summary
    assert (b, assessment_a, "outcome", "failed", "authorized") in summary
    assert (a, cross_link, "outcome", "failed", "authorized") in summary
    assert (a, assessment_a, "decision", "denied", "resource_type_not_allowed") in summary
    assert {r["operation"] for r in rows} == {"export"}
