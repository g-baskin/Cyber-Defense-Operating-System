"""ENG-014 integration: seal health assessments as ENG-008 evidence in PostgreSQL.

Trace: V07/V08 (sealed output), V10 contract, S07a/S07d, S01b (tenant A vs B), S04a.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path
from uuid import UUID

import psycopg
import pytest
from harness import TENANT_A, TENANT_B, FixedClock, IdentityHarness
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditService
from cdos.catalog import ReviewStatus
from cdos.connectors.results import QueryState
from cdos.evidence.models import EvidenceRef, verify_integrity
from cdos.evidence.service import EvidenceDenied, EvidenceService
from cdos.health import assess_source_health, assessment_content, seal_assessment
from cdos.jobs.models import parse_job_submission
from cdos.jobs.service import JobService

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from health_support import (  # noqa: E402
    WINDOW,
    f05_records,
    normalize,
    promoted,
    result,
    source,
)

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


@pytest.fixture
def engines() -> Iterator[tuple[Engine, Engine]]:
    assert RUNTIME_URL is not None and AUDIT_URL is not None and ADMIN_URL is not None
    statement = "TRUNCATE evidence_record, job_run, audit_event"
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(statement)
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=2, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    yield runtime, audit
    runtime.dispose()
    audit.dispose()
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(statement)


def submit_job(runtime: Engine, ids: IdentityHarness, clock: FixedClock, analyst: str) -> UUID:
    submission = parse_job_submission(
        {
            "job_type": "synthetic_noop",
            "idempotency_key": "eng014-health-0001",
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
    jobs = JobService(runtime, validator=ids.provider, clock=clock, catalog_version="2026.12.15-1")
    return jobs.submit(ids.authenticate(analyst), submission).job_id


def test_health_assessment_is_sealed_read_back_and_tenant_scoped(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    runtime, audit = engines
    service = EvidenceService(
        runtime,
        audit=AuditService(PostgresAuditAppender(audit), clock=reference_clock),
        validator=identity_harness.provider,
        clock=reference_clock,
    )
    catalog, profile, mapping = promoted()
    record = source(tenant=TENANT_A.tenant_id)
    natives = f05_records()

    def run() -> object:
        return assess_source_health(
            source=record,
            window=WINDOW,
            profile=profile,
            profile_status=catalog.status_of("profile", profile.profile_id, profile.revision),
            profile_lookup_complete=True,
            mapping=mapping,
            binding_present=True,
            result=result(record, QueryState.COMPLETE, len(natives)),
            result_ref="evidence:query-f05",
            events=normalize(natives, mapping, catalog),
        )

    assessment = run()
    assert catalog.status_of("profile", profile.profile_id, profile.revision) is (
        ReviewStatus.APPROVED
    )
    job_id = submit_job(runtime, identity_harness, reference_clock, "a.analyst")
    admin_a = identity_harness.authenticate("a.admin")
    sealed = seal_assessment(service, admin_a, assessment, job_id=job_id)  # type: ignore[arg-type]
    assert sealed.kind.value == "assessment_output" and verify_integrity(sealed)
    assert sealed.content == assessment_content(assessment)  # type: ignore[arg-type]
    assert sealed.schema_version == "ocsf-1.10.0"

    replay = seal_assessment(service, admin_a, run(), job_id=job_id)  # type: ignore[arg-type]
    assert replay.evidence_id != sealed.evidence_id
    assert replay.content_digest == sealed.content_digest

    read = service.read(
        admin_a, EvidenceRef(tenant_id=TENANT_A.tenant_id, evidence_id=sealed.evidence_id)
    )
    assert read.record_digest == sealed.record_digest

    admin_b = identity_harness.authenticate("b.admin")
    with pytest.raises(EvidenceDenied):
        service.read(
            admin_b, EvidenceRef(tenant_id=TENANT_B.tenant_id, evidence_id=sealed.evidence_id)
        )
    with pytest.raises(EvidenceDenied):
        seal_assessment(service, admin_b, assessment, job_id=job_id)  # type: ignore[arg-type]
