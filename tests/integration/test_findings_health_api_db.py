"""ENG-023d PostgreSQL integration: health and findings endpoints over real RLS and audit.

Trace: UI-001/V14 (API portion), S01 (cross-tenant uniform 404), S12 (audited reads).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from harness import TENANT_A, TENANT_B, IdentityHarness
from psycopg.rows import dict_row
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from cdos.api.app import create_app
from cdos.api.routes import WorkspaceServices
from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditService
from cdos.connectors.results import QueryState
from cdos.evidence.service import EvidenceService, PostgresEvidenceStore
from cdos.findings.persistence import PostgresFindingRepository
from cdos.findings.service import FindingService
from cdos.health import seal_assessment
from cdos.health.reader import PostgresHealthReader
from cdos.jobs.models import parse_job_submission
from cdos.jobs.service import JobService
from cdos.settings import Settings

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from findings_support import (  # noqa: E402
    MAPPING_STATUS,
    SRC1,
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
SRC_B = "00000000-0000-4000-8000-0000000023f3"
TRUNCATE = "TRUNCATE finding_status_event, finding, evidence_record, job_run, audit_event"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


def admin_rows(query: str) -> list[dict[str, Any]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute(query).fetchall())  # type: ignore[arg-type]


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


def job(runtime: Engine, ids: IdentityHarness, prefix: str) -> UUID:
    submission = parse_job_submission(
        {
            "job_type": "synthetic_noop",
            "idempotency_key": f"eng023d-job-{prefix}01",
            "parameters": {
                "kind": "synthetic_noop",
                "query": {
                    "source_id": "source-f05",
                    "operation": "sample",
                    "interval": {"start": WINDOW.start.isoformat(), "end": WINDOW.end.isoformat()},
                    "fields": ["time"],
                    "budget": {"max_rows": 10, "max_bytes": 1024, "deadline_seconds": 5},
                },
            },
        }
    )
    jobs = JobService(
        runtime, validator=ids.provider, clock=ids.clock, catalog_version="2026.12.15-1"
    )
    return jobs.submit(ids.authenticate(f"{prefix}.analyst"), submission).job_id


def test_health_and_findings_are_tenant_scoped_and_audited(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness
) -> None:
    runtime, audit_engine = engines
    ids = identity_harness
    audit = AuditService(PostgresAuditAppender(audit_engine), clock=ids.clock)
    evidence = EvidenceService(runtime, audit=audit, validator=ids.provider, clock=ids.clock)
    findings = FindingService(
        runtime,
        audit=audit,
        validator=ids.provider,
        clock=ids.clock,
        evidence=evidence,
        evidence_store=PostgresEvidenceStore(runtime),
        repository=PostgresFindingRepository(runtime),
    )
    recorded: dict[str, Any] = {}
    for prefix, tenant, sid in (("a", TA, SRC1), ("b", TB, SRC_B)):
        source = src(tenant, sid)
        sealed = seal_assessment(
            evidence,
            ids.authenticate(f"{prefix}.admin"),
            assess(source, QueryState.COMPLETE, f05_records()),
            job_id=job(runtime, ids, prefix),
        )
        recorded[prefix] = findings.generate_and_record(
            ids.authenticate(f"{prefix}.admin"),
            scope(tenant),
            [sealed.evidence_id],
            inventory=[source],
            mapping_status=MAPPING_STATUS,
        )
    client = TestClient(
        create_app(
            Settings(),
            identity_provider=ids.provider,
            audit_service=audit,
            clock=ids.clock,
            workspace=WorkspaceServices(findings=findings, health=PostgresHealthReader(runtime)),
        )
    )
    with psycopg.connect(ADMIN_URL or "", autocommit=True) as connection:
        connection.execute("TRUNCATE audit_event")

    def get(key: str, path: str) -> Any:
        return client.get(path, headers={"Authorization": f"Bearer {ids.credential(key)}"})

    def error(response: Any) -> dict[str, Any]:
        body = dict(response.json()["error"])
        assert body.pop("request_id")
        return body

    health = get("a.analyst", "/api/v1/health/sources")
    assert health.status_code == 200
    assert [i["source_id"] for i in health.json()["items"]] == [SRC1]
    listed = get("a.analyst", "/api/v1/findings?limit=100")
    assert {i["finding_id"] for i in listed.json()["items"]} == {
        str(f.finding_id) for f in recorded["a"]
    }
    for path in (
        f"/api/v1/health/sources/{SRC_B}",
        f"/api/v1/findings/{recorded['b'][0].finding_id}",
    ):
        foreign = get("a.analyst", path)
        absent = get("a.analyst", path.rsplit("/", 1)[0] + f"/{uuid4()}")
        assert foreign.status_code == absent.status_code == 404
        assert (
            error(foreign)
            == error(absent)
            == {
                "code": "not_found",
                "message": "The resource was not found.",
            }
        )
    denied = get("b.worker", "/api/v1/findings")
    assert (denied.status_code, denied.json()["error"]["code"]) == (403, "authorization_denied")

    rows = admin_rows(
        "SELECT tenant_id, phase, result, operation, resource_type FROM audit_event "
        "ORDER BY event_at, ingested_at"
    )
    summary = {(r["tenant_id"], r["resource_type"], r["phase"], r["result"]) for r in rows}
    for resource_type in ("evidence", "finding"):
        assert (TA, resource_type, "decision", "allowed") in summary
        assert (TA, resource_type, "outcome", "succeeded") in summary
    assert (TB, "finding", "decision", "denied") in summary
    assert {r["operation"] for r in rows} == {"list"}
