"""ENG-041 PostgreSQL integration: intel import, matches, forced RLS, append-only and API reads.

Trace: ENG-041, INT-001 synthetic portion, S01 (cross-tenant 404), S04/S12 (audited). Synthetic.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from typing import Any
from uuid import UUID

import psycopg
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from harness import TENANT_A, TENANT_B, IdentityHarness
from intel_support import AT, DAY, REVIEWER, approved_feed, f01_events
from psycopg.rows import dict_row
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from cdos.api.app import create_app
from cdos.api.routes import WorkspaceServices
from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditService
from cdos.intel import IntelError, IntelErrorCode, approve, load_synthetic_feed, seal
from cdos.intel.persistence import PostgresIntelRepository
from cdos.intel.service import IntelDenied, IntelService
from cdos.persistence.database import tenant_transaction
from cdos.settings import Settings

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TABLES = "intel_match, intel_indicator, audit_event"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


def admin_rows(query: str) -> list[dict[str, Any]]:
    with psycopg.connect(ADMIN_URL or "", row_factory=dict_row) as connection:
        return list(connection.execute(query).fetchall())  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def clean() -> Iterator[None]:
    with psycopg.connect(ADMIN_URL or "", autocommit=True) as connection:
        connection.execute(f"TRUNCATE {TABLES}")
    yield
    with psycopg.connect(ADMIN_URL or "", autocommit=True) as connection:
        connection.execute(f"TRUNCATE {TABLES}")


@pytest.fixture
def engines() -> Iterator[tuple[Engine, Engine]]:
    assert RUNTIME_URL is not None and AUDIT_URL is not None
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=2, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    yield runtime, audit
    runtime.dispose()
    audit.dispose()


def test_intel_import_correlate_isolation_and_api(
    engines: tuple[Engine, Engine], identity_harness: IdentityHarness
) -> None:
    runtime, audit_engine = engines
    ids = identity_harness
    audit = AuditService(PostgresAuditAppender(audit_engine), clock=ids.clock)
    service = IntelService(runtime, audit=audit, validator=ids.provider, clock=ids.clock)
    feed = approved_feed()
    a_admin, b_admin = ids.authenticate("a.admin"), ids.authenticate("b.admin")

    # Only approved feeds are stored; runtime workers and analysts cannot import.
    with pytest.raises(Exception, match="feed_not_approved"):
        service.import_feed(a_admin, load_synthetic_feed())
    with pytest.raises(IntelDenied):
        service.import_feed(ids.authenticate("b.worker"), feed)
    with pytest.raises(IntelDenied):
        service.import_feed(ids.authenticate("a.analyst"), feed)

    assert len(service.import_feed(a_admin, feed)) == 7
    assert len(service.import_feed(a_admin, feed)) == 7  # idempotent re-import
    service.import_feed(b_admin, feed)
    _, a_matches = service.correlate_and_record(a_admin, f01_events(), feed, AT)
    assert [(m.record_ref, m.decayed_confidence) for m in a_matches] == [("a-f01-0001", 40)]

    # Same feed version and indicator IDs with different content: rejected, nothing changes.
    original = load_synthetic_feed()
    items = list(original.indicators)
    items[0] = items[0].model_copy(update={"confidence": 81})
    altered = approve(seal(original.model_copy(update={"indicators": tuple(items)})), REVIEWER, DAY)
    with pytest.raises(IntelError) as conflict:
        service.import_feed(a_admin, altered)
    assert conflict.value.code is IntelErrorCode.INDICATOR_CONFLICT
    stored = service.list_indicators(a_admin, UUID(str(TENANT_A.tenant_id)))
    assert len(stored) == 7 and stored[0].confidence == 80
    assert stored[0].indicator_digest == a_matches[0].indicator_digest

    # Forced RLS: B sees only its own indicators and none of A's matches.
    tenant_b = UUID(str(TENANT_B.tenant_id))
    assert len(service.list_indicators(b_admin, tenant_b)) == 7
    assert service.list_matches(b_admin, tenant_b) == ()
    assert service.get_match(b_admin, tenant_b, a_matches[0].match_id) is None
    with pytest.raises(IntelDenied):
        service.list_matches(b_admin, UUID(str(TENANT_A.tenant_id)))

    # Append-only at the database, and the database rejects unsourced or verdict-worded rows.
    tenant_a = UUID(str(TENANT_A.tenant_id))
    for statement in (
        "UPDATE intel_match SET decayed_confidence = 0",
        "DELETE FROM intel_indicator",
        "UPDATE intel_indicator SET source = '{}'::jsonb",
    ):
        with pytest.raises(sa.exc.DBAPIError), tenant_transaction(runtime, tenant_a) as conn:
            conn.execute(sa.text(statement))
    repo = PostgresIntelRepository(runtime)
    bad_indicator = service.list_indicators(a_admin, tenant_a)[0].model_copy(
        update={"feed_version": "9.9.9", "source": {}}
    )
    with pytest.raises(sa.exc.IntegrityError), repo.transaction(tenant_a) as conn:
        repo.insert_indicators(conn, [bad_indicator], UUID(a_admin.actor_id))
    worded = a_matches[0].model_copy(
        update={"match_id": UUID(int=1), "summary": "Confirmed compromise"}
    )
    with pytest.raises(sa.exc.IntegrityError), repo.transaction(tenant_a) as conn:
        repo.insert_matches(conn, [worded], UUID(a_admin.actor_id))
    # A match must pin the stored indicator's content digest.
    stale = a_matches[0].model_copy(update={"match_id": UUID(int=2), "indicator_digest": "0" * 64})
    with pytest.raises(sa.exc.IntegrityError), repo.transaction(tenant_a) as conn:
        repo.insert_matches(conn, [stale], UUID(a_admin.actor_id))
    # A match must reference an indicator stored for the same tenant (composite FK).
    orphan = a_matches[0].model_copy(update={"tenant_id": tenant_b, "feed_version": "2.0.0"})
    with pytest.raises(sa.exc.IntegrityError), repo.transaction(tenant_b) as conn:
        repo.insert_matches(conn, [orphan], UUID(b_admin.actor_id))

    # API over the real repository: the tenant from the principal, cross-tenant 404.
    client = TestClient(
        create_app(
            Settings(),
            identity_provider=ids.provider,
            audit_service=audit,
            clock=ids.clock,
            workspace=WorkspaceServices(intel=repo),
        )
    )

    def get(key: str, path: str) -> Any:
        return client.get(path, headers={"Authorization": f"Bearer {ids.credential(key)}"})

    listed = get("a.analyst", "/api/v1/intel/matches")
    assert listed.status_code == 200
    assert [m["kind"] for m in listed.json()["items"]] == ["matched_indicator"]
    path = f"/api/v1/intel/matches/{a_matches[0].match_id}"
    assert get("a.analyst", path).status_code == 200
    other, absent = get("b.analyst", path), get("b.analyst", f"/api/v1/intel/matches/{UUID(int=7)}")
    assert other.status_code == absent.status_code == 404
    assert other.json()["error"]["code"] == absent.json()["error"]["code"] == "not_found"
    assert len(get("b.analyst", "/api/v1/intel/indicators").json()["items"]) == 7

    types = {r["resource_type"] for r in admin_rows("SELECT resource_type FROM audit_event")}
    assert {"intel_indicator", "intel_match"} <= types
