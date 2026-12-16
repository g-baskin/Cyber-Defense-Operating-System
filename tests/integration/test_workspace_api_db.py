"""ENG-023a PostgreSQL integration: workspace API over real inventory, evidence and job services.

Trace: UI-001/V14 API portion, S01 (cross-tenant uniform denial), S12 (audited reads).
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import replace
from datetime import date, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from harness import TENANT_A, TENANT_B, FixedClock, IdentityHarness
from psycopg.rows import dict_row
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from cdos.api.app import create_app
from cdos.api.routes import packaged_knowledge
from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditService
from cdos.catalog import Catalog, ProfileVersion, load_approved_catalog, promote
from cdos.connectors.capabilities import (
    CapabilityRegistry,
    ConnectorCapability,
    QueryOperation,
    SourceFormat,
    VersionRef,
)
from cdos.evidence.models import parse_evidence_draft
from cdos.evidence.redaction import RedactionRule, RedactionRuleSet
from cdos.evidence.service import EvidenceService
from cdos.inventory import InventoryScope, ProfileBinding, SourceDeclaration, SourceInventoryService
from cdos.jobs.models import parse_job_submission
from cdos.jobs.service import JobService
from cdos.settings import Settings

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
PROFILE_ID = "synthetic-firewall.network-traffic"
CONNECTOR = "synthetic-fixture-network"
TABLES = (
    "source_owner_history, source_instance, source_owner, evidence_record, job_run, audit_event"
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]

CAPABILITY = ConnectorCapability(
    connector_id=CONNECTOR,
    capability_version="1.0.0",
    operations=frozenset({QueryOperation.METADATA, QueryOperation.SAMPLE}),
    formats=frozenset({SourceFormat.JSON}),
    fields=frozenset({"src_endpoint.ip"}),
    profile_ref=VersionRef(artifact_id="network-traffic", version="2"),
    schema_ref=VersionRef(artifact_id="ocsf", version="1.10.0"),
)
RULES = RedactionRuleSet(
    version="net-redaction-1",
    salt_ref="synthetic-v1",
    rules=(
        RedactionRule(path="events.*.src_ip", classification="confidential", transform="hash"),
        RedactionRule(path="events.*.user", classification="confidential", transform="drop"),
    ),
)
KNOWLEDGE = packaged_knowledge()


def approved_catalog() -> Catalog:
    _, shipped = load_approved_catalog()
    candidate = shipped.get("profile", PROFILE_ID, 1)
    assert isinstance(candidate, ProfileVersion)
    return Catalog(
        (candidate, promote(candidate, "maintainer:catalog-reviewer", date(2026, 12, 16)))
    )


class Salts:
    def salt(self, tenant_id: UUID, salt_ref: str) -> bytes:
        return b"synthetic-eng023a-salt-0001" + tenant_id.bytes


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


class World:
    def __init__(self, runtime: Engine, audit_engine: Engine, ids: IdentityHarness) -> None:
        clock: FixedClock = ids.clock
        self.ids = ids
        audit = AuditService(PostgresAuditAppender(audit_engine), clock=clock)
        self.inventory = SourceInventoryService(
            engine=runtime,
            audit=audit,
            validator=ids.provider,
            catalog=approved_catalog(),
            registry=CapabilityRegistry((CAPABILITY,)),
            bindings=(ProfileBinding(connector_id=CONNECTOR, profile_id=PROFILE_ID),),
            scopes=(
                InventoryScope(tenant_id=TENANT_A.tenant_id, environments=frozenset({"lab-a"})),
                InventoryScope(tenant_id=TENANT_B.tenant_id, environments=frozenset({"lab-a"})),
            ),
            clock=clock,
        )
        self.evidence = EvidenceService(
            runtime, audit=audit, validator=ids.provider, clock=clock, salts=Salts()
        )
        self.jobs = JobService(
            runtime, validator=ids.provider, clock=clock, catalog_version="2026.12.15-1"
        )
        app = create_app(
            Settings(),
            identity_provider=ids.provider,
            audit_service=audit,
            clock=clock,
            workspace=replace(
                KNOWLEDGE, inventory=self.inventory, evidence=self.evidence, jobs=self.jobs
            ),
        )
        self.client = TestClient(app)
        start = clock.now() - timedelta(days=2)
        self.source: dict[str, list[UUID]] = {}
        self.job: dict[str, UUID] = {}
        self.sealed: dict[str, UUID] = {}
        for prefix in ("a", "b"):
            admin = ids.authenticate(f"{prefix}.admin")
            names = ("dmz-fw-03", "dmz-fw-04") if prefix == "a" else ("dmz-fw-03",)
            self.source[prefix] = sorted(
                self.inventory.register(admin, self.declaration(name)).source_id for name in names
            )
            submission = parse_job_submission(
                {
                    "job_type": "synthetic_noop",
                    "idempotency_key": f"eng023a-job-{prefix}01",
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
            job_id = self.jobs.submit(ids.authenticate(f"{prefix}.analyst"), submission).job_id
            self.job[prefix] = job_id
            draft = parse_evidence_draft(
                {
                    "kind": "normalized_event_sample",
                    "classification": "internal",
                    "job_id": str(job_id),
                    "profile_version": "network-traffic-1",
                    "mapping_version": "ocsf-1.10.0-net-1",
                    "schema_version": "1.10.0",
                    "source_ref": "fixture:network:sample-01",
                    "window_start": "2026-01-01T00:00:00Z",
                    "window_end": "2026-01-02T00:00:00Z",
                    "retention_class": "eval_90d",
                    "content": {
                        "row_count": 1,
                        "events": [
                            {"src_ip": "192.0.2.10", "user": "synthetic-user-1", "action": "a"}
                        ],
                    },
                }
            )
            self.sealed[prefix] = self.evidence.seal(admin, draft, ruleset=RULES).evidence_id
        with psycopg.connect(ADMIN_URL or "", autocommit=True) as connection:
            connection.execute("TRUNCATE audit_event")

    @staticmethod
    def declaration(name: str) -> SourceDeclaration:
        return SourceDeclaration.model_validate(
            {
                "display_name": name,
                "connector_id": CONNECTOR,
                "profile_id": PROFILE_ID,
                "profile_revision": 2,
                "environment": "lab-a",
                "source_format": "json",
            }
        )

    def get(self, key: str, path: str) -> Any:
        return self.client.get(
            path, headers={"Authorization": f"Bearer {self.ids.credential(key)}"}
        )


@pytest.fixture
def world(engines: tuple[Engine, Engine], identity_harness: IdentityHarness) -> World:
    return World(*engines, identity_harness)


def error_body(response: Any) -> dict[str, Any]:
    body = dict(response.json()["error"])
    assert body.pop("request_id")
    return body


@pytest.mark.parametrize(
    ("key", "collection", "attribute"),
    [
        ("a.analyst", "sources", "source"),
        ("a.reviewer", "evidence", "sealed"),
        ("a.analyst", "jobs", "job"),
    ],
)
def test_cross_tenant_reads_are_uniform_not_found(
    world: World, key: str, collection: str, attribute: str
) -> None:
    value = getattr(world, attribute)
    own = value["a"][0] if attribute == "source" else value["a"]
    foreign = value["b"][0] if attribute == "source" else value["b"]
    assert world.get(key, f"/api/v1/{collection}/{own}").status_code == 200
    other = world.get(key, f"/api/v1/{collection}/{foreign}")
    absent = world.get(key, f"/api/v1/{collection}/{uuid4()}")
    assert other.status_code == absent.status_code == 404
    assert (
        error_body(other)
        == error_body(absent)
        == {
            "code": "not_found",
            "message": "The resource was not found.",
        }
    )
    assert str(foreign) not in other.text


def test_evidence_view_is_sealed_redacted_content(world: World) -> None:
    response = world.get("a.reviewer", f"/api/v1/evidence/{world.sealed['a']}")
    body = response.json()
    assert response.status_code == 200 and body["redaction_state"] == "redacted"
    assert "192.0.2.10" not in response.text and "synthetic-user-1" not in response.text
    assert "tenant_id" not in body and "sealed_by" not in body


def test_source_list_is_tenant_scoped_paged_and_filtered(world: World) -> None:
    first = world.get("a.analyst", "/api/v1/sources?limit=1").json()
    assert len(first["items"]) == 1 and first["next_cursor"]
    second = world.get("a.analyst", f"/api/v1/sources?limit=1&cursor={first['next_cursor']}")
    seen = [first["items"][0]["source_id"], second.json()["items"][0]["source_id"]]
    assert [UUID(s) for s in seen] == world.source["a"] and second.json()["next_cursor"] is None
    eligible = world.get("a.analyst", "/api/v1/sources?eligibility=eligible").json()
    assert eligible["items"] == []
    unknown = world.get("a.analyst", "/api/v1/sources?eligibility=unknown").json()
    assert len(unknown["items"]) == 2
    bad = world.get("a.analyst", "/api/v1/sources?tenant_id=" + str(TENANT_B.tenant_id))
    assert (bad.status_code, bad.json()["error"]["code"]) == (422, "invalid_filter")


def test_owner_history_is_tenant_admin_only(world: World) -> None:
    own = world.source["a"][0]
    analyst = world.get("a.analyst", f"/api/v1/sources/{own}/owner-history")
    assert (analyst.status_code, analyst.json()["error"]["code"]) == (403, "authorization_denied")
    admin = world.get("a.admin", f"/api/v1/sources/{own}/owner-history")
    assert admin.status_code == 200 and admin.json()["items"] == []
    foreign = world.get("a.admin", f"/api/v1/sources/{world.source['b'][0]}/owner-history")
    assert foreign.status_code == 404


def test_reads_write_protected_audit_rows(world: World) -> None:
    assert world.get("a.analyst", "/api/v1/sources").status_code == 200
    assert world.get("a.analyst", "/api/v1/attack/tactics").status_code == 200
    assert world.get("a.analyst", "/api/v1/agents").status_code == 200
    denied = world.get("a.analyst", f"/api/v1/sources/{world.source['a'][0]}/owner-history")
    assert denied.status_code == 403
    rows = admin_rows(
        "SELECT tenant_id, phase, result, operation, resource_type, reason FROM audit_event "
        "ORDER BY event_at, ingested_at"
    )
    assert {r["tenant_id"] for r in rows} == {TENANT_A.tenant_id}
    summary = [(r["resource_type"], r["phase"], r["result"]) for r in rows]
    for resource_type in ("source", "workspace_knowledge", "agent_definition"):
        assert (resource_type, "decision", "allowed") in summary
        assert (resource_type, "outcome", "succeeded") in summary
    assert ("source_owner_history", "decision", "denied") in summary
