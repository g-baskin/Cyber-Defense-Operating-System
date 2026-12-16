"""ENG-011 PostgreSQL integration: V02, V11 owner portion, S01 and F07 inventory cases."""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import date
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from harness import IdentityHarness
from psycopg.rows import dict_row
from sqlalchemy import create_engine, delete, insert, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError

from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import (
    AuditedAuthorizationDenied,
    AuditRecord,
    AuditService,
    AuditUnavailable,
)
from cdos.catalog import Catalog, ProfileVersion, load_approved_catalog, promote, retire
from cdos.connectors.capabilities import (
    CapabilityRegistry,
    ConnectorCapability,
    QueryOperation,
    SourceFormat,
    VersionRef,
)
from cdos.domain.identity import PrincipalContext
from cdos.inventory import (
    DiscoveryFixture,
    Eligibility,
    EligibilityReason,
    InventoryError,
    InventoryErrorCode,
    InventoryScope,
    OwnerStatus,
    ProfileBinding,
    Resolution,
    SourceDeclaration,
    SourceInventoryService,
)
from cdos.persistence.database import tenant_transaction
from cdos.persistence.schema import source_instance, source_owner_history

AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TENANT_A = UUID("00000000-0000-4000-8000-00000000000a")
TENANT_B = UUID("00000000-0000-4000-8000-00000000000b")
PROFILE_ID = "synthetic-firewall.network-traffic"
UNREVIEWED = "synthetic-firewall.unreviewed-traffic"
CONNECTOR = "synthetic-fixture-network"
REVIEWER = "maintainer:catalog-reviewer"
TABLES = ("source_owner", "source_instance", "source_owner_history")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not AUDIT_URL or not RUNTIME_URL or not ADMIN_URL,
        reason="PostgreSQL inventory integration URLs are not configured",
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


def catalogs() -> tuple[Catalog, Catalog]:
    """(r1 candidate + r2 approved), and the same chain with r3 retiring (withdrawing) r2."""
    _, shipped = load_approved_catalog()
    candidate = shipped.get("profile", PROFILE_ID, 1)
    assert isinstance(candidate, ProfileVersion)
    approved = promote(candidate, REVIEWER, date(2026, 12, 16))
    retired = retire(approved, REVIEWER, date(2026, 12, 16))
    return Catalog((candidate, approved)), Catalog((candidate, approved, retired))


APPROVED_CATALOG, RETIRED_CATALOG = catalogs()


def declaration(**changes: Any) -> SourceDeclaration:
    data: dict[str, Any] = {
        "display_name": "dmz-fw-03",
        "connector_id": CONNECTOR,
        "profile_id": PROFILE_ID,
        "profile_revision": 2,
        "environment": "lab-a",
        "source_format": "json",
    }
    data.update(changes)
    return SourceDeclaration.model_validate(data)


def admin_rows(query: str) -> list[dict[str, Any]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute(query).fetchall())  # type: ignore[arg-type]


def audit_rows() -> list[dict[str, Any]]:
    return admin_rows(
        "SELECT tenant_id, phase, result, operation, resource_type, resource_id, reason "
        "FROM audit_event ORDER BY ingested_at, phase"
    )


def outcomes(rows: list[dict[str, Any]], resource_id: UUID) -> list[tuple[str, str]]:
    return [(r["phase"], r["result"]) for r in rows if r["resource_id"] == resource_id]


@pytest.fixture(autouse=True)
def clean() -> Iterator[None]:
    assert ADMIN_URL is not None
    statement = "TRUNCATE source_owner_history, source_instance, source_owner, audit_event"
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(statement)
    yield
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(statement)


@pytest.fixture
def runtime_engine() -> Iterator[Engine]:
    assert RUNTIME_URL is not None
    engine = create_engine(RUNTIME_URL, hide_parameters=True)
    yield engine
    engine.dispose()


@pytest.fixture
def append_engine() -> Iterator[Engine]:
    assert AUDIT_URL is not None
    engine = create_engine(AUDIT_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    yield engine
    engine.dispose()


class Services:
    def __init__(
        self,
        runtime: Engine,
        appender: Any,
        identity: IdentityHarness,
        catalog: Catalog,
        environments_a: frozenset[str] = frozenset({"lab-a", "lab-b"}),
        **bounds: int,
    ) -> None:
        self.identity = identity
        self.audit = AuditService(appender, clock=identity.clock)
        self.service = SourceInventoryService(
            engine=runtime,
            audit=self.audit,
            validator=identity.provider,
            catalog=catalog,
            registry=CapabilityRegistry((CAPABILITY,)),
            bindings=(
                ProfileBinding(connector_id=CONNECTOR, profile_id=PROFILE_ID),
                ProfileBinding(connector_id=CONNECTOR, profile_id=UNREVIEWED),
            ),
            scopes=(
                InventoryScope(tenant_id=TENANT_A, environments=environments_a),
                InventoryScope(tenant_id=TENANT_B, environments=frozenset({"lab-a"})),
            ),
            clock=identity.clock,
            **bounds,
        )

    def principal(self, key: str) -> PrincipalContext:
        return self.identity.authenticate(key, request_id=str(uuid4()))


@pytest.fixture
def services(
    runtime_engine: Engine, append_engine: Engine, identity_harness: IdentityHarness
) -> Services:
    return Services(
        runtime_engine, PostgresAuditAppender(append_engine), identity_harness, APPROVED_CATALOG
    )


def expect_error(code: InventoryErrorCode, call: Any, *args: Any) -> None:
    with pytest.raises(InventoryError) as raised:
        call(*args)
    assert raised.value.code is code


def test_tables_force_rls_and_history_is_append_only(runtime_engine: Engine) -> None:
    rows = admin_rows(
        "SELECT relname, relrowsecurity, relforcerowsecurity, pg_get_userbyid(relowner) AS owner "
        "FROM pg_class WHERE relname IN ('source_owner', 'source_instance', "
        "'source_owner_history') ORDER BY relname"
    )
    assert [(r["relrowsecurity"], r["relforcerowsecurity"], r["owner"]) for r in rows] == [
        (True, True, "cdos_schema_owner")
    ] * 3
    privileges = {
        (r["t"], r["p"])
        for r in admin_rows(
            "SELECT t, p FROM unnest(ARRAY['source_owner','source_instance',"
            "'source_owner_history']) AS t CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE',"
            "'DELETE','TRUNCATE','REFERENCES','TRIGGER']) AS p "
            "WHERE has_table_privilege('cdos_runtime', t, p)"
        )
    }
    assert privileges == {
        ("source_owner", "SELECT"),
        ("source_owner", "INSERT"),
        ("source_instance", "SELECT"),
        ("source_instance", "INSERT"),
        ("source_instance", "UPDATE"),
        ("source_owner_history", "SELECT"),
        ("source_owner_history", "INSERT"),
    }
    with tenant_transaction(runtime_engine, TENANT_A) as connection:
        with pytest.raises(DBAPIError):
            connection.execute(update(source_owner_history).values(sequence=9))
    with tenant_transaction(runtime_engine, TENANT_A) as connection:
        with pytest.raises(DBAPIError):
            connection.execute(delete(source_owner_history))
    with tenant_transaction(runtime_engine, TENANT_A) as connection:
        with pytest.raises(DBAPIError):
            connection.execute(delete(source_instance))
    with runtime_engine.connect() as connection:
        with pytest.raises(DBAPIError):
            connection.execute(text("TRUNCATE source_owner_history"))


def test_register_requires_approved_bound_in_scope_profile(services: Services) -> None:
    admin = services.principal("a.admin")
    register = services.service.register
    source = register(admin, declaration())
    assert (source.resolution, source.eligibility, source.owner_status) == (
        Resolution.RESOLVED,
        Eligibility.UNKNOWN,
        OwnerStatus.UNASSIGNED,
    )
    assert source.eligibility_reason is EligibilityReason.AWAITING_REVIEW
    assert source.tenant_id == TENANT_A and source.capability_version == "1.0.0"
    # Candidate r1, unknown revision, an unreviewed profile, an unbound connector, a format the
    # capability does not declare and an environment outside the tenant's authorized scope.
    cases = (
        (InventoryErrorCode.PROFILE_NOT_APPROVED, declaration(profile_revision=1)),
        (InventoryErrorCode.PROFILE_NOT_APPROVED, declaration(profile_revision=7)),
        (InventoryErrorCode.PROFILE_NOT_APPROVED, declaration(profile_id=UNREVIEWED)),
        (InventoryErrorCode.PROFILE_NOT_BOUND, declaration(connector_id="unknown-connector")),
        (InventoryErrorCode.CAPABILITY_UNSUPPORTED, declaration(source_format="csv")),
        (InventoryErrorCode.ENVIRONMENT_OUT_OF_SCOPE, declaration(environment="production")),
    )
    for code, value in cases:
        expect_error(code, register, admin, value)
    rows = audit_rows()
    assert [(r["phase"], r["result"]) for r in rows].count(("outcome", "failed")) == len(cases)
    assert [(r["phase"], r["result"]) for r in rows].count(("decision", "allowed")) == 7
    assert outcomes(rows, source.source_id) == [("decision", "allowed"), ("outcome", "succeeded")]
    assert {r["operation"] for r in rows} == {"create"}
    assert len(services.service.list(admin).items) == 1


def test_retired_profile_revision_is_refused(
    runtime_engine: Engine, append_engine: Engine, identity_harness: IdentityHarness
) -> None:
    retired = Services(
        runtime_engine, PostgresAuditAppender(append_engine), identity_harness, RETIRED_CATALOG
    )
    admin = retired.principal("a.admin")
    expect_error(
        InventoryErrorCode.PROFILE_NOT_APPROVED, retired.service.register, admin, declaration()
    )
    report = retired.service.discover(admin, DiscoveryFixture.SYNTHETIC_NETWORK_V1)
    assert report.registered == ()
    assert {s.reason for s in report.skipped} >= {InventoryErrorCode.PROFILE_NOT_APPROVED}


def test_f07_discovery_keeps_same_name_ambiguous_until_resolved_with_evidence(
    services: Services,
) -> None:
    admin = services.principal("a.admin")
    report = services.service.discover(admin, DiscoveryFixture.SYNTHETIC_NETWORK_V1)
    by_key = {s.discovery_key: s for s in report.registered}
    assert set(by_key) == {
        "syn-edge-fw-01-lab-a",
        "syn-edge-fw-01-lab-b",
        "syn-core-fw-01",
        "syn-unlabeled-07",
    }
    assert {(s.discovery_key, s.reason) for s in report.skipped} == {
        ("syn-branch-fw-02", InventoryErrorCode.PROFILE_NOT_APPROVED),
        ("syn-prod-fw-09", InventoryErrorCode.ENVIRONMENT_OUT_OF_SCOPE),
    }
    edge_a = services.service.get(admin, by_key["syn-edge-fw-01-lab-a"].source_id)
    edge_b = by_key["syn-edge-fw-01-lab-b"]
    assert edge_a.source_id != edge_b.source_id
    assert edge_a.resolution is edge_b.resolution is Resolution.AMBIGUOUS
    assert by_key["syn-core-fw-01"].resolution is Resolution.RESOLVED
    assert by_key["syn-unlabeled-07"].resolution is Resolution.UNKNOWN
    assert edge_a.eligibility_reason is EligibilityReason.IDENTITY_UNRESOLVED

    # Rerun is idempotent and still offline.
    again = services.service.discover(admin, DiscoveryFixture.SYNTHETIC_NETWORK_V1)
    assert again.registered == ()
    assert {s.reason for s in again.skipped} >= {InventoryErrorCode.ALREADY_REGISTERED}
    expect_error(
        InventoryErrorCode.FIXTURE_UNKNOWN, services.service.discover, admin, "../../etc/passwd"
    )

    expect_error(
        InventoryErrorCode.ELIGIBILITY_REQUIRES_RESOLUTION,
        services.service.set_eligibility,
        admin,
        edge_a.source_id,
        Eligibility.ELIGIBLE,
        EligibilityReason.IN_AUTHORIZED_SCOPE,
    )
    expect_error(
        InventoryErrorCode.EVIDENCE_REQUIRED,
        services.service.resolve,
        admin,
        edge_a.source_id,
        "trust me",
    )
    resolved = services.service.resolve(admin, edge_a.source_id, "evidence:f07-edge-lab-a")
    assert resolved.resolution is Resolution.RESOLVED
    assert resolved.resolution_evidence_ref == "evidence:f07-edge-lab-a"
    assert resolved.eligibility_reason is EligibilityReason.AWAITING_REVIEW
    assert services.service.get(admin, edge_b.source_id).resolution is Resolution.AMBIGUOUS
    expect_error(
        InventoryErrorCode.INVALID_TRANSITION,
        services.service.resolve,
        admin,
        edge_a.source_id,
        "evidence:again",
    )
    expect_error(
        InventoryErrorCode.INVALID_REASON,
        services.service.set_eligibility,
        admin,
        edge_a.source_id,
        Eligibility.ELIGIBLE,
        EligibilityReason.AWAITING_REVIEW,
    )
    eligible = services.service.set_eligibility(
        admin, edge_a.source_id, Eligibility.ELIGIBLE, EligibilityReason.IN_AUTHORIZED_SCOPE
    )
    # v1 insert, v2 demoted by the lab-b peer, v3 resolved, v4 eligible.
    assert eligible.eligibility is Eligibility.ELIGIBLE and eligible.row_version == 4

    # Only resolved, eligible, still-approved sources reach the ENG-006 query lookup.
    result = services.service.query_inventory(admin)
    assert (result.exported, result.truncated) == (1, False)
    inventory = result.inventory
    assert inventory.lookup(str(TENANT_A), str(edge_a.source_id)) is not None
    assert inventory.lookup(str(TENANT_A), str(edge_b.source_id)) is None
    assert inventory.lookup(str(TENANT_A), str(by_key["syn-core-fw-01"].source_id)) is None


def test_duplicate_candidate_and_peer_demotion(services: Services) -> None:
    admin = services.principal("a.admin")
    first = services.service.register(admin, declaration(display_name="core-fw-01"))
    services.service.set_eligibility(
        admin, first.source_id, Eligibility.ELIGIBLE, EligibilityReason.IN_AUTHORIZED_SCOPE
    )
    second = services.service.register(admin, declaration(display_name="Core-FW-01"))
    assert second.resolution is Resolution.DUPLICATE_CANDIDATE
    demoted = services.service.get(admin, first.source_id)
    assert demoted.resolution is Resolution.AMBIGUOUS
    assert (demoted.eligibility, demoted.eligibility_reason) == (
        Eligibility.UNKNOWN,
        EligibilityReason.IDENTITY_UNRESOLVED,
    )
    third = services.service.register(
        admin, declaration(display_name="core-fw-01", environment="lab-b")
    )
    assert third.resolution is Resolution.AMBIGUOUS


def test_owner_assignment_history_and_unassigned_state(services: Services) -> None:
    admin = services.principal("a.admin")
    source = services.service.register(admin, declaration())
    network = services.service.register_owner(admin, "team:network-ops")
    platform = services.service.register_owner(admin, "team:platform")
    expect_error(
        InventoryErrorCode.OWNER_LABEL_TAKEN,
        services.service.register_owner,
        admin,
        "team:network-ops",
    )
    foreign = services.service.register_owner(services.principal("b.admin"), "team:network-ops")
    expect_error(
        InventoryErrorCode.OWNER_NOT_FOUND,
        services.service.assign_owner,
        admin,
        source.source_id,
        foreign.owner_id,
    )
    expect_error(
        InventoryErrorCode.INVALID_TRANSITION,
        services.service.unassign_owner,
        admin,
        source.source_id,
    )
    assigned = services.service.assign_owner(admin, source.source_id, network.owner_id)
    assert (assigned.owner_status, assigned.owner_id) == (OwnerStatus.ASSIGNED, network.owner_id)
    expect_error(
        InventoryErrorCode.INVALID_TRANSITION,
        services.service.assign_owner,
        admin,
        source.source_id,
        network.owner_id,
    )
    services.service.assign_owner(admin, source.source_id, platform.owner_id)
    cleared = services.service.unassign_owner(admin, source.source_id)
    assert (cleared.owner_status, cleared.owner_id) == (OwnerStatus.UNASSIGNED, None)
    history = services.service.owner_history(admin, source.source_id)
    assert [(h.sequence, h.action.value, h.owner_id) for h in history] == [
        (1, "assigned", network.owner_id),
        (2, "assigned", platform.owner_id),
        (3, "unassigned", None),
    ]
    assert {h.actor_id for h in history} == {UUID(admin.actor_id)}
    # History is restricted to the tenant admin role (deliberate P1 choice); analysts read sources.
    analyst = services.principal("a.analyst")
    assert services.service.get(analyst, source.source_id).owner_status is OwnerStatus.UNASSIGNED
    with pytest.raises(AuditedAuthorizationDenied):
        services.service.owner_history(analyst, source.source_id)
    denial = [r for r in audit_rows() if r["result"] == "denied"]
    assert [(r["resource_type"], r["reason"]) for r in denial] == [
        ("source_owner_history", "resource_type_not_allowed")
    ]


def test_cross_tenant_reads_and_updates_are_denied(
    services: Services, runtime_engine: Engine
) -> None:
    admin_a = services.principal("a.admin")
    admin_b = services.principal("b.admin")
    source = services.service.register(admin_a, declaration())
    owner_b = services.service.register_owner(admin_b, "team:b-ops")
    calls = (
        (services.service.get, (admin_b, source.source_id)),
        (services.service.owner_history, (admin_b, source.source_id)),
        (services.service.assign_owner, (admin_b, source.source_id, owner_b.owner_id)),
        (services.service.unassign_owner, (admin_b, source.source_id)),
        (services.service.resolve, (admin_b, source.source_id, "evidence:x")),
        (
            services.service.set_eligibility,
            (admin_b, source.source_id, Eligibility.INELIGIBLE, EligibilityReason.OUT_OF_SCOPE),
        ),
    )
    for call, args in calls:
        expect_error(InventoryErrorCode.SOURCE_NOT_FOUND, call, *args)
    assert services.service.list(admin_b).items == ()
    assert services.service.get(admin_a, source.source_id).row_version == 1
    # Database layer: tenant B context neither sees nor updates A's row; cannot write A's history.
    with tenant_transaction(runtime_engine, TENANT_B) as connection:
        assert (
            connection.execute(
                update(source_instance)
                .where(source_instance.c.source_id == source.source_id)
                .values(display_name="hijacked")
            ).rowcount
            == 0
        )
    with tenant_transaction(runtime_engine, TENANT_B) as connection:
        with pytest.raises(DBAPIError):
            connection.execute(
                insert(source_owner_history).values(
                    tenant_id=TENANT_A,
                    entry_id=uuid4(),
                    source_id=source.source_id,
                    sequence=1,
                    action="unassigned",
                    owner_id=None,
                    actor_id=uuid4(),
                    request_id=uuid4(),
                    recorded_at=services.identity.clock.now(),
                )
            )
    # Failed cross-tenant attempts are audited in the requesting tenant only.
    rows = audit_rows()
    foreign = [r for r in rows if r["tenant_id"] == TENANT_B and r["result"] == "failed"]
    assert len(foreign) == len(calls)
    # B's own records name only the identifier B supplied; none report success.
    assert not [r for r in foreign if r["result"] == "succeeded"]
    assert not [
        r
        for r in rows
        if r["tenant_id"] == TENANT_B
        and r["result"] == "succeeded"
        and r["resource_id"] == source.source_id
    ]


def test_role_denials_are_audited_and_change_nothing(services: Services) -> None:
    analyst = services.principal("a.analyst")
    reviewer = services.principal("a.reviewer")
    for principal in (analyst, reviewer):
        with pytest.raises(AuditedAuthorizationDenied):
            services.service.register(principal, declaration())
        with pytest.raises(AuditedAuthorizationDenied):
            services.service.register_owner(principal, "team:x")
        with pytest.raises(AuditedAuthorizationDenied):
            services.service.discover(principal, DiscoveryFixture.SYNTHETIC_NETWORK_V1)
    with pytest.raises(AuditedAuthorizationDenied):
        services.service.list(reviewer)
    rows = audit_rows()
    assert len(rows) == 7
    assert all(r["result"] == "denied" and r["phase"] == "decision" for r in rows)
    assert services.service.list(analyst).items == ()


def test_pagination_is_bounded_and_ordered(services: Services) -> None:
    admin = services.principal("a.admin")
    created = sorted(
        services.service.register(admin, declaration(display_name=f"pg-src-{n}")).source_id
        for n in range(5)
    )
    first = services.service.list(admin, limit=2)
    second = services.service.list(admin, limit=2, after=first.next_after)
    third = services.service.list(admin, limit=2, after=second.next_after)
    seen = [s.source_id for page in (first, second, third) for s in page.items]
    assert seen == created and third.next_after is None
    assert len(services.service.list(admin, limit=10_000).items) == 5


class FailingOutcome:
    """Fails the success outcome append so the mutation must roll back."""

    def __init__(self, inner: PostgresAuditAppender) -> None:
        self.inner = inner

    def append(self, record: AuditRecord) -> None:
        if record.phase.value == "outcome":
            raise RuntimeError("synthetic audit outage")
        self.inner.append(record)


def test_audit_failure_rolls_back_mutation(
    runtime_engine: Engine, append_engine: Engine, identity_harness: IdentityHarness
) -> None:
    failing = Services(
        runtime_engine,
        FailingOutcome(PostgresAuditAppender(append_engine)),
        identity_harness,
        APPROVED_CATALOG,
    )
    admin = failing.principal("a.admin")
    with pytest.raises(AuditUnavailable):
        failing.service.register(admin, declaration())
    with pytest.raises(AuditUnavailable):
        failing.service.discover(admin, DiscoveryFixture.SYNTHETIC_NETWORK_V1)
    assert failing.audit.degraded
    assert admin_rows("SELECT count(*) AS n FROM source_instance") == [{"n": 0}]
    assert [(r["phase"], r["result"]) for r in audit_rows()] == [("decision", "allowed")] * 2


def test_discovery_report_reflects_final_persisted_state(services: Services) -> None:
    admin = services.principal("a.admin")
    report = services.service.discover(admin, DiscoveryFixture.SYNTHETIC_NETWORK_V1)
    edges = [s for s in report.registered if s.display_name == "edge-fw-01"]
    assert len(edges) == 2
    assert {s.resolution for s in edges} == {Resolution.AMBIGUOUS}
    for item in report.registered:
        assert services.service.get(admin, item.source_id) == item


def _eligible(services: Services, admin: PrincipalContext, name: str, environment: str) -> UUID:
    source = services.service.register(
        admin, declaration(display_name=name, environment=environment)
    )
    services.service.set_eligibility(
        admin, source.source_id, Eligibility.ELIGIBLE, EligibilityReason.IN_AUTHORIZED_SCOPE
    )
    return source.source_id


def test_query_inventory_rechecks_current_scope_and_flags_truncation(
    runtime_engine: Engine, append_engine: Engine, identity_harness: IdentityHarness
) -> None:
    def build(catalog: Catalog, environments: frozenset[str], **bounds: int) -> Services:
        return Services(
            runtime_engine,
            PostgresAuditAppender(append_engine),
            identity_harness,
            catalog,
            environments,
            **bounds,
        )

    wide = build(APPROVED_CATALOG, frozenset({"lab-a", "lab-b"}))
    admin = wide.principal("a.admin")
    lab_a = _eligible(wide, admin, "scope-a-1", "lab-a")
    lab_b = {_eligible(wide, admin, f"scope-b-{n}", "lab-b") for n in range(3)}
    full = wide.service.query_inventory(admin)
    assert (full.exported, full.truncated) == (4, False)

    # Scope narrowed after registration: lab-b sources are excluded before the limit applies,
    # so a limit of 1 with batch size 1 still returns the only in-scope source, complete.
    narrow = build(
        APPROVED_CATALOG, frozenset({"lab-a"}), query_inventory_limit=1, query_batch_size=1
    )
    narrowed = narrow.service.query_inventory(admin)
    assert (narrowed.exported, narrowed.truncated) == (1, False)
    assert narrowed.inventory.lookup(str(TENANT_A), str(lab_a)) is not None
    assert all(narrowed.inventory.lookup(str(TENANT_A), str(s)) is None for s in lab_b)

    # More qualifying sources than the injected limit: explicit truncation, never silent.
    small = build(
        APPROVED_CATALOG, frozenset({"lab-a", "lab-b"}), query_inventory_limit=2, query_batch_size=1
    )
    partial = small.service.query_inventory(admin)
    assert (partial.exported, partial.truncated) == (2, True)
    exact = build(
        APPROVED_CATALOG, frozenset({"lab-a", "lab-b"}), query_inventory_limit=4, query_batch_size=3
    )
    complete = exact.service.query_inventory(admin)
    assert (complete.exported, complete.truncated) == (4, False)

    # Withdrawn (retired) profile revision: filtered in SQL, nothing exported, not truncated.
    withdrawn = build(RETIRED_CATALOG, frozenset({"lab-a", "lab-b"}), query_inventory_limit=1)
    none = withdrawn.service.query_inventory(admin)
    assert (none.exported, none.truncated) == (0, False)
