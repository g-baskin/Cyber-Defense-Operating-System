"""ENG-006 decision-boundary and result-contract tests. No data access or external calls."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from itertools import count
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from cdos.audit.service import (
    AuditedAuthorizationDenied,
    AuditRecord,
    AuditResult,
    AuditService,
)
from cdos.connectors.authorization import (
    AuthorizedQuery,
    QueryGrant,
    QueryGrantSet,
    authorize_query,
)
from cdos.connectors.capabilities import (
    CapabilityRegistry,
    ConnectorCapability,
    QueryOperation,
    SourceFormat,
    SourceInventory,
    SourceRegistration,
    VersionRef,
)
from cdos.connectors.limits import QueryLimits
from cdos.connectors.query import QuerySpec, parse_query_spec
from cdos.connectors.results import (
    AggregateBucket,
    PageInfo,
    PartialReason,
    QueryResult,
    QueryScope,
    QueryState,
    ResultContractError,
    SampleRow,
    SourceTimes,
    not_executed,
    verify_result,
)
from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    TenantMembership,
)
from cdos.policy.engine import Operation, PolicyRequest
from cdos.settings import Settings

NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
START = datetime(2026, 12, 1, tzinfo=UTC)
PURPOSE = "synthetic telemetry assessment"
TENANT_A = "00000000-0000-4000-8000-00000000000a"
TENANT_B = "00000000-0000-4000-8000-00000000000b"
ACTOR = "10000000-0000-4000-8000-00000000000a"
MEMBERSHIP = "20000000-0000-4000-8000-00000000000a"
SESSION = "30000000-0000-4000-8000-00000000000a"
REQUEST = "40000000-0000-4000-8000-00000000000a"
SOURCE_A = "50000000-0000-4000-8000-00000000000a"
SOURCE_B = "50000000-0000-4000-8000-00000000000b"
CREDENTIAL = "synthetic-development-credential-0001"
PROFILE = VersionRef(artifact_id="network-traffic", version="1")

CAPABILITY = ConnectorCapability(
    connector_id="synthetic-network",
    capability_version="1.0.0",
    operations=frozenset(QueryOperation),
    formats=frozenset({SourceFormat.JSON}),
    fields=frozenset({"time", "src_endpoint.ip", "dst_endpoint.port", "user.name"}),
    filterable_fields=frozenset({"src_endpoint.ip", "dst_endpoint.port", "user.name"}),
    groupable_fields=frozenset({"dst_endpoint.port"}),
    profile_ref=PROFILE,
    schema_ref=VersionRef(artifact_id="ocsf", version="1.10.0"),
)
REGISTRY = CapabilityRegistry((CAPABILITY,))
INVENTORY = SourceInventory(
    (
        SourceRegistration(
            tenant_id=TENANT_A,
            source_id=SOURCE_A,
            connector_id="synthetic-network",
            source_format=SourceFormat.JSON,
            profile_ref=PROFILE,
        ),
        SourceRegistration(
            tenant_id=TENANT_B,
            source_id=SOURCE_B,
            connector_id="synthetic-network",
            source_format=SourceFormat.JSON,
            profile_ref=PROFILE,
        ),
    ),
    REGISTRY,
)
ANALYST_GRANT = QueryGrant(
    grant_id="grant-analyst-network",
    role=Role.ANALYST,
    operations=frozenset(QueryOperation),
    source_ids=frozenset({SOURCE_A}),
    fields=frozenset({"time", "src_endpoint.ip", "dst_endpoint.port"}),
    earliest_start=datetime(2026, 11, 1, tzinfo=UTC),
    max_interval=timedelta(days=7),
    max_rows=500,
    max_bytes=1024 * 1024,
    max_deadline_seconds=5,
)
# Covers a sensitive field but only through a role with no source/operation grant here.
CATALOG_GRANT = QueryGrant(
    grant_id="grant-catalog-user",
    role=Role.CATALOG_REVIEWER,
    operations=frozenset({QueryOperation.SAMPLE}),
    source_ids=frozenset({"50000000-0000-4000-8000-0000000000ff"}),
    fields=frozenset({"user.name"}),
)
GRANTS = QueryGrantSet(
    tenant_id=TENANT_A,
    policy_version="p1-evaluation-v1",
    grants=(ANALYST_GRANT, CATALOG_GRANT),
)


def identity(
    roles: frozenset[Role] = frozenset({Role.ANALYST}),
) -> tuple[DevelopmentIdentityProvider, PrincipalContext]:
    provider = DevelopmentIdentityProvider(
        Settings(),
        actors=(Actor(actor_id=ACTOR),),
        memberships=(
            TenantMembership(
                membership_id=MEMBERSHIP,
                actor_id=ACTOR,
                tenant_id=TENANT_A,
                roles=roles,
                allowed_purposes=frozenset({PURPOSE}),
            ),
        ),
        sessions=(
            DevelopmentSession.from_credential(
                credential=CREDENTIAL,
                session_id=SESSION,
                actor_id=ACTOR,
                membership_id=MEMBERSHIP,
                membership_version=1,
                issued_at=NOW - timedelta(minutes=5),
                expires_at=NOW + timedelta(hours=1),
            ),
        ),
    )
    principal = provider.authenticate(
        credential=CREDENTIAL, required_purpose=PURPOSE, request_id=REQUEST, now=NOW
    )
    return provider, principal


def spec(**overrides: Any) -> QuerySpec:
    values: dict[str, Any] = {
        "source_id": SOURCE_A,
        "operation": "sample",
        "interval": {"start": START, "end": START + timedelta(days=1)},
        "fields": ["time", "src_endpoint.ip"],
        "filter": {
            "kind": "predicate",
            "field": "dst_endpoint.port",
            "operator": "eq",
            "value": 53,
        },
        "budget": {"max_rows": 100, "max_bytes": 65536, "deadline_seconds": 5},
    }
    values.update(overrides)
    return parse_query_spec(values)


def ids() -> Iterator[str]:
    for index in count(1):
        yield f"60000000-0000-4000-8000-{index:012d}"


def decide(
    query: QuerySpec | None = None,
    *,
    roles: frozenset[Role] = frozenset({Role.ANALYST}),
    grants: QueryGrantSet | None = GRANTS,
    principal: PrincipalContext | None = None,
    provider: DevelopmentIdentityProvider | None = None,
    use_validator: bool = True,
    inventory: SourceInventory = INVENTORY,
) -> Any:
    default_provider, default_principal = identity(roles)
    sequence = ids()
    return authorize_query(
        principal=principal or default_principal,
        spec=query or spec(),
        inventory=inventory,
        registry=REGISTRY,
        grants=grants,
        validator=(provider or default_provider) if use_validator else None,
        now=NOW,
        id_factory=lambda: next(sequence),
    )


def authorized(query: QuerySpec | None = None) -> AuthorizedQuery:
    decision = decide(query)
    assert decision.allowed, decision.reason
    assert decision.query is not None
    return decision.query


# --- Authorization decision boundaries -------------------------------------------------------


def test_authorized_query_binds_server_derived_identity_and_versions() -> None:
    decision = decide()
    assert decision.allowed is True
    assert decision.reason == "authorized"
    query = decision.query
    assert query.tenant_id == TENANT_A
    assert query.actor_id == ACTOR
    assert query.grant_id == "grant-analyst-network"
    assert query.capability.capability_version == "1.0.0"
    assert query.capability.schema_ref.version == "1.10.0"
    assert query.query_ref != query.decision_id
    with pytest.raises(ValidationError):
        query.tenant_id = TENANT_B  # type: ignore[misc]


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"source_id": SOURCE_B}, "source_not_found"),
        ({"source_id": "50000000-0000-4000-8000-0000000000ee"}, "source_not_found"),
        ({"fields": ["time", "user.name"]}, "no_matching_grant"),
        ({"fields": ["time", "dns.query"]}, "field_not_supported"),
        (
            {"filter": {"kind": "predicate", "field": "time", "operator": "exists"}},
            "field_not_supported",
        ),
        (
            {"interval": {"start": START, "end": START + timedelta(days=8)}},
            "no_matching_grant",
        ),
        (
            {"interval": {"start": START - timedelta(days=31), "end": START - timedelta(days=30)}},
            "no_matching_grant",
        ),
        (
            {"interval": {"start": NOW - timedelta(hours=1), "end": NOW + timedelta(hours=1)}},
            "interval_not_permitted",
        ),
        ({"budget": {"max_rows": 501, "max_bytes": 1, "deadline_seconds": 1}}, "no_matching_grant"),
        (
            {"budget": {"max_rows": 1, "max_bytes": 1024 * 1024 + 1, "deadline_seconds": 1}},
            "no_matching_grant",
        ),
        ({"budget": {"max_rows": 1, "max_bytes": 1, "deadline_seconds": 6}}, "no_matching_grant"),
    ],
)
def test_source_field_time_and_budget_scope_are_enforced(
    overrides: dict[str, Any], reason: str
) -> None:
    decision = decide(spec(**overrides))
    assert decision.allowed is False
    assert decision.reason == reason
    assert decision.query is None


def test_other_tenant_source_is_indistinguishable_from_unknown_source() -> None:
    foreign = decide(spec(source_id=SOURCE_B))
    unknown = decide(spec(source_id="50000000-0000-4000-8000-0000000000ee"))
    assert (foreign.reason, foreign.allowed) == (unknown.reason, unknown.allowed)


def test_grants_are_not_merged_across_roles() -> None:
    roles = frozenset({Role.ANALYST, Role.CATALOG_REVIEWER})
    # Analyst grant covers the source; catalog grant covers user.name; neither covers both.
    denied = decide(spec(fields=["time", "user.name"]), roles=roles)
    assert denied.reason == "no_matching_grant"
    assert decide(roles=roles).allowed is True


def test_role_without_source_resource_grant_is_denied_by_base_policy() -> None:
    for roles in (
        frozenset({Role.CATALOG_REVIEWER}),
        frozenset({Role.EVIDENCE_REVIEWER}),
    ):
        decision = decide(roles=roles)
        assert decision.allowed is False
        assert decision.reason == "resource_type_not_allowed"


def test_operation_specific_grant_pairing() -> None:
    sample_only = QueryGrantSet(
        tenant_id=TENANT_A,
        policy_version="p1-evaluation-v1",
        grants=(ANALYST_GRANT.model_copy(update={"operations": frozenset({"sample"})}),),
    )
    aggregate = spec(operation="aggregate", fields=[], group_by=["dst_endpoint.port"])
    assert decide(aggregate, grants=sample_only).reason == "no_matching_grant"
    assert decide(aggregate).allowed is True
    # The runtime worker role holds READ but not COUNT on sources in the base policy.
    worker = decide(aggregate, roles=frozenset({Role.RUNTIME_WORKER}))
    assert worker.reason == "operation_not_allowed"


def grant_set(*grants: QueryGrant) -> QueryGrantSet:
    return QueryGrantSet(tenant_id=TENANT_A, policy_version="p1-evaluation-v1", grants=grants)


AGGREGATE = {"operation": "aggregate", "fields": [], "group_by": ["dst_endpoint.port"]}


@pytest.mark.parametrize(
    ("grant_role", "roles"),
    [
        # Worker holds the grant and source access; catalog reviewer would supply COUNT.
        (Role.RUNTIME_WORKER, frozenset({Role.RUNTIME_WORKER, Role.CATALOG_REVIEWER})),
        (Role.RUNTIME_WORKER, frozenset({Role.RUNTIME_WORKER, Role.EVIDENCE_REVIEWER})),
        # Catalog reviewer holds the grant and COUNT; worker would supply the source type.
        (Role.CATALOG_REVIEWER, frozenset({Role.RUNTIME_WORKER, Role.CATALOG_REVIEWER})),
        (Role.EVIDENCE_REVIEWER, frozenset({Role.RUNTIME_WORKER, Role.EVIDENCE_REVIEWER})),
    ],
)
def test_grant_role_cannot_borrow_base_permission_from_another_role(
    grant_role: Role, roles: frozenset[Role]
) -> None:
    grants = grant_set(ANALYST_GRANT.model_copy(update={"role": grant_role}))
    # The unioned base policy alone would allow COUNT on a source for this role combination.
    decision = decide(spec(**AGGREGATE), roles=roles, grants=grants)
    assert decision.allowed is False
    assert decision.reason == "no_matching_grant"
    assert decision.query is None


def test_multi_role_grant_is_allowed_when_its_own_role_permits_the_operation() -> None:
    worker_grant = ANALYST_GRANT.model_copy(update={"role": Role.RUNTIME_WORKER})
    roles = frozenset({Role.RUNTIME_WORKER, Role.CATALOG_REVIEWER})
    sample = decide(roles=roles, grants=grant_set(worker_grant))
    assert sample.allowed is True
    assert sample.query.grant_id == worker_grant.grant_id

    analyst_roles = frozenset({Role.ANALYST, Role.RUNTIME_WORKER})
    aggregate = decide(spec(**AGGREGATE), roles=analyst_roles, grants=grant_set(ANALYST_GRANT))
    assert aggregate.allowed is True
    # A worker grant does not satisfy aggregate, even with an analyst role present.
    borrowed = decide(spec(**AGGREGATE), roles=analyst_roles, grants=grant_set(worker_grant))
    assert borrowed.reason == "no_matching_grant"


def test_capability_limits_tighter_than_p1_are_enforced() -> None:
    narrow = CAPABILITY.model_copy(update={"limits": QueryLimits(max_fields=1)})
    registry = CapabilityRegistry((narrow,))
    inventory = SourceInventory(
        (
            SourceRegistration(
                tenant_id=TENANT_A,
                source_id=SOURCE_A,
                connector_id="synthetic-network",
                source_format=SourceFormat.JSON,
                profile_ref=PROFILE,
            ),
        ),
        registry,
    )
    provider, principal = identity()
    decision = authorize_query(
        principal=principal,
        spec=spec(),
        inventory=inventory,
        registry=registry,
        grants=GRANTS,
        validator=provider,
        now=NOW,
    )
    assert decision.reason == "query_exceeds_capability"


def test_unsupported_operation_for_registered_connector_is_denied() -> None:
    limited = CAPABILITY.model_copy(update={"operations": frozenset({QueryOperation.METADATA})})
    registry = CapabilityRegistry((limited,))
    provider, principal = identity()
    decision = authorize_query(
        principal=principal,
        spec=spec(),
        inventory=SourceInventory(
            (
                SourceRegistration(
                    tenant_id=TENANT_A,
                    source_id=SOURCE_A,
                    connector_id="synthetic-network",
                    source_format=SourceFormat.JSON,
                    profile_ref=PROFILE,
                ),
            ),
            registry,
        ),
        registry=registry,
        grants=GRANTS,
        validator=provider,
        now=NOW,
    )
    assert decision.reason == "capability_unsupported"


@pytest.mark.parametrize(
    "grants",
    [
        None,
        GRANTS.model_copy(update={"tenant_id": TENANT_B}),
        GRANTS.model_copy(update={"policy_version": "p1-evaluation-v0"}),
        GRANTS.model_copy(update={"grants": ()}),
    ],
)
def test_missing_foreign_or_stale_grant_sets_deny(grants: QueryGrantSet | None) -> None:
    decision = decide(grants=grants)
    assert decision.allowed is False
    assert decision.reason in {"grants_unavailable", "no_matching_grant"}


def test_unverified_forged_expired_and_revoked_principals_are_denied() -> None:
    provider, principal = identity()
    assert decide(use_validator=False).reason == "policy_unavailable"

    forged = principal.model_copy(update={"roles": frozenset({Role.FIXTURE_TENANT_ADMIN})})
    assert decide(principal=forged, provider=provider).reason == "identity_invalid"

    foreign = principal.model_copy(update={"tenant_id": TENANT_B})
    assert decide(principal=foreign, provider=provider).reason == "identity_invalid"

    stale = principal.model_copy(update={"expires_at": NOW})
    assert decide(principal=stale, provider=provider).reason == "identity_expired"

    provider.revoke_membership(MEMBERSHIP)
    assert decide(principal=principal, provider=provider).reason == "identity_revoked"


def test_wildcard_and_out_of_bounds_grants_are_rejected() -> None:
    for update in (
        {"source_ids": frozenset({"*"})},
        {"fields": frozenset({"*"})},
        {"max_interval": timedelta(days=32)},
        {"max_rows": 1001},
    ):
        with pytest.raises(ValidationError):
            QueryGrant.model_validate({**ANALYST_GRANT.model_dump(), **update})


def test_decision_never_carries_query_when_denied() -> None:
    with pytest.raises(ValidationError):
        decide().model_copy(update={"allowed": False}).model_validate(
            {**decide().model_dump(), "allowed": False}
        )


class MemoryAppender:
    def __init__(self) -> None:
        self.records: list[AuditRecord] = []

    def append(self, record: AuditRecord) -> None:
        self.records.append(record)


def test_base_source_read_remains_behind_audited_read_guard() -> None:
    provider, principal = identity()
    appender = MemoryAppender()
    service = AuditService(appender, clock=lambda: NOW)
    query = authorized()
    policy_request = PolicyRequest(
        principal=principal,
        resource=TenantResource(tenant_id=TENANT_A, resource_id=SOURCE_A, resource_type="source"),
        operation=Operation.READ,
    )
    # Side-effect-free metadata read of the authorized capability version.
    version = service.execute_read(
        policy_request, validator=provider, operation=lambda: query.capability.capability_version
    )
    assert version == "1.0.0"
    assert [record.result for record in appender.records] == [
        AuditResult.ALLOWED,
        AuditResult.SUCCEEDED,
    ]
    cross = policy_request.model_copy(
        update={
            "resource": TenantResource(
                tenant_id=TENANT_B, resource_id=SOURCE_B, resource_type="source"
            )
        }
    )
    with pytest.raises(AuditedAuthorizationDenied):
        service.execute_read(cross, validator=provider, operation=lambda: "unreachable")
    assert appender.records[-1].result is AuditResult.DENIED
    assert appender.records[-1].resource_id is None
    assert appender.records[-1].tenant_id == UUID(TENANT_A)


# --- Result contract -------------------------------------------------------------------------


def result(query: AuthorizedQuery, **overrides: Any) -> QueryResult:
    values: dict[str, Any] = {
        "query_ref": query.query_ref,
        "state": QueryState.COMPLETE,
        "scope": QueryScope.from_spec(query.spec),
        "rows": (),
        "matched_count": 0,
        "retrieved_at": NOW,
    }
    values.update(overrides)
    return QueryResult(**values)


def test_only_complete_known_zero_supports_no_matches() -> None:
    query = authorized()
    complete_zero = verify_result(query, result(query))
    assert complete_zero.supports_no_matches is True

    partial_zero = result(
        query,
        state=QueryState.PARTIAL,
        matched_count=None,
        partial_reasons=frozenset({PartialReason.DEADLINE}),
    )
    assert partial_zero.supports_no_matches is False
    scope = QueryScope.from_spec(query.spec)
    for state in (
        QueryState.DENIED,
        QueryState.UNAVAILABLE,
        QueryState.INVALID,
        QueryState.CANCELLED,
        QueryState.FAILED,
    ):
        empty = not_executed(
            query_ref=query.query_ref, state=state, reason="safe_code", scope=scope
        )
        assert empty.supports_no_matches is False
        assert empty.matched_count is None
        assert empty.returned_count == 0


def test_complete_result_with_rows_has_consistent_counts_and_separate_times() -> None:
    query = authorized()
    rows = (SampleRow(values={"time": "2026-12-01T00:00:01Z", "src_endpoint.ip": "192.0.2.10"}),)
    times = SourceTimes(
        earliest_event_at=START,
        latest_event_at=START + timedelta(hours=1),
        latest_indexed_at=START + timedelta(hours=2),
    )
    complete = result(query, rows=rows, matched_count=1, source_times=times)
    assert complete.supports_no_matches is False
    assert complete.returned_count == 1
    assert 0 < complete.returned_bytes <= query.budget.max_bytes
    assert complete.retrieved_at != complete.source_times.latest_indexed_at  # type: ignore[union-attr]
    with pytest.raises(ValidationError):
        result(query, rows=rows, matched_count=5)  # truncated data claimed complete
    with pytest.raises(ValidationError):
        result(query, rows=rows, matched_count=None)
    with pytest.raises(ValidationError):
        result(query, page=PageInfo(has_more=True, cursor="page-2"))


def test_budget_exhaustion_is_partial_and_never_full_success() -> None:
    query = authorized(spec(budget={"max_rows": 2, "max_bytes": 200, "deadline_seconds": 5}))
    rows = tuple(SampleRow(values={"time": f"t{index}"}) for index in range(2))
    partial = result(
        query,
        state=QueryState.PARTIAL,
        rows=rows,
        matched_count=None,
        partial_reasons=frozenset({PartialReason.ROW_LIMIT}),
        page=PageInfo(has_more=True, cursor="page-2"),
    )
    assert partial.state is QueryState.PARTIAL
    with pytest.raises(ValidationError):
        result(query, state=QueryState.PARTIAL, rows=rows, matched_count=None)
    with pytest.raises(ValidationError):
        result(query, rows=(*rows, SampleRow(values={"time": "t3"})), matched_count=3)
    big = (SampleRow(values={"time": "x" * 256}),)
    with pytest.raises(ValidationError):
        result(query, state=QueryState.PARTIAL, rows=big, partial_reasons={"byte_limit"})
    with pytest.raises(ValidationError):
        result(
            query,
            state=QueryState.PARTIAL,
            rows=rows,
            matched_count=1,
            partial_reasons={"row_limit"},
        )


def test_cancelled_and_failed_results_discard_data() -> None:
    query = authorized()
    scope = QueryScope.from_spec(query.spec)
    rows = (SampleRow(values={"time": "t"}),)
    for state in (QueryState.CANCELLED, QueryState.FAILED, QueryState.UNAVAILABLE):
        with pytest.raises(ValidationError):
            result(query, state=state, reason="cancelled", rows=rows, matched_count=None)
        with pytest.raises(ValidationError):
            result(query, state=state, reason=None, matched_count=None)
        with pytest.raises(ValidationError):
            QueryResult(query_ref=query.query_ref, state=state, reason="no_scope")
        assert not_executed(query_ref="q", state=state, reason="x", scope=scope).rows == ()
    with pytest.raises(ValueError):
        not_executed(query_ref="q", state=QueryState.COMPLETE, reason="x")
    assert (
        not_executed(query_ref="q", state=QueryState.DENIED, reason="no_matching_grant").scope
        is None
    )


def test_result_rejects_unauthorized_fields_scope_and_query_ref() -> None:
    query = authorized()
    with pytest.raises(ValidationError):
        result(query, rows=(SampleRow(values={"user.name": "synthetic"}),), matched_count=1)
    with pytest.raises(ResultContractError):
        verify_result(query, result(query, query_ref="other-query"))
    other_scope = QueryScope.from_spec(spec(fields=["time"]))
    with pytest.raises(ResultContractError):
        verify_result(query, result(query, scope=other_scope))


def test_aggregate_and_metadata_result_shapes() -> None:
    aggregate = authorized(spec(operation="aggregate", fields=[], group_by=["dst_endpoint.port"]))
    buckets = (AggregateBucket(group=(53,), count=4), AggregateBucket(group=(443,), count=0))
    assert result(aggregate, buckets=buckets, matched_count=4).returned_count == 2
    with pytest.raises(ValidationError):
        result(aggregate, buckets=(AggregateBucket(group=(53, 1), count=1),), matched_count=1)
    with pytest.raises(ValidationError):
        result(aggregate, rows=(SampleRow(values={}),), matched_count=1)
    metadata = authorized(
        spec(
            operation="metadata",
            fields=[],
            filter=None,
            budget={"max_rows": 0, "max_bytes": 4096, "deadline_seconds": 1},
        )
    )
    meta = result(metadata, matched_count=None)
    assert meta.supports_no_matches is False
    with pytest.raises(ValidationError):
        result(metadata, matched_count=0)


def test_result_timestamps_must_be_utc_and_ordered() -> None:
    query = authorized()
    with pytest.raises(ValidationError):
        result(query, retrieved_at=NOW.astimezone(__import__("zoneinfo").ZoneInfo("Etc/GMT+5")))
    with pytest.raises(ValidationError):
        SourceTimes(earliest_event_at=NOW, latest_event_at=START)
