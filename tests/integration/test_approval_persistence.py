"""ENG-034 approval persistence against PostgreSQL (synthetic tenants A and B).

Trace: AGT-004, AI-018 (contract portion), A04/A06, V19; S01 (RLS), S04 (audit fail-closed).
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg.rows import dict_row
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import DBAPIError

from cdos.agents.check import ToolArguments
from cdos.agents.models import SideEffectClass, seal
from cdos.agents.registry import AgentRegistry
from cdos.agents.synthetic import (
    COVERAGE_REVIEWER,
    SAMPLE_READER,
    SYNTHETIC_TENANT_A,
    SYNTHETIC_TENANT_B,
    synthetic_agent,
    synthetic_capabilities,
    synthetic_skills,
    synthetic_tools,
)
from cdos.approvals.models import (
    ActionClass,
    ApprovalRequest,
    ApprovalVerdict,
    AutonomyOutcome,
    AutonomyPolicy,
    AutonomyPolicyRegistry,
    PresentedAction,
    arguments_hash,
    p1_default_policy,
)
from cdos.approvals.service import (
    ApprovalAuditUnavailable,
    ApprovalDenied,
    ApprovalDraft,
    ApprovalService,
)
from cdos.audit.service import AuditRecord
from cdos.connectors.capabilities import QueryOperation
from cdos.domain.identity import PrincipalContext, Role
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    TenantMembership,
)
from cdos.persistence.database import tenant_transaction
from cdos.settings import Settings

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
TENANT_A = UUID(SYNTHETIC_TENANT_A)
TENANT_B = UUID(SYNTHETIC_TENANT_B)
NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
PURPOSE = "synthetic telemetry assessment"
ON = date(2026, 12, 15)
TABLES = "approval_consumption, approval_decision, approval_request, audit_event"

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not ADMIN_URL, reason="PostgreSQL integration URLs are not configured"
    ),
]

SPECS: dict[str, tuple[UUID, frozenset[Role]]] = {
    "requester": (TENANT_A, frozenset({Role.ANALYST})),
    "dual": (TENANT_A, frozenset({Role.ANALYST, Role.ACTION_APPROVER})),
    "approver": (TENANT_A, frozenset({Role.ACTION_APPROVER})),
    "approver2": (TENANT_A, frozenset({Role.ACTION_APPROVER})),
    "owner": (TENANT_A, frozenset({Role.ACTION_APPROVER})),
    "b_approver": (TENANT_B, frozenset({Role.ACTION_APPROVER})),
}


@dataclass
class Clock:
    now: datetime = NOW

    def __call__(self) -> datetime:
        return self.now


@dataclass
class Identities:
    provider: DevelopmentIdentityProvider
    credentials: dict[str, str] = field(default_factory=dict)
    actors: dict[str, str] = field(default_factory=dict)

    def principal(self, key: str, clock: Clock) -> PrincipalContext:
        return self.provider.authenticate(
            credential=self.credentials[key],
            required_purpose=PURPOSE,
            request_id=str(uuid4()),
            now=clock(),
        )


@pytest.fixture
def ids() -> Identities:
    actors, memberships, sessions = [], [], []
    credentials, actor_ids = {}, {}
    for key, (tenant, roles) in SPECS.items():
        actor_id, membership_id, session_id = map(str, (uuid4(), uuid4(), uuid4()))
        credential = f"synthetic-eng034-{key}-credential-{uuid4().hex}"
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
                expires_at=NOW + timedelta(hours=3),
            )
        )
        credentials[key], actor_ids[key] = credential, actor_id
    provider = DevelopmentIdentityProvider(
        Settings(), actors=tuple(actors), memberships=tuple(memberships), sessions=tuple(sessions)
    )
    return Identities(provider, credentials, actor_ids)


def registry_with_owner(owner_actor_id: str, *, read_approval: bool = False) -> AgentRegistry:
    registry = AgentRegistry(synthetic_capabilities())
    update: dict[str, Any] = {"owner_id": owner_actor_id}
    if read_approval:
        update["approval_required_for"] = frozenset({SideEffectClass.READ})
    agent = seal(synthetic_agent().model_copy(update=update))
    for record in (*synthetic_tools(), *synthetic_skills(), agent):
        registry.submit(record)
        registry.validate(record.kind, record.ref, "validator-1", ON)
        registry.approve(record.kind, record.ref, "reviewer-1", ON)
    return registry


def policies(read: AutonomyOutcome = AutonomyOutcome.REQUIRE_APPROVAL) -> AutonomyPolicyRegistry:
    registry = AutonomyPolicyRegistry()
    for tenant in (TENANT_A, TENANT_B):
        base = p1_default_policy(tenant).model_dump()
        base["read"] = read
        registry.publish(AutonomyPolicy.model_validate(base))
    return registry


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def engine() -> Iterator[Engine]:
    assert RUNTIME_URL is not None
    value = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=4, max_overflow=0)
    yield value
    value.dispose()


@pytest.fixture(autouse=True)
def clean() -> Iterator[None]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(f"TRUNCATE {TABLES}")
    yield
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(f"TRUNCATE {TABLES}")


def service(
    engine: Engine,
    ids: Identities,
    clock: Clock,
    *,
    policy_registry: AutonomyPolicyRegistry | None = None,
    read_approval: bool = False,
    **kwargs: Any,
) -> ApprovalService:
    return ApprovalService(
        engine,
        validator=ids.provider,
        clock=clock,
        registry=registry_with_owner(ids.actors["owner"], read_approval=read_approval),
        policies=policy_registry or policies(),
        **kwargs,
    )


TOOL_ARGS = ToolArguments(
    operation=QueryOperation.SAMPLE, fields=frozenset({"time"}), row_limit=10, byte_limit=1024
)
DRAFT = ApprovalDraft(
    agent=COVERAGE_REVIEWER,
    tool=SAMPLE_READER,
    target="source:synthetic-network-a",
    arguments_hash=arguments_hash(TOOL_ARGS),
    evidence_refs=frozenset({"evidence:synthetic-case-1"}),
    ttl_seconds=600,
)


def presented(request: ApprovalRequest, **overrides: Any) -> PresentedAction:
    fields: dict[str, Any] = {
        "approval_id": request.approval_id,
        "tenant_id": request.tenant_id,
        "requester": request.requester,
        "action_class": request.action_class,
        "tool": request.tool,
        "tool_digest": request.tool_digest,
        "target": request.target,
        "arguments_hash": request.arguments_hash,
        "nonce": request.nonce,
    }
    fields.update(overrides)
    return PresentedAction.model_validate(fields)


def admin(query: str, *params: Any) -> list[dict[str, Any]]:
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute(query, params).fetchall())  # type: ignore[arg-type]


def audit(tenant: UUID) -> list[tuple[str, str, str, str]]:
    rows = admin(
        "SELECT operation, phase, result, reason FROM audit_event WHERE tenant_id = %s "
        "ORDER BY event_at, ingested_at, phase",
        tenant,
    )
    return [(r["operation"], r["phase"], r["result"], r["reason"]) for r in rows]


def expect_denied(call: Any, reason: str) -> None:
    with pytest.raises(ApprovalDenied) as info:
        call()
    assert info.value.reason == reason


def test_request_decide_consume_persist_and_audit(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    svc = service(engine, ids, clock)
    request = svc.request_approval(ids.principal("requester", clock), DRAFT)
    assert request.requester.agent == COVERAGE_REVIEWER
    assert request.agent_owner_id == ids.actors["owner"]
    clock.now += timedelta(minutes=1)
    svc.decide(ids.principal("approver", clock), request.approval_id, ApprovalVerdict.APPROVE)
    state = svc.load(ids.principal("requester", clock), request.approval_id)
    assert state.request == request and len(state.decisions) == 1
    assert state.consumption is None
    consumption = svc.consume(ids.principal("requester", clock), presented(request))
    assert consumption.execution == "execution_disabled"
    expect_denied(
        lambda: svc.consume(ids.principal("requester", clock), presented(request)),
        "approval_already_consumed",
    )
    assert audit(TENANT_A) == [
        ("approval_request", "decision", "allowed", "authorized"),
        ("approval_request", "outcome", "succeeded", "approval_requested"),
        ("approval_decide", "decision", "allowed", "authorized"),
        ("approval_decide", "outcome", "succeeded", "approval_granted"),
        ("read", "decision", "allowed", "authorized"),
        ("read", "outcome", "succeeded", "approval_read"),
        ("approval_consume", "decision", "allowed", "authorized"),
        ("approval_consume", "outcome", "succeeded", "approval_consumed"),
        ("approval_consume", "decision", "denied", "approval_already_consumed"),
    ]
    (row,) = admin("SELECT request_digest, nonce FROM approval_request")
    assert row == {"request_digest": request.request_digest, "nonce": request.nonce}
    resource_types = {r["resource_type"] for r in admin("SELECT resource_type FROM audit_event")}
    assert resource_types == {"approval"}


def test_denials_are_audited(engine: Engine, ids: Identities, clock: Clock) -> None:
    svc = service(engine, ids, clock)
    own = svc.request_approval(ids.principal("dual", clock), DRAFT)
    expect_denied(
        lambda: svc.decide(ids.principal("dual", clock), own.approval_id, ApprovalVerdict.APPROVE),
        "self_approval_denied",
    )
    expect_denied(
        lambda: svc.decide(ids.principal("owner", clock), own.approval_id, ApprovalVerdict.APPROVE),
        "agent_owner_approval_denied",
    )
    expect_denied(
        lambda: svc.decide(
            ids.principal("requester", clock), own.approval_id, ApprovalVerdict.APPROVE
        ),
        "approver_role_required",
    )
    request = svc.request_approval(ids.principal("requester", clock), DRAFT)
    svc.decide(ids.principal("approver", clock), request.approval_id, ApprovalVerdict.APPROVE)
    other_args = arguments_hash(TOOL_ARGS.model_copy(update={"row_limit": 11}))
    expect_denied(
        lambda: svc.consume(
            ids.principal("requester", clock), presented(request, arguments_hash=other_args)
        ),
        "arguments_mismatch",
    )
    expect_denied(
        lambda: svc.consume(ids.principal("dual", clock), presented(request)), "actor_mismatch"
    )
    clock.now = request.expires_at
    expect_denied(
        lambda: svc.consume(ids.principal("requester", clock), presented(request)),
        "approval_expired",
    )
    expect_denied(
        lambda: svc.decide(
            ids.principal("approver2", clock), request.approval_id, ApprovalVerdict.APPROVE
        ),
        "approval_expired",
    )
    denials = [entry[3] for entry in audit(TENANT_A) if entry[2] == "denied"]
    assert denials == [
        "self_approval_denied",
        "agent_owner_approval_denied",
        "approver_role_required",
        "arguments_mismatch",
        "actor_mismatch",
        "approval_expired",
        "approval_expired",
    ]
    assert admin("SELECT count(*) AS n FROM approval_consumption") == [{"n": 0}]


def test_revoked_approval_cannot_be_consumed(engine: Engine, ids: Identities, clock: Clock) -> None:
    svc = service(engine, ids, clock)
    request = svc.request_approval(ids.principal("requester", clock), DRAFT)
    svc.decide(ids.principal("approver", clock), request.approval_id, ApprovalVerdict.APPROVE)
    svc.decide(ids.principal("approver2", clock), request.approval_id, ApprovalVerdict.REVOKE)
    expect_denied(
        lambda: svc.consume(ids.principal("requester", clock), presented(request)),
        "approval_revoked",
    )
    expect_denied(
        lambda: svc.decide(
            ids.principal("approver", clock), request.approval_id, ApprovalVerdict.APPROVE
        ),
        "approval_not_pending",
    )


def test_cross_tenant_is_invisible_and_redacted(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    svc = service(engine, ids, clock)
    request = svc.request_approval(ids.principal("requester", clock), DRAFT)
    b = ids.principal("b_approver", clock)
    expect_denied(
        lambda: svc.decide(b, request.approval_id, ApprovalVerdict.APPROVE), "unknown_approval"
    )
    expect_denied(lambda: svc.load(b, request.approval_id), "unknown_approval")
    expect_denied(lambda: svc.consume(b, presented(request)), "cross_tenant_denied")
    rows = admin(
        "SELECT resource_type, resource_id FROM audit_event WHERE tenant_id = %s", TENANT_B
    )
    assert len(rows) == 3
    assert all(r == {"resource_type": "redacted", "resource_id": None} for r in rows)
    with tenant_transaction(engine, TENANT_B) as connection:
        assert connection.scalar(text("SELECT count(*) FROM approval_request")) == 0
    with engine.begin() as connection:
        assert connection.scalar(text("SELECT count(*) FROM approval_request")) == 0
    with pytest.raises(DBAPIError), tenant_transaction(engine, TENANT_B) as connection:
        connection.execute(
            text(
                "INSERT INTO approval_decision (tenant_id, decision_id, approval_id, "
                "approver_actor_id, approver_membership_id, approver_roles, verdict, "
                "decided_at, request_digest) VALUES (:t, :d, :a, :d, :d, "
                "ARRAY['action_approver'], 'approve', now(), :g)"
            ),
            {"t": TENANT_A, "d": uuid4(), "a": request.approval_id, "g": "0" * 64},
        )


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE approval_request SET target = 'source:other'",
        "DELETE FROM approval_request",
        "UPDATE approval_decision SET verdict = 'approve'",
        "DELETE FROM approval_decision",
        "DELETE FROM approval_consumption",
    ],
)
def test_records_are_append_only(
    engine: Engine, ids: Identities, clock: Clock, statement: str
) -> None:
    svc = service(engine, ids, clock)
    request = svc.request_approval(ids.principal("requester", clock), DRAFT)
    svc.decide(ids.principal("approver", clock), request.approval_id, ApprovalVerdict.REJECT)
    used = svc.request_approval(ids.principal("requester", clock), DRAFT)
    svc.decide(ids.principal("approver", clock), used.approval_id, ApprovalVerdict.APPROVE)
    svc.consume(ids.principal("requester", clock), presented(used))
    with pytest.raises(DBAPIError), tenant_transaction(engine, TENANT_A) as connection:
        connection.execute(text(statement))
    assert ADMIN_URL is not None
    with psycopg.connect(ADMIN_URL) as connection, pytest.raises(psycopg.Error):
        connection.execute(statement)  # the trigger also stops privileged roles


def test_concurrent_double_consume_has_one_winner(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    svc = service(engine, ids, clock)
    request = svc.request_approval(ids.principal("requester", clock), DRAFT)
    svc.decide(ids.principal("approver", clock), request.approval_id, ApprovalVerdict.APPROVE)
    principals = [ids.principal("requester", clock) for _ in range(2)]
    barrier = threading.Barrier(2)
    results: list[str] = []
    lock = threading.Lock()

    def attempt(principal: PrincipalContext) -> None:
        barrier.wait()
        try:
            svc.consume(principal, presented(request))
            outcome = "won"
        except ApprovalDenied as error:
            outcome = error.reason
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=attempt, args=(p,)) for p in principals]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert sorted(results) == ["approval_already_consumed", "won"]
    assert admin("SELECT count(*) AS n FROM approval_consumption") == [{"n": 1}]
    with (
        psycopg.connect(ADMIN_URL or "") as connection,
        pytest.raises(psycopg.errors.UniqueViolation),
    ):
        connection.execute(
            "INSERT INTO approval_consumption SELECT tenant_id, approval_id, %s, "
            "consumer_actor_id, action_hash, consumed_at FROM approval_consumption",
            ("1" * 32,),
        )


class FailingWriter:
    def write(self, connection: Connection, record: AuditRecord) -> None:
        raise RuntimeError("synthetic audit outage")


def test_audit_failure_rolls_back_and_denials_stay_denied(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    healthy = service(engine, ids, clock)
    request = healthy.request_approval(ids.principal("requester", clock), DRAFT)
    broken = service(engine, ids, clock, audit_writer=FailingWriter())
    with pytest.raises(ApprovalAuditUnavailable):
        broken.request_approval(ids.principal("requester", clock), DRAFT)
    with pytest.raises(ApprovalAuditUnavailable):
        broken.decide(
            ids.principal("approver", clock), request.approval_id, ApprovalVerdict.APPROVE
        )
    with pytest.raises(ApprovalAuditUnavailable):
        broken.load(ids.principal("requester", clock), request.approval_id)
    expect_denied(
        lambda: broken.decide(
            ids.principal("requester", clock), request.approval_id, ApprovalVerdict.APPROVE
        ),
        "approver_role_required",
    )
    assert broken.degraded
    assert admin("SELECT count(*) AS n FROM approval_request") == [{"n": 1}]
    assert admin("SELECT count(*) AS n FROM approval_decision") == [{"n": 0}]
    assert len(audit(TENANT_A)) == 2


def publish_v2(registry: AutonomyPolicyRegistry, **updates: Any) -> None:
    current = registry.current(TENANT_A)
    assert current is not None
    registry.publish(current.model_copy(update={"version": current.version + 1, **updates}))


@pytest.mark.parametrize(
    ("updates", "reason"),
    [
        ({"read": AutonomyOutcome.FORBID}, "forbidden_by_policy"),
        ({"two_person_classes": frozenset({ActionClass.READ})}, "stale_policy"),
        ({"max_approval_ttl_seconds": 300}, "stale_policy"),
    ],
)
def test_consume_rechecks_current_policy(
    engine: Engine, ids: Identities, clock: Clock, updates: dict[str, Any], reason: str
) -> None:
    registry = policies()
    svc = service(engine, ids, clock, policy_registry=registry)
    request = svc.request_approval(ids.principal("requester", clock), DRAFT)
    svc.decide(ids.principal("approver", clock), request.approval_id, ApprovalVerdict.APPROVE)
    publish_v2(registry, **updates)
    expect_denied(
        lambda: svc.consume(ids.principal("requester", clock), presented(request)), reason
    )
    assert ("approval_consume", "decision", "denied", reason) in audit(TENANT_A)
    assert admin("SELECT count(*) AS n FROM approval_consumption") == [{"n": 0}]


def test_newer_equally_strict_policy_still_consumes(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    registry = policies()
    svc = service(engine, ids, clock, policy_registry=registry)
    request = svc.request_approval(ids.principal("requester", clock), DRAFT)
    svc.decide(ids.principal("approver", clock), request.approval_id, ApprovalVerdict.APPROVE)
    publish_v2(registry)
    assert svc.consume(ids.principal("requester", clock), presented(request)).approval_id == (
        request.approval_id
    )


def test_agent_read_requirement_beats_auto_tenant_policy(
    engine: Engine, ids: Identities, clock: Clock
) -> None:
    svc = service(
        engine,
        ids,
        clock,
        policy_registry=policies(read=AutonomyOutcome.AUTO),
        read_approval=True,
    )
    human = DRAFT.model_copy(update={"agent": None})
    expect_denied(
        lambda: svc.request_approval(ids.principal("requester", clock), human),
        "approval_not_required",
    )
    request = svc.request_approval(ids.principal("requester", clock), DRAFT)
    assert request.agent_requires_approval
    (row,) = admin("SELECT agent_requires_approval FROM approval_request")
    assert row == {"agent_requires_approval": True}
    svc.decide(ids.principal("approver", clock), request.approval_id, ApprovalVerdict.APPROVE)
    assert svc.consume(ids.principal("requester", clock), presented(request)).approval_id == (
        request.approval_id
    )
