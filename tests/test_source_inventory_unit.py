"""ENG-011 unit tests: bounded discovery fixture, record invariants, audited mutation path."""

from __future__ import annotations

import inspect
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

import cdos.inventory.discovery as discovery
from cdos.audit.service import (
    AuditedAuthorizationDenied,
    AuditedOperationFailed,
    AuditPhase,
    AuditRecord,
    AuditResult,
    AuditService,
    AuditUnavailable,
)
from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    TenantMembership,
)
from cdos.inventory import (
    DiscoveryFixture,
    Eligibility,
    EligibilityReason,
    InventoryError,
    InventoryErrorCode,
    OwnerStatus,
    Resolution,
    SourceDeclaration,
    SourceRecord,
    candidates_for,
)
from cdos.inventory.models import Origin, display_name_key
from cdos.policy.engine import Operation, PolicyRequest
from cdos.settings import Settings

NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
TOKEN = "synthetic-development-credential-eng011-unit"
TENANT = UUID("00000000-0000-4000-8000-00000000000a")
ACTOR = UUID("10000000-0000-4000-8000-0000000000a1")
MEMBERSHIP = UUID("20000000-0000-4000-8000-0000000000a1")


class TestAppender:
    __test__ = False

    def __init__(self, fail_on: int | None = None) -> None:
        self.records: list[AuditRecord] = []
        self.fail_on = fail_on

    def append(self, record: AuditRecord) -> None:
        if self.fail_on == len(self.records) + 1:
            raise RuntimeError("synthetic audit outage")
        self.records.append(record)


def identity() -> tuple[DevelopmentIdentityProvider, PrincipalContext]:
    provider = DevelopmentIdentityProvider(
        Settings(),
        actors=(Actor(actor_id=str(ACTOR)),),
        memberships=(
            TenantMembership(
                membership_id=str(MEMBERSHIP),
                actor_id=str(ACTOR),
                tenant_id=str(TENANT),
                roles=frozenset({Role.ANALYST}),
                allowed_purposes=frozenset({"synthetic telemetry assessment"}),
            ),
        ),
        sessions=(
            DevelopmentSession.from_credential(
                credential=TOKEN,
                session_id=str(UUID("30000000-0000-4000-8000-0000000000a1")),
                actor_id=str(ACTOR),
                membership_id=str(MEMBERSHIP),
                membership_version=1,
                issued_at=NOW,
                expires_at=NOW + timedelta(hours=1),
            ),
        ),
    )
    principal = provider.authenticate(
        credential=TOKEN,
        required_purpose="synthetic telemetry assessment",
        request_id=str(UUID("40000000-0000-4000-8000-0000000000a1")),
        now=NOW,
    )
    return provider, principal


def request_for(principal: PrincipalContext, *, operation: Operation) -> PolicyRequest:
    return PolicyRequest(
        principal=principal,
        operation=operation,
        resource=TenantResource(
            tenant_id=str(TENANT), resource_id=str(uuid4()), resource_type="source"
        ),
    )


def record(**changes: object) -> SourceRecord:
    data: dict[str, object] = {
        "tenant_id": uuid4(),
        "source_id": uuid4(),
        "display_name": "edge-fw-01",
        "connector_id": "synthetic-fixture-network",
        "capability_version": "1.0.0",
        "profile_id": "synthetic-firewall.network-traffic",
        "profile_revision": 2,
        "environment": "lab-a",
        "source_format": "json",
        "origin": Origin.DECLARED,
        "eligibility": Eligibility.UNKNOWN,
        "eligibility_reason": EligibilityReason.AWAITING_REVIEW,
        "owner_status": OwnerStatus.UNASSIGNED,
        "resolution": Resolution.RESOLVED,
        "row_version": 1,
        "created_at": datetime(2026, 12, 16, tzinfo=UTC),
        "updated_at": datetime(2026, 12, 16, tzinfo=UTC),
    }
    data.update(changes)
    return SourceRecord.model_validate(data)


def test_discovery_is_a_closed_enumerated_offline_fixture() -> None:
    candidates = candidates_for(DiscoveryFixture.SYNTHETIC_NETWORK_V1)
    names = [c.display_name for c in candidates]
    assert names.count("edge-fw-01") == 2
    assert any(not c.identity_known for c in candidates)
    assert len({c.discovery_key for c in candidates}) == len(candidates)
    for value in ("../fixtures/network.json", "/etc/passwd", "https://example.invalid", ""):
        with pytest.raises(InventoryError) as raised:
            candidates_for(value)
        assert raised.value.code is InventoryErrorCode.FIXTURE_UNKNOWN
    source = inspect.getsource(discovery)
    for forbidden in ("socket", "urllib", "httpx", "open(", "Path(", "subprocess"):
        assert forbidden not in source


def test_record_invariants_reject_inconsistent_states() -> None:
    assert record().owner_status is OwnerStatus.UNASSIGNED
    invalid = (
        {"owner_status": OwnerStatus.ASSIGNED},
        {"owner_id": uuid4()},
        {"eligibility": Eligibility.ELIGIBLE, "resolution": Resolution.AMBIGUOUS},
        {"eligibility": Eligibility.ELIGIBLE},
        {"eligibility": Eligibility.INELIGIBLE, "eligibility_reason": "awaiting_review"},
        {"origin": Origin.DISCOVERED},
        {"discovery_key": "syn-edge"},
        {"resolution_evidence_ref": "free text note"},
        {"display_name": "../etc"},
        {"environment": "Lab A"},
    )
    for changes in invalid:
        with pytest.raises(ValidationError):
            record(**changes)


def test_declaration_rejects_caller_tenant_and_paths() -> None:
    base = {
        "display_name": "edge-fw-01",
        "connector_id": "synthetic-fixture-network",
        "profile_id": "synthetic-firewall.network-traffic",
        "profile_revision": 2,
        "environment": "lab-a",
        "source_format": "json",
    }
    SourceDeclaration.model_validate(base)
    for changes in (
        {"tenant_id": str(uuid4())},
        {"connector_id": "../x"},
        {"profile_id": "/etc/x"},
        {"profile_revision": 0},
        {"source_format": "pcap"},
    ):
        with pytest.raises(ValidationError):
            SourceDeclaration.model_validate({**base, **changes})


def test_display_name_key_collapses_case_and_whitespace() -> None:
    assert display_name_key("Edge-FW-01") == display_name_key("edge-fw-01")
    assert display_name_key("edge  fw") == "edge fw"


class FakeTransaction:
    def __init__(self) -> None:
        self.events: list[str] = []

    @contextmanager
    def __call__(self) -> Iterator[str]:
        try:
            yield "connection"
        except BaseException:
            self.events.append("rollback")
            raise
        self.events.append("commit")


def test_mutation_records_decision_then_outcome_before_commit() -> None:
    provider, principal = identity()
    appender = TestAppender()
    transaction = FakeTransaction()
    service = AuditService(appender, clock=lambda: NOW)
    # Analyst lacks create: denial is audited and the transaction never opens.
    with pytest.raises(AuditedAuthorizationDenied):
        service.execute_mutation(
            request_for(principal, operation=Operation.CREATE),
            validator=provider,
            transaction=transaction,
            operation=lambda _: "never",
        )
    assert [(r.phase, r.result) for r in appender.records] == [
        (AuditPhase.DECISION, AuditResult.DENIED)
    ]
    assert transaction.events == []


def test_mutation_failure_paths_roll_back_and_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    from cdos.policy import engine

    provider, principal = identity()
    monkeypatch.setitem(
        engine.ROLE_GRANTS,
        Role.ANALYST,
        engine.ROLE_GRANTS[Role.ANALYST] | {Operation.CREATE, Operation.UPDATE},
    )
    request = request_for(principal, operation=Operation.UPDATE)

    appender = TestAppender()
    transaction = FakeTransaction()
    service = AuditService(appender, clock=lambda: NOW)
    assert (
        service.execute_mutation(
            request, validator=provider, transaction=transaction, operation=lambda c: c
        )
        == "connection"
    )
    assert [r.result for r in appender.records] == [AuditResult.ALLOWED, AuditResult.SUCCEEDED]
    assert transaction.events == ["commit"]

    def reject(_: str) -> str:
        raise InventoryError(InventoryErrorCode.SOURCE_NOT_FOUND)

    appender = TestAppender()
    transaction = FakeTransaction()
    service = AuditService(appender, clock=lambda: NOW)
    with pytest.raises(InventoryError):
        service.execute_mutation(
            request,
            validator=provider,
            transaction=transaction,
            operation=reject,
            passthrough=(InventoryError,),
        )
    assert [r.result for r in appender.records] == [AuditResult.ALLOWED, AuditResult.FAILED]
    assert transaction.events == ["rollback"]

    transaction = FakeTransaction()
    service = AuditService(TestAppender(), clock=lambda: NOW)
    with pytest.raises(AuditedOperationFailed):
        service.execute_mutation(
            request, validator=provider, transaction=transaction, operation=reject
        )

    # Outcome append failure: the mutation transaction rolls back and audit fails closed.
    transaction = FakeTransaction()
    service = AuditService(TestAppender(fail_on=2), clock=lambda: NOW)
    with pytest.raises(AuditUnavailable):
        service.execute_mutation(
            request, validator=provider, transaction=transaction, operation=lambda c: c
        )
    assert transaction.events == ["rollback"]
    assert service.degraded

    # Read path still refuses mutations.
    with pytest.raises(AuditedAuthorizationDenied):
        AuditService(TestAppender(), clock=lambda: NOW).execute_read(
            request, validator=provider, operation=lambda: None
        )
