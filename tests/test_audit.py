from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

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
from cdos.policy.engine import Operation, PolicyRequest
from cdos.settings import Settings

NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
TENANT = UUID("00000000-0000-4000-8000-00000000000a")
ACTOR = UUID("10000000-0000-4000-8000-00000000000a")
MEMBERSHIP = UUID("20000000-0000-4000-8000-00000000000a")
SESSION = UUID("30000000-0000-4000-8000-00000000000a")
REQUEST = UUID("40000000-0000-4000-8000-00000000000a")
RESOURCE = UUID("50000000-0000-4000-8000-00000000000a")
RUN = UUID("60000000-0000-4000-8000-00000000000a")
SENTINEL = "synthetic-sensitive-sentinel"
TOKEN = "audit-test-credential-00000000000000"


class TestAppender:
    __test__ = False

    def __init__(self, fail_on: int | None = None) -> None:
        self.records: list[AuditRecord] = []
        self.fail_on = fail_on

    def append(self, record: AuditRecord) -> None:
        if self.fail_on == len(self.records) + 1:
            raise RuntimeError(SENTINEL)
        self.records.append(record)


def identity() -> tuple[DevelopmentIdentityProvider, PrincipalContext]:
    membership = TenantMembership(
        membership_id=str(MEMBERSHIP),
        actor_id=str(ACTOR),
        tenant_id=str(TENANT),
        roles=frozenset({Role.ANALYST}),
        allowed_purposes=frozenset({"synthetic telemetry assessment"}),
    )
    provider = DevelopmentIdentityProvider(
        Settings(),
        actors=(Actor(actor_id=str(ACTOR)),),
        memberships=(membership,),
        sessions=(
            DevelopmentSession.from_credential(
                credential=TOKEN,
                session_id=str(SESSION),
                actor_id=str(ACTOR),
                membership_id=str(MEMBERSHIP),
                membership_version=1,
                issued_at=NOW,
                expires_at=NOW + timedelta(hours=1),
            ),
        ),
    )
    return provider, provider.authenticate(
        credential=TOKEN,
        required_purpose="synthetic telemetry assessment",
        request_id=str(REQUEST),
        now=NOW,
    )


def request_for(
    principal: PrincipalContext,
    *,
    operation: Operation = Operation.READ,
    tenant_id: UUID = TENANT,
    resource_id: UUID = RESOURCE,
) -> PolicyRequest:
    return PolicyRequest(
        principal=principal,
        operation=operation,
        resource=TenantResource(
            tenant_id=str(tenant_id), resource_id=str(resource_id), resource_type="source"
        ),
        tool_name=SENTINEL,
        target=SENTINEL,
        argument_names=frozenset({SENTINEL}),
    )


def test_correlated_decision_and_outcome_precede_sensitive_result() -> None:
    provider, principal = identity()
    appender = TestAppender()
    service = AuditService(appender, clock=lambda: NOW.astimezone(timezone(timedelta(hours=-5))))

    def read() -> str:
        assert len(appender.records) == 1
        assert appender.records[0].result is AuditResult.ALLOWED
        return SENTINEL

    assert (
        service.execute_read(request_for(principal), validator=provider, operation=read, run_id=RUN)
        == SENTINEL
    )
    first, second = appender.records
    assert (first.phase, first.result, second.phase, second.result) == (
        AuditPhase.DECISION,
        AuditResult.ALLOWED,
        AuditPhase.OUTCOME,
        AuditResult.SUCCEEDED,
    )
    assert first.event_id != second.event_id
    assert first.decision_id == second.decision_id
    assert first.request_id == second.request_id == REQUEST
    assert first.actor_id == ACTOR and first.tenant_id == TENANT
    assert first.membership_id == MEMBERSHIP and first.session_id == SESSION
    assert first.resource_id == RESOURCE and first.run_id == RUN
    assert first.event_at == second.event_at == NOW
    assert first.event_at.utcoffset() == timedelta(0)
    assert first.policy_version == "p1-evaluation-v1"
    for record in appender.records:
        assert SENTINEL not in record.model_dump_json()
        assert TOKEN not in record.model_dump_json()
        assert len(record.digest()) == 64


@pytest.mark.parametrize("fail_on", [1, 2])
def test_audit_failure_never_releases_sensitive_result(
    fail_on: int, caplog: pytest.LogCaptureFixture
) -> None:
    provider, principal = identity()
    appender = TestAppender(fail_on=fail_on)
    service = AuditService(appender, clock=lambda: NOW)
    called = False

    def read() -> str:
        nonlocal called
        called = True
        return SENTINEL

    with pytest.raises(AuditUnavailable) as error:
        service.execute_read(request_for(principal), validator=provider, operation=read)
    assert called == (fail_on == 2)
    assert service.degraded
    assert SENTINEL not in str(error.value) + caplog.text
    assert "protected_audit_unavailable" in caplog.text


@pytest.mark.parametrize("fail_on", [None, 1])
def test_cross_tenant_denial_remains_denied_and_redacts_target(fail_on: int | None) -> None:
    provider, principal = identity()
    appender = TestAppender(fail_on=fail_on)
    service = AuditService(appender, clock=lambda: NOW)
    foreign_tenant, foreign_resource = uuid4(), uuid4()

    def forbidden() -> None:
        pytest.fail("a denied operation must not execute")

    with pytest.raises(AuditedAuthorizationDenied):
        service.execute_read(
            request_for(principal, tenant_id=foreign_tenant, resource_id=foreign_resource),
            validator=provider,
            operation=forbidden,
        )
    if fail_on is None:
        (record,) = appender.records
        assert record.tenant_id == TENANT and record.resource_id is None
        assert record.resource_type == "redacted" and record.reason == "cross_tenant_scope"
        assert record.result is AuditResult.DENIED
        assert str(foreign_tenant) not in record.model_dump_json()
        assert str(foreign_resource) not in record.model_dump_json()
    else:
        assert service.degraded and not appender.records


def test_callback_failure_records_safe_outcome(caplog: pytest.LogCaptureFixture) -> None:
    provider, principal = identity()
    appender = TestAppender()
    service = AuditService(appender, clock=lambda: NOW)

    def failed() -> None:
        raise RuntimeError(SENTINEL)

    with pytest.raises(AuditedOperationFailed) as error:
        service.execute_read(request_for(principal), validator=provider, operation=failed)
    assert appender.records[-1].result is AuditResult.FAILED
    assert SENTINEL not in str(error.value) + caplog.text + appender.records[-1].model_dump_json()


def test_no_job_or_write_callback_can_run_under_read_wrapper() -> None:
    provider, principal = identity()
    appender = TestAppender()
    service = AuditService(appender, clock=lambda: NOW)
    for operation in (Operation.ASSESS, Operation.SOURCE_WRITE):
        with pytest.raises(AuditedAuthorizationDenied):
            service.execute_read(
                request_for(principal, operation=operation),
                validator=provider,
                operation=lambda: pytest.fail("mutation callback executed"),
            )
    assert [record.result for record in appender.records] == [
        AuditResult.DENIED,
        AuditResult.DENIED,
    ]


def test_forged_cached_roles_are_denied_before_read() -> None:
    provider, principal = identity()
    appender = TestAppender()
    service = AuditService(appender, clock=lambda: NOW)
    forged = principal.model_copy(update={"roles": frozenset({Role.FIXTURE_TENANT_ADMIN})})
    with pytest.raises(AuditedAuthorizationDenied):
        service.execute_read(
            request_for(forged),
            validator=provider,
            operation=lambda: pytest.fail("forged principal executed"),
        )
    assert appender.records[0].reason == "identity_invalid"
