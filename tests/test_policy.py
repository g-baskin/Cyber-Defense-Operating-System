from datetime import UTC, datetime, timedelta

from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.identity.development import (
    Actor,
    DevelopmentIdentityProvider,
    DevelopmentSession,
    TenantMembership,
)
from cdos.policy.engine import (
    Operation,
    PolicyConstraints,
    PolicyRequest,
    authorize,
    constraints_for,
    evaluate,
)
from cdos.settings import Settings

NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)


def principal() -> PrincipalContext:
    return PrincipalContext(
        actor_id="analyst-a",
        tenant_id="tenant-a",
        membership_id="membership-a",
        membership_version=1,
        session_id="session-a",
        request_id="request-a",
        roles=frozenset({Role.ANALYST}),
        purpose="synthetic telemetry assessment",
        policy_version="p1-evaluation-v1",
        issued_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )


def constraints() -> PolicyConstraints:
    return PolicyConstraints(
        allowed_operations=frozenset({Operation.READ, Operation.ASSESS}),
        allowed_resource_types=frozenset({"source", "assessment"}),
        allowed_purposes=frozenset({"synthetic telemetry assessment"}),
        allowed_tools=frozenset(),
        allowed_targets=frozenset(),
        allowed_argument_names=frozenset(),
    )


def test_cross_tenant_resource_is_denied() -> None:
    decision = evaluate(
        PolicyRequest(
            principal=principal(),
            resource=TenantResource(
                tenant_id="tenant-b", resource_id="source-b", resource_type="source"
            ),
            operation=Operation.READ,
        ),
        constraints(),
        decision_id="decision-cross-tenant",
    )
    assert decision.allowed is False
    assert decision.reason == "cross_tenant_scope"


def test_external_model_request_is_denied() -> None:
    decision = evaluate(
        PolicyRequest(
            principal=principal(),
            resource=TenantResource(
                tenant_id="tenant-a", resource_id="assessment-a", resource_type="assessment"
            ),
            operation=Operation.ASSESS,
            model_requested=True,
        ),
        constraints(),
        decision_id="decision-model",
    )
    assert decision.allowed is False
    assert decision.reason == "model_execution_disabled"


def test_source_write_is_denied() -> None:
    decision = evaluate(
        PolicyRequest(
            principal=principal(),
            resource=TenantResource(
                tenant_id="tenant-a", resource_id="source-a", resource_type="source"
            ),
            operation=Operation.SOURCE_WRITE,
        ),
        constraints(),
        decision_id="decision-write",
    )
    assert decision.allowed is False
    assert decision.reason == "operation_not_allowed"


def test_role_matrix_allows_analyst_assessment_but_denies_export() -> None:
    resource = TenantResource(
        tenant_id="tenant-a", resource_id="assessment-a", resource_type="assessment"
    )
    allowed = evaluate(
        PolicyRequest(principal=principal(), resource=resource, operation=Operation.ASSESS),
        constraints_for(principal()),
        decision_id="decision-assess",
    )
    denied = evaluate(
        PolicyRequest(principal=principal(), resource=resource, operation=Operation.EXPORT),
        constraints_for(principal()),
        decision_id="decision-export",
    )
    assert allowed.allowed is True
    assert allowed.authorized_operations
    assert denied.allowed is False
    assert denied.reason == "operation_not_allowed"


def test_policy_unavailable_denies() -> None:
    request = PolicyRequest(
        principal=principal(),
        resource=TenantResource(
            tenant_id="tenant-a", resource_id="source-a", resource_type="source"
        ),
        operation=Operation.READ,
    )
    decision = authorize(
        request,
        validator=None,
        now=NOW,
        decision_id="decision-unavailable",
    )
    assert decision.allowed is False
    assert decision.reason == "policy_unavailable"


def test_policy_version_mismatch_denies() -> None:
    stale = principal().model_copy(update={"policy_version": "stale-policy"})
    decision = evaluate(
        PolicyRequest(
            principal=stale,
            resource=TenantResource(
                tenant_id="tenant-a", resource_id="source-a", resource_type="source"
            ),
            operation=Operation.READ,
        ),
        constraints_for(stale),
        decision_id="decision-stale-policy",
    )
    assert decision.allowed is False
    assert decision.reason == "policy_version_mismatch"


def test_authorization_rechecks_revoked_membership() -> None:
    membership = TenantMembership(
        membership_id="membership-a",
        actor_id="analyst-a",
        tenant_id="tenant-a",
        roles=frozenset({Role.ANALYST}),
        allowed_purposes=frozenset({"synthetic telemetry assessment"}),
    )
    session = DevelopmentSession.from_credential(
        credential="tenant-a-development-token-000000000000",
        session_id="session-a",
        actor_id="analyst-a",
        membership_id=membership.membership_id,
        membership_version=membership.version,
        issued_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )
    provider = DevelopmentIdentityProvider(
        Settings(),
        actors=(Actor(actor_id="analyst-a"),),
        memberships=(membership,),
        sessions=(session,),
    )
    provider.revoke_membership("membership-a")
    request = PolicyRequest(
        principal=principal(),
        resource=TenantResource(
            tenant_id="tenant-a", resource_id="source-a", resource_type="source"
        ),
        operation=Operation.READ,
    )
    decision = authorize(
        request,
        validator=provider,
        now=NOW,
        decision_id="decision-revoked",
    )
    assert decision.allowed is False
    assert decision.reason == "identity_revoked"
