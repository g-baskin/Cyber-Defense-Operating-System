from cdos.domain.identity import PrincipalContext, TenantResource
from cdos.policy.engine import Operation, PolicyConstraints, PolicyRequest, evaluate


def principal() -> PrincipalContext:
    return PrincipalContext(
        actor_id="analyst-a",
        tenant_id="tenant-a",
        roles=frozenset({"analyst"}),
        purpose="synthetic telemetry assessment",
        policy_version="p1-evaluation-v1",
    )


def constraints() -> PolicyConstraints:
    return PolicyConstraints(
        allowed_operations=frozenset({Operation.READ, Operation.ASSESS}),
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
    )
    assert decision.allowed is False
    assert decision.reason == "operation_not_allowed"
