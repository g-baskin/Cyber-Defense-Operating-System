from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from cdos.domain.identity import PrincipalContext, TenantResource


class Operation(StrEnum):
    READ = "read"
    ASSESS = "assess"
    EXPORT = "export"
    SOURCE_WRITE = "source_write"
    TOOL_EXECUTE = "tool_execute"


class PolicyRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    principal: PrincipalContext
    resource: TenantResource
    operation: Operation
    tool_name: str | None = None
    target: str | None = None
    argument_names: frozenset[str] = Field(default_factory=frozenset)
    model_requested: bool = False
    approval_id: str | None = None


class PolicyConstraints(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed_operations: frozenset[Operation]
    allowed_tools: frozenset[str] = Field(default_factory=frozenset)
    allowed_targets: frozenset[str] = Field(default_factory=frozenset)
    allowed_argument_names: frozenset[str] = Field(default_factory=frozenset)
    external_model_enabled: bool = False
    source_write_enabled: bool = False


class PolicyDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed: bool
    reason: str
    policy_version: str


def evaluate(request: PolicyRequest, constraints: PolicyConstraints) -> PolicyDecision:
    version = request.principal.policy_version

    if request.principal.tenant_id != request.resource.tenant_id:
        return PolicyDecision(allowed=False, reason="cross_tenant_scope", policy_version=version)
    if request.operation not in constraints.allowed_operations:
        return PolicyDecision(allowed=False, reason="operation_not_allowed", policy_version=version)
    if request.operation is Operation.SOURCE_WRITE and not constraints.source_write_enabled:
        return PolicyDecision(allowed=False, reason="source_write_disabled", policy_version=version)
    if request.model_requested and not constraints.external_model_enabled:
        return PolicyDecision(
            allowed=False, reason="model_execution_disabled", policy_version=version
        )
    if request.operation is Operation.TOOL_EXECUTE:
        if not request.tool_name or request.tool_name not in constraints.allowed_tools:
            return PolicyDecision(allowed=False, reason="tool_not_allowed", policy_version=version)
        if not request.target or request.target not in constraints.allowed_targets:
            return PolicyDecision(
                allowed=False, reason="target_not_allowed", policy_version=version
            )
        if not request.argument_names.issubset(constraints.allowed_argument_names):
            return PolicyDecision(
                allowed=False, reason="arguments_not_allowed", policy_version=version
            )

    return PolicyDecision(allowed=True, reason="authorized", policy_version=version)
