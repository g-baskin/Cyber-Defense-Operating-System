from datetime import datetime
from enum import StrEnum
from typing import Protocol

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.identity.development import IdentityError


class Operation(StrEnum):
    READ = "read"
    LIST = "list"
    COUNT = "count"
    CREATE = "create"
    UPDATE = "update"
    ASSESS = "assess"
    CANCEL = "cancel"
    EVIDENCE_READ = "evidence_read"
    EXPORT = "export"
    SOURCE_WRITE = "source_write"
    TOOL_EXECUTE = "tool_execute"
    # ENG-034 approval record operations; granted by no role in ROLE_GRANTS.
    APPROVAL_REQUEST = "approval_request"
    APPROVAL_DECIDE = "approval_decide"
    APPROVAL_CONSUME = "approval_consume"
    # ENG-037 context memory operations; granted by no role in ROLE_GRANTS.
    MEMORY_PROPOSE = "memory_propose"
    MEMORY_REVIEW = "memory_review"
    MEMORY_REVOKE = "memory_revoke"
    # ENG-024 retention, hold and disposition operations; granted by no role in ROLE_GRANTS.
    # The retention service authorizes them for human records custodians only.
    RETENTION_PROPOSE = "retention_propose"
    RETENTION_APPROVE = "retention_approve"
    HOLD_PLACE = "hold_place"
    HOLD_RELEASE = "hold_release"
    DISPOSITION_PLAN = "disposition_plan"
    DISPOSITION_EXECUTE = "disposition_execute"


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
    allowed_resource_types: frozenset[str] = Field(default_factory=frozenset)
    allowed_purposes: frozenset[str] = Field(default_factory=frozenset)
    allowed_tools: frozenset[str] = Field(default_factory=frozenset)
    allowed_targets: frozenset[str] = Field(default_factory=frozenset)
    allowed_argument_names: frozenset[str] = Field(default_factory=frozenset)
    external_model_enabled: bool = False
    source_write_enabled: bool = False
    required_policy_version: str = "p1-evaluation-v1"


class PolicyDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed: bool
    reason: str
    policy_version: str
    decision_id: str = Field(min_length=1, max_length=200)
    expires_at: AwareDatetime
    authorized_operations: frozenset[Operation] = Field(default_factory=frozenset)


class PrincipalValidator(Protocol):
    def revalidate(self, principal: PrincipalContext, now: datetime) -> None: ...


ROLE_GRANTS: dict[Role, frozenset[Operation]] = {
    Role.FIXTURE_TENANT_ADMIN: frozenset(
        {
            Operation.READ,
            Operation.LIST,
            Operation.COUNT,
            Operation.CREATE,
            Operation.UPDATE,
            Operation.ASSESS,
            Operation.CANCEL,
            Operation.EVIDENCE_READ,
            Operation.EXPORT,
        }
    ),
    Role.ANALYST: frozenset(
        {
            Operation.READ,
            Operation.LIST,
            Operation.COUNT,
            Operation.ASSESS,
            Operation.EVIDENCE_READ,
        }
    ),
    Role.EVIDENCE_REVIEWER: frozenset(
        {Operation.READ, Operation.LIST, Operation.COUNT, Operation.EVIDENCE_READ, Operation.EXPORT}
    ),
    Role.RUNTIME_WORKER: frozenset({Operation.READ, Operation.ASSESS}),
    Role.CATALOG_REVIEWER: frozenset({Operation.READ, Operation.LIST, Operation.COUNT}),
}

ROLE_RESOURCE_TYPES: dict[Role, frozenset[str]] = {
    Role.FIXTURE_TENANT_ADMIN: frozenset(
        {
            "principal",
            "tenant_resource",
            "source",
            # ENG-011: owner-assignment history is tenant-admin only in P1.
            "source_owner_history",
            "assessment",
            "evidence",
            "report",
            "job",
            # ENG-029: versioned AI inventory (register/update/read).
            "ai_inventory",
            # ENG-023a: read-only workspace views of packaged reference knowledge and the
            # agent registry definitions (never execution).
            "workspace_knowledge",
            "agent_definition",
            # ENG-015: findings (record, status change, list).
            "finding",
            # ENG-039: OSCAL assessment-results export of linked control evidence.
            "compliance_assessment",
            # ENG-036: cases (alerts, cases, links, verdict review, export).
            "case",
            # ENG-032: persisted agent-control decisions (V19) and AI assurance views.
            "ai_control_decision",
            "ai_assurance",
            # ENG-040: record derived graph batches; bounded graph reads.
            "security_graph",
            # ENG-041: synthetic indicator feed import, correlation matches and reads.
            "intel_indicator",
            "intel_match",
            # ENG-018/V03: human onboarding decisions (record and list).
            "onboarding_decision",
        }
    ),
    Role.ANALYST: frozenset(
        {
            "principal",
            "source",
            "assessment",
            "evidence",
            "job",
            "ai_inventory",
            "workspace_knowledge",
            "agent_definition",
            "finding",
            "case",
            "ai_assurance",
            "security_graph",
            "intel_indicator",
            "intel_match",
            "onboarding_decision",
        }
    ),
    Role.EVIDENCE_REVIEWER: frozenset(
        {
            "principal",
            "evidence",
            "report",
            "workspace_knowledge",
            "finding",
            "compliance_assessment",
            "case",
            "ai_assurance",
            "security_graph",
        }
    ),
    # ENG-036: an agent runtime identity may only propose (assess) on cases; never review.
    Role.RUNTIME_WORKER: frozenset({"principal", "source", "assessment", "job", "case"}),
    Role.CATALOG_REVIEWER: frozenset(
        {"principal", "catalog_profile", "workspace_knowledge", "agent_definition"}
    ),
}


def constraints_for(principal: PrincipalContext) -> PolicyConstraints:
    operations: set[Operation] = set()
    resource_types: set[str] = set()
    for role in principal.roles:
        operations.update(ROLE_GRANTS.get(role, frozenset()))
        resource_types.update(ROLE_RESOURCE_TYPES.get(role, frozenset()))
    return PolicyConstraints(
        allowed_operations=frozenset(operations),
        allowed_resource_types=frozenset(resource_types),
        allowed_purposes=frozenset({principal.purpose}),
    )


def _decision(
    *,
    request: PolicyRequest,
    constraints: PolicyConstraints,
    allowed: bool,
    reason: str,
    decision_id: str,
) -> PolicyDecision:
    return PolicyDecision(
        allowed=allowed,
        reason=reason,
        policy_version=request.principal.policy_version,
        decision_id=decision_id,
        expires_at=request.principal.expires_at,
        authorized_operations=constraints.allowed_operations if allowed else frozenset(),
    )


def evaluate(
    request: PolicyRequest, constraints: PolicyConstraints, *, decision_id: str
) -> PolicyDecision:
    version = request.principal.policy_version

    if version != constraints.required_policy_version:
        return _decision(
            request=request,
            constraints=constraints,
            allowed=False,
            reason="policy_version_mismatch",
            decision_id=decision_id,
        )
    if request.principal.tenant_id != request.resource.tenant_id:
        return _decision(
            request=request,
            constraints=constraints,
            allowed=False,
            reason="cross_tenant_scope",
            decision_id=decision_id,
        )
    if request.resource.resource_type == "principal" and (
        request.resource.resource_id != request.principal.actor_id
        or request.operation is not Operation.READ
    ):
        return _decision(
            request=request,
            constraints=constraints,
            allowed=False,
            reason="operation_not_allowed",
            decision_id=decision_id,
        )
    if request.principal.purpose not in constraints.allowed_purposes:
        return _decision(
            request=request,
            constraints=constraints,
            allowed=False,
            reason="purpose_not_allowed",
            decision_id=decision_id,
        )
    if request.resource.resource_type not in constraints.allowed_resource_types:
        return _decision(
            request=request,
            constraints=constraints,
            allowed=False,
            reason="resource_type_not_allowed",
            decision_id=decision_id,
        )
    if request.operation not in constraints.allowed_operations:
        return _decision(
            request=request,
            constraints=constraints,
            allowed=False,
            reason="operation_not_allowed",
            decision_id=decision_id,
        )
    if request.operation is Operation.SOURCE_WRITE and not constraints.source_write_enabled:
        return _decision(
            request=request,
            constraints=constraints,
            allowed=False,
            reason="source_write_disabled",
            decision_id=decision_id,
        )
    if request.model_requested and not constraints.external_model_enabled:
        return _decision(
            request=request,
            constraints=constraints,
            allowed=False,
            reason="model_execution_disabled",
            decision_id=decision_id,
        )
    if request.operation is Operation.TOOL_EXECUTE:
        if not request.tool_name or request.tool_name not in constraints.allowed_tools:
            return _decision(
                request=request,
                constraints=constraints,
                allowed=False,
                reason="tool_not_allowed",
                decision_id=decision_id,
            )
        if not request.target or request.target not in constraints.allowed_targets:
            return _decision(
                request=request,
                constraints=constraints,
                allowed=False,
                reason="target_not_allowed",
                decision_id=decision_id,
            )
        if not request.argument_names.issubset(constraints.allowed_argument_names):
            return _decision(
                request=request,
                constraints=constraints,
                allowed=False,
                reason="arguments_not_allowed",
                decision_id=decision_id,
            )

    return _decision(
        request=request,
        constraints=constraints,
        allowed=True,
        reason="authorized",
        decision_id=decision_id,
    )


def authorize(
    request: PolicyRequest,
    *,
    validator: PrincipalValidator | None,
    now: datetime,
    decision_id: str,
) -> PolicyDecision:
    if validator is None:
        constraints = constraints_for(request.principal)
        return _decision(
            request=request,
            constraints=constraints,
            allowed=False,
            reason="policy_unavailable",
            decision_id=decision_id,
        )
    try:
        validator.revalidate(request.principal, now)
    except IdentityError as error:
        constraints = constraints_for(request.principal)
        return _decision(
            request=request,
            constraints=constraints,
            allowed=False,
            reason=error.code.value,
            decision_id=decision_id,
        )
    return evaluate(request, constraints_for(request.principal), decision_id=decision_id)
