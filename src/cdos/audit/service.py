from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal, Protocol, TypeVar
from uuid import UUID, uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from cdos.approvals.reasons import APPROVAL_AUDIT_REASONS
from cdos.cases.reasons import CASE_AUDIT_REASONS
from cdos.evidence.models import EVIDENCE_AUDIT_REASONS
from cdos.findings.reasons import FINDING_AUDIT_REASONS
from cdos.jobs.models import JOB_AUDIT_REASONS
from cdos.memory.reasons import MEMORY_AUDIT_REASONS
from cdos.policy.engine import (
    Operation,
    PolicyDecision,
    PolicyRequest,
    PrincipalValidator,
    authorize,
)
from cdos.retention.reasons import RETENTION_AUDIT_REASONS

_LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")
_C = TypeVar("_C")
_READ_OPERATIONS = frozenset(
    {Operation.READ, Operation.LIST, Operation.COUNT, Operation.EVIDENCE_READ, Operation.EXPORT}
)
# Platform-local inventory mutations only; never source writes, tools, jobs or exports.
_MUTATION_OPERATIONS = frozenset({Operation.CREATE, Operation.UPDATE})
_RESOURCE_TYPES = frozenset(
    {
        "principal",
        "tenant_resource",
        "source",
        "assessment",
        "evidence",
        "report",
        "job",
        "catalog_profile",
        "source_owner_history",
        "ai_inventory",
        "workspace_knowledge",
        "agent_definition",
        "finding",
        "compliance_assessment",
        "case",
        "ai_control_decision",
        "ai_assurance",
        # ENG-040: security context graph batches and bounded reads.
        "security_graph",
        "intel_indicator",
        "intel_match",
        # ENG-018/V03: human onboarding decisions.
        "onboarding_decision",
    }
)
_POLICY_REASONS = frozenset(
    {
        "authorized",
        "policy_version_mismatch",
        "cross_tenant_scope",
        "purpose_not_allowed",
        "resource_type_not_allowed",
        "operation_not_allowed",
        "source_write_disabled",
        "model_execution_disabled",
        "tool_not_allowed",
        "target_not_allowed",
        "arguments_not_allowed",
        "policy_unavailable",
        "identity_missing",
        "identity_invalid",
        "identity_expired",
        "identity_revoked",
        "identity_unavailable",
        "operation_not_supported",
        # ENG-032: an agent-control evidence chain that fails verification or tenant scope.
        "control_chain_invalid",
        # ENG-018/V03 onboarding decision prechecks.
        "decision_actor_mismatch",
        "source_pin_invalid",
    }
    | JOB_AUDIT_REASONS
    | EVIDENCE_AUDIT_REASONS
    | APPROVAL_AUDIT_REASONS
    | MEMORY_AUDIT_REASONS
    | FINDING_AUDIT_REASONS
    | CASE_AUDIT_REASONS
    | RETENTION_AUDIT_REASONS
)


class AuditPhase(StrEnum):
    DECISION = "decision"
    OUTCOME = "outcome"


class AuditResult(StrEnum):
    ALLOWED = "allowed"
    DENIED = "denied"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class AuditRecord(BaseModel):
    """Minimized, server-authored envelope; no free-form payload or exception fields."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: UUID
    tenant_id: UUID
    actor_id: UUID
    membership_id: UUID
    membership_version: int = Field(ge=1)
    session_id: UUID
    request_id: UUID
    decision_id: UUID
    run_id: UUID | None = None
    phase: AuditPhase
    result: AuditResult
    operation: Operation
    resource_type: Literal[
        "principal",
        "tenant_resource",
        "source",
        "assessment",
        "evidence",
        "report",
        "job",
        "catalog_profile",
        "source_owner_history",
        "workspace_knowledge",
        "agent_definition",
        "compliance_assessment",
        "approval",
        "ai_inventory",
        "context_fact",
        "finding",
        "case",
        "retention_policy",
        "legal_hold",
        "disposition_run",
        "evidence_export",
        "ai_control_decision",
        "ai_assurance",
        "security_graph",
        "intel_indicator",
        "intel_match",
        "onboarding_decision",
        "unrecognized",
        "redacted",
    ]
    resource_id: UUID | None = None
    purpose: Literal["synthetic telemetry assessment", "unrecognized"]
    policy_version: Literal["p1-evaluation-v1", "unrecognized"]
    reason: str = Field(pattern=r"^[a-z_]{1,40}$")
    event_at: AwareDatetime
    classification: Literal["security_sensitive"] = "security_sensitive"

    @model_validator(mode="after")
    def validate_envelope(self) -> AuditRecord:
        if self.reason not in _POLICY_REASONS:
            raise ValueError("unknown audit reason")
        if self.phase is AuditPhase.DECISION and self.result not in {
            AuditResult.ALLOWED,
            AuditResult.DENIED,
        }:
            raise ValueError("invalid decision result")
        if self.phase is AuditPhase.OUTCOME and self.result not in {
            AuditResult.SUCCEEDED,
            AuditResult.FAILED,
        }:
            raise ValueError("invalid outcome result")
        if self.resource_type in {"redacted", "unrecognized"} and self.resource_id is not None:
            raise ValueError("unscoped resource identifier")
        if self.event_at.utcoffset() != UTC.utcoffset(self.event_at):
            raise ValueError("audit event time must use UTC")
        return self

    def digest(self) -> str:
        """Content fingerprint, not an independently protected integrity checkpoint."""
        value = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(value.encode("utf-8")).hexdigest()


class AuditAppender(Protocol):
    def append(self, record: AuditRecord) -> None:
        """Return only after durable commit; raise on failure."""
        ...


class AuditUnavailable(Exception):
    pass


class AuditedAuthorizationDenied(Exception):
    pass


class AuditedOperationFailed(Exception):
    pass


def _reason(decision: PolicyDecision) -> str:
    return decision.reason if decision.reason in _POLICY_REASONS else "policy_unavailable"


class AuditService:
    """Mandatory decision and outcome recording for protected operations.

    ``execute_read`` callbacks must be side-effect-free. ``execute_mutation`` supports only
    platform-local create/update inside one caller-supplied database transaction: the success
    outcome is durably appended before that transaction commits, so an audit failure rolls the
    mutation back. Durable jobs, exports and source writes remain unsupported here.
    """

    def __init__(self, appender: AuditAppender, *, clock: Callable[[], datetime]) -> None:
        self._appender = appender
        self._clock = clock
        self._degraded = False

    @property
    def degraded(self) -> bool:
        return self._degraded

    def _signal_failure(self) -> None:
        self._degraded = True
        # No request identifiers, exception strings, SQL, actor, tenant or credentials.
        _LOGGER.warning("protected_audit_unavailable")

    def _append(
        self,
        request: PolicyRequest,
        decision: PolicyDecision,
        *,
        phase: AuditPhase,
        result: AuditResult,
        run_id: UUID | None,
    ) -> None:
        try:
            principal = request.principal
            same_tenant = principal.tenant_id == request.resource.tenant_id
            # Only canonical, scoped identifiers are retained. Foreign/unknown resources
            # never become searchable identifiers in the requesting tenant's audit trail.
            resource_type = (
                request.resource.resource_type
                if same_tenant and request.resource.resource_type in _RESOURCE_TYPES
                else "unrecognized"
                if same_tenant
                else "redacted"
            )
            resource_id = None
            if same_tenant and resource_type != "unrecognized":
                try:
                    resource_id = UUID(request.resource.resource_id)
                except ValueError:
                    if decision.allowed:
                        raise
            now = self._clock()
            if now.utcoffset() is None:
                raise ValueError("audit clock must be timezone-aware")
            record = AuditRecord.model_validate(
                {
                    "event_id": uuid4(),
                    "tenant_id": UUID(principal.tenant_id),
                    "actor_id": UUID(principal.actor_id),
                    "membership_id": UUID(principal.membership_id),
                    "membership_version": principal.membership_version,
                    "session_id": UUID(principal.session_id),
                    "request_id": UUID(principal.request_id),
                    "decision_id": UUID(decision.decision_id),
                    "run_id": run_id,
                    "phase": phase,
                    "result": result,
                    "operation": request.operation,
                    "resource_type": resource_type,
                    "resource_id": resource_id,
                    "purpose": (
                        principal.purpose
                        if principal.purpose == "synthetic telemetry assessment"
                        else "unrecognized"
                    ),
                    "policy_version": (
                        decision.policy_version
                        if decision.policy_version == "p1-evaluation-v1"
                        else "unrecognized"
                    ),
                    "reason": _reason(decision),
                    "event_at": now.astimezone(UTC),
                }
            )
            self._appender.append(record)
        except Exception:
            self._signal_failure()
            raise AuditUnavailable("Protected audit is unavailable.") from None

    def _authorize_recorded(
        self,
        request: PolicyRequest,
        *,
        validator: PrincipalValidator | None,
        supported: frozenset[Operation],
        run_id: UUID | None,
        precheck: Callable[[], str | None] | None = None,
    ) -> PolicyDecision:
        decision_id = str(uuid4())
        try:
            decision = authorize(
                request, validator=validator, now=self._clock(), decision_id=decision_id
            )
        except Exception:
            decision = PolicyDecision(
                allowed=False,
                reason="policy_unavailable",
                policy_version="p1-evaluation-v1",
                decision_id=decision_id,
                expires_at=request.principal.expires_at,
            )
        if decision.allowed and request.operation in supported and precheck is not None:
            # Data-dependent guard (e.g. evidence classification ceiling), evaluated only after
            # the policy allows. A returned reason becomes an audited denial; errors fail closed.
            try:
                denial = precheck()
            except Exception:
                denial = "policy_unavailable"
            if denial is not None:
                decision = decision.model_copy(
                    update={
                        "allowed": False,
                        "reason": denial if denial in _POLICY_REASONS else "policy_unavailable",
                        "authorized_operations": frozenset(),
                    }
                )
        if decision.allowed and request.operation not in supported:
            decision = decision.model_copy(
                update={
                    "allowed": False,
                    "reason": "operation_not_supported",
                    "authorized_operations": frozenset(),
                }
            )
        try:
            self._append(
                request,
                decision,
                phase=AuditPhase.DECISION,
                result=AuditResult.ALLOWED if decision.allowed else AuditResult.DENIED,
                run_id=run_id,
            )
        except AuditUnavailable:
            if not decision.allowed:
                raise AuditedAuthorizationDenied("Operation denied.") from None
            raise
        if not decision.allowed:
            raise AuditedAuthorizationDenied("Operation denied.")
        return decision

    def execute_read(
        self,
        request: PolicyRequest,
        *,
        validator: PrincipalValidator | None,
        operation: Callable[[], _T],
        run_id: UUID | None = None,
        passthrough: tuple[type[Exception], ...] = (),
        precheck: Callable[[], str | None] | None = None,
    ) -> _T:
        """Gate a freshly server-derived request; return a result only after both commits.

        ``precheck`` is an optional side-effect-free guard run after the policy allows.

        Exceptions of a ``passthrough`` type (fixed, redacted domain errors) are re-raised after
        the failed outcome is recorded; all others become ``AuditedOperationFailed``.
        """
        decision = self._authorize_recorded(
            request,
            validator=validator,
            supported=_READ_OPERATIONS,
            run_id=run_id,
            precheck=precheck,
        )
        try:
            result = operation()
        except Exception as error:
            self._append(
                request,
                decision,
                phase=AuditPhase.OUTCOME,
                result=AuditResult.FAILED,
                run_id=run_id,
            )
            if passthrough and isinstance(error, passthrough):
                raise
            raise AuditedOperationFailed("Protected operation failed.") from None
        self._append(
            request, decision, phase=AuditPhase.OUTCOME, result=AuditResult.SUCCEEDED, run_id=run_id
        )
        return result

    def execute_mutation(
        self,
        request: PolicyRequest,
        *,
        validator: PrincipalValidator | None,
        transaction: Callable[[], AbstractContextManager[_C]],
        operation: Callable[[_C], _T],
        run_id: UUID | None = None,
        passthrough: tuple[type[Exception], ...] = (),
        precheck: Callable[[], str | None] | None = None,
    ) -> _T:
        """Authorize and audit, then mutate inside ``transaction``.

        ``precheck`` is an optional side-effect-free guard run after the policy allows.

        The decision record commits before any mutation. The success outcome is appended while
        the mutation transaction is still open; if that append fails, the mutation rolls back.
        Residual limitation: if the database commit itself fails after the success outcome was
        appended, the append-only outcome cannot be amended; the service is marked degraded.
        """
        decision = self._authorize_recorded(
            request,
            validator=validator,
            supported=_MUTATION_OPERATIONS,
            run_id=run_id,
            precheck=precheck,
        )
        outcome_recorded = False
        try:
            with transaction() as context:
                result = operation(context)
                self._append(
                    request,
                    decision,
                    phase=AuditPhase.OUTCOME,
                    result=AuditResult.SUCCEEDED,
                    run_id=run_id,
                )
                outcome_recorded = True
        except AuditUnavailable:
            raise
        except Exception as error:
            if outcome_recorded:
                self._signal_failure()
                raise AuditedOperationFailed("Protected operation failed.") from None
            self._append(
                request,
                decision,
                phase=AuditPhase.OUTCOME,
                result=AuditResult.FAILED,
                run_id=run_id,
            )
            if passthrough and isinstance(error, passthrough):
                raise
            raise AuditedOperationFailed("Protected operation failed.") from None
        return result
