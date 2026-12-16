"""Audited capability check (V19, AI-005, S04; ENG-005/033/034).

Wraps the pure :func:`cdos.agents.check.check_tool_use` without changing it. Service paths that
evaluate tool use for a server-derived principal pass an :class:`AuditedCapabilityChecker` so that
every decision, allowed or denied, is appended to the ENG-005 protected audit trail as a decision
record (execution stays disabled, so there is no outcome record).

Failure semantics:
- the principal is revalidated first; an invalid identity raises
  :class:`CapabilityIdentityDenied` after a best-effort audited denial;
- a request for a tenant other than the principal's is denied (``cross_tenant_denied``) before
  the registry is consulted;
- an allowed decision is returned only after its audit record is durably appended; if the append
  fails, :class:`CapabilityAuditUnavailable` is raised and nothing is allowed;
- a denied decision stays denied when the append fails.

The audit envelope holds identifiers and a fixed reason only: no tool arguments, descriptions or
other caller- or fixture-supplied text.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from uuid import UUID, uuid4

from cdos.agents.check import (
    ApprovalEvidence,
    CapabilityDecision,
    ToolUseRequest,
    check_tool_use,
    deny_tool_use,
)
from cdos.agents.reasons import CapabilityReason
from cdos.agents.registry import AgentRegistry
from cdos.approvals.models import AutonomyPolicy
from cdos.audit.service import AuditAppender, AuditPhase, AuditRecord, AuditResult
from cdos.domain.identity import PrincipalContext
from cdos.identity.development import IdentityError
from cdos.policy.engine import Operation, PrincipalValidator

_LOGGER = logging.getLogger(__name__)
_PURPOSE = "synthetic telemetry assessment"
_POLICY_VERSION = "p1-evaluation-v1"


class CapabilityAuditUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Protected audit is unavailable.")


class CapabilityIdentityDenied(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__("Capability check denied.")


def capability_decision_id(decision: CapabilityDecision) -> UUID:
    """Correlates the audit row with the deterministic capability ``decision_id``."""
    return UUID(hex=decision.decision_id[:32])


class AuditedCapabilityChecker:
    """A drop-in :class:`cdos.agents.check.ToolUseCheck` bound to one server-derived principal."""

    def __init__(
        self,
        appender: AuditAppender,
        principal: PrincipalContext,
        *,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
        run_id: UUID | None = None,
    ) -> None:
        self._appender = appender
        self._principal = principal
        self._validator = validator
        self._clock = clock
        self._run_id = run_id
        self._degraded = False

    @property
    def degraded(self) -> bool:
        return self._degraded

    def __call__(
        self,
        registry: AgentRegistry,
        request: ToolUseRequest,
        *,
        autonomy: AutonomyPolicy | None = None,
        approval: ApprovalEvidence | None = None,
    ) -> CapabilityDecision:
        now = self._clock()
        identity_denial = self._identity_denial(now)
        if identity_denial is not None:
            self._record(uuid4(), False, identity_denial, now, same_tenant=True, required=False)
            raise CapabilityIdentityDenied(identity_denial)
        if request.tenant_id != self._principal.tenant_id:
            decision = deny_tool_use(request, CapabilityReason.CROSS_TENANT_DENIED)
            same_tenant = False
        else:
            decision = check_tool_use(registry, request, autonomy=autonomy, approval=approval)
            same_tenant = True
        self._record(
            capability_decision_id(decision),
            decision.allowed,
            decision.reason.value,
            now,
            same_tenant=same_tenant,
            required=decision.allowed,
        )
        return decision

    def _identity_denial(self, now: datetime) -> str | None:
        if self._validator is None:
            return "policy_unavailable"
        try:
            self._validator.revalidate(self._principal, now)
        except IdentityError as error:
            return str(error.code.value)
        except Exception:
            return "identity_unavailable"
        return None

    def _record(
        self,
        decision_id: UUID,
        allowed: bool,
        reason: str,
        now: datetime,
        *,
        same_tenant: bool,
        required: bool,
    ) -> None:
        try:
            if now.utcoffset() is None:
                raise ValueError("audit clock must be timezone-aware")
            principal = self._principal
            record = AuditRecord.model_validate(
                {
                    "event_id": uuid4(),
                    "tenant_id": UUID(principal.tenant_id),
                    "actor_id": UUID(principal.actor_id),
                    "membership_id": UUID(principal.membership_id),
                    "membership_version": principal.membership_version,
                    "session_id": UUID(principal.session_id),
                    "request_id": UUID(principal.request_id),
                    "decision_id": decision_id,
                    "run_id": self._run_id,
                    "phase": AuditPhase.DECISION,
                    "result": AuditResult.ALLOWED if allowed else AuditResult.DENIED,
                    "operation": Operation.TOOL_EXECUTE,
                    # Another tenant's agent or tool never becomes a searchable identifier.
                    "resource_type": "agent_definition" if same_tenant else "redacted",
                    "resource_id": None,
                    "purpose": principal.purpose
                    if principal.purpose == _PURPOSE
                    else "unrecognized",
                    "policy_version": (
                        principal.policy_version
                        if principal.policy_version == _POLICY_VERSION
                        else "unrecognized"
                    ),
                    "reason": reason,
                    "event_at": now.astimezone(UTC),
                }
            )
            self._appender.append(record)
        except Exception:
            self._degraded = True
            # No identifiers, arguments or exception text leave the boundary.
            _LOGGER.warning("protected_audit_unavailable")
            if required:
                raise CapabilityAuditUnavailable() from None
