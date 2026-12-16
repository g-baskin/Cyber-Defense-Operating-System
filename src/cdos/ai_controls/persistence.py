"""Audited persistence of ENG-030 agent-control decisions (ENG-032; V19, A04-A06, S04).

``record_chain`` goes through ``AuditService.execute_mutation``: the policy decision is audited
first, the rows are inserted in a tenant transaction, and the success outcome is appended before
that transaction commits; if the outcome cannot be recorded the rows roll back (fail closed).
The table is append-only with forced RLS, and a trigger refuses any row whose
``previous_digest`` does not equal the stored digest of the row before it. ``read_chain``
re-verifies every digest. Tenant scope comes only from the server-derived principal.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any, Final
from uuid import UUID

from sqlalchemy import Engine, text

from cdos.ai_controls.scenarios import ControlEvidence, verify_chain
from cdos.audit.service import (
    AuditedAuthorizationDenied,
    AuditedOperationFailed,
    AuditService,
    AuditUnavailable,
)
from cdos.domain.identity import PrincipalContext, TenantResource
from cdos.persistence.database import tenant_transaction
from cdos.policy.engine import Operation, PolicyRequest, PrincipalValidator

AI_CONTROL_RESOURCE_TYPE: Final = "ai_control_decision"
CHAIN_INVALID: Final = "control_chain_invalid"
_COLUMNS = (
    "sequence",
    "scenario_id",
    "kind",
    "decision",
    "reason",
    "approval_reason",
    "decision_id",
    "policy_version",
    "execution",
    "executed",
    "previous_digest",
    "digest",
)
_INSERT = text(
    "INSERT INTO ai_control_decision (tenant_id, run_id, recorded_by, recorded_at, sequence, "
    "scenario_id, kind, decision, reason, approval_reason, decision_id, policy_version, "
    "execution, executed, previous_digest, digest) VALUES (CAST(:tenant_id AS uuid), "
    "CAST(:run_id AS uuid), CAST(:recorded_by AS uuid), :recorded_at, :sequence, :scenario_id, "
    ":kind, :decision, :reason, :approval_reason, :decision_id, :policy_version, :execution, "
    ":executed, :previous_digest, :digest)"
)
_SELECT = text(
    "SELECT tenant_id, sequence, scenario_id, kind, decision, reason, approval_reason, "
    "decision_id, policy_version, execution, executed, previous_digest, digest "
    "FROM ai_control_decision WHERE run_id = CAST(:run_id AS uuid) ORDER BY sequence"
)


class AIControlDenied(Exception):
    def __init__(self) -> None:
        super().__init__("Operation denied.")


class AIControlNotFound(Exception):
    def __init__(self) -> None:
        super().__init__("The resource was not found.")


class AIControlAuditUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Protected audit is unavailable.")


class AIControlFailed(Exception):
    def __init__(self) -> None:
        super().__init__("Protected operation failed.")


class AIControlIntegrityError(Exception):
    def __init__(self) -> None:
        super().__init__("Stored control decisions failed verification.")


class AIControlDecisionService:
    def __init__(
        self,
        engine: Engine,
        *,
        audit: AuditService,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
    ) -> None:
        self._engine = engine
        self._audit = audit
        self._validator = validator
        self._clock = clock

    def _request(self, principal: PrincipalContext, run_id: UUID, op: Operation) -> PolicyRequest:
        return PolicyRequest(
            principal=principal,
            resource=TenantResource(
                tenant_id=principal.tenant_id,
                resource_id=str(run_id),
                resource_type=AI_CONTROL_RESOURCE_TYPE,
            ),
            operation=op,
        )

    def record_chain(
        self, principal: PrincipalContext, run_id: UUID, chain: Sequence[ControlEvidence]
    ) -> int:
        """Persist one evaluation run's evidence chain for the principal's own tenant."""
        tenant = UUID(principal.tenant_id)
        items = tuple(chain)

        def precheck() -> str | None:
            valid = (
                0 < len(items) <= 200
                and verify_chain(items)
                and all(item.tenant_id == tenant for item in items)
            )
            return None if valid else CHAIN_INVALID

        def operation(connection: Any) -> int:
            now = self._clock().astimezone(UTC)
            for item in items:
                values = item.model_dump(mode="json", include=set(_COLUMNS))
                connection.execute(
                    _INSERT,
                    {
                        **values,
                        "tenant_id": str(tenant),
                        "run_id": str(run_id),
                        "recorded_by": principal.actor_id,
                        "recorded_at": now,
                    },
                )
            return len(items)

        return self._run(
            lambda: self._audit.execute_mutation(
                self._request(principal, run_id, Operation.CREATE),
                validator=self._validator,
                transaction=lambda: tenant_transaction(self._engine, tenant),
                operation=operation,
                precheck=precheck,
            )
        )

    def read_chain(self, principal: PrincipalContext, run_id: UUID) -> tuple[ControlEvidence, ...]:
        tenant = UUID(principal.tenant_id)

        def work() -> tuple[ControlEvidence, ...]:
            with tenant_transaction(self._engine, tenant) as connection:
                rows = connection.execute(_SELECT, {"run_id": str(run_id)}).mappings().all()
            if not rows:
                raise AIControlNotFound()
            chain = tuple(
                ControlEvidence.model_validate({**dict(row), "tenant_id": row["tenant_id"]})
                for row in rows
            )
            if not verify_chain(chain):
                raise AIControlIntegrityError()
            return chain

        return self._run(
            lambda: self._audit.execute_read(
                self._request(principal, run_id, Operation.READ),
                validator=self._validator,
                operation=work,
                passthrough=(AIControlNotFound, AIControlIntegrityError),
            )
        )

    @staticmethod
    def _run[T](call: Callable[[], T]) -> T:
        try:
            return call()
        except (AIControlNotFound, AIControlIntegrityError):
            raise
        except AuditedAuthorizationDenied:
            raise AIControlDenied() from None
        except AuditUnavailable:
            raise AIControlAuditUnavailable() from None
        except AuditedOperationFailed:
            raise AIControlFailed() from None
