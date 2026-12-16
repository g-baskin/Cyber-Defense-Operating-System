"""Audited persistence of human onboarding decisions (ENG-018 with ENG-005 and ENG-011; V03, S04).

``record`` goes through ``AuditService.execute_mutation``: the policy decision is audited, the
row is inserted in a tenant transaction, and the success outcome is appended before commit; if
the outcome cannot be recorded the row rolls back. The decider is the server-derived principal;
a decision naming another actor or tenant is denied. Catalog-first decisions must pin a source
that exists at the same row version in the principal's tenant. The table is append-only with
forced RLS. The audit envelope carries identifiers only, never the reason text.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Final
from uuid import UUID, uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict
from sqlalchemy import Engine, text

from cdos.audit.service import (
    AuditedAuthorizationDenied,
    AuditedOperationFailed,
    AuditService,
    AuditUnavailable,
)
from cdos.domain.identity import PrincipalContext, TenantResource
from cdos.persistence.database import tenant_transaction
from cdos.policy.engine import Operation, PolicyRequest, PrincipalValidator

from .catalog_first import CatalogFirstDecision
from .decision import OnboardingDecision

ONBOARDING_RESOURCE_TYPE: Final = "onboarding_decision"
ACTOR_MISMATCH: Final = "decision_actor_mismatch"
SOURCE_PIN_INVALID: Final = "source_pin_invalid"
MAX_LIST: Final = 200

_INSERT = text(
    "INSERT INTO onboarding_decision (tenant_id, decision_id, path, action, proposal_status, "
    "proposed_format, selected_format, source_id, source_row_version, profile_id, "
    "profile_revision, classifier_version, sample_sha256, reason, decided_by, decided_at, "
    "recorded_at) VALUES (CAST(:tenant_id AS uuid), CAST(:decision_id AS uuid), :path, :action, "
    ":proposal_status, :proposed_format, :selected_format, CAST(:source_id AS uuid), "
    ":source_row_version, :profile_id, :profile_revision, :classifier_version, :sample_sha256, "
    ":reason, CAST(:decided_by AS uuid), :decided_at, :recorded_at)"
)
_SOURCE_PIN = text(
    "SELECT 1 FROM source_instance WHERE source_id = CAST(:source_id AS uuid) "
    "AND row_version = :row_version AND profile_id = :profile_id "
    "AND profile_revision = :profile_revision"
)
_SELECT = text(
    "SELECT decision_id, path, action, proposal_status, proposed_format, selected_format, "
    "source_id, source_row_version, profile_id, profile_revision, classifier_version, "
    "sample_sha256, reason, decided_by, decided_at, recorded_at FROM onboarding_decision "
    "WHERE (CAST(:source_id AS uuid) IS NULL OR source_id = CAST(:source_id AS uuid)) "
    "ORDER BY recorded_at, decision_id LIMIT :limit"
)


class OnboardingDenied(Exception):
    def __init__(self) -> None:
        super().__init__("Operation denied.")


class OnboardingAuditUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Protected audit is unavailable.")


class OnboardingFailed(Exception):
    def __init__(self) -> None:
        super().__init__("Protected operation failed.")


class StoredOnboardingDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    decision_id: UUID
    path: str
    action: str
    proposal_status: str
    proposed_format: str | None
    selected_format: str | None
    source_id: UUID | None
    source_row_version: int | None
    profile_id: str | None
    profile_revision: int | None
    classifier_version: str | None
    sample_sha256: str | None
    reason: str
    decided_by: UUID
    decided_at: AwareDatetime
    recorded_at: AwareDatetime


def _row(decision: OnboardingDecision | CatalogFirstDecision) -> dict[str, Any]:
    if isinstance(decision, CatalogFirstDecision):
        proposal = decision.proposal
        return {
            "path": "catalog_first",
            "proposal_status": proposal.status.value,
            "proposed_format": None,
            "source_id": str(proposal.source_id),
            "source_row_version": proposal.source_row_version,
            "profile_id": proposal.profile_id,
            "profile_revision": proposal.profile_revision,
            "classifier_version": decision.classifier_version,
            "sample_sha256": decision.sample_sha256,
        }
    sample = decision.proposal
    return {
        "path": "sample_first",
        "proposal_status": sample.status.value,
        "proposed_format": sample.proposed_format.value if sample.proposed_format else None,
        "source_id": None,
        "source_row_version": None,
        "profile_id": None,
        "profile_revision": None,
        "classifier_version": sample.classifier_version,
        "sample_sha256": sample.sample_sha256,
    }


class OnboardingDecisionService:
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

    def _request(
        self, principal: PrincipalContext, resource_id: UUID, op: Operation
    ) -> PolicyRequest:
        return PolicyRequest(
            principal=principal,
            resource=TenantResource(
                tenant_id=principal.tenant_id,
                resource_id=str(resource_id),
                resource_type=ONBOARDING_RESOURCE_TYPE,
            ),
            operation=op,
        )

    def record(
        self, principal: PrincipalContext, decision: OnboardingDecision | CatalogFirstDecision
    ) -> StoredOnboardingDecision:
        """Persist one validated human decision for the principal's own tenant."""
        tenant = UUID(principal.tenant_id)
        decision_id = uuid4()
        values = _row(decision)

        def precheck() -> str | None:
            if (decision.actor.actor_id, decision.actor.tenant_id) != (
                principal.actor_id,
                principal.tenant_id,
            ):
                return ACTOR_MISMATCH
            if isinstance(decision, CatalogFirstDecision):
                if decision.proposal.tenant_id != tenant:
                    return SOURCE_PIN_INVALID
                with tenant_transaction(self._engine, tenant) as connection:
                    pinned = connection.scalar(
                        _SOURCE_PIN,
                        {
                            "source_id": values["source_id"],
                            "row_version": values["source_row_version"],
                            "profile_id": values["profile_id"],
                            "profile_revision": values["profile_revision"],
                        },
                    )
                if pinned is None:
                    return SOURCE_PIN_INVALID
            return None

        def operation(connection: Any) -> StoredOnboardingDecision:
            stored = StoredOnboardingDecision(
                decision_id=decision_id,
                action=decision.action.value,
                selected_format=decision.selected_format.value
                if decision.selected_format
                else None,
                reason=decision.reason,
                decided_by=UUID(principal.actor_id),
                decided_at=decision.decided_at.astimezone(UTC),
                recorded_at=self._clock().astimezone(UTC),
                **{
                    **values,
                    "source_id": UUID(values["source_id"]) if values["source_id"] else None,
                },
            )
            row = stored.model_dump(mode="python")
            row.update(
                tenant_id=str(tenant),
                decision_id=str(decision_id),
                source_id=values["source_id"],
                decided_by=principal.actor_id,
            )
            connection.execute(_INSERT, row)
            return stored

        return self._run(
            lambda: self._audit.execute_mutation(
                self._request(principal, decision_id, Operation.CREATE),
                validator=self._validator,
                transaction=lambda: tenant_transaction(self._engine, tenant),
                operation=operation,
                precheck=precheck,
            )
        )

    def list(
        self, principal: PrincipalContext, *, source_id: UUID | None = None
    ) -> tuple[StoredOnboardingDecision, ...]:
        tenant = UUID(principal.tenant_id)

        def work() -> tuple[StoredOnboardingDecision, ...]:
            with tenant_transaction(self._engine, tenant) as connection:
                rows = connection.execute(
                    _SELECT,
                    {"source_id": str(source_id) if source_id else None, "limit": MAX_LIST},
                ).mappings()
                return tuple(StoredOnboardingDecision.model_validate(dict(r)) for r in rows)

        return self._run(
            lambda: self._audit.execute_read(
                # A list has no single resource; a fresh ID per call, as findings do.
                self._request(principal, uuid4(), Operation.LIST),
                validator=self._validator,
                operation=work,
            )
        )

    @staticmethod
    def _run[T](call: Callable[[], T]) -> T:
        try:
            return call()
        except AuditedAuthorizationDenied:
            raise OnboardingDenied() from None
        except AuditUnavailable:
            raise OnboardingAuditUnavailable() from None
        except AuditedOperationFailed:
            raise OnboardingFailed() from None
