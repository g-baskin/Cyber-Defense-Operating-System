"""Audited intel service: import an approved feed, record correlation matches, read both.

Trust boundary: tenant scope comes only from the server-derived principal and is enforced again
by forced RLS. Feed approval is checked before anything is stored (a human reviewer distinct
from the author, recorded in the feed). Every mutation goes through
``AuditService.execute_mutation`` and every read through ``execute_read``. Runtime worker
identities never import feeds. No model is involved anywhere.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import TypeVar
from uuid import UUID, uuid4

from sqlalchemy import Engine

from cdos.audit.service import AuditedAuthorizationDenied, AuditService, AuditUnavailable
from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.intel.correlate import CorrelationReport, correlate
from cdos.intel.feed import require_approved
from cdos.intel.models import IndicatorFeed, IntelError, check_wording
from cdos.intel.persistence import IntelRepository, PostgresIntelRepository
from cdos.intel.views import IndicatorView, MatchView, indicator_rows, match_row
from cdos.normalize import NormalizedEvent
from cdos.policy.engine import Operation, PolicyRequest, PrincipalValidator

_LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")
_BATCH_NAMESPACE = UUID("2d6a0c41-8b3e-5f1a-9c74-41e0c0de0041")


class IntelDenied(Exception):
    def __init__(self) -> None:
        super().__init__("Operation denied.")


class IntelAuditUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Protected audit is unavailable.")


class IntelUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Intel service is unavailable.")


class IntelService:
    def __init__(
        self,
        engine: Engine | None,
        *,
        audit: AuditService,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
        repository: IntelRepository | None = None,
    ) -> None:
        if repository is None:
            if engine is None:
                raise ValueError("an engine or intel repository is required")
            repository = PostgresIntelRepository(engine)
        self._repo = repository
        self._audit = audit
        self._validator = validator
        self._clock = clock

    # -- mutations ---------------------------------------------------------------------------

    def import_feed(
        self, principal: PrincipalContext, feed: IndicatorFeed
    ) -> tuple[IndicatorView, ...]:
        """Store an approved feed's indicators for the principal's tenant (IntelError if not)."""
        require_approved(feed)
        if Role.RUNTIME_WORKER in principal.roles:
            raise IntelDenied()
        tenant_id = UUID(principal.tenant_id)
        rows = indicator_rows(feed, tenant_id, self._now())
        batch = uuid.uuid5(_BATCH_NAMESPACE, f"{feed.feed_id}|{feed.version}|{feed.revision}")

        def operation(context: object) -> tuple[IndicatorView, ...]:
            self._repo.insert_indicators(context, rows, UUID(principal.actor_id))
            return rows

        return self._mutate(principal, tenant_id, batch, "intel_indicator", operation)

    def record_matches(
        self, principal: PrincipalContext, report: CorrelationReport
    ) -> tuple[MatchView, ...]:
        tenant_id = UUID(principal.tenant_id)
        at = self._now()
        rows = tuple(match_row(tenant_id, m, at) for m in report.matches)
        for row in rows:
            check_wording(row.summary)
        if not rows:
            return ()
        batch = uuid.uuid5(_BATCH_NAMESPACE, ",".join(sorted(str(r.match_id) for r in rows)))

        def operation(context: object) -> tuple[MatchView, ...]:
            # The indicator foreign key rejects matches for indicators never imported here.
            self._repo.insert_matches(context, rows, UUID(principal.actor_id))
            return rows

        return self._mutate(principal, tenant_id, batch, "intel_match", operation)

    def correlate_and_record(
        self,
        principal: PrincipalContext,
        events: Sequence[NormalizedEvent],
        feed: IndicatorFeed,
        evaluated_at: datetime,
    ) -> tuple[CorrelationReport, tuple[MatchView, ...]]:
        report = correlate(events, feed, evaluated_at)
        return report, self.record_matches(principal, report)

    # -- reads -------------------------------------------------------------------------------

    def list_indicators(
        self, principal: PrincipalContext, tenant_id: UUID
    ) -> tuple[IndicatorView, ...]:
        return self._read(
            principal,
            tenant_id,
            uuid4(),
            "intel_indicator",
            Operation.LIST,
            lambda: self._repo.indicators(UUID(principal.tenant_id)),
        )

    def list_matches(self, principal: PrincipalContext, tenant_id: UUID) -> tuple[MatchView, ...]:
        return self._read(
            principal,
            tenant_id,
            uuid4(),
            "intel_match",
            Operation.LIST,
            lambda: self._repo.matches(UUID(principal.tenant_id), None),
        )

    def get_match(
        self, principal: PrincipalContext, tenant_id: UUID, match_id: UUID
    ) -> MatchView | None:
        found = self._read(
            principal,
            tenant_id,
            match_id,
            "intel_match",
            Operation.READ,
            lambda: self._repo.matches(UUID(principal.tenant_id), match_id),
        )
        return found[0] if found else None

    # -- helpers -----------------------------------------------------------------------------

    def _mutate(
        self,
        principal: PrincipalContext,
        tenant_id: UUID,
        resource_id: UUID,
        resource_type: str,
        operation: Callable[[object], _T],
    ) -> _T:
        return self._run(
            lambda: self._audit.execute_mutation(
                _request(principal, tenant_id, resource_id, resource_type, Operation.CREATE),
                validator=self._validator,
                transaction=lambda: self._repo.transaction(tenant_id),
                operation=operation,
                passthrough=(IntelError,),
            )
        )

    def _read(
        self,
        principal: PrincipalContext,
        tenant_id: UUID,
        resource_id: UUID,
        resource_type: str,
        operation: Operation,
        body: Callable[[], _T],
    ) -> _T:
        return self._run(
            lambda: self._audit.execute_read(
                _request(principal, tenant_id, resource_id, resource_type, operation),
                validator=self._validator,
                operation=body,
            )
        )

    @staticmethod
    def _run(call: Callable[[], _T]) -> _T:
        try:
            return call()
        except AuditedAuthorizationDenied:
            raise IntelDenied() from None
        except AuditUnavailable:
            raise IntelAuditUnavailable() from None
        except IntelError:
            raise  # stable rejection (for example indicator_conflict); audited as failed
        except Exception:
            _LOGGER.warning("intel_operation_failed")
            raise IntelUnavailable() from None

    def _now(self) -> datetime:
        now = self._clock()
        if now.utcoffset() is None:
            raise ValueError("intel clock must be timezone-aware")
        return now.astimezone(UTC)


def _request(
    principal: PrincipalContext,
    tenant_id: UUID,
    resource_id: UUID,
    resource_type: str,
    operation: Operation,
) -> PolicyRequest:
    return PolicyRequest(
        principal=principal,
        resource=TenantResource(
            tenant_id=str(tenant_id), resource_id=str(resource_id), resource_type=resource_type
        ),
        operation=operation,
    )
