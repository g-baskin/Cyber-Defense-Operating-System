"""Job queue depth for metrics: per-tenant counts under RLS, summed (ENG-025)."""

from __future__ import annotations

from collections.abc import Sequence
from uuid import UUID

from sqlalchemy import Engine, func, select

from cdos.persistence.database import tenant_transaction
from cdos.persistence.schema import job_run

QUEUE_STATUSES = ("queued", "leased", "running")
MAX_METRIC_TENANTS = 50


class PostgresQueueDepth:
    """Counts queued/leased/running jobs for an explicit, bounded tenant list. The runtime role
    sees one tenant per transaction (forced RLS), so there is no cross-tenant query."""

    def __init__(self, engine: Engine, tenant_ids: Sequence[UUID]) -> None:
        if len(tenant_ids) > MAX_METRIC_TENANTS:
            raise ValueError("too many metric tenants")
        self._engine = engine
        self._tenants = tuple(tenant_ids)

    def __call__(self) -> dict[str, int]:
        totals = dict.fromkeys(QUEUE_STATUSES, 0)
        for tenant_id in self._tenants:
            with tenant_transaction(self._engine, tenant_id) as connection:
                rows = connection.execute(
                    select(job_run.c.status, func.count())
                    .where(job_run.c.status.in_(QUEUE_STATUSES))
                    .group_by(job_run.c.status)
                )
                for status, count in rows:
                    totals[str(status)] += int(count)
        return totals
