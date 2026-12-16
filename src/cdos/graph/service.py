"""Audited graph service: record derived batches and run bounded reads (ENG-040).

Writes are one audited mutation per batch inside a tenant transaction; the decision is
recorded first and the success outcome commits with the rows, so an audit failure rolls the
batch back. Reads are audited; a start node in another tenant is answered like a missing one.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.engine import Connection, Engine

from cdos.audit.service import AuditService
from cdos.domain.identity import PrincipalContext, TenantResource
from cdos.graph.models import GraphBatch, NeighborQuery, PathQuery, PathResult, Subgraph
from cdos.graph.store import PostgresGraphStore, write_batch
from cdos.graph.traversal import GraphNotFound, GraphReader, neighbors, paths
from cdos.persistence.database import tenant_transaction
from cdos.policy.engine import Operation, PolicyRequest, PrincipalValidator

RESOURCE_TYPE = "security_graph"


class GraphService:
    def __init__(
        self,
        engine: Engine,
        *,
        audit: AuditService,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
        reader: GraphReader | None = None,
    ) -> None:
        self._engine = engine
        self._audit = audit
        self._validator = validator
        self._clock = clock
        self._reader = reader or PostgresGraphStore(engine)

    def _request(
        self, principal: PrincipalContext, operation: Operation, resource_id: str
    ) -> PolicyRequest:
        return PolicyRequest(
            principal=principal,
            operation=operation,
            resource=TenantResource(
                tenant_id=principal.tenant_id,
                resource_id=resource_id,
                resource_type=RESOURCE_TYPE,
            ),
        )

    def record(self, principal: PrincipalContext, batch: GraphBatch) -> tuple[int, int]:
        """Persist a batch for the principal's own tenant. Returns (new nodes, new edges)."""
        tenant = UUID(principal.tenant_id)
        if batch.tenant_id != tenant:
            raise GraphNotFound()
        now = self._clock().astimezone(UTC)

        def work(connection: Connection) -> tuple[int, int]:
            return write_batch(connection, batch, now)

        return self._audit.execute_mutation(
            self._request(principal, Operation.CREATE, principal.tenant_id),
            validator=self._validator,
            transaction=lambda: tenant_transaction(self._engine, tenant),
            operation=work,
        )

    def neighbors(self, principal: PrincipalContext, query: NeighborQuery) -> Subgraph:
        tenant = UUID(principal.tenant_id)
        return self._audit.execute_read(
            self._request(principal, Operation.READ, str(query.start)),
            validator=self._validator,
            operation=lambda: neighbors(self._reader, tenant, query),
            passthrough=(GraphNotFound,),
        )

    def paths(self, principal: PrincipalContext, query: PathQuery) -> PathResult:
        tenant = UUID(principal.tenant_id)
        return self._audit.execute_read(
            self._request(principal, Operation.READ, str(query.start)),
            validator=self._validator,
            operation=lambda: paths(self._reader, tenant, query),
            passthrough=(GraphNotFound,),
        )
