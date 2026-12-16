"""ENG-012 worker path for ``fixture_query`` jobs: lease, recheck, run, record a summary.

The worker never trusts the stored request alone. After the job service rechecks the job
policy and versions, the query is authorized again on behalf of the submitter against the
current ENG-011 query inventory and grant set, then executed by the fixture adapter. Only a
bounded, row-free summary is stored on the job; every transition is audited by the job service.

ENG-016b: a complete or partial sample result is also handed off as a collection batch, which
the job service seals with the job result in one transaction. A data result that cannot be
represented as a batch fails the job (``result_rejected``) instead of succeeding without one.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from uuid import UUID, uuid4

from cdos.adapters.fixture import FixtureAdapter
from cdos.collection.batch import BatchContractError, BatchSource, CollectionBatch
from cdos.connectors.authorization import QueryDenialReason, QueryGrantSet, authorize_query
from cdos.connectors.capabilities import CapabilityRegistry, QueryOperation
from cdos.connectors.results import (
    QueryResult,
    QueryScope,
    QueryState,
    ResultContractError,
    not_executed,
    verify_result,
)
from cdos.domain.identity import PrincipalContext
from cdos.inventory.models import QueryInventoryResult
from cdos.jobs.models import (
    FixtureQueryParameters,
    JobErrorCode,
    JobRecord,
    QueryResultSummary,
)
from cdos.jobs.service import JobService
from cdos.policy.engine import PrincipalValidator

InventoryLookup = Callable[[PrincipalContext], QueryInventoryResult]
GrantLookup = Callable[[str], QueryGrantSet | None]


class FixtureQueryWorker:
    def __init__(
        self,
        *,
        jobs: JobService,
        adapter: FixtureAdapter,
        registry: CapabilityRegistry,
        inventory: InventoryLookup,
        grants: GrantLookup,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
    ) -> None:
        self._jobs = jobs
        self._adapter = adapter
        self._registry = registry
        self._inventory = inventory
        self._grants = grants
        self._validator = validator
        self._clock = clock

    def run_once(self, worker: PrincipalContext, *, worker_id: UUID) -> JobRecord | None:
        """Process at most one queued job for the worker's tenant. Returns None when idle."""
        lease = self._jobs.lease(worker, worker_id=worker_id)
        if lease is None:
            return None
        lease = self._jobs.start(worker, lease)
        if not isinstance(lease.parameters, FixtureQueryParameters):
            # This worker executes only fixture queries; other types fail closed, audited.
            return self._jobs.fail(worker, lease, JobErrorCode.EXECUTOR_FAILED)
        submitter = self._jobs.on_behalf_of(worker, lease)
        deadline_at = min(lease.lease_expires_at, lease.deadline_at)
        try:
            result = self._execute(submitter, lease.parameters, deadline_at)
        except ResultContractError:
            return self._jobs.fail(worker, lease, JobErrorCode.RESULT_REJECTED)
        except Exception:
            return self._jobs.fail(worker, lease, JobErrorCode.EXECUTOR_FAILED)
        collection: BatchSource | None = None
        if (
            result.state in (QueryState.COMPLETE, QueryState.PARTIAL)
            and result.scope is not None
            and result.scope.operation is QueryOperation.SAMPLE
        ):
            try:  # fail early when the result cannot be represented as a batch at all
                CollectionBatch.from_result(
                    result, tenant_id=lease.tenant_id, capability=self._adapter.capability
                )
            except BatchContractError:
                return self._jobs.fail(worker, lease, JobErrorCode.RESULT_REJECTED)
            collection = BatchSource(result=result, capability=self._adapter.capability)
        return self._jobs.record_query_result(
            worker, lease, QueryResultSummary.from_result(result), collection=collection
        )

    def _execute(
        self,
        submitter: PrincipalContext,
        parameters: FixtureQueryParameters,
        deadline_at: datetime,
    ) -> QueryResult:
        spec = parameters.query
        scope = QueryScope.from_spec(spec)
        lookup = self._inventory(submitter)
        decision = authorize_query(
            principal=submitter,
            spec=spec,
            inventory=lookup.inventory,
            registry=self._registry,
            grants=self._grants(submitter.tenant_id),
            validator=self._validator,
            now=self._clock(),
        )
        if decision.query is None:
            # A missing source in a truncated inventory is unknown, not a verified denial.
            if decision.reason == QueryDenialReason.SOURCE_NOT_FOUND and lookup.truncated:
                state, reason = QueryState.UNAVAILABLE, "inventory_partial"
            else:
                state, reason = QueryState.DENIED, decision.reason
            return not_executed(query_ref=str(uuid4()), state=state, reason=reason, scope=scope)
        result = self._adapter.execute(decision.query, deadline_at=deadline_at)
        return verify_result(decision.query, result)
