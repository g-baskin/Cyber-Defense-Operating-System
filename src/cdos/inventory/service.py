"""Catalog-first source inventory service.

Every operation is authorized by the deterministic policy engine and recorded by the protected
audit service. The tenant always comes from the server-derived principal; another tenant's
source or owner is indistinguishable from an absent one, and PostgreSQL RLS enforces the same
boundary. Queryable sources are exported only as ENG-006 ``SourceRegistration`` entries.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime
from typing import TypeVar
from uuid import UUID, uuid4

from pydantic import TypeAdapter, ValidationError
from sqlalchemy import Engine
from sqlalchemy.engine import Connection

from cdos.audit.service import AuditService
from cdos.catalog import Catalog, CatalogError, ProfileVersion, ReviewStatus
from cdos.connectors.capabilities import (
    CapabilityRegistry,
    ConnectorCapability,
    SourceFormat,
    SourceInventory,
    SourceRegistration,
    UnsupportedCapability,
)
from cdos.domain.identity import PrincipalContext, TenantResource
from cdos.inventory.discovery import candidates_for
from cdos.inventory.models import (
    ELIGIBILITY_REASONS,
    MAX_PAGE_SIZE,
    DiscoveryReport,
    Eligibility,
    EligibilityReason,
    EvidenceRef,
    InventoryError,
    InventoryErrorCode,
    InventoryScope,
    Origin,
    OwnerAction,
    OwnerHistoryEntry,
    OwnerRecord,
    OwnerStatus,
    ProfileBinding,
    QueryInventoryResult,
    Resolution,
    SkippedCandidate,
    SourceDeclaration,
    SourceFilter,
    SourcePage,
    SourceRecord,
)
from cdos.inventory.repository import SourceInventoryRepository
from cdos.persistence.database import tenant_transaction
from cdos.policy.engine import Operation, PolicyRequest, PrincipalValidator

_T = TypeVar("_T")
SOURCE_RESOURCE_TYPE = "source"
# Separate resource type so the policy engine can restrict history to the tenant admin role.
OWNER_HISTORY_RESOURCE_TYPE = "source_owner_history"
MAX_QUERY_INVENTORY = 1000
QUERY_BATCH_SIZE = 200
_EVIDENCE_REF: TypeAdapter[str] = TypeAdapter(EvidenceRef)
_UNRESOLVED = frozenset({Resolution.AMBIGUOUS, Resolution.DUPLICATE_CANDIDATE, Resolution.UNKNOWN})


class SourceInventoryService:
    def __init__(
        self,
        *,
        engine: Engine,
        audit: AuditService,
        validator: PrincipalValidator | None,
        catalog: Catalog,
        registry: CapabilityRegistry,
        bindings: Iterable[ProfileBinding],
        scopes: Iterable[InventoryScope],
        clock: Callable[[], datetime],
        id_factory: Callable[[], UUID] = uuid4,
        query_inventory_limit: int = MAX_QUERY_INVENTORY,
        query_batch_size: int = QUERY_BATCH_SIZE,
    ) -> None:
        if query_inventory_limit < 1 or query_batch_size < 1:
            raise ValueError("query inventory bounds must be positive")
        self._engine = engine
        self._audit = audit
        self._validator = validator
        self._catalog = catalog
        self._registry = registry
        self._bindings = frozenset((b.connector_id, b.profile_id) for b in bindings)
        self._scopes = {scope.tenant_id: scope.environments for scope in scopes}
        self._clock = clock
        self._ids = id_factory
        self._query_limit = query_inventory_limit
        self._query_batch = query_batch_size

    # -- policy and audit plumbing -------------------------------------------------------

    def _request(
        self,
        principal: PrincipalContext,
        operation: Operation,
        resource_id: UUID,
        resource_type: str = SOURCE_RESOURCE_TYPE,
    ) -> PolicyRequest:
        return PolicyRequest(
            principal=principal,
            operation=operation,
            resource=TenantResource(
                tenant_id=principal.tenant_id,
                resource_id=str(resource_id),
                resource_type=resource_type,
            ),
        )

    def _mutate(
        self,
        principal: PrincipalContext,
        operation: Operation,
        resource_id: UUID,
        work: Callable[[SourceInventoryRepository], _T],
        run_id: UUID | None = None,
    ) -> _T:
        tenant = UUID(principal.tenant_id)

        def run(connection: Connection) -> _T:
            return work(SourceInventoryRepository(connection, tenant))

        return self._audit.execute_mutation(
            self._request(principal, operation, resource_id),
            validator=self._validator,
            transaction=lambda: tenant_transaction(self._engine, tenant),
            operation=run,
            run_id=run_id,
            passthrough=(InventoryError,),
        )

    def _read(
        self,
        principal: PrincipalContext,
        operation: Operation,
        resource_id: UUID,
        work: Callable[[SourceInventoryRepository], _T],
        resource_type: str = SOURCE_RESOURCE_TYPE,
    ) -> _T:
        tenant = UUID(principal.tenant_id)

        def run() -> _T:
            with tenant_transaction(self._engine, tenant) as connection:
                return work(SourceInventoryRepository(connection, tenant))

        return self._audit.execute_read(
            self._request(principal, operation, resource_id, resource_type),
            validator=self._validator,
            operation=run,
            passthrough=(InventoryError,),
        )

    # -- catalog-first checks -------------------------------------------------------------

    def _capability(
        self, connector_id: str, profile_id: str, source_format: SourceFormat
    ) -> ConnectorCapability:
        if (connector_id, profile_id) not in self._bindings:
            raise InventoryError(InventoryErrorCode.PROFILE_NOT_BOUND)
        try:
            capability = self._registry.get(connector_id)
        except UnsupportedCapability:
            raise InventoryError(InventoryErrorCode.CAPABILITY_UNSUPPORTED) from None
        if source_format not in capability.formats:
            raise InventoryError(InventoryErrorCode.CAPABILITY_UNSUPPORTED)
        return capability

    def _require_approved(self, profile_id: str, revision: int) -> None:
        """Candidate, rejected, superseded, retired/withdrawn or unknown revisions are refused."""
        try:
            self._catalog.require_approved("profile", profile_id, revision)
        except CatalogError:
            raise InventoryError(InventoryErrorCode.PROFILE_NOT_APPROVED) from None

    def _require_scope(self, tenant: UUID, environment: str) -> None:
        if environment not in self._scopes.get(tenant, frozenset()):
            raise InventoryError(InventoryErrorCode.ENVIRONMENT_OUT_OF_SCOPE)

    def _new_source(
        self,
        repo: SourceInventoryRepository,
        *,
        tenant: UUID,
        source_id: UUID,
        declaration: SourceDeclaration,
        capability: ConnectorCapability,
        origin: Origin,
        discovery_key: str | None,
        identity_known: bool,
    ) -> SourceRecord:
        repo.lock_name(declaration.display_name)
        now = self._clock()
        peers = repo.same_name(declaration.display_name)
        if peers:
            same_shape = any(
                peer.connector_id == declaration.connector_id
                and peer.profile_id == declaration.profile_id
                and peer.environment == declaration.environment
                for peer in peers
            )
            resolution = Resolution.DUPLICATE_CANDIDATE if same_shape else Resolution.AMBIGUOUS
            for peer in peers:
                # A peer resolved with evidence keeps its status; otherwise the same display
                # name with distinct source IDs is ambiguous until resolved with evidence.
                if peer.resolution is Resolution.RESOLVED and peer.resolution_evidence_ref is None:
                    repo.update(
                        peer,
                        now,
                        resolution=Resolution.AMBIGUOUS,
                        eligibility=Eligibility.UNKNOWN,
                        eligibility_reason=EligibilityReason.IDENTITY_UNRESOLVED,
                    )
        else:
            resolution = Resolution.RESOLVED if identity_known else Resolution.UNKNOWN
        record = SourceRecord(
            tenant_id=tenant,
            source_id=source_id,
            display_name=declaration.display_name,
            connector_id=declaration.connector_id,
            capability_version=capability.capability_version,
            profile_id=declaration.profile_id,
            profile_revision=declaration.profile_revision,
            environment=declaration.environment,
            source_format=declaration.source_format,
            origin=origin,
            discovery_key=discovery_key,
            eligibility=Eligibility.UNKNOWN,
            eligibility_reason=(
                EligibilityReason.AWAITING_REVIEW
                if resolution is Resolution.RESOLVED
                else EligibilityReason.IDENTITY_UNRESOLVED
            ),
            owner_status=OwnerStatus.UNASSIGNED,
            resolution=resolution,
            row_version=1,
            created_at=now,
            updated_at=now,
        )
        repo.insert(record)
        return record

    # -- owners ---------------------------------------------------------------------------

    def register_owner(self, principal: PrincipalContext, owner_label: str) -> OwnerRecord:
        owner_id = self._ids()
        tenant = UUID(principal.tenant_id)

        def work(repo: SourceInventoryRepository) -> OwnerRecord:
            owner = OwnerRecord(
                tenant_id=tenant,
                owner_id=owner_id,
                owner_label=owner_label,
                created_at=self._clock(),
            )
            if repo.owner_label_exists(owner.owner_label):
                raise InventoryError(InventoryErrorCode.OWNER_LABEL_TAKEN)
            repo.insert_owner(owner)
            return owner

        return self._mutate(principal, Operation.CREATE, owner_id, work)

    # -- registration and discovery -------------------------------------------------------

    def register(self, principal: PrincipalContext, declaration: SourceDeclaration) -> SourceRecord:
        source_id = self._ids()
        tenant = UUID(principal.tenant_id)

        def work(repo: SourceInventoryRepository) -> SourceRecord:
            declared = SourceDeclaration.model_validate(declaration.model_dump())
            capability = self._capability(
                declared.connector_id, declared.profile_id, declared.source_format
            )
            self._require_approved(declared.profile_id, declared.profile_revision)
            self._require_scope(tenant, declared.environment)
            return self._new_source(
                repo,
                tenant=tenant,
                source_id=source_id,
                declaration=declared,
                capability=capability,
                origin=Origin.DECLARED,
                discovery_key=None,
                identity_known=True,
            )

        return self._mutate(principal, Operation.CREATE, source_id, work)

    def discover(self, principal: PrincipalContext, fixture: str) -> DiscoveryReport:
        """Register candidates from one enumerated synthetic fixture; never probes anything."""
        run_id = self._ids()
        tenant = UUID(principal.tenant_id)

        def work(repo: SourceInventoryRepository) -> DiscoveryReport:
            registered: list[SourceRecord] = []
            skipped: list[SkippedCandidate] = []
            for candidate in candidates_for(fixture):
                try:
                    capability = self._capability(
                        candidate.connector_id, candidate.profile_id, candidate.source_format
                    )
                    approved = self._catalog.current_approved("profile", candidate.profile_id)
                    if not isinstance(approved, ProfileVersion):
                        raise InventoryError(InventoryErrorCode.PROFILE_NOT_APPROVED)
                    self._require_scope(tenant, candidate.environment)
                    if repo.discovery_key_exists(candidate.discovery_key):
                        raise InventoryError(InventoryErrorCode.ALREADY_REGISTERED)
                except InventoryError as error:
                    skipped.append(
                        SkippedCandidate(discovery_key=candidate.discovery_key, reason=error.code)
                    )
                    continue
                declaration = SourceDeclaration(
                    display_name=candidate.display_name,
                    connector_id=candidate.connector_id,
                    profile_id=candidate.profile_id,
                    profile_revision=approved.revision,
                    environment=candidate.environment,
                    source_format=candidate.source_format,
                )
                registered.append(
                    self._new_source(
                        repo,
                        tenant=tenant,
                        source_id=self._ids(),
                        declaration=declaration,
                        capability=capability,
                        origin=Origin.DISCOVERED,
                        discovery_key=candidate.discovery_key,
                        identity_known=candidate.identity_known,
                    )
                )
            # Report the persisted state: later same-name candidates may have demoted earlier ones.
            final: list[SourceRecord] = []
            for item in registered:
                current = repo.get(item.source_id)
                if current is None:
                    raise InventoryError(InventoryErrorCode.SOURCE_NOT_FOUND)
                final.append(current)
            return DiscoveryReport(fixture=fixture, registered=tuple(final), skipped=tuple(skipped))

        return self._mutate(principal, Operation.CREATE, run_id, work, run_id=run_id)

    # -- reads ----------------------------------------------------------------------------

    def get(self, principal: PrincipalContext, source_id: UUID) -> SourceRecord:
        def work(repo: SourceInventoryRepository) -> SourceRecord:
            record = repo.get(source_id)
            if record is None:
                raise InventoryError(InventoryErrorCode.SOURCE_NOT_FOUND)
            return record

        return self._read(principal, Operation.READ, source_id, work)

    def list(
        self,
        principal: PrincipalContext,
        *,
        limit: int = 50,
        after: UUID | None = None,
        filters: SourceFilter | None = None,
    ) -> SourcePage:
        bounded = max(1, min(limit, MAX_PAGE_SIZE))

        def work(repo: SourceInventoryRepository) -> SourcePage:
            rows = repo.page(after, bounded + 1, filters)
            items = tuple(rows[:bounded])
            next_after = items[-1].source_id if len(rows) > bounded else None
            return SourcePage(items=items, next_after=next_after)

        return self._read(principal, Operation.LIST, UUID(principal.tenant_id), work)

    def owner_history(
        self, principal: PrincipalContext, source_id: UUID
    ) -> tuple[OwnerHistoryEntry, ...]:
        def work(repo: SourceInventoryRepository) -> tuple[OwnerHistoryEntry, ...]:
            if repo.get(source_id) is None:
                raise InventoryError(InventoryErrorCode.SOURCE_NOT_FOUND)
            return tuple(repo.history(source_id))

        return self._read(principal, Operation.READ, source_id, work, OWNER_HISTORY_RESOURCE_TYPE)

    def _approved_profiles(self) -> frozenset[tuple[str, int]]:
        """Exact profile revisions currently approved for new use among bound profiles."""
        approved: set[tuple[str, int]] = set()
        for profile_id in {profile for _, profile in self._bindings}:
            for record in self._catalog.revisions("profile", profile_id):
                status = self._catalog.status_of("profile", profile_id, record.revision)
                if status is ReviewStatus.APPROVED:
                    approved.add((profile_id, record.revision))
        return frozenset(approved)

    def query_inventory(self, principal: PrincipalContext) -> QueryInventoryResult:
        """ENG-006 lookup of resolved, eligible, in-scope sources on an approved profile.

        The whole filtered population is paged in SQL batches. At most ``query_inventory_limit``
        sources are exported; if more qualify, ``truncated`` is true and callers must treat the
        lookup as partial rather than as verified absence.
        """
        tenant = principal.tenant_id
        tenant_id = UUID(tenant)

        def work(repo: SourceInventoryRepository) -> QueryInventoryResult:
            approved = self._approved_profiles()
            environments = self._scopes.get(tenant_id, frozenset())
            registrations: list[SourceRegistration] = []
            truncated = False
            after: UUID | None = None
            while not truncated:
                batch = repo.exportable_batch(
                    approved_profiles=approved,
                    environments=environments,
                    after=after,
                    limit=self._query_batch,
                )
                for record in batch:
                    try:
                        capability = self._capability(
                            record.connector_id, record.profile_id, record.source_format
                        )
                        self._require_approved(record.profile_id, record.profile_revision)
                        self._require_scope(record.tenant_id, record.environment)
                    except InventoryError:
                        continue
                    if capability.capability_version != record.capability_version:
                        continue
                    if len(registrations) == self._query_limit:
                        truncated = True
                        break
                    registrations.append(
                        SourceRegistration(
                            tenant_id=tenant,
                            source_id=str(record.source_id),
                            connector_id=record.connector_id,
                            source_format=record.source_format,
                            profile_ref=capability.profile_ref,
                        )
                    )
                if len(batch) < self._query_batch:
                    break
                after = batch[-1].source_id
            return QueryInventoryResult(
                inventory=SourceInventory(registrations, self._registry),
                exported=len(registrations),
                truncated=truncated,
            )

        return self._read(principal, Operation.LIST, tenant_id, work)

    # -- updates --------------------------------------------------------------------------

    def _update(
        self,
        principal: PrincipalContext,
        source_id: UUID,
        change: Callable[[SourceInventoryRepository, SourceRecord, datetime], SourceRecord],
    ) -> SourceRecord:
        def work(repo: SourceInventoryRepository) -> SourceRecord:
            record = repo.get(source_id, lock=True)
            if record is None:
                raise InventoryError(InventoryErrorCode.SOURCE_NOT_FOUND)
            return change(repo, record, self._clock())

        return self._mutate(principal, Operation.UPDATE, source_id, work)

    def _history(
        self,
        repo: SourceInventoryRepository,
        principal: PrincipalContext,
        record: SourceRecord,
        action: OwnerAction,
        owner_id: UUID | None,
        now: datetime,
    ) -> None:
        repo.append_history(
            OwnerHistoryEntry(
                tenant_id=record.tenant_id,
                entry_id=self._ids(),
                source_id=record.source_id,
                sequence=repo.next_sequence(record.source_id),
                action=action,
                owner_id=owner_id,
                actor_id=UUID(principal.actor_id),
                request_id=UUID(principal.request_id),
                recorded_at=now,
            )
        )

    def assign_owner(
        self, principal: PrincipalContext, source_id: UUID, owner_id: UUID
    ) -> SourceRecord:
        def change(
            repo: SourceInventoryRepository, record: SourceRecord, now: datetime
        ) -> SourceRecord:
            if not repo.owner_exists(owner_id):
                raise InventoryError(InventoryErrorCode.OWNER_NOT_FOUND)
            if record.owner_id == owner_id:
                raise InventoryError(InventoryErrorCode.INVALID_TRANSITION)
            self._history(repo, principal, record, OwnerAction.ASSIGNED, owner_id, now)
            return repo.update(record, now, owner_status=OwnerStatus.ASSIGNED, owner_id=owner_id)

        return self._update(principal, source_id, change)

    def unassign_owner(self, principal: PrincipalContext, source_id: UUID) -> SourceRecord:
        def change(
            repo: SourceInventoryRepository, record: SourceRecord, now: datetime
        ) -> SourceRecord:
            if record.owner_status is OwnerStatus.UNASSIGNED:
                raise InventoryError(InventoryErrorCode.INVALID_TRANSITION)
            self._history(repo, principal, record, OwnerAction.UNASSIGNED, None, now)
            return repo.update(record, now, owner_status=OwnerStatus.UNASSIGNED, owner_id=None)

        return self._update(principal, source_id, change)

    def resolve(
        self, principal: PrincipalContext, source_id: UUID, evidence_ref: str
    ) -> SourceRecord:
        """Mark one ambiguous/duplicate/unknown source resolved, citing an evidence reference."""

        def change(
            repo: SourceInventoryRepository, record: SourceRecord, now: datetime
        ) -> SourceRecord:
            if record.resolution not in _UNRESOLVED:
                raise InventoryError(InventoryErrorCode.INVALID_TRANSITION)
            try:
                evidence = _EVIDENCE_REF.validate_python(evidence_ref)
            except ValidationError:
                raise InventoryError(InventoryErrorCode.EVIDENCE_REQUIRED) from None
            reason = (
                EligibilityReason.AWAITING_REVIEW
                if record.eligibility_reason is EligibilityReason.IDENTITY_UNRESOLVED
                else record.eligibility_reason
            )
            return repo.update(
                record,
                now,
                resolution=Resolution.RESOLVED,
                resolution_evidence_ref=evidence,
                eligibility_reason=reason,
            )

        return self._update(principal, source_id, change)

    def set_eligibility(
        self,
        principal: PrincipalContext,
        source_id: UUID,
        eligibility: Eligibility,
        reason: EligibilityReason,
    ) -> SourceRecord:
        def change(
            repo: SourceInventoryRepository, record: SourceRecord, now: datetime
        ) -> SourceRecord:
            if reason not in ELIGIBILITY_REASONS[eligibility]:
                raise InventoryError(InventoryErrorCode.INVALID_REASON)
            if eligibility is Eligibility.ELIGIBLE:
                if record.resolution is not Resolution.RESOLVED:
                    raise InventoryError(InventoryErrorCode.ELIGIBILITY_REQUIRES_RESOLUTION)
                self._require_approved(record.profile_id, record.profile_revision)
                self._require_scope(record.tenant_id, record.environment)
            return repo.update(record, now, eligibility=eligibility, eligibility_reason=reason)

        return self._update(principal, source_id, change)
