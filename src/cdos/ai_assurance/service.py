"""AI inventory service (ENG-029; AI-001, AI-004, AI-005, AI-020).

Trust boundary: the tenant comes only from the server-derived ``PrincipalContext``. Every
operation is authorized by the deterministic policy engine and recorded by the protected audit
service; PostgreSQL forced RLS and composite tenant foreign keys enforce the same boundary.
Another tenant's asset is indistinguishable from an absent one. No model participates: a request
flagged as model-originated is denied by the existing policy interface (``model_requested``).
Snapshots are sealed through the ENG-008 evidence service as ``ai_inventory_snapshot`` and
contain no purpose text, prompts, outputs, secrets or reasoning.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any, TypeVar
from uuid import UUID, uuid4

from pydantic import ValidationError
from sqlalchemy import Engine
from sqlalchemy.engine import Connection

from cdos.agents.registry import AgentRegistry
from cdos.ai_assurance.inventory import (
    ALLOWED_RELATIONS,
    MAX_PAGE_SIZE,
    SENSITIVE_FIELD_MESSAGE,
    AIAssetDeclaration,
    AIAssetPage,
    AIAssetVersion,
    AIInventoryError,
    AIInventoryErrorCode,
    AssetKind,
    InventoryState,
    declaration_digest,
    find_forbidden_keys,
)
from cdos.ai_assurance.models import AIUseCase
from cdos.ai_assurance.repository import AIInventoryRepository
from cdos.audit.service import AuditService
from cdos.domain.identity import PrincipalContext, TenantResource
from cdos.evidence.models import (
    MAX_CONTENT_BYTES,
    Classification,
    EvidenceDraft,
    EvidenceKind,
    RetentionClass,
    SealedEvidence,
    canonical_json,
)
from cdos.evidence.service import EvidenceService
from cdos.persistence.database import tenant_transaction
from cdos.policy.engine import Operation, PolicyRequest, PrincipalValidator

_T = TypeVar("_T")
AI_INVENTORY_RESOURCE_TYPE = "ai_inventory"
# Row bound for one snapshot read; the serialized-size bound is applied while building.
MAX_SNAPSHOT_ASSETS = 50
SNAPSHOT_SCHEMA = "cdos.ai-inventory-snapshot.1"
_REGISTRY_KINDS = frozenset({AssetKind.AI_SYSTEM, AssetKind.USE_CASE})
E = AIInventoryErrorCode


def parse_declaration(raw: Any) -> AIAssetDeclaration:
    """Validate untrusted input; sensitive-content fields get their own stable code (A03)."""
    if find_forbidden_keys(raw):
        raise AIInventoryError(E.SENSITIVE_FIELD_REJECTED)
    try:
        return AIAssetDeclaration.model_validate(raw)
    except ValidationError as error:
        if any(SENSITIVE_FIELD_MESSAGE in str(item.get("msg", "")) for item in error.errors()):
            raise AIInventoryError(E.SENSITIVE_FIELD_REJECTED) from None
        raise AIInventoryError(E.INVALID_DECLARATION) from None


class AIInventoryService:
    def __init__(
        self,
        *,
        engine: Engine,
        audit: AuditService,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
        registry: AgentRegistry | None = None,
        id_factory: Callable[[], UUID] = uuid4,
    ) -> None:
        self._engine = engine
        self._audit = audit
        self._validator = validator
        self._clock = clock
        self._registry = registry
        self._ids = id_factory

    # -- policy and audit plumbing -------------------------------------------------------

    @staticmethod
    def _request(
        principal: PrincipalContext,
        operation: Operation,
        resource_id: UUID,
        model_requested: bool = False,
    ) -> PolicyRequest:
        return PolicyRequest(
            principal=principal,
            operation=operation,
            resource=TenantResource(
                tenant_id=principal.tenant_id,
                resource_id=str(resource_id),
                resource_type=AI_INVENTORY_RESOURCE_TYPE,
            ),
            model_requested=model_requested,
        )

    def _mutate(
        self,
        principal: PrincipalContext,
        operation: Operation,
        resource_id: UUID,
        work: Callable[[AIInventoryRepository], _T],
        model_requested: bool,
    ) -> _T:
        tenant = UUID(principal.tenant_id)

        def run(connection: Connection) -> _T:
            return work(AIInventoryRepository(connection, tenant))

        return self._audit.execute_mutation(
            self._request(principal, operation, resource_id, model_requested),
            validator=self._validator,
            transaction=lambda: tenant_transaction(self._engine, tenant),
            operation=run,
            passthrough=(AIInventoryError,),
        )

    def _read(
        self,
        principal: PrincipalContext,
        operation: Operation,
        resource_id: UUID,
        work: Callable[[AIInventoryRepository], _T],
    ) -> _T:
        tenant = UUID(principal.tenant_id)

        def run() -> _T:
            with tenant_transaction(self._engine, tenant) as connection:
                return work(AIInventoryRepository(connection, tenant))

        return self._audit.execute_read(
            self._request(principal, operation, resource_id),
            validator=self._validator,
            operation=run,
            passthrough=(AIInventoryError,),
        )

    # -- validation -----------------------------------------------------------------------

    def _check_registry(self, tenant: UUID, asset_id: UUID, declared: AIAssetDeclaration) -> None:
        if not (declared.agent_definition_ids or declared.tool_definition_ids):
            return
        if declared.kind not in _REGISTRY_KINDS:
            raise AIInventoryError(E.REGISTRY_REFERENCE_NOT_ALLOWED)
        if self._registry is None:
            raise AIInventoryError(E.UNRESOLVED_REGISTRY_REFERENCE)
        probe = AIUseCase(
            tenant_id=str(tenant),
            system_id=str(asset_id),
            use_case_id=str(asset_id),
            purpose=declared.purpose or "unspecified",
            agent_definition_ids=tuple(sorted(declared.agent_definition_ids)),
            tool_definition_ids=tuple(sorted(declared.tool_definition_ids)),
        )
        if self._registry.unresolved_use_case_references(probe):
            raise AIInventoryError(E.UNRESOLVED_REGISTRY_REFERENCE)

    def _build(
        self,
        repo: AIInventoryRepository,
        principal: PrincipalContext,
        asset_id: UUID,
        version: int,
        declaration: AIAssetDeclaration,
        now: datetime,
    ) -> AIAssetVersion:
        tenant = UUID(principal.tenant_id)
        declared = parse_declaration(declaration.model_dump(mode="json"))
        if declared.inventory_state is InventoryState.DECLARED and declared.owner_ref is None:
            raise AIInventoryError(E.DECLARED_REQUIRES_OWNER)
        for relation in declared.relations:
            if relation.target_asset_id == asset_id:
                raise AIInventoryError(E.RELATION_NOT_ALLOWED)
            target = repo.kind_of(relation.target_asset_id)
            if target is None:
                raise AIInventoryError(E.TARGET_NOT_FOUND)
            allowed = ALLOWED_RELATIONS.get((declared.kind, relation.relation), frozenset())
            if target not in allowed:
                raise AIInventoryError(E.RELATION_NOT_ALLOWED)
        self._check_registry(tenant, asset_id, declared)
        return AIAssetVersion(
            tenant_id=tenant,
            asset_id=asset_id,
            version=version,
            kind=declared.kind,
            display_name=declared.display_name,
            inventory_state=declared.inventory_state,
            owner_ref=declared.owner_ref,
            purpose=declared.purpose,
            data_classes=tuple(sorted(declared.data_classes)),
            risk_tier=declared.risk_tier,
            lifecycle=declared.lifecycle,
            unknowns=declared.unknowns(),
            attributes=declared.attributes.model_dump(mode="json"),
            relations=tuple(
                sorted(declared.relations, key=lambda r: (r.relation, str(r.target_asset_id)))
            ),
            agent_definition_ids=tuple(sorted(declared.agent_definition_ids)),
            tool_definition_ids=tuple(sorted(declared.tool_definition_ids)),
            recorded_by=UUID(principal.actor_id),
            request_id=UUID(principal.request_id),
            recorded_at=now,
            content_digest=declaration_digest(declared),
        )

    # -- mutations ------------------------------------------------------------------------

    def register(
        self,
        principal: PrincipalContext,
        declaration: AIAssetDeclaration,
        *,
        model_requested: bool = False,
    ) -> AIAssetVersion:
        asset_id = self._ids()

        def work(repo: AIInventoryRepository) -> AIAssetVersion:
            now = self._clock()
            repo.insert_head(asset_id, declaration.kind, now)
            record = self._build(repo, principal, asset_id, 1, declaration, now)
            repo.insert_version(record)
            return record

        return self._mutate(principal, Operation.CREATE, asset_id, work, model_requested)

    def update(
        self,
        principal: PrincipalContext,
        asset_id: UUID,
        declaration: AIAssetDeclaration,
        *,
        expected_version: int,
        model_requested: bool = False,
    ) -> AIAssetVersion:
        """Append version ``expected_version + 1``; earlier versions are never modified."""

        def work(repo: AIInventoryRepository) -> AIAssetVersion:
            head = repo.lock_head(asset_id)
            if head is None:
                raise AIInventoryError(E.ASSET_NOT_FOUND)
            kind, current = head
            if kind is not declaration.kind:
                raise AIInventoryError(E.KIND_MISMATCH)
            if current != expected_version:
                raise AIInventoryError(E.VERSION_CONFLICT)
            previous = repo.get(asset_id, current)
            now = self._clock()
            record = self._build(repo, principal, asset_id, current + 1, declaration, now)
            if previous is not None and previous.content_digest == record.content_digest:
                raise AIInventoryError(E.NO_CHANGE)
            repo.insert_version(record)
            repo.advance_head(asset_id, record.version, now)
            return record

        return self._mutate(principal, Operation.UPDATE, asset_id, work, model_requested)

    # -- reads ----------------------------------------------------------------------------

    def get(
        self, principal: PrincipalContext, asset_id: UUID, *, version: int | None = None
    ) -> AIAssetVersion:
        def work(repo: AIInventoryRepository) -> AIAssetVersion:
            record = repo.get(asset_id, version)
            if record is None:
                raise AIInventoryError(E.ASSET_NOT_FOUND)
            return record

        return self._read(principal, Operation.READ, asset_id, work)

    def history(self, principal: PrincipalContext, asset_id: UUID) -> tuple[AIAssetVersion, ...]:
        def work(repo: AIInventoryRepository) -> tuple[AIAssetVersion, ...]:
            records = repo.history(asset_id)
            if not records:
                raise AIInventoryError(E.ASSET_NOT_FOUND)
            return tuple(records)

        return self._read(principal, Operation.READ, asset_id, work)

    def list(
        self,
        principal: PrincipalContext,
        *,
        kind: AssetKind | None = None,
        limit: int = 50,
        after: UUID | None = None,
    ) -> AIAssetPage:
        bounded = max(1, min(limit, MAX_PAGE_SIZE))

        def work(repo: AIInventoryRepository) -> AIAssetPage:
            rows = repo.page(kind, after, bounded + 1)
            items = tuple(rows[:bounded])
            next_after = items[-1].asset_id if len(rows) > bounded else None
            return AIAssetPage(items=items, next_after=next_after)

        return self._read(principal, Operation.LIST, UUID(principal.tenant_id), work)

    # -- evidence -------------------------------------------------------------------------

    def snapshot(
        self,
        principal: PrincipalContext,
        evidence: EvidenceService,
        *,
        job_id: UUID,
        window_start: datetime,
        window_end: datetime,
        classification: Classification = Classification.INTERNAL,
        retention_class: RetentionClass = RetentionClass.EVAL_90D,
    ) -> SealedEvidence:
        """Seal a minimized snapshot of current versions (bounded) via ENG-008."""

        def work(repo: AIInventoryRepository) -> tuple[list[AIAssetVersion], bool]:
            rows = repo.page(None, None, MAX_SNAPSHOT_ASSETS + 1)
            return rows[:MAX_SNAPSHOT_ASSETS], len(rows) > MAX_SNAPSHOT_ASSETS

        records, more = self._read(principal, Operation.LIST, UUID(principal.tenant_id), work)
        draft = EvidenceDraft(
            kind=EvidenceKind.AI_INVENTORY_SNAPSHOT,
            classification=classification,
            job_id=job_id,
            profile_version="ai-inventory-1",
            mapping_version="not-applicable",
            schema_version=SNAPSHOT_SCHEMA,
            source_ref="cdos:ai-inventory",
            window_start=window_start,
            window_end=window_end,
            retention_class=retention_class,
            content=snapshot_content(records, more),
        )
        return evidence.seal(principal, draft)


def _snapshot_asset(r: AIAssetVersion) -> dict[str, Any]:
    return {
        "asset_id": str(r.asset_id),
        "kind": r.kind.value,
        "version": r.version,
        "inventory_state": r.inventory_state.value,
        "lifecycle": r.lifecycle.value,
        "risk_tier": r.risk_tier.value,
        "owner_ref": r.owner_ref,
        "data_classes": [c.value for c in r.data_classes],
        "unknowns": [u.value for u in r.unknowns],
        "relations": [
            {"relation": x.relation.value, "target": str(x.target_asset_id)} for x in r.relations
        ],
        "agent_refs": list(r.agent_definition_ids),
        "tool_refs": list(r.tool_definition_ids),
        "content_digest": r.content_digest,
    }


def _summary(included: list[AIAssetVersion], omitted: int, more: bool) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for record in included:
        counts[record.kind.value] = counts.get(record.kind.value, 0) + 1
    return {
        "snapshot_schema": SNAPSHOT_SCHEMA,
        "asset_count": len(included),
        "omitted_for_size_count": omitted,
        "more_available": more,
        "truncated": omitted > 0 or more,
        "unknown_or_shadow_count": sum(
            r.inventory_state is not InventoryState.DECLARED for r in included
        ),
        "owner_unknown_count": sum(r.owner_ref is None for r in included),
        "counts_by_kind": dict(sorted(counts.items())),
    }


def snapshot_content(records: list[AIAssetVersion], more_available: bool) -> dict[str, Any]:
    """Minimized snapshot: identifiers, states, labels and digests only (no purpose text).

    Assets are added in order while the canonical JSON stays within the ENG-008
    ``MAX_CONTENT_BYTES`` cap; the rest are counted in ``omitted_for_size_count`` and the
    snapshot is marked ``truncated``. Counts describe the included assets only.
    """
    included: list[AIAssetVersion] = []
    assets: list[dict[str, Any]] = []
    for position, record in enumerate(records):
        candidate = assets + [_snapshot_asset(record)]
        remaining = len(records) - position - 1
        trial = _summary(included + [record], remaining, more_available) | {"assets": candidate}
        if len(canonical_json(trial)) > MAX_CONTENT_BYTES:
            break
        included.append(record)
        assets = candidate
    content = _summary(included, len(records) - len(included), more_available)
    content["assets"] = assets
    if len(canonical_json(content)) > MAX_CONTENT_BYTES:  # pragma: no cover - loop invariant
        raise AIInventoryError(E.INVALID_DECLARATION)
    if find_forbidden_keys(content):  # pragma: no cover - construction never adds them
        raise AIInventoryError(E.SENSITIVE_FIELD_REJECTED)
    return content
