"""Evidence service: sealing, authorized reads, deletion requests and export manifests.

Trust boundary: callers pass a server-derived ``PrincipalContext``; tenant scope comes only from
that principal and is enforced again by PostgreSQL forced RLS. Every operation goes through the
policy engine and ``AuditService`` with its separate INSERT-only audit connection: reads and
export manifests return data only after decision and outcome are recorded; a seal commits only
after its success outcome is appended (an audit failure rolls the insert back).
The runtime role can read evidence but not audit rows; the audit role cannot read evidence.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from contextlib import nullcontext
from datetime import UTC, datetime
from enum import Enum
from typing import Any, NoReturn, Protocol, TypeVar
from uuid import UUID, uuid4

from sqlalchemy import Engine, insert, select
from sqlalchemy.engine import Connection

from cdos.audit.service import (
    AuditedAuthorizationDenied,
    AuditService,
    AuditUnavailable,
)
from cdos.domain.identity import PrincipalContext, TenantResource
from cdos.evidence.models import (
    EvidenceDraft,
    EvidenceKind,
    EvidenceReason,
    EvidenceRef,
    ExcludedItem,
    ExportItem,
    ExportManifest,
    ExportRequest,
    RedactionState,
    SealedEvidence,
    clearance_for,
    compute_record_digest,
    sha256_hex,
    validate_content,
    verify_integrity,
)
from cdos.evidence.redaction import RedactionRuleSet, SaltProvider, redact
from cdos.persistence.database import tenant_transaction
from cdos.persistence.schema import evidence_record, job_run
from cdos.policy.engine import Operation, PolicyRequest, PrincipalValidator

_LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")


class EvidenceDenied(Exception):
    """Uniform denial: the reason is audited but not returned, so callers cannot probe
    whether an ID exists, is held or is above their classification."""

    def __init__(self) -> None:
        super().__init__("Operation denied.")


class EvidenceAuditUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Protected audit is unavailable.")


class EvidenceUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Evidence service is unavailable.")


class EvidenceReader(Protocol):
    def get(self, tenant_id: UUID, evidence_ids: Sequence[UUID]) -> tuple[SealedEvidence, ...]:
        """Return the tenant's records among ``evidence_ids`` (missing IDs are omitted)."""
        ...


def _row_to_record(row: Any) -> SealedEvidence:
    return SealedEvidence.model_validate(dict(row._mapping))


class PostgresEvidenceStore:
    """Runtime-role reads under transaction-local tenant context and forced RLS."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def get(self, tenant_id: UUID, evidence_ids: Sequence[UUID]) -> tuple[SealedEvidence, ...]:
        with tenant_transaction(self._engine, tenant_id) as connection:
            rows = connection.execute(
                select(evidence_record)
                .where(evidence_record.c.evidence_id.in_(list(evidence_ids)))
                .order_by(evidence_record.c.evidence_id)
            )
            return tuple(_row_to_record(row) for row in rows)


class EvidenceService:
    def __init__(
        self,
        engine: Engine | None,
        *,
        audit: AuditService,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
        salts: SaltProvider | None = None,
        store: EvidenceReader | None = None,
    ) -> None:
        self._engine = engine
        self._audit_service = audit
        self._validator = validator
        self._clock = clock
        self._salts = salts
        if store is None:
            if engine is None:
                raise ValueError("an engine or evidence store is required")
            store = PostgresEvidenceStore(engine)
        self._store = store

    @property
    def degraded(self) -> bool:
        return self._audit_service.degraded

    # -- mutations (AuditService.execute_mutation) -------------------------------------------

    def seal(
        self,
        principal: PrincipalContext,
        draft: EvidenceDraft,
        *,
        ruleset: RedactionRuleSet | None = None,
    ) -> SealedEvidence:
        """Redact, digest and insert an immutable record; corrections use ``supersedes_id``."""

        engine = self._require_engine()
        evidence_id = uuid4()
        tenant_id = UUID(principal.tenant_id)
        staged: list[SealedEvidence] = []

        def precheck() -> str | None:
            if draft.kind is EvidenceKind.COLLECTION_BATCH:
                # Batches are sealed only by the job service, atomically with the job result.
                return EvidenceReason.COLLECTION_BATCH_JOB_ONLY.value
            clearance = clearance_for(principal.roles)
            if clearance is None or draft.classification.rank > clearance.rank:
                return EvidenceReason.CLASSIFICATION_NOT_ALLOWED.value
            with tenant_transaction(engine, tenant_id) as connection:
                job = connection.scalar(
                    select(job_run.c.job_id).where(job_run.c.job_id == draft.job_id)
                )
                if job is None:
                    return EvidenceReason.JOB_NOT_FOUND.value
                version = 1
                if draft.supersedes_id is not None:
                    predecessor = connection.execute(
                        select(evidence_record.c.version, evidence_record.c.kind).where(
                            evidence_record.c.evidence_id == draft.supersedes_id
                        )
                    ).first()
                    successor = connection.scalar(
                        select(evidence_record.c.evidence_id).where(
                            evidence_record.c.supersedes_id == draft.supersedes_id
                        )
                    )
                    if (
                        predecessor is None
                        or predecessor.kind != draft.kind
                        or successor is not None
                    ):
                        return EvidenceReason.SUPERSESSION_INVALID.value
                    version = int(predecessor.version) + 1
            staged.append(self._build(principal, tenant_id, evidence_id, version, draft, ruleset))
            return None

        def operation(connection: Connection) -> SealedEvidence:
            # Concurrent supersession or version-chain violations fail here (unique constraint
            # and insert trigger); the failure outcome is audited and nothing is stored.
            record = staged[0]
            row = {
                key: value.value if isinstance(value, Enum) else value
                for key, value in record.model_dump(exclude={"redactions"}).items()
            }
            row["redactions"] = [entry.model_dump(mode="json") for entry in record.redactions]
            connection.execute(insert(evidence_record).values(**row))
            return record

        return self._run(
            lambda: self._audit_service.execute_mutation(
                self._request(principal, tenant_id, evidence_id, Operation.CREATE),
                validator=self._validator,
                transaction=lambda: tenant_transaction(engine, tenant_id),
                operation=operation,
                run_id=draft.job_id,
                precheck=precheck,
            )
        )

    def request_deletion(self, principal: PrincipalContext, ref: EvidenceRef) -> NoReturn:
        """Always denied and audited in P1: held records conflict; otherwise deletion is ENG-024."""

        def precheck() -> str:
            records = self._store.get(UUID(principal.tenant_id), (ref.evidence_id,))
            if len(records) != 1:
                return EvidenceReason.EVIDENCE_NOT_FOUND.value
            if records[0].legal_hold:
                return EvidenceReason.LEGAL_HOLD_ACTIVE.value
            return EvidenceReason.DELETION_NOT_SUPPORTED.value

        def unreachable(_: None) -> None:
            raise EvidenceUnavailable()

        self._run(
            lambda: self._audit_service.execute_mutation(
                self._request(principal, ref.tenant_id, ref.evidence_id, Operation.UPDATE),
                validator=self._validator,
                transaction=lambda: nullcontext(None),
                operation=unreachable,
                precheck=precheck,
            )
        )
        raise EvidenceUnavailable()  # pragma: no cover - precheck always denies

    def _build(
        self,
        principal: PrincipalContext,
        tenant_id: UUID,
        evidence_id: UUID,
        version: int,
        draft: EvidenceDraft,
        ruleset: RedactionRuleSet | None,
    ) -> SealedEvidence:
        content, entries = (
            redact(draft.content, ruleset, tenant_id=tenant_id, salts=self._salts)
            if ruleset is not None
            else (draft.content, ())
        )
        validate_content(content)
        values: dict[str, Any] = {
            "tenant_id": tenant_id,
            "evidence_id": evidence_id,
            "version": version,
            "supersedes_id": draft.supersedes_id,
            "kind": draft.kind,
            "classification": draft.classification,
            "job_id": draft.job_id,
            "profile_version": draft.profile_version,
            "mapping_version": draft.mapping_version,
            "schema_version": draft.schema_version,
            "source_ref": draft.source_ref,
            "window_start": draft.window_start,
            "window_end": draft.window_end,
            "redaction_state": (
                RedactionState.REDACTED if ruleset else RedactionState.NOT_REDACTED
            ),
            "redaction_ruleset": ruleset.version if ruleset else None,
            "redactions": entries,
            "legal_hold": draft.legal_hold,
            "retention_class": draft.retention_class,
            "content": content,
            "content_digest": sha256_hex(content),
            "sealed_by": UUID(principal.actor_id),
            "sealed_at": self._now(),
            "record_digest": "0" * 64,
        }
        unsigned = SealedEvidence.model_validate(values)
        return SealedEvidence.model_validate(
            values | {"record_digest": compute_record_digest(unsigned.label())}
        )

    # -- reads (separate protected audit connection) ----------------------------------------

    def read(self, principal: PrincipalContext, ref: EvidenceRef) -> SealedEvidence:
        loaded: list[SealedEvidence] = []

        def precheck() -> str | None:
            records = self._store.get(UUID(principal.tenant_id), (ref.evidence_id,))
            if len(records) != 1:
                return EvidenceReason.EVIDENCE_NOT_FOUND.value
            record = records[0]
            clearance = clearance_for(principal.roles)
            if clearance is None or record.classification.rank > clearance.rank:
                return EvidenceReason.CLASSIFICATION_NOT_ALLOWED.value
            if not verify_integrity(record):
                return EvidenceReason.INTEGRITY_MISMATCH.value
            loaded.append(record)
            return None

        return self._gate(
            principal,
            ref.tenant_id,
            ref.evidence_id,
            Operation.EVIDENCE_READ,
            precheck,
            lambda: loaded[0],
        )

    def export_manifest(
        self, principal: PrincipalContext, request: ExportRequest
    ) -> ExportManifest:
        """Build a manifest (IDs, digests, redactions, scope, requester); no file is produced."""

        manifest_id = uuid4()
        loaded: list[SealedEvidence] = []

        def precheck() -> str | None:
            clearance = clearance_for(principal.roles)
            if clearance is None or request.classification_ceiling.rank > clearance.rank:
                return EvidenceReason.CLASSIFICATION_NOT_ALLOWED.value
            records = self._store.get(UUID(principal.tenant_id), request.evidence_ids)
            if {r.evidence_id for r in records} != set(request.evidence_ids):
                return EvidenceReason.EVIDENCE_NOT_FOUND.value
            if request.delete_after_export:
                if any(record.legal_hold for record in records):
                    return EvidenceReason.LEGAL_HOLD_ACTIVE.value
                return EvidenceReason.DELETION_NOT_SUPPORTED.value
            if not all(verify_integrity(record) for record in records):
                return EvidenceReason.INTEGRITY_MISMATCH.value
            loaded.extend(sorted(records, key=lambda record: str(record.evidence_id)))
            return None

        def build() -> ExportManifest:
            ceiling = request.classification_ceiling.rank
            values: dict[str, Any] = {
                "manifest_id": manifest_id,
                "tenant_id": UUID(principal.tenant_id),
                "requester_actor_id": UUID(principal.actor_id),
                "requester_membership_id": UUID(principal.membership_id),
                "purpose": principal.purpose,
                "classification_ceiling": request.classification_ceiling,
                "generated_at": self._clock().astimezone(UTC),
                "items": tuple(
                    ExportItem(
                        evidence_id=r.evidence_id,
                        version=r.version,
                        kind=r.kind,
                        classification=r.classification,
                        content_digest=r.content_digest,
                        record_digest=r.record_digest,
                        redaction_state=r.redaction_state,
                        redaction_ruleset=r.redaction_ruleset,
                        redactions=tuple((e.path, e.transform) for e in r.redactions),
                        legal_hold=r.legal_hold,
                        retention_class=r.retention_class,
                    )
                    for r in loaded
                    if r.classification.rank <= ceiling
                ),
                "excluded": tuple(
                    ExcludedItem(evidence_id=r.evidence_id, reason="above_classification_ceiling")
                    for r in loaded
                    if r.classification.rank > ceiling
                ),
                "manifest_digest": "0" * 64,
            }
            unsigned = ExportManifest.model_validate(values)
            return unsigned.model_copy(update={"manifest_digest": unsigned.recompute_digest()})

        return self._gate(
            principal, request.tenant_id, manifest_id, Operation.EXPORT, precheck, build
        )

    @staticmethod
    def _request(
        principal: PrincipalContext, tenant_id: UUID, resource_id: UUID, operation: Operation
    ) -> PolicyRequest:
        return PolicyRequest(
            principal=principal,
            resource=TenantResource(
                tenant_id=str(tenant_id), resource_id=str(resource_id), resource_type="evidence"
            ),
            operation=operation,
        )

    def _gate(
        self,
        principal: PrincipalContext,
        tenant_id: UUID,
        resource_id: UUID,
        operation: Operation,
        precheck: Callable[[], str | None],
        body: Callable[[], _T],
    ) -> _T:
        return self._run(
            lambda: self._audit_service.execute_read(
                self._request(principal, tenant_id, resource_id, operation),
                validator=self._validator,
                operation=body,
                precheck=precheck,
            )
        )

    @staticmethod
    def _run(call: Callable[[], _T]) -> _T:
        """Map audit-boundary outcomes to fixed, non-reflective evidence errors."""

        try:
            return call()
        except AuditedAuthorizationDenied:
            raise EvidenceDenied() from None
        except AuditUnavailable:
            raise EvidenceAuditUnavailable() from None
        except Exception:
            # No SQL, identifiers, content or exception text leave the boundary.
            _LOGGER.warning("evidence_operation_failed")
            raise EvidenceUnavailable() from None

    def _require_engine(self) -> Engine:
        if self._engine is None:
            raise EvidenceUnavailable()
        return self._engine

    def _now(self) -> datetime:
        now = self._clock()
        if now.utcoffset() is None:
            raise ValueError("evidence clock must be timezone-aware")
        return now.astimezone(UTC)
