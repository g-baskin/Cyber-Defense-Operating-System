"""Audited findings service: record, list, status change, sealed report and export.

Trust boundary: tenant scope comes only from the server-derived principal and is enforced again
by forced RLS. Every mutation goes through ``AuditService.execute_mutation`` (decision recorded
first; the change commits only after its success outcome is appended) and every read through
``execute_read``. Status changes are append-only events by a human principal with a reason;
no model is involved anywhere.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, TypeVar
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict
from sqlalchemy import Engine

from cdos.audit.service import AuditedAuthorizationDenied, AuditService, AuditUnavailable
from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.evidence.models import (
    Classification,
    EvidenceKind,
    EvidenceRef,
    ExportManifest,
    ExportRequest,
    RedactionTransform,
    SealedEvidence,
    clearance_for,
)
from cdos.evidence.redaction import RedactionRule, RedactionRuleSet, redact
from cdos.evidence.service import (
    EvidenceAuditUnavailable,
    EvidenceDenied,
    EvidenceReader,
    EvidenceService,
)
from cdos.findings.generator import FindingScope
from cdos.findings.models import (
    Finding,
    FindingStatus,
    FindingView,
    StatusChange,
    StatusEvent,
    transition_allowed,
)
from cdos.findings.persistence import FindingRepository, PostgresFindingRepository
from cdos.findings.reasons import FindingReason
from cdos.findings.report import (
    ReportError,
    build_canonical,
    render_markdown,
    report_content,
    report_draft,
    select_views,
)
from cdos.inventory.models import SourceRecord
from cdos.policy.engine import Operation, PolicyRequest, PrincipalValidator

_LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")
_BATCH_NAMESPACE = UUID("0c4f3a52-9d1e-5b7a-8f60-eb015ba7c0de")


# ENG-008 redaction of finding read views: the people behind status events are confidential,
# the same boundary as the report's owner/actor/note rules.
READ_RULES = RedactionRuleSet(
    version="eng015-finding-read-1",
    rules=tuple(
        RedactionRule(
            path=f"events.*.{field}",
            classification=Classification.CONFIDENTIAL,
            transform=RedactionTransform.DROP,
        )
        for field in ("actor_id", "membership_id", "note")
    ),
)


def redact_view(view: FindingView, tenant_id: UUID) -> FindingView:
    content = {"events": [event.model_dump(mode="json") for event in view.events]}
    redacted, _ = redact(content, READ_RULES, tenant_id=tenant_id, salts=None)
    events = tuple(
        StatusEvent.model_validate(item | {"redacted": True}) for item in redacted["events"]
    )
    return view.model_copy(update={"events": events})


class FindingDenied(Exception):
    def __init__(self) -> None:
        super().__init__("Operation denied.")


class FindingAuditUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Protected audit is unavailable.")


class FindingUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Findings service is unavailable.")


class SealedReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence: SealedEvidence
    canonical_digest: str
    markdown: str


class ReportExport(BaseModel):
    """ENG-008 manifest plus report content, only for the requester's own tenant."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    manifest: ExportManifest
    reports: tuple[tuple[UUID, dict[str, Any]], ...]


class FindingService:
    def __init__(
        self,
        engine: Engine | None,
        *,
        audit: AuditService,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
        evidence: EvidenceService,
        evidence_store: EvidenceReader,
        repository: FindingRepository | None = None,
    ) -> None:
        if repository is None:
            if engine is None:
                raise ValueError("an engine or finding repository is required")
            repository = PostgresFindingRepository(engine)
        self._repo = repository
        self._audit = audit
        self._validator = validator
        self._clock = clock
        self._evidence = evidence
        self._evidence_store = evidence_store

    # -- mutations ---------------------------------------------------------------------------

    def record(
        self, principal: PrincipalContext, findings: Sequence[Finding]
    ) -> tuple[Finding, ...]:
        """Persist generated findings; each must cite existing same-tenant sealed assessments."""
        if not findings or len({f.tenant_id for f in findings}) != 1:
            raise FindingUnavailable()
        tenant_id = findings[0].tenant_id
        batch = uuid.uuid5(_BATCH_NAMESPACE, ",".join(sorted(str(f.finding_id) for f in findings)))

        def precheck() -> str | None:
            ids = {i for f in findings for i in f.provenance.evidence_ids}
            records = self._evidence_store.get(UUID(principal.tenant_id), sorted(ids))
            digests = {
                r.evidence_id: r.content_digest
                for r in records
                if r.kind is EvidenceKind.ASSESSMENT_OUTPUT
            }
            for f in findings:
                cited = {digests.get(i) for i in f.provenance.evidence_ids}
                if None in cited or cited != set(f.provenance.assessment_digests):
                    return FindingReason.EVIDENCE_MISMATCH.value
            return None

        def operation(context: Any) -> tuple[Finding, ...]:
            self._repo.insert_findings(context, findings, UUID(principal.actor_id), self._now())
            return tuple(findings)

        return self._run(
            lambda: self._audit.execute_mutation(
                _request(principal, tenant_id, batch, "finding", Operation.CREATE),
                validator=self._validator,
                transaction=lambda: self._repo.transaction(UUID(principal.tenant_id)),
                operation=operation,
                precheck=precheck,
            )
        )

    def generate_and_record(
        self,
        principal: PrincipalContext,
        scope: FindingScope,
        assessment_ids: Sequence[UUID],
        *,
        inventory: Sequence[SourceRecord] | None,
        inventory_truncated: bool = False,
        mapping_status: Mapping[tuple[str, int], Any],
    ) -> tuple[Finding, ...]:
        from cdos.findings.generator import generate_findings

        records = self._read_evidence(principal, scope.tenant_id, assessment_ids)
        findings = generate_findings(
            scope=scope,
            assessments=records,
            inventory=inventory,
            inventory_truncated=inventory_truncated,
            mapping_status=mapping_status,
        )
        return self.record(principal, findings) if findings else ()

    def change_status(self, principal: PrincipalContext, change: StatusChange) -> StatusEvent:
        tenant_id = UUID(principal.tenant_id)
        staged: list[StatusEvent] = []

        def precheck() -> str | None:
            # Human actor only: worker identities never decide finding dispositions.
            if Role.RUNTIME_WORKER in principal.roles:
                return FindingReason.HUMAN_ACTOR_REQUIRED.value
            views = self._repo.load(tenant_id, (change.finding_id,))
            if len(views) != 1:
                return FindingReason.FINDING_NOT_FOUND.value
            view = views[0]
            if len(view.events) != change.expected_sequence:
                return FindingReason.SEQUENCE_CONFLICT.value
            if not transition_allowed(view.status, change.to_status):
                return FindingReason.INVALID_TRANSITION.value
            if change.to_status is FindingStatus.RESOLVED:
                if change.evidence_id is None:
                    return FindingReason.EVIDENCE_REQUIRED.value
                if len(self._evidence_store.get(tenant_id, (change.evidence_id,))) != 1:
                    return FindingReason.EVIDENCE_REQUIRED.value
            elif change.evidence_id is not None and (
                len(self._evidence_store.get(tenant_id, (change.evidence_id,))) != 1
            ):
                return FindingReason.EVIDENCE_REQUIRED.value
            staged.append(
                StatusEvent(
                    tenant_id=tenant_id,
                    finding_id=change.finding_id,
                    sequence=change.expected_sequence + 1,
                    from_status=view.status,
                    to_status=change.to_status,
                    reason=change.reason,
                    note=change.note,
                    evidence_id=change.evidence_id,
                    actor_id=UUID(principal.actor_id),
                    membership_id=UUID(principal.membership_id),
                    recorded_at=self._now(),
                )
            )
            return None

        def operation(context: Any) -> StatusEvent:
            # A concurrent change with the same sequence fails on the primary key; the failure
            # outcome is audited and nothing is stored.
            self._repo.append_event(context, staged[0])
            return staged[0]

        return self._run(
            lambda: self._audit.execute_mutation(
                _request(principal, tenant_id, change.finding_id, "finding", Operation.UPDATE),
                validator=self._validator,
                transaction=lambda: self._repo.transaction(tenant_id),
                operation=operation,
                precheck=precheck,
            )
        )

    # -- reads -------------------------------------------------------------------------------

    def list_findings(
        self, principal: PrincipalContext, tenant_id: UUID, scope: FindingScope | None = None
    ) -> tuple[FindingView, ...]:
        """Audited read; status actors and notes are redacted below confidential clearance."""
        views = self._list(principal, tenant_id, scope)
        clearance = clearance_for(principal.roles)
        if clearance is not None and clearance.rank >= Classification.CONFIDENTIAL.rank:
            return views
        return tuple(redact_view(view, UUID(principal.tenant_id)) for view in views)

    def _list(
        self, principal: PrincipalContext, tenant_id: UUID, scope: FindingScope | None
    ) -> tuple[FindingView, ...]:
        def body() -> tuple[FindingView, ...]:
            views = self._repo.load(UUID(principal.tenant_id), None)
            if scope is None:
                return views
            window = scope.window
            return tuple(
                v
                for v in views
                if (v.finding.window_start, v.finding.window_end, v.finding.reference_time)
                == (window.start, window.end, window.reference_time)
                and (
                    scope.source_ids is None
                    or v.finding.source_id is None
                    or v.finding.source_id in scope.source_ids
                )
            )

        return self._run(
            lambda: self._audit.execute_read(
                _request(principal, tenant_id, uuid4(), "finding", Operation.LIST),
                validator=self._validator,
                operation=body,
            )
        )

    # -- report and export -------------------------------------------------------------------

    def generate_report(
        self,
        principal: PrincipalContext,
        scope: FindingScope,
        assessment_ids: Sequence[UUID],
        *,
        classification: Classification,
        job_id: UUID,
        inventory: Sequence[SourceRecord] | None,
        inventory_truncated: bool = False,
        owner_labels: Mapping[UUID, str] | None = None,
    ) -> SealedReport:
        """Build, redact to ``classification`` (capped at the requester's clearance) and seal."""
        clearance = clearance_for(principal.roles)
        if clearance is None or classification.rank > clearance.rank:
            raise FindingDenied()
        # Unredacted internal read (still audited): the report applies its own redaction at the
        # requested classification, which never exceeds the requester's clearance.
        listed = self._list(principal, scope.tenant_id, scope)
        records = self._read_evidence(principal, scope.tenant_id, assessment_ids)
        views = select_views(listed, scope, {r.content_digest for r in records})
        try:
            body, index = build_canonical(
                scope=scope,
                views=views,
                assessments=records,
                inventory=inventory,
                inventory_truncated=inventory_truncated,
                owner_labels=owner_labels or {},
            )
            content, digest, ruleset = report_content(body, index, classification)
        except ReportError:
            raise
        except ValueError:
            raise ReportError() from None
        draft = report_draft(content, scope=scope, classification=classification, job_id=job_id)
        sealed = self._evidence_call(lambda: self._evidence.seal(principal, draft, ruleset=ruleset))
        return SealedReport(
            evidence=sealed, canonical_digest=digest, markdown=render_markdown(sealed.content)
        )

    def export_report(self, principal: PrincipalContext, request: ExportRequest) -> ReportExport:
        """ENG-008 manifest; report content only for items in the requester's own tenant."""
        manifest = self._evidence_call(lambda: self._evidence.export_manifest(principal, request))
        if manifest.tenant_id != UUID(principal.tenant_id):
            raise FindingDenied()
        reports: list[tuple[UUID, dict[str, Any]]] = []
        for item in manifest.items:
            if item.kind is not EvidenceKind.REPORT:
                continue
            record = self._read_one(principal, manifest.tenant_id, item.evidence_id)
            if record.record_digest != item.record_digest:
                raise FindingUnavailable()
            reports.append((record.evidence_id, record.content))
        return ReportExport(manifest=manifest, reports=tuple(reports))

    # -- helpers -----------------------------------------------------------------------------

    def _read_evidence(
        self, principal: PrincipalContext, tenant_id: UUID, ids: Sequence[UUID]
    ) -> tuple[SealedEvidence, ...]:
        return tuple(self._read_one(principal, tenant_id, i) for i in ids)

    def _read_one(
        self, principal: PrincipalContext, tenant_id: UUID, evidence_id: UUID
    ) -> SealedEvidence:
        ref = EvidenceRef(tenant_id=tenant_id, evidence_id=evidence_id)
        return self._evidence_call(lambda: self._evidence.read(principal, ref))

    @staticmethod
    def _evidence_call(call: Callable[[], _T]) -> _T:
        try:
            return call()
        except EvidenceDenied:
            raise FindingDenied() from None
        except EvidenceAuditUnavailable:
            raise FindingAuditUnavailable() from None

    @staticmethod
    def _run(call: Callable[[], _T]) -> _T:
        try:
            return call()
        except AuditedAuthorizationDenied:
            raise FindingDenied() from None
        except AuditUnavailable:
            raise FindingAuditUnavailable() from None
        except Exception:
            _LOGGER.warning("finding_operation_failed")
            raise FindingUnavailable() from None

    def _now(self) -> datetime:
        now = self._clock()
        if now.utcoffset() is None:
            raise ValueError("finding clock must be timezone-aware")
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
