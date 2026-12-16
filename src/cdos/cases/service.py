"""PostgreSQL case service: policy, mutation and protected audit in one transaction.

Trust boundary: tenant scope comes only from the server-derived principal and is enforced again
by forced RLS. Every operation authorizes through the policy engine, then writes its decision
and outcome through ``cdos_append_case_audit`` on the same connection, so a failed audit insert
rolls the change back; denials are committed with their audit row. Records are append-only.
Mutations take a row lock on the case (``cdos_lock_case``) before reading state.
Verdicts start ``proposed``; only a human principal other than the author can confirm or
reject one, and agent identities can only propose. No model, tool or response action runs.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, NoReturn, Protocol, TypeVar
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict
from sqlalchemy import Engine, func, select, text
from sqlalchemy.engine import Connection

from cdos.agents.models import AgentDefinition, DefinitionKind, ReviewStatus
from cdos.agents.registry import AgentRegistry
from cdos.audit.service import AuditPhase, AuditRecord, AuditResult
from cdos.cases.models import (
    EXPORT_FORMAT,
    TRANSITIONS,
    ActorKind,
    Alert,
    AlertDraft,
    AnswerDraft,
    AnswerOutcome,
    Case,
    CaseDraft,
    CaseLink,
    CaseState,
    CaseStatus,
    EvidenceCitation,
    LinkKind,
    OwnerLabel,
    QuestionAnswer,
    ReviewDecision,
    Severity,
    TimelineEvent,
    TimelineKind,
    Verdict,
    VerdictDraft,
    VerdictReview,
    VerdictState,
)
from cdos.cases.persistence import (
    case_link,
    case_question_answer,
    case_timeline_event,
    case_verdict,
    case_verdict_review,
    investigation_case,
    security_alert,
)
from cdos.cases.questions import QUESTIONS_V1, QuestionLibrary
from cdos.cases.reasons import CaseReason as CR
from cdos.detection import UseCaseLibrary
from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.evidence.models import (
    Classification,
    EvidenceContractError,
    EvidenceDraft,
    EvidenceKind,
    RedactionTransform,
    RetentionClass,
    SealedEvidence,
    clearance_for,
    sha256_hex,
    validate_content,
    verify_integrity,
)
from cdos.evidence.redaction import RedactionRule, RedactionRuleSet, RedactionUnavailable, redact
from cdos.evidence.service import (
    EvidenceAuditUnavailable,
    EvidenceDenied,
    EvidenceService,
    EvidenceUnavailable,
)
from cdos.findings.persistence import finding
from cdos.persistence.database import tenant_transaction
from cdos.persistence.schema import evidence_record
from cdos.policy.engine import Operation, PolicyRequest, PrincipalValidator, authorize

_LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")
_PURPOSE = "synthetic telemetry assessment"
_POLICY_VERSION = "p1-evaluation-v1"
_AUDIT_SQL = text(
    "SELECT cdos_append_case_audit(CAST(:tenant_id AS uuid), CAST(:event_id AS uuid), "
    "CAST(:actor_id AS uuid), CAST(:membership_id AS uuid), :membership_version, "
    "CAST(:session_id AS uuid), CAST(:request_id AS uuid), CAST(:decision_id AS uuid), "
    "CAST(:run_id AS uuid), :phase, :result, :operation, :resource_type, "
    "CAST(:resource_id AS uuid), :purpose, :policy_version, :reason, "
    "CAST(:event_at AS timestamptz), :classification, :record_digest)"
)
_LOCK_SQL = text("SELECT cdos_lock_case(CAST(:case_id AS uuid))")
EXPORT_LIMITATIONS = (
    "Synthetic case record; verdicts are human-reviewed determinations over cited evidence.",
    "A proposed verdict is not a conclusion until a human reviewer confirms it.",
    "Unknown answers mean the required data was unavailable, not that activity was absent.",
    "Independent review of the case model has not been performed.",
)
REDACTION_VERSION = "eng036-case-redaction-1"
# People behind case actions and the owner label are confidential (same boundary as ENG-015).
_PEOPLE_FIELDS = (
    ("case.owner_label", RedactionTransform.MASK),
    ("verdicts.*.author", RedactionTransform.DROP),
    ("verdicts.*.reviewer", RedactionTransform.DROP),
    ("timeline.*.actor", RedactionTransform.DROP),
    ("answers.*.answered_by", RedactionTransform.DROP),
)


class CaseDenied(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__("Case operation denied.")


class CaseAuditUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Protected audit is unavailable.")


class CaseUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("Case service is unavailable.")


class _AuditWriteFailed(Exception):
    pass


class _Denied(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason


class CaseAuditWriter(Protocol):
    def write(self, connection: Connection, record: AuditRecord) -> None: ...


class PostgresCaseAuditWriter:
    def write(self, connection: Connection, record: AuditRecord) -> None:
        record = AuditRecord.model_validate(record.model_dump())
        if record.resource_type not in {"case", "redacted"}:
            raise ValueError("case audit is limited to case resources")
        values = record.model_dump(mode="json")
        values["record_digest"] = record.digest()
        connection.execute(_AUDIT_SQL, values)


class CaseSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: UUID
    title: str
    severity: Severity
    status: CaseStatus
    created_at: datetime


def _tenant_uuid(principal: PrincipalContext) -> UUID:
    try:
        return UUID(principal.tenant_id)
    except ValueError:
        raise CaseDenied("identity_invalid") from None


class CaseRead(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    redacted: bool
    document: dict[str, Any]
    index: dict[str, Any]


class SealedCaseExport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence: SealedEvidence
    canonical_digest: str


@dataclass
class _Ctx:
    connection: Connection
    tenant_id: UUID
    principal: PrincipalContext
    operation: Operation
    resource_id: UUID
    now: datetime
    denial: str | None = None


def _citations(raw: Any) -> tuple[EvidenceCitation, ...]:
    return tuple(EvidenceCitation.model_validate(item) for item in raw)


def _dump_citations(refs: Sequence[EvidenceCitation]) -> list[dict[str, str]]:
    return [ref.model_dump(mode="json") for ref in refs]


class CaseService:
    def __init__(
        self,
        engine: Engine,
        *,
        validator: PrincipalValidator | None,
        clock: Callable[[], datetime],
        use_cases: UseCaseLibrary,
        registry: AgentRegistry | None = None,
        questions: QuestionLibrary = QUESTIONS_V1,
        audit_writer: CaseAuditWriter | None = None,
    ) -> None:
        self._engine = engine
        self._validator = validator
        self._clock = clock
        self._use_cases = use_cases
        self._registry = registry
        self._questions = questions
        self._writer = audit_writer or PostgresCaseAuditWriter()

    # ------------------------------------------------------------------ alerts and cases

    def create_alert(self, principal: PrincipalContext, draft: AlertDraft) -> Alert:
        alert_id = uuid4()

        def body(ctx: _Ctx) -> Alert:
            try:
                use_case = self._use_cases.get(draft.use_case_id)
            except Exception:
                self._deny(ctx, CR.USE_CASE_UNKNOWN)
            if draft.technique_id not in use_case.techniques:
                self._deny(ctx, CR.TECHNIQUE_NOT_IN_USE_CASE)
            self._verify_evidence(ctx, draft.evidence)
            alert = Alert(
                tenant_id=ctx.tenant_id,
                alert_id=alert_id,
                use_case_id=draft.use_case_id,
                use_case_version=use_case.version,
                technique_id=draft.technique_id,
                severity=draft.severity,
                title=draft.title,
                observed_at=draft.observed_at,
                evidence=draft.evidence,
                created_by=UUID(ctx.principal.actor_id),
                created_at=ctx.now,
            )
            values = alert.model_dump()
            values["evidence"] = _dump_citations(alert.evidence)
            ctx.connection.execute(security_alert.insert().values(**values))
            return alert

        return self._transact(principal, Operation.CREATE, alert_id, body)

    def open_case(self, principal: PrincipalContext, draft: CaseDraft) -> Case:
        case_id = uuid4()

        def body(ctx: _Ctx) -> Case:
            case = Case(
                tenant_id=ctx.tenant_id,
                case_id=case_id,
                title=draft.title,
                severity=draft.severity,
                created_by=UUID(ctx.principal.actor_id),
                created_at=ctx.now,
            )
            ctx.connection.execute(investigation_case.insert().values(**case.model_dump()))
            self._timeline(ctx, case_id, TimelineKind.CASE_OPENED, None, CaseStatus.OPEN.value)
            return case

        return self._transact(principal, Operation.CREATE, case_id, body)

    def link(
        self,
        principal: PrincipalContext,
        case_id: UUID,
        kind: LinkKind,
        target_id: UUID,
        content_digest: str | None = None,
    ) -> CaseLink:
        def body(ctx: _Ctx) -> CaseLink:
            state = self._state(ctx, case_id, lock=True)
            if any(lk.kind is kind and lk.target_id == target_id for lk in state.links):
                self._deny(ctx, CR.LINK_EXISTS)
            digest: str | None = None
            if kind is LinkKind.ALERT:
                found = ctx.connection.scalar(
                    select(security_alert.c.alert_id).where(security_alert.c.alert_id == target_id)
                )
                if found is None:
                    self._deny(ctx, CR.ALERT_NOT_FOUND)
                event = TimelineKind.ALERT_LINKED
            elif kind is LinkKind.FINDING:
                found = ctx.connection.scalar(
                    select(finding.c.finding_id).where(finding.c.finding_id == target_id)
                )
                if found is None:
                    self._deny(ctx, CR.FINDING_NOT_FOUND)
                event = TimelineKind.FINDING_LINKED
            else:
                if content_digest is None:
                    self._deny(ctx, CR.EVIDENCE_NOT_VERIFIED)
                citation = EvidenceCitation(evidence_id=target_id, content_digest=content_digest)
                self._verify_evidence(ctx, (citation,))
                digest = content_digest
                event = TimelineKind.EVIDENCE_LINKED
            record = CaseLink(
                tenant_id=ctx.tenant_id,
                case_id=case_id,
                kind=kind,
                target_id=target_id,
                content_digest=digest,
                linked_by=UUID(ctx.principal.actor_id),
                linked_at=ctx.now,
            )
            values = record.model_dump()
            values["kind"] = kind.value
            ctx.connection.execute(case_link.insert().values(**values))
            self._timeline(ctx, case_id, event, target_id, None, state=state)
            return record

        return self._transact(principal, Operation.UPDATE, case_id, body)

    def change_status(
        self, principal: PrincipalContext, case_id: UUID, to_status: CaseStatus
    ) -> TimelineEvent:
        def body(ctx: _Ctx) -> TimelineEvent:
            state = self._state(ctx, case_id, lock=True)
            if to_status not in TRANSITIONS[state.status]:
                self._deny(ctx, CR.INVALID_TRANSITION)
            if to_status is CaseStatus.CLOSED and not any(
                state.verdict_state(v.verdict_id) is VerdictState.CONFIRMED for v in state.verdicts
            ):
                self._deny(ctx, CR.CONFIRMED_VERDICT_REQUIRED)
            return self._timeline(
                ctx, case_id, TimelineKind.STATUS_CHANGED, None, to_status.value, state=state
            )

        return self._transact(principal, Operation.UPDATE, case_id, body)

    def assign_owner(
        self, principal: PrincipalContext, case_id: UUID, owner_label: OwnerLabel
    ) -> TimelineEvent:
        def body(ctx: _Ctx) -> TimelineEvent:
            state = self._state(ctx, case_id, lock=True)
            return self._timeline(
                ctx, case_id, TimelineKind.OWNER_ASSIGNED, None, owner_label, state=state
            )

        return self._transact(principal, Operation.UPDATE, case_id, body)

    # ------------------------------------------------------------------ verdicts and answers

    def propose_verdict(
        self, principal: PrincipalContext, case_id: UUID, draft: VerdictDraft
    ) -> Verdict:
        verdict_id = uuid4()

        def body(ctx: _Ctx) -> Verdict:
            state = self._state(ctx, case_id, lock=True)
            kind, agent_ref = self._author(ctx, draft.agent)
            self._verify_evidence(ctx, draft.evidence)
            verdict = Verdict(
                tenant_id=ctx.tenant_id,
                verdict_id=verdict_id,
                case_id=case_id,
                determination=draft.determination,
                confidence=draft.confidence,
                rationale_summary=draft.rationale_summary,
                evidence=draft.evidence,
                author_id=UUID(ctx.principal.actor_id),
                author_kind=kind,
                agent_ref=agent_ref,
                created_at=ctx.now,
            )
            values = verdict.model_dump()
            values["evidence"] = _dump_citations(verdict.evidence)
            ctx.connection.execute(case_verdict.insert().values(**values))
            self._timeline(
                ctx,
                case_id,
                TimelineKind.VERDICT_PROPOSED,
                verdict_id,
                draft.determination.value,
                state=state,
                actor_kind=kind,
            )
            return verdict

        return self._transact(principal, Operation.ASSESS, case_id, body)

    def review_verdict(
        self,
        principal: PrincipalContext,
        case_id: UUID,
        verdict_id: UUID,
        decision: ReviewDecision,
    ) -> VerdictReview:
        def body(ctx: _Ctx) -> VerdictReview:
            if Role.RUNTIME_WORKER in ctx.principal.roles:
                self._deny(ctx, CR.HUMAN_REVIEWER_REQUIRED)
            state = self._state(ctx, case_id, lock=True)
            verdict = next((v for v in state.verdicts if v.verdict_id == verdict_id), None)
            if verdict is None:
                self._deny(ctx, CR.VERDICT_NOT_FOUND)
            if state.verdict_state(verdict_id) is not VerdictState.PROPOSED:
                self._deny(ctx, CR.VERDICT_ALREADY_REVIEWED)
            if verdict.author_id == UUID(ctx.principal.actor_id):
                self._deny(ctx, CR.SELF_REVIEW_DENIED)
            review = VerdictReview(
                tenant_id=ctx.tenant_id,
                verdict_id=verdict_id,
                reviewer_id=UUID(ctx.principal.actor_id),
                decision=decision,
                reviewed_at=ctx.now,
            )
            values = review.model_dump()
            values["decision"] = decision.value
            ctx.connection.execute(case_verdict_review.insert().values(**values))
            self._timeline(
                ctx, case_id, TimelineKind.VERDICT_REVIEWED, verdict_id, decision.value, state=state
            )
            return review

        return self._transact(principal, Operation.UPDATE, case_id, body)

    def answer_question(
        self, principal: PrincipalContext, case_id: UUID, draft: AnswerDraft
    ) -> QuestionAnswer:
        def body(ctx: _Ctx) -> QuestionAnswer:
            state = self._state(ctx, case_id, lock=True)
            kind, _ = self._author(ctx, draft.agent)
            question = self._questions.get(draft.question_id, draft.question_version)
            if question is None:
                self._deny(ctx, CR.QUESTION_UNKNOWN)
            if any(
                (a.question_id, a.question_version) == (draft.question_id, draft.question_version)
                for a in state.answers
            ):
                self._deny(ctx, CR.ANSWER_EXISTS)
            records = self._verify_evidence(ctx, draft.evidence)
            if draft.outcome is AnswerOutcome.NO_MATCHING_ACTIVITY_COMPLETE_ZERO and not all(
                _complete_zero(record, question.event_family) for record in records
            ):
                self._deny(ctx, CR.COMPLETE_ZERO_REQUIRED)
            answer = QuestionAnswer(
                tenant_id=ctx.tenant_id,
                case_id=case_id,
                question_id=draft.question_id,
                question_version=draft.question_version,
                outcome=draft.outcome,
                evidence=draft.evidence,
                answered_by=UUID(ctx.principal.actor_id),
                answered_at=ctx.now,
            )
            values = answer.model_dump()
            values["outcome"] = answer.outcome.value
            values["evidence"] = _dump_citations(answer.evidence)
            ctx.connection.execute(case_question_answer.insert().values(**values))
            self._timeline(
                ctx,
                case_id,
                TimelineKind.QUESTION_ANSWERED,
                None,
                f"{draft.question_id}@{draft.question_version}:{draft.outcome.value}"[:120],
                state=state,
                actor_kind=kind,
            )
            return answer

        return self._transact(principal, Operation.ASSESS, case_id, body)

    # ------------------------------------------------------------------ reads and export

    def list_cases(
        self, principal: PrincipalContext, *, limit: int, after: UUID | None = None
    ) -> tuple[tuple[CaseSummary, ...], UUID | None]:
        """Audited page of the caller's cases ordered by ID; status folded from the timeline."""
        limit = max(1, min(limit, 100))

        def body(ctx: _Ctx) -> tuple[tuple[CaseSummary, ...], UUID | None]:
            query = select(investigation_case).order_by(investigation_case.c.case_id)
            if after is not None:
                query = query.where(investigation_case.c.case_id > after)
            rows = list(ctx.connection.execute(query.limit(limit + 1)))
            page = [Case.model_validate(dict(r._mapping)) for r in rows[:limit]]
            statuses: dict[UUID, CaseStatus] = {}
            if page:
                for row in ctx.connection.execute(
                    select(case_timeline_event.c.case_id, case_timeline_event.c.value)
                    .where(
                        case_timeline_event.c.case_id.in_([c.case_id for c in page]),
                        case_timeline_event.c.kind == TimelineKind.STATUS_CHANGED.value,
                    )
                    .order_by(case_timeline_event.c.sequence)
                ):
                    statuses[row.case_id] = CaseStatus(row.value)
            items = tuple(
                CaseSummary(
                    case_id=c.case_id,
                    title=c.title,
                    severity=c.severity,
                    status=statuses.get(c.case_id, CaseStatus.OPEN),
                    created_at=c.created_at,
                )
                for c in page
            )
            return items, page[-1].case_id if len(rows) > limit else None

        return self._transact(principal, Operation.READ, _tenant_uuid(principal), body)

    def list_alerts(
        self, principal: PrincipalContext, *, limit: int, after: UUID | None = None
    ) -> tuple[tuple[Alert, ...], UUID | None]:
        limit = max(1, min(limit, 100))

        def body(ctx: _Ctx) -> tuple[tuple[Alert, ...], UUID | None]:
            query = select(security_alert).order_by(security_alert.c.alert_id)
            if after is not None:
                query = query.where(security_alert.c.alert_id > after)
            rows = list(ctx.connection.execute(query.limit(limit + 1)))
            items = tuple(
                Alert.model_validate(dict(r._mapping) | {"evidence": _citations(r.evidence)})
                for r in rows[:limit]
            )
            return items, items[-1].alert_id if len(rows) > limit else None

        return self._transact(principal, Operation.READ, _tenant_uuid(principal), body)

    def load_case(self, principal: PrincipalContext, case_id: UUID) -> CaseRead:
        """Audited read; people fields are redacted below confidential clearance."""

        def body(ctx: _Ctx) -> CaseState:
            return self._state(ctx, case_id)

        state = self._transact(principal, Operation.READ, case_id, body)
        document, index = case_document(state)
        clearance = clearance_for(principal.roles)
        level = (
            clearance
            if clearance in (Classification.INTERNAL, Classification.CONFIDENTIAL)
            else Classification.INTERNAL
        )
        rules = ruleset_for(level, prefix="")
        if rules is None:
            return CaseRead(redacted=False, document=document, index=index)
        redacted, _ = redact(document, rules, tenant_id=UUID(principal.tenant_id), salts=None)
        return CaseRead(redacted=True, document=redacted, index=index)

    def export_case(
        self,
        principal: PrincipalContext,
        case_id: UUID,
        *,
        classification: Classification,
        job_id: UUID,
        evidence: EvidenceService,
    ) -> SealedCaseExport:
        """Seal the canonical case document as ENG-008 evidence at ``classification``."""
        clearance = clearance_for(principal.roles)
        if clearance is None or classification.rank > clearance.rank:
            raise CaseDenied("classification_not_allowed")

        def body(ctx: _Ctx) -> CaseState:
            return self._state(ctx, case_id)

        state = self._transact(principal, Operation.EXPORT, case_id, body)
        document, index = case_document(state)
        rules = ruleset_for(classification, prefix="canonical.")
        wrapped = {"canonical": document}
        shown = (
            redact(wrapped, rules, tenant_id=UUID(principal.tenant_id), salts=None)[0]
            if rules
            else wrapped
        )
        digest = sha256_hex(shown["canonical"])
        content = {
            "record_format": EXPORT_FORMAT,
            "classification": classification.value,
            "canonical": document,
            "canonical_digest": digest,
            "index": index,
        }
        try:
            validate_content(content)
        except ValueError:
            raise CaseUnavailable() from None
        end = self._clock().astimezone(UTC)
        start = max(state.case.created_at.astimezone(UTC), end - timedelta(days=30))
        if start >= end:
            start = end - timedelta(seconds=1)
        draft = EvidenceDraft(
            kind=EvidenceKind.REPORT,
            classification=classification,
            job_id=job_id,
            profile_version="not-applicable",
            mapping_version="not-applicable",
            schema_version="cdos-case-export-1",
            source_ref=f"case:{case_id}",
            window_start=start,
            window_end=end,
            retention_class=RetentionClass.EVAL_90D,
            content=content,
        )
        try:
            sealed = evidence.seal(principal, draft, ruleset=rules)
        except EvidenceDenied:
            raise CaseDenied("evidence_seal_denied") from None
        except EvidenceAuditUnavailable:
            raise CaseAuditUnavailable() from None
        except (EvidenceUnavailable, RedactionUnavailable, EvidenceContractError):
            raise CaseUnavailable() from None
        return SealedCaseExport(evidence=sealed, canonical_digest=digest)

    # ------------------------------------------------------------------ internals

    def _author(self, ctx: _Ctx, agent: Any) -> tuple[ActorKind, str | None]:
        if Role.RUNTIME_WORKER not in ctx.principal.roles:
            return ActorKind.HUMAN, None
        if agent is None:
            self._deny(ctx, CR.AGENT_REF_REQUIRED)
        record = (
            self._registry.latest(DefinitionKind.AGENT, agent)
            if self._registry is not None
            else None
        )
        if (
            not isinstance(record, AgentDefinition)
            or record.review.status is not ReviewStatus.APPROVED
            or str(ctx.tenant_id) not in record.tenant_scope
        ):
            self._deny(ctx, CR.AGENT_NOT_APPROVED)
        return ActorKind.AGENT, f"{agent.definition_id}@{agent.version}"

    def _verify_evidence(
        self, ctx: _Ctx, citations: Sequence[EvidenceCitation]
    ) -> tuple[SealedEvidence, ...]:
        """Same tenant (RLS), sealed, unmodified and matching the cited digest."""
        if not citations:
            return ()
        clearance = clearance_for(ctx.principal.roles)
        rows = ctx.connection.execute(
            select(evidence_record).where(
                evidence_record.c.evidence_id.in_([c.evidence_id for c in citations])
            )
        )
        records = {r.evidence_id: SealedEvidence.model_validate(dict(r._mapping)) for r in rows}
        verified: list[SealedEvidence] = []
        for citation in citations:
            record = records.get(citation.evidence_id)
            # Clearance first: an above-clearance record is indistinguishable from a missing one,
            # and its content (including any complete-zero state) is never inspected.
            if (
                record is None
                or clearance is None
                or record.classification.rank > clearance.rank
                or record.content_digest != citation.content_digest
                or not verify_integrity(record)
            ):
                self._deny(ctx, CR.EVIDENCE_NOT_VERIFIED)
            verified.append(record)
        return tuple(verified)

    def _timeline(
        self,
        ctx: _Ctx,
        case_id: UUID,
        kind: TimelineKind,
        ref_id: UUID | None,
        value: str | None,
        *,
        state: CaseState | None = None,
        actor_kind: ActorKind = ActorKind.HUMAN,
    ) -> TimelineEvent:
        sequence = (
            ctx.connection.scalar(
                select(func.coalesce(func.max(case_timeline_event.c.sequence), 0)).where(
                    case_timeline_event.c.case_id == case_id
                )
            )
            or 0
        ) + 1
        event = TimelineEvent(
            tenant_id=ctx.tenant_id,
            case_id=case_id,
            sequence=sequence,
            kind=kind,
            actor_id=UUID(ctx.principal.actor_id),
            actor_kind=actor_kind,
            ref_id=ref_id,
            value=value,
            recorded_at=ctx.now,
        )
        values = event.model_dump()
        values["kind"] = kind.value
        values["actor_kind"] = actor_kind.value
        ctx.connection.execute(case_timeline_event.insert().values(**values))
        return event

    def _state(self, ctx: _Ctx, case_id: UUID, *, lock: bool = False) -> CaseState:
        """Load a case. Mutations pass ``lock`` to serialize on the case row first, so state
        checks and timeline sequence allocation see every earlier committed change."""
        conn = ctx.connection
        if lock and not conn.scalar(_LOCK_SQL, {"case_id": str(case_id)}):
            self._deny(ctx, CR.CASE_NOT_FOUND)
        row = conn.execute(
            select(investigation_case).where(investigation_case.c.case_id == case_id)
        ).first()
        if row is None:
            self._deny(ctx, CR.CASE_NOT_FOUND)
        links = tuple(
            CaseLink.model_validate(dict(r._mapping))
            for r in conn.execute(
                select(case_link)
                .where(case_link.c.case_id == case_id)
                .order_by(case_link.c.kind, case_link.c.target_id)
            )
        )
        alert_ids = [lk.target_id for lk in links if lk.kind is LinkKind.ALERT]
        alerts = tuple(
            Alert.model_validate(dict(r._mapping) | {"evidence": _citations(r.evidence)})
            for r in conn.execute(
                select(security_alert)
                .where(security_alert.c.alert_id.in_(alert_ids))
                .order_by(security_alert.c.alert_id)
            )
        )
        timeline = tuple(
            TimelineEvent.model_validate(dict(r._mapping))
            for r in conn.execute(
                select(case_timeline_event)
                .where(case_timeline_event.c.case_id == case_id)
                .order_by(case_timeline_event.c.sequence)
            )
        )
        verdicts = tuple(
            Verdict.model_validate(dict(r._mapping) | {"evidence": _citations(r.evidence)})
            for r in conn.execute(
                select(case_verdict)
                .where(case_verdict.c.case_id == case_id)
                .order_by(case_verdict.c.created_at, case_verdict.c.verdict_id)
            )
        )
        # Order verdicts by their proposal's timeline sequence (deterministic under a fixed clock).
        proposed_at = {
            e.ref_id: e.sequence for e in timeline if e.kind is TimelineKind.VERDICT_PROPOSED
        }
        verdicts = tuple(sorted(verdicts, key=lambda v: proposed_at.get(v.verdict_id, 0)))
        reviews = tuple(
            VerdictReview.model_validate(dict(r._mapping))
            for r in conn.execute(
                select(case_verdict_review).where(
                    case_verdict_review.c.verdict_id.in_([v.verdict_id for v in verdicts])
                )
            )
        )
        answers = tuple(
            QuestionAnswer.model_validate(dict(r._mapping) | {"evidence": _citations(r.evidence)})
            for r in conn.execute(
                select(case_question_answer)
                .where(case_question_answer.c.case_id == case_id)
                .order_by(
                    case_question_answer.c.question_id, case_question_answer.c.question_version
                )
            )
        )
        return CaseState(
            case=Case.model_validate(dict(row._mapping)),
            links=links,
            alerts=alerts,
            timeline=timeline,
            verdicts=verdicts,
            reviews=reviews,
            answers=answers,
        )

    def _transact(
        self,
        principal: PrincipalContext,
        operation: Operation,
        resource_id: UUID,
        body: Callable[[_Ctx], _T],
    ) -> _T:
        try:
            tenant_id = UUID(principal.tenant_id)
        except ValueError:
            raise CaseDenied("identity_invalid") from None
        ctx: _Ctx | None = None
        denied: str | None = None
        try:
            with tenant_transaction(self._engine, tenant_id) as connection:
                now = self._clock().astimezone(UTC)
                ctx = _Ctx(connection, tenant_id, principal, operation, resource_id, now)
                try:
                    self._authorize(ctx)
                    result = body(ctx)
                    decision_id = uuid4()
                    self._audit(
                        ctx, decision_id, AuditPhase.DECISION, AuditResult.ALLOWED, "authorized"
                    )
                    self._audit(
                        ctx, decision_id, AuditPhase.OUTCOME, AuditResult.SUCCEEDED, "authorized"
                    )
                    return result
                except _Denied as denial:
                    denied = denial.reason  # commit only the audited denial
        except _AuditWriteFailed:
            _LOGGER.warning("protected_audit_unavailable")
            if ctx is not None and ctx.denial is not None:
                raise CaseDenied(ctx.denial) from None
            raise CaseAuditUnavailable() from None
        except Exception:
            _LOGGER.warning("case_store_unavailable")
            raise CaseUnavailable() from None
        if denied is None:
            raise CaseUnavailable()
        raise CaseDenied(denied)

    def _authorize(self, ctx: _Ctx) -> None:
        request = PolicyRequest(
            principal=ctx.principal,
            resource=TenantResource(
                tenant_id=str(ctx.tenant_id), resource_id=str(ctx.resource_id), resource_type="case"
            ),
            operation=ctx.operation,
        )
        try:
            decision = authorize(
                request, validator=self._validator, now=ctx.now, decision_id=str(uuid4())
            )
        except Exception:
            self._deny(ctx, "policy_unavailable")
        if not decision.allowed:
            self._deny(ctx, decision.reason)

    def _deny(self, ctx: _Ctx, reason: str) -> NoReturn:
        # A denial must not leave partial writes: roll back to a savepoint-free state by
        # raising before any insert (all checks precede inserts in each body).
        ctx.denial = str(reason)
        self._audit(ctx, uuid4(), AuditPhase.DECISION, AuditResult.DENIED, str(reason))
        raise _Denied(str(reason))

    def _audit(
        self, ctx: _Ctx, decision_id: UUID, phase: AuditPhase, result: AuditResult, reason: str
    ) -> None:
        principal = ctx.principal
        try:
            record = AuditRecord.model_validate(
                {
                    "event_id": uuid4(),
                    "tenant_id": ctx.tenant_id,
                    "actor_id": UUID(principal.actor_id),
                    "membership_id": UUID(principal.membership_id),
                    "membership_version": principal.membership_version,
                    "session_id": UUID(principal.session_id),
                    "request_id": UUID(principal.request_id),
                    "decision_id": decision_id,
                    "run_id": None,
                    "phase": phase,
                    "result": result,
                    "operation": ctx.operation,
                    "resource_type": "case",
                    "resource_id": ctx.resource_id,
                    "purpose": principal.purpose
                    if principal.purpose == _PURPOSE
                    else "unrecognized",
                    "policy_version": (
                        principal.policy_version
                        if principal.policy_version == _POLICY_VERSION
                        else "unrecognized"
                    ),
                    "reason": reason,
                    "event_at": ctx.now,
                }
            )
            self._writer.write(ctx.connection, record)
        except Exception:
            raise _AuditWriteFailed() from None


def _complete_zero(record: SealedEvidence, event_family: str) -> bool:
    """A sealed ENG-014 assessment whose observed axis is a complete zero for the family."""
    if record.kind is not EvidenceKind.ASSESSMENT_OUTPUT:
        return False
    content = record.content
    if content.get("event_family") != event_family:
        return False
    for axis in content.get("axes", []):
        if isinstance(axis, dict) and axis.get("name") == "observed":
            return axis.get("state") == "no" and axis.get("reason") == "complete_zero_in_scope"
    return False


def ruleset_for(classification: Classification, *, prefix: str) -> RedactionRuleSet | None:
    if classification not in (Classification.INTERNAL, Classification.CONFIDENTIAL):
        raise CaseDenied("classification_not_allowed")
    if classification is Classification.CONFIDENTIAL:
        return None
    return RedactionRuleSet(
        version=REDACTION_VERSION,
        rules=tuple(
            RedactionRule(
                path=f"{prefix}{path}", classification=Classification.CONFIDENTIAL, transform=t
            )
            for path, t in _PEOPLE_FIELDS
        ),
    )


def case_document(state: CaseState) -> tuple[dict[str, Any], dict[str, Any]]:
    """Canonical case document (no generated IDs or wall-clock times) and an ID index."""
    verdict_order = {v.verdict_id: i + 1 for i, v in enumerate(state.verdicts)}
    alerts = sorted(
        (
            {
                "use_case_id": a.use_case_id,
                "use_case_version": a.use_case_version,
                "technique_id": a.technique_id,
                "severity": a.severity.value,
                "title": a.title,
                "observed_at": a.observed_at.astimezone(UTC).isoformat(),
                "evidence_digests": sorted(c.content_digest for c in a.evidence),
            }
            for a in state.alerts
        ),
        key=lambda item: sha256_hex(item),
    )
    reviews = {r.verdict_id: r for r in state.reviews}
    verdicts = []
    for v in state.verdicts:
        review = reviews.get(v.verdict_id)
        verdicts.append(
            {
                "ordinal": verdict_order[v.verdict_id],
                "determination": v.determination.value,
                "confidence": v.confidence.value,
                "rationale_summary": v.rationale_summary,
                "evidence_digests": sorted(c.content_digest for c in v.evidence),
                "author_kind": v.author_kind.value,
                "agent": v.agent_ref,
                "author": str(v.author_id),
                "state": state.verdict_state(v.verdict_id).value,
                "reviewer": str(review.reviewer_id) if review else None,
            }
        )
    timeline = []
    for e in state.timeline:
        value = None if e.kind is TimelineKind.OWNER_ASSIGNED else e.value
        ref = None
        if e.kind in (TimelineKind.VERDICT_PROPOSED, TimelineKind.VERDICT_REVIEWED) and e.ref_id:
            ref = f"verdict:{verdict_order.get(e.ref_id)}"
        elif e.kind is TimelineKind.FINDING_LINKED and e.ref_id:
            ref = f"finding:{e.ref_id}"  # finding IDs are content-derived (ENG-015)
        timeline.append(
            {
                "sequence": e.sequence,
                "kind": e.kind.value,
                "actor_kind": e.actor_kind.value,
                "actor": str(e.actor_id),
                "value": value,
                "ref": ref,
            }
        )
    document: dict[str, Any] = {
        "format": EXPORT_FORMAT,
        "case": {
            "title": state.case.title,
            "severity": state.case.severity.value,
            "status": state.status.value,
            "owner_label": state.owner_label,
        },
        "alerts": alerts,
        "findings": sorted(str(lk.target_id) for lk in state.links if lk.kind is LinkKind.FINDING),
        "evidence": sorted(
            lk.content_digest
            for lk in state.links
            if lk.kind is LinkKind.EVIDENCE and lk.content_digest
        ),
        "verdicts": verdicts,
        "answers": [
            {
                "question_id": a.question_id,
                "question_version": a.question_version,
                "outcome": a.outcome.value,
                "evidence_digests": sorted(c.content_digest for c in a.evidence),
                "answered_by": str(a.answered_by),
            }
            for a in state.answers
        ],
        "timeline": timeline,
        "limitations": list(EXPORT_LIMITATIONS),
    }
    index: dict[str, Any] = {
        "case_id": str(state.case.case_id),
        "alert_ids": sorted(str(a.alert_id) for a in state.alerts),
        "verdict_ids": [str(v.verdict_id) for v in state.verdicts],
        "evidence_ids": sorted(
            {str(c.evidence_id) for v in state.verdicts for c in v.evidence}
            | {str(c.evidence_id) for a in state.alerts for c in a.evidence}
            | {str(c.evidence_id) for a in state.answers for c in a.evidence}
            | {str(lk.target_id) for lk in state.links if lk.kind is LinkKind.EVIDENCE}
        ),
    }
    return document, index
