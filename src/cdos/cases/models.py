"""ENG-036 case contracts: alerts, cases, links, timeline, verdicts and question answers.

Records are explainable and evidence-backed: every verdict cites sealed evidence by ID and
content digest, carries a bounded rationale *summary* (there is no field for free-form or
step-by-step reasoning), and starts as ``proposed`` until a human reviewer distinct from the
author confirms or rejects it. Agents can only propose. Nothing here executes anything.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Annotated, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from cdos.agents.models import DefinitionRef
from cdos.evidence.models import Digest

MAX_EVIDENCE_REFS = 20
RATIONALE_MIN = 20
RATIONALE_MAX = 500
EXPORT_FORMAT = "cdos.case.export/v1"

Title = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9 .,:()/_-]{4,119}$")]
OwnerLabel = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.:-]{0,99}$")]
TechniqueId = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]
UseCaseId = Annotated[str, StringConstraints(pattern=r"^uc-[a-z0-9]+(?:-[a-z0-9]+){1,8}$")]

# A rationale summary states the conclusion and the evidence it rests on. Text that looks like
# captured private reasoning, or that asserts a blanket security conclusion, is rejected.
_REASONING_MARKERS = re.compile(
    r"(chain[- ]of[- ]thought|let me think|thinking:|reasoning:|scratch ?pad|inner monologue|"
    r"<\s*/?\s*think|\bstep\s*\d+\b|first,? i |then i |internal reasoning)",
    re.IGNORECASE,
)
_CLAIMS = re.compile(
    r"\b(secure[d]?|compliant|compliance|no threats?|threat[- ]free|guaranteed|"
    r"confirmed compromise)\b",
    re.IGNORECASE,
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def check_rationale(text: str) -> str:
    if not RATIONALE_MIN <= len(text) <= RATIONALE_MAX:
        raise ValueError("rationale summary length out of bounds")
    if _CONTROL.search(text):
        raise ValueError("rationale summary must be a single plain line")
    if _REASONING_MARKERS.search(text):
        raise ValueError("rationale summary must not capture step-by-step reasoning")
    if _CLAIMS.search(text):
        raise ValueError("rationale summary must not assert a blanket security conclusion")
    return text


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CaseStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CLOSED = "closed"


TRANSITIONS: dict[CaseStatus, frozenset[CaseStatus]] = {
    CaseStatus.OPEN: frozenset({CaseStatus.INVESTIGATING, CaseStatus.CLOSED}),
    CaseStatus.INVESTIGATING: frozenset({CaseStatus.CLOSED}),
    CaseStatus.CLOSED: frozenset({CaseStatus.INVESTIGATING}),
}


class Determination(StrEnum):
    TRUE_POSITIVE = "true_positive"
    BENIGN_TRUE_POSITIVE = "benign_true_positive"
    FALSE_POSITIVE = "false_positive"
    INCONCLUSIVE = "inconclusive"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class VerdictState(StrEnum):
    PROPOSED = "proposed"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"


class ReviewDecision(StrEnum):
    CONFIRM = "confirm"
    REJECT = "reject"


class ActorKind(StrEnum):
    HUMAN = "human"
    AGENT = "agent"


class LinkKind(StrEnum):
    ALERT = "alert"
    FINDING = "finding"
    EVIDENCE = "evidence"


class TimelineKind(StrEnum):
    CASE_OPENED = "case_opened"
    STATUS_CHANGED = "status_changed"
    OWNER_ASSIGNED = "owner_assigned"
    ALERT_LINKED = "alert_linked"
    FINDING_LINKED = "finding_linked"
    EVIDENCE_LINKED = "evidence_linked"
    VERDICT_PROPOSED = "verdict_proposed"
    VERDICT_REVIEWED = "verdict_reviewed"
    QUESTION_ANSWERED = "question_answered"


class AnswerOutcome(StrEnum):
    EVIDENCE_SUPPORTED = "evidence_supported"
    UNKNOWN_DATA_UNAVAILABLE = "unknown_data_unavailable"
    NO_MATCHING_ACTIVITY_COMPLETE_ZERO = "no_matching_activity_complete_zero"


class EvidenceCitation(_Frozen):
    """Sealed evidence cited by ID and the content digest the citer saw."""

    evidence_id: UUID
    content_digest: Digest


def _unique(refs: tuple[EvidenceCitation, ...]) -> tuple[EvidenceCitation, ...]:
    if len({r.evidence_id for r in refs}) != len(refs):
        raise ValueError("duplicate evidence reference")
    return tuple(sorted(refs, key=lambda r: str(r.evidence_id)))


# -- caller drafts (tenant, actor, IDs and times are server-derived) ---------------------------


class AlertDraft(_Frozen):
    use_case_id: UseCaseId
    technique_id: TechniqueId
    severity: Severity
    title: Title
    observed_at: AwareDatetime
    evidence: tuple[EvidenceCitation, ...] = Field(min_length=1, max_length=MAX_EVIDENCE_REFS)

    @model_validator(mode="after")
    def _refs(self) -> Self:
        object.__setattr__(self, "evidence", _unique(self.evidence))
        return self


class CaseDraft(_Frozen):
    title: Title
    severity: Severity


class VerdictDraft(_Frozen):
    determination: Determination
    confidence: Confidence
    rationale_summary: str
    evidence: tuple[EvidenceCitation, ...] = Field(min_length=1, max_length=MAX_EVIDENCE_REFS)
    agent: DefinitionRef | None = None
    """Required when the submitting principal is an agent runtime identity."""

    @model_validator(mode="after")
    def _checked(self) -> Self:
        check_rationale(self.rationale_summary)
        object.__setattr__(self, "evidence", _unique(self.evidence))
        return self


class AnswerDraft(_Frozen):
    question_id: str = Field(pattern=r"^q-[a-z0-9]+(?:-[a-z0-9]+){1,8}$")
    question_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    outcome: AnswerOutcome
    evidence: tuple[EvidenceCitation, ...] = Field(default=(), max_length=MAX_EVIDENCE_REFS)
    agent: DefinitionRef | None = None

    @model_validator(mode="after")
    def _checked(self) -> Self:
        object.__setattr__(self, "evidence", _unique(self.evidence))
        if self.outcome is not AnswerOutcome.UNKNOWN_DATA_UNAVAILABLE and not self.evidence:
            raise ValueError("this outcome requires sealed evidence")
        return self


# -- stored records ------------------------------------------------------------------------------


class Alert(_Frozen):
    tenant_id: UUID
    alert_id: UUID
    use_case_id: UseCaseId
    use_case_version: str
    technique_id: TechniqueId
    severity: Severity
    title: Title
    observed_at: AwareDatetime
    evidence: tuple[EvidenceCitation, ...]
    created_by: UUID
    created_at: AwareDatetime


class Case(_Frozen):
    tenant_id: UUID
    case_id: UUID
    title: Title
    severity: Severity
    created_by: UUID
    created_at: AwareDatetime


class CaseLink(_Frozen):
    tenant_id: UUID
    case_id: UUID
    kind: LinkKind
    target_id: UUID
    content_digest: Digest | None
    linked_by: UUID
    linked_at: AwareDatetime


class TimelineEvent(_Frozen):
    tenant_id: UUID
    case_id: UUID
    sequence: int = Field(ge=1)
    kind: TimelineKind
    actor_id: UUID
    actor_kind: ActorKind
    ref_id: UUID | None
    value: str | None = Field(default=None, max_length=120)
    recorded_at: AwareDatetime


class Verdict(_Frozen):
    tenant_id: UUID
    verdict_id: UUID
    case_id: UUID
    determination: Determination
    confidence: Confidence
    rationale_summary: str
    evidence: tuple[EvidenceCitation, ...] = Field(min_length=1, max_length=MAX_EVIDENCE_REFS)
    author_id: UUID
    author_kind: ActorKind
    agent_ref: str | None
    created_at: AwareDatetime

    @model_validator(mode="after")
    def _checked(self) -> Self:
        check_rationale(self.rationale_summary)
        if (self.author_kind is ActorKind.AGENT) != (self.agent_ref is not None):
            raise ValueError("agent verdicts carry an agent reference")
        return self


class VerdictReview(_Frozen):
    tenant_id: UUID
    verdict_id: UUID
    reviewer_id: UUID
    decision: ReviewDecision
    reviewed_at: AwareDatetime


class QuestionAnswer(_Frozen):
    tenant_id: UUID
    case_id: UUID
    question_id: str
    question_version: str
    outcome: AnswerOutcome
    evidence: tuple[EvidenceCitation, ...]
    answered_by: UUID
    answered_at: AwareDatetime


class CaseState(_Frozen):
    """Everything recorded for one case; current status and owner are folded from the timeline."""

    case: Case
    links: tuple[CaseLink, ...]
    alerts: tuple[Alert, ...]
    timeline: tuple[TimelineEvent, ...]
    verdicts: tuple[Verdict, ...]
    reviews: tuple[VerdictReview, ...]
    answers: tuple[QuestionAnswer, ...]

    @property
    def status(self) -> CaseStatus:
        status = CaseStatus.OPEN
        for event in self.timeline:
            if event.kind is TimelineKind.STATUS_CHANGED and event.value:
                status = CaseStatus(event.value)
        return status

    @property
    def owner_label(self) -> str | None:
        owner = None
        for event in self.timeline:
            if event.kind is TimelineKind.OWNER_ASSIGNED:
                owner = event.value
        return owner

    def verdict_state(self, verdict_id: UUID) -> VerdictState:
        for review in self.reviews:
            if review.verdict_id == verdict_id:
                return (
                    VerdictState.CONFIRMED
                    if review.decision is ReviewDecision.CONFIRM
                    else VerdictState.REJECTED
                )
        return VerdictState.PROPOSED
