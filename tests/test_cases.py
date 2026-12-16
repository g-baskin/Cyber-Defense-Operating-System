"""ENG-036 unit tests: rationale guard, evidence-required verdicts, question library mapping,
deterministic case document, redaction boundary and case policy grants. No database.

Trace: AGT-002 (synthetic portion), TEL-010; V10; S01, S04, S06, S12.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
from harness import IdentityHarness
from pydantic import ValidationError

from cdos.cases.models import (
    ActorKind,
    AnswerDraft,
    AnswerOutcome,
    Case,
    CaseState,
    Confidence,
    Determination,
    EvidenceCitation,
    ReviewDecision,
    Severity,
    TimelineEvent,
    TimelineKind,
    Verdict,
    VerdictDraft,
    VerdictReview,
    check_rationale,
)
from cdos.cases.questions import QUESTIONS_V1, Question, QuestionLibrary, mapping_errors
from cdos.cases.service import CaseDenied, _complete_zero, case_document, ruleset_for
from cdos.detection import load_candidate_library
from cdos.domain.identity import TenantResource
from cdos.evidence.models import Classification, EvidenceKind, SealedEvidence, sha256_hex
from cdos.evidence.redaction import redact
from cdos.policy.engine import Operation, PolicyRequest, constraints_for, evaluate

TENANT = UUID("00000000-0000-4000-8000-00000000000a")
AT = datetime(2026, 1, 15, 12, 30, tzinfo=UTC)
AUTHOR = UUID("00000000-0000-4000-8000-0000000036a1")
REVIEWER = UUID("00000000-0000-4000-8000-0000000036a2")
GOOD = "Outbound scan pattern matches the cited flow summary and the alert window."


def cite(n: int = 1) -> EvidenceCitation:
    return EvidenceCitation(evidence_id=UUID(int=n), content_digest=f"{n:064x}")


@pytest.mark.parametrize(
    "text",
    [
        "too short",
        "x" * 501,
        "Line one of the summary\nline two of the summary text",
        "Step 1: check the flows, then decide on the outcome.",
        "Let me think about whether this alert is real or not.",
        "<think>hidden deliberation about the case</think> done",
        "Chain of thought: the scanner touched many ports today.",
        "The environment is secure after review of the flows.",
        "No threats were present in the reviewed window at all.",
        "Analyst notes show confirmed compromise of the host here.",
    ],
)
def test_rationale_guard_rejects_reasoning_capture_and_claims(text: str) -> None:
    with pytest.raises(ValueError):
        check_rationale(text)
    with pytest.raises(ValidationError):
        VerdictDraft(
            determination=Determination.TRUE_POSITIVE,
            confidence=Confidence.HIGH,
            rationale_summary=text,
            evidence=(cite(),),
        )


def test_verdict_without_evidence_is_rejected() -> None:
    assert check_rationale(GOOD) == GOOD
    base: dict[str, Any] = {
        "determination": "false_positive",
        "confidence": "medium",
        "rationale_summary": GOOD,
    }
    with pytest.raises(ValidationError):
        VerdictDraft.model_validate(base | {"evidence": []})
    with pytest.raises(ValidationError):
        VerdictDraft.model_validate(base)
    with pytest.raises(ValidationError):
        VerdictDraft.model_validate(base | {"evidence": [cite(1), cite(1)]})
    with pytest.raises(ValidationError):  # no free-form reasoning field exists
        VerdictDraft.model_validate(base | {"evidence": [cite()], "reasoning": "x"})
    draft = VerdictDraft.model_validate(base | {"evidence": [cite(2), cite(1)]})
    assert [c.evidence_id for c in draft.evidence] == [UUID(int=1), UUID(int=2)]
    with pytest.raises(ValidationError):  # agent author needs an agent reference
        Verdict(
            tenant_id=TENANT,
            verdict_id=uuid4(),
            case_id=uuid4(),
            determination=Determination.INCONCLUSIVE,
            confidence=Confidence.LOW,
            rationale_summary=GOOD,
            evidence=(cite(),),
            author_id=AUTHOR,
            author_kind=ActorKind.AGENT,
            agent_ref=None,
            created_at=AT,
        )


def test_answers_need_evidence_unless_unknown() -> None:
    common = {"question_id": "q-net-scan-breadth", "question_version": "1.0.0"}
    assert AnswerDraft(**common, outcome=AnswerOutcome.UNKNOWN_DATA_UNAVAILABLE).evidence == ()
    for outcome in (
        AnswerOutcome.EVIDENCE_SUPPORTED,
        AnswerOutcome.NO_MATCHING_ACTIVITY_COMPLETE_ZERO,
    ):
        with pytest.raises(ValidationError):
            AnswerDraft(**common, outcome=outcome)


def test_question_library_maps_to_required_data() -> None:
    use_cases = load_candidate_library()
    assert mapping_errors(QUESTIONS_V1, use_cases) == ()
    assert all(q.data_components and q.required_fields for q in QUESTIONS_V1.questions)
    broken = QuestionLibrary(
        version="0.0.1",
        questions=(
            QUESTIONS_V1.questions[0].model_copy(update={"required_fields": ("user.uid",)}),
            Question(
                question_id="q-unmapped-technique",
                version="1.0.0",
                text="Question for a technique with no use case.",
                techniques=("T9999",),
                data_components=("network_traffic.network_traffic_flow",),
                event_family="network_traffic",
                required_fields=("time",),
            ),
        ),
    )
    assert mapping_errors(broken, use_cases) == (
        QUESTIONS_V1.questions[0].question_id,
        "q-unmapped-technique",
    )
    with pytest.raises(ValidationError):
        QuestionLibrary(version="1", questions=(QUESTIONS_V1.questions[0],) * 2)


def _state(case_id: UUID, verdict_id: UUID) -> CaseState:
    def event(seq: int, kind: TimelineKind, value: str | None, ref: UUID | None = None) -> Any:
        return TimelineEvent(
            tenant_id=TENANT,
            case_id=case_id,
            sequence=seq,
            kind=kind,
            actor_id=AUTHOR if seq < 4 else REVIEWER,
            actor_kind=ActorKind.HUMAN,
            ref_id=ref,
            value=value,
            recorded_at=AT,
        )

    return CaseState(
        case=Case(
            tenant_id=TENANT,
            case_id=case_id,
            title="Synthetic scan case",
            severity=Severity.HIGH,
            created_by=AUTHOR,
            created_at=AT,
        ),
        links=(),
        alerts=(),
        timeline=(
            event(1, TimelineKind.CASE_OPENED, "open"),
            event(2, TimelineKind.OWNER_ASSIGNED, "team-network-a"),
            event(3, TimelineKind.VERDICT_PROPOSED, "true_positive", verdict_id),
            event(4, TimelineKind.VERDICT_REVIEWED, "confirm", verdict_id),
        ),
        verdicts=(
            Verdict(
                tenant_id=TENANT,
                verdict_id=verdict_id,
                case_id=case_id,
                determination=Determination.TRUE_POSITIVE,
                confidence=Confidence.HIGH,
                rationale_summary=GOOD,
                evidence=(cite(),),
                author_id=AUTHOR,
                author_kind=ActorKind.HUMAN,
                agent_ref=None,
                created_at=AT,
            ),
        ),
        reviews=(
            VerdictReview(
                tenant_id=TENANT,
                verdict_id=verdict_id,
                reviewer_id=REVIEWER,
                decision=ReviewDecision.CONFIRM,
                reviewed_at=AT,
            ),
        ),
        answers=(),
    )


def test_case_document_is_deterministic_and_redacts_people() -> None:
    one, index_one = case_document(_state(uuid4(), uuid4()))
    two, index_two = case_document(_state(uuid4(), uuid4()))
    assert sha256_hex(one) == sha256_hex(two) and index_one != index_two
    assert index_one["case_id"] not in str(one)
    assert (
        one["verdicts"][0]["state"] == "confirmed"
        and one["case"]["owner_label"] == "team-network-a"
    )
    assert ruleset_for(Classification.CONFIDENTIAL, prefix="") is None
    rules = ruleset_for(Classification.INTERNAL, prefix="")
    assert rules is not None
    shown, entries = redact(one, rules, tenant_id=TENANT, salts=None)
    text = str(shown)
    assert "team-network-a" not in text and str(AUTHOR) not in text and str(REVIEWER) not in text
    assert entries and shown["verdicts"][0]["determination"] == "true_positive"
    for level in (Classification.PUBLIC, Classification.RESTRICTED):
        with pytest.raises(CaseDenied):
            ruleset_for(level, prefix="")


def _sealed(kind: EvidenceKind, content: dict[str, Any]) -> SealedEvidence:
    return SealedEvidence.model_construct(kind=kind, content=content)


def test_complete_zero_requires_a_complete_zero_assessment() -> None:
    axes = [{"name": "observed", "state": "no", "reason": "complete_zero_in_scope"}]
    zero = {"event_family": "network_traffic", "axes": axes}
    assert _complete_zero(_sealed(EvidenceKind.ASSESSMENT_OUTPUT, zero), "network_traffic")
    assert not _complete_zero(_sealed(EvidenceKind.ASSESSMENT_OUTPUT, zero), "authentication")
    assert not _complete_zero(_sealed(EvidenceKind.QUERY_RESULT_SUMMARY, zero), "network_traffic")
    partial = {"event_family": "network_traffic", "axes": [axes[0] | {"state": "unknown"}]}
    assert not _complete_zero(_sealed(EvidenceKind.ASSESSMENT_OUTPUT, partial), "network_traffic")


@pytest.mark.parametrize(
    ("key", "allowed"),
    [
        (
            "a.admin",
            {
                Operation.CREATE,
                Operation.UPDATE,
                Operation.ASSESS,
                Operation.READ,
                Operation.EXPORT,
            },
        ),
        ("a.analyst", {Operation.ASSESS, Operation.READ}),
        ("a.reviewer", {Operation.READ, Operation.EXPORT}),
        ("b.worker", {Operation.ASSESS, Operation.READ}),
    ],
)
def test_case_policy_grants(
    identity_harness: IdentityHarness, key: str, allowed: set[Operation]
) -> None:
    principal = identity_harness.authenticate(key)
    for operation in (
        Operation.CREATE,
        Operation.UPDATE,
        Operation.ASSESS,
        Operation.READ,
        Operation.EXPORT,
    ):
        request = PolicyRequest(
            principal=principal,
            resource=TenantResource(
                tenant_id=principal.tenant_id, resource_id=str(uuid4()), resource_type="case"
            ),
            operation=operation,
        )
        decision = evaluate(request, constraints_for(principal), decision_id="d")
        assert decision.allowed is (operation in allowed), (key, operation)
    other = PolicyRequest(
        principal=principal,
        resource=TenantResource(tenant_id=str(uuid4()), resource_id="x", resource_type="case"),
        operation=Operation.READ,
    )
    assert (
        evaluate(other, constraints_for(principal), decision_id="d").reason == "cross_tenant_scope"
    )
