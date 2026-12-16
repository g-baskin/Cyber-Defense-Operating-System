"""Stable ENG-036 case audit reason codes. No CDOS imports: the audit envelope imports this."""

from enum import StrEnum


class CaseReason(StrEnum):
    CASE_NOT_FOUND = "case_not_found"
    ALERT_NOT_FOUND = "alert_not_found"
    FINDING_NOT_FOUND = "finding_not_found"
    EVIDENCE_NOT_VERIFIED = "evidence_not_verified"
    USE_CASE_UNKNOWN = "use_case_unknown"
    TECHNIQUE_NOT_IN_USE_CASE = "technique_not_in_use_case"
    INVALID_TRANSITION = "invalid_transition"
    CONFIRMED_VERDICT_REQUIRED = "confirmed_verdict_required"
    VERDICT_NOT_FOUND = "verdict_not_found"
    VERDICT_ALREADY_REVIEWED = "verdict_already_reviewed"
    SELF_REVIEW_DENIED = "self_review_denied"
    HUMAN_REVIEWER_REQUIRED = "human_reviewer_required"
    AGENT_REF_REQUIRED = "agent_ref_required"
    AGENT_NOT_APPROVED = "agent_not_approved"
    QUESTION_UNKNOWN = "question_unknown"
    COMPLETE_ZERO_REQUIRED = "complete_zero_required"
    ANSWER_EXISTS = "answer_exists"
    LINK_EXISTS = "link_exists"
    SEQUENCE_CONFLICT = "sequence_conflict"


CASE_AUDIT_REASONS = frozenset(reason.value for reason in CaseReason)
