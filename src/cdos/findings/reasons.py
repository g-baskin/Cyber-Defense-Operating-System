"""Stable ENG-015 finding audit reason codes. No CDOS imports: the audit envelope imports this."""

from enum import StrEnum


class FindingReason(StrEnum):
    FINDING_NOT_FOUND = "finding_not_found"
    INVALID_TRANSITION = "invalid_transition"
    SEQUENCE_CONFLICT = "sequence_conflict"
    EVIDENCE_REQUIRED = "evidence_required"
    EVIDENCE_MISMATCH = "evidence_mismatch"
    HUMAN_ACTOR_REQUIRED = "human_actor_required"


FINDING_AUDIT_REASONS = frozenset(reason.value for reason in FindingReason)
