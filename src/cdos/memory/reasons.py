"""Stable, redacted context-memory audit reasons (ENG-037)."""

from enum import StrEnum


class MemoryReason(StrEnum):
    FACT_PROPOSED = "fact_proposed"
    FACT_APPROVED = "fact_approved"
    FACT_REJECTED = "fact_rejected"
    FACT_REVOCATION_RECORDED = "fact_revocation_recorded"
    CONTEXT_RETRIEVED = "context_retrieved"
    PROPOSER_ROLE_REQUIRED = "proposer_role_required"
    REVIEWER_ROLE_REQUIRED = "reviewer_role_required"
    READER_ROLE_REQUIRED = "reader_role_required"
    AGENT_CANNOT_REVIEW = "agent_cannot_review"
    AGENT_NOT_ELIGIBLE = "agent_not_eligible"
    CROSS_TENANT_DENIED = "cross_tenant_denied"
    SELF_APPROVAL_DENIED = "self_approval_denied"
    AGENT_OWNER_APPROVAL_DENIED = "agent_owner_approval_denied"
    PROVENANCE_REQUIRED = "provenance_required"
    INVALID_FACT = "invalid_fact"
    UNKNOWN_FACT = "unknown_fact"
    FACT_NOT_PENDING = "fact_not_pending"
    FACT_EXPIRED = "fact_expired"
    FACT_REVOKED = "fact_revoked"
    FACT_SUPERSEDED = "fact_superseded"
    KIND_CHANGE_DENIED = "kind_change_denied"


MEMORY_AUDIT_REASONS = frozenset(reason.value for reason in MemoryReason)
