"""Stable approval reason codes. No CDOS imports: the audit envelope imports this module."""

from enum import StrEnum


class ApprovalReason(StrEnum):
    # Outcomes recorded for allowed approval operations.
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_GRANTED = "approval_granted"
    REJECTION_RECORDED = "rejection_recorded"
    REVOCATION_RECORDED = "revocation_recorded"
    APPROVAL_CONSUMED = "approval_consumed"
    APPROVAL_VALID = "approval_valid"
    APPROVAL_READ = "approval_read"
    # Denials.
    UNKNOWN_APPROVAL = "unknown_approval"
    REQUEST_TAMPERED = "request_tampered"
    CROSS_TENANT_DENIED = "cross_tenant_denied"
    ACTOR_MISMATCH = "actor_mismatch"
    ACTION_MISMATCH = "action_mismatch"
    TOOL_VERSION_MISMATCH = "tool_version_mismatch"
    TARGET_MISMATCH = "target_mismatch"
    ARGUMENTS_MISMATCH = "arguments_mismatch"
    NONCE_MISMATCH = "nonce_mismatch"
    POLICY_VERSION_MISMATCH = "policy_version_mismatch"
    FORBIDDEN_BY_POLICY = "forbidden_by_policy"
    APPROVAL_NOT_REQUIRED = "approval_not_required"
    APPROVAL_EXPIRED = "approval_expired"
    APPROVAL_ALREADY_CONSUMED = "approval_already_consumed"
    APPROVAL_REVOKED = "approval_revoked"
    APPROVAL_REJECTED = "approval_rejected"
    APPROVAL_NOT_PENDING = "approval_not_pending"
    APPROVAL_MISSING = "approval_missing"
    APPROVER_ROLE_REQUIRED = "approver_role_required"
    REQUESTER_ROLE_REQUIRED = "requester_role_required"
    SELF_APPROVAL_DENIED = "self_approval_denied"
    AGENT_OWNER_APPROVAL_DENIED = "agent_owner_approval_denied"
    DUPLICATE_APPROVER = "duplicate_approver"
    SECOND_APPROVER_REQUIRED = "second_approver_required"
    AGENT_NOT_ELIGIBLE = "agent_not_eligible"
    TOOL_NOT_ELIGIBLE = "tool_not_eligible"
    EXPIRY_OUT_OF_BOUNDS = "expiry_out_of_bounds"
    STALE_POLICY = "stale_policy"
    POLICY_UNAVAILABLE = "policy_unavailable"


APPROVAL_AUDIT_REASONS = frozenset(reason.value for reason in ApprovalReason)
