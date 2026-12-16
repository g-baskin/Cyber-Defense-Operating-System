"""Stable ENG-024 audit reason codes. No CDOS imports: the audit envelope imports this."""

from enum import StrEnum


class RetentionReason(StrEnum):
    RECORDS_CUSTODIAN_REQUIRED = "records_custodian_required"
    HUMAN_CUSTODIAN_REQUIRED = "human_custodian_required"
    SELF_APPROVAL_DENIED = "self_approval_denied"
    POLICY_NOT_FOUND = "retention_policy_not_found"
    POLICY_ALREADY_APPROVED = "retention_policy_already_approved"
    POLICY_DIGEST_MISMATCH = "retention_policy_digest_mismatch"
    POLICY_PROPOSED = "retention_policy_proposed"
    POLICY_APPROVED = "retention_policy_approved"
    HOLD_NOT_FOUND = "hold_not_found"
    HOLD_ALREADY_RELEASED = "hold_already_released"
    HOLD_TARGET_NOT_FOUND = "hold_target_not_found"
    HOLD_PLACED = "hold_placed"
    HOLD_RELEASED = "hold_released"
    AUDIT_NOT_DISPOSABLE = "audit_not_disposable"
    DISPOSITION_PLANNED = "disposition_planned"
    DISPOSITION_COMPLETED = "disposition_completed"
    EVIDENCE_DISPOSED = "evidence_disposed"
    EXPORT_TARGET_NOT_FOUND = "export_target_not_found"
    EXPORT_INTEGRITY_MISMATCH = "export_integrity_mismatch"
    EXPORT_MANIFEST_BUILT = "export_manifest_built"
    INVALID_REQUEST = "invalid_retention_request"


RETENTION_AUDIT_REASONS = frozenset(reason.value for reason in RetentionReason)
