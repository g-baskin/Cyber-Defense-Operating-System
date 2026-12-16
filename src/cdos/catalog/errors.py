"""Stable, redacted catalog error codes."""

from enum import StrEnum


class CatalogErrorCode(StrEnum):
    MANIFEST_INVALID = "manifest_invalid"
    RECORD_INVALID = "record_invalid"
    PATH_REJECTED = "path_rejected"
    OVERSIZE = "oversize"
    DIGEST_MISMATCH = "digest_mismatch"
    RIGHTS_NOT_PERMITTED = "rights_not_permitted"
    INCOMPLETE_RECORD = "incomplete_record"
    DUPLICATE_REVISION = "duplicate_revision"
    REVISION_CHAIN_BROKEN = "revision_chain_broken"
    TRANSITION_DENIED = "transition_denied"
    SELF_APPROVAL_DENIED = "self_approval_denied"
    UNKNOWN_REFERENCE = "unknown_reference"
    NOT_APPROVED = "not_approved"
    UNSUPPORTED_VERSION = "unsupported_version"
    SNAPSHOT_INVALID = "snapshot_invalid"
    NO_CHANGE = "no_change"


class CatalogError(ValueError):
    """Raised when catalog content or a lifecycle operation is rejected.

    Messages name the failing record identity and rule only; they never echo file contents.
    """

    def __init__(self, code: CatalogErrorCode, detail: str) -> None:
        super().__init__(f"{code.value}: {detail}")
        self.code = code
        self.detail = detail
