"""Versioned native-to-OCSF normalization for approved catalog mappings (ENG-013)."""

from cdos.normalize.engine import (
    REDACTION_MARKER,
    EndpointRole,
    FieldOutcome,
    FieldResult,
    IdentityRoles,
    MappingReference,
    NormalizedEvent,
    QuarantineIssue,
    QuarantineReason,
    SubjectRoles,
    TimeSemantics,
    TimeValue,
    TranslationRole,
    UnmappedNative,
    normalize_record,
    normalize_records,
)
from cdos.normalize.spec import MappingSpecError, MappingSpecErrorCode, verify_mapping

__all__ = [
    "REDACTION_MARKER",
    "EndpointRole",
    "FieldOutcome",
    "FieldResult",
    "IdentityRoles",
    "MappingReference",
    "MappingSpecError",
    "MappingSpecErrorCode",
    "NormalizedEvent",
    "QuarantineIssue",
    "QuarantineReason",
    "SubjectRoles",
    "TimeSemantics",
    "TimeValue",
    "TranslationRole",
    "UnmappedNative",
    "normalize_record",
    "normalize_records",
    "verify_mapping",
]
