"""Evidence record contracts (ENG-008).

Sealed evidence is an immutable, tenant-scoped, classified record of bounded, already-minimized
content. The content digest is SHA-256 over canonical JSON; the record digest covers the whole
sealed label. Digests detect change; they do not by themselves make storage immutable or
satisfy any records-retention regulation.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from cdos.domain.identity import Role

# Authoritative bound on canonical (compact) JSON. The database keeps a looser 2x ceiling on
# jsonb::text (migration 20261216_0005) as defense in depth against bypassing this check.
MAX_CONTENT_BYTES = 16_384
MAX_DEPTH = 6
MAX_LIST_ITEMS = 100
MAX_STRING_CHARS = 512
MAX_WINDOW = timedelta(days=31)
MAX_EXPORT_ITEMS = 50
MAX_REDACTION_ENTRIES = 500
# Keys that indicate a raw/full log copy. Evidence holds minimized summaries and samples only.
RAW_CONTENT_KEYS = frozenset(
    {"raw", "_raw", "raw_log", "raw_event", "raw_data", "full_log", "original", "payload"}
)
_KEY = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

VersionLabel = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,40}$")]
SourceRef = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_:.-]{0,199}$")]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class EvidenceKind(StrEnum):
    QUERY_RESULT_SUMMARY = "query_result_summary"
    NORMALIZED_EVENT_SAMPLE = "normalized_event_sample"
    ASSESSMENT_OUTPUT = "assessment_output"
    REPORT = "report"
    AI_INVENTORY_SNAPSHOT = "ai_inventory_snapshot"
    # ENG-016b: rows returned by a succeeded fixture query job; sealed only by the job service.
    COLLECTION_BATCH = "collection_batch"


class Classification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"

    @property
    def rank(self) -> int:
        return _RANK[self]


_RANK = {
    Classification.PUBLIC: 0,
    Classification.INTERNAL: 1,
    Classification.CONFIDENTIAL: 2,
    Classification.RESTRICTED: 3,
}

# P1 clearance ceilings. No P1 role is cleared for restricted data (POL-04: prohibited in P1),
# so restricted evidence can be neither sealed nor read nor exported.
ROLE_CLEARANCE: dict[Role, Classification] = {
    Role.FIXTURE_TENANT_ADMIN: Classification.CONFIDENTIAL,
    Role.EVIDENCE_REVIEWER: Classification.CONFIDENTIAL,
    Role.ANALYST: Classification.INTERNAL,
    Role.RUNTIME_WORKER: Classification.INTERNAL,
    Role.CATALOG_REVIEWER: Classification.PUBLIC,
}


def clearance_for(roles: frozenset[Role]) -> Classification | None:
    levels = [ROLE_CLEARANCE[role] for role in roles if role in ROLE_CLEARANCE]
    return max(levels, key=lambda level: level.rank) if levels else None


class RedactionState(StrEnum):
    NOT_REDACTED = "not_redacted"
    REDACTED = "redacted"


class RedactionTransform(StrEnum):
    DROP = "drop"
    MASK = "mask"
    HASH = "hash"


class RetentionClass(StrEnum):
    """Synthetic evaluation retention labels; deletion/expiry operations are ENG-024."""

    EVAL_30D = "eval_30d"
    EVAL_90D = "eval_90d"
    EVAL_365D = "eval_365d"


class EvidenceReason(StrEnum):
    CLASSIFICATION_NOT_ALLOWED = "classification_not_allowed"
    EVIDENCE_NOT_FOUND = "evidence_not_found"
    INTEGRITY_MISMATCH = "integrity_mismatch"
    LEGAL_HOLD_ACTIVE = "legal_hold_active"
    DELETION_NOT_SUPPORTED = "deletion_not_supported"
    JOB_NOT_FOUND = "job_not_found"
    SUPERSESSION_INVALID = "supersession_invalid"
    EXPORT_LIMIT_EXCEEDED = "export_limit_exceeded"
    COLLECTION_BATCH_JOB_ONLY = "collection_batch_job_only"


EVIDENCE_AUDIT_REASONS = frozenset(reason.value for reason in EvidenceReason)


class EvidenceContractError(Exception):
    """Stable, non-reflective input error; no submitted values are echoed."""

    def __init__(self) -> None:
        self.code = "invalid_request"
        super().__init__("Evidence request is invalid.")


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sha256_hex(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _check_value(value: Any, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise ValueError("content too deep")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not _KEY.match(key):
                raise ValueError("invalid content key")
            if key.lower() in RAW_CONTENT_KEYS:
                raise ValueError("raw log content is not permitted")
            _check_value(item, depth + 1)
    elif isinstance(value, list):
        if len(value) > MAX_LIST_ITEMS:
            raise ValueError("content list too long")
        for item in value:
            _check_value(item, depth + 1)
    elif isinstance(value, str):
        if len(value) > MAX_STRING_CHARS:
            raise ValueError("content string too long")
    elif value is None or isinstance(value, bool | int):
        # Floats are excluded so the canonical form is stable across JSON/JSONB round trips.
        return
    else:
        raise ValueError("unsupported content value")


def validate_content(value: Any) -> dict[str, Any]:
    """Bound content shape and size; reject raw/full log copies."""

    if not isinstance(value, dict):
        raise ValueError("content must be an object")
    _check_value(value, 0)
    if len(canonical_json(value)) > MAX_CONTENT_BYTES:
        raise ValueError("content exceeds size cap")
    return value


class EvidenceDraft(BaseModel):
    """Caller-supplied evidence; tenant, actor, digests and seal time are server-derived."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: EvidenceKind
    classification: Classification
    job_id: UUID
    profile_version: VersionLabel
    mapping_version: VersionLabel
    schema_version: VersionLabel
    source_ref: SourceRef
    window_start: AwareDatetime
    window_end: AwareDatetime
    legal_hold: bool = False
    retention_class: RetentionClass
    supersedes_id: UUID | None = None
    content: dict[str, Any]

    @field_validator("source_ref")
    @classmethod
    def _no_traversal(cls, value: str) -> str:
        if ".." in value:
            raise ValueError("invalid source reference")
        return value

    @field_validator("content")
    @classmethod
    def _bounded(cls, value: dict[str, Any]) -> dict[str, Any]:
        return validate_content(value)

    @model_validator(mode="after")
    def _window(self) -> EvidenceDraft:
        start, end = self.window_start.astimezone(UTC), self.window_end.astimezone(UTC)
        if end <= start or end - start > MAX_WINDOW:
            raise ValueError("invalid evidence window")
        return self


def parse_evidence_draft(raw: Any) -> EvidenceDraft:
    try:
        return EvidenceDraft.model_validate(raw)
    except (ValidationError, ValueError, TypeError):
        raise EvidenceContractError() from None


class RedactionEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    path: str = Field(min_length=1, max_length=400)
    rule: str = Field(min_length=1, max_length=400)
    transform: RedactionTransform
    classification: Classification


def _utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


class SealedEvidence(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    evidence_id: UUID
    version: int = Field(ge=1)
    supersedes_id: UUID | None = None
    kind: EvidenceKind
    classification: Classification
    job_id: UUID
    profile_version: VersionLabel
    mapping_version: VersionLabel
    schema_version: VersionLabel
    source_ref: SourceRef
    window_start: AwareDatetime
    window_end: AwareDatetime
    redaction_state: RedactionState
    redaction_ruleset: VersionLabel | None = None
    redactions: tuple[RedactionEntry, ...] = Field(max_length=MAX_REDACTION_ENTRIES)
    legal_hold: bool
    retention_class: RetentionClass
    content: dict[str, Any]
    content_digest: Digest
    sealed_by: UUID
    sealed_at: AwareDatetime
    record_digest: Digest

    @field_validator("window_start", "window_end", "sealed_at")
    @classmethod
    def _as_utc(cls, value: datetime) -> datetime:
        return _utc(value)

    @model_validator(mode="after")
    def _consistent(self) -> SealedEvidence:
        if (self.version == 1) != (self.supersedes_id is None):
            raise ValueError("version chain mismatch")
        if (self.redaction_state is RedactionState.REDACTED) != (
            self.redaction_ruleset is not None
        ):
            raise ValueError("redaction state mismatch")
        return self

    def label(self) -> dict[str, Any]:
        """Everything covered by the record digest (content is covered via its digest)."""

        return self.model_dump(mode="json", exclude={"record_digest", "content"})


def compute_record_digest(label: dict[str, Any]) -> str:
    return sha256_hex(label)


def seal_unredacted(
    draft: EvidenceDraft,
    *,
    tenant_id: UUID,
    evidence_id: UUID,
    sealed_by: UUID,
    sealed_at: datetime,
) -> SealedEvidence:
    """Version-1, unredacted sealed record with both digests (used for job-sealed batches)."""

    if draft.supersedes_id is not None:
        raise ValueError("a version-1 record cannot supersede")
    content = validate_content(draft.content)
    values: dict[str, Any] = {
        "tenant_id": tenant_id,
        "evidence_id": evidence_id,
        "version": 1,
        "supersedes_id": None,
        "kind": draft.kind,
        "classification": draft.classification,
        "job_id": draft.job_id,
        "profile_version": draft.profile_version,
        "mapping_version": draft.mapping_version,
        "schema_version": draft.schema_version,
        "source_ref": draft.source_ref,
        "window_start": draft.window_start,
        "window_end": draft.window_end,
        "redaction_state": RedactionState.NOT_REDACTED,
        "redaction_ruleset": None,
        "redactions": (),
        "legal_hold": draft.legal_hold,
        "retention_class": draft.retention_class,
        "content": content,
        "content_digest": sha256_hex(content),
        "sealed_by": sealed_by,
        "sealed_at": sealed_at,
        "record_digest": "0" * 64,
    }
    unsigned = SealedEvidence.model_validate(values)
    return SealedEvidence.model_validate(
        values | {"record_digest": compute_record_digest(unsigned.label())}
    )


def verify_integrity(record: SealedEvidence) -> bool:
    """Recompute both digests; False means stored content or label changed after sealing."""

    try:
        validate_content(record.content)
    except ValueError:
        return False
    return sha256_hex(record.content) == record.content_digest and (
        compute_record_digest(record.label()) == record.record_digest
    )


class EvidenceRef(BaseModel):
    """Scoped reference: an evidence ID is only meaningful together with its tenant."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    evidence_id: UUID


class ExportRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: UUID
    evidence_ids: tuple[UUID, ...] = Field(min_length=1, max_length=MAX_EXPORT_ITEMS)
    classification_ceiling: Classification
    delete_after_export: bool = False

    @field_validator("evidence_ids")
    @classmethod
    def _unique(cls, value: tuple[UUID, ...]) -> tuple[UUID, ...]:
        if len(set(value)) != len(value):
            raise ValueError("duplicate evidence IDs")
        return value


class ExportItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: UUID
    version: int
    kind: EvidenceKind
    classification: Classification
    content_digest: Digest
    record_digest: Digest
    redaction_state: RedactionState
    redaction_ruleset: str | None
    redactions: tuple[tuple[str, RedactionTransform], ...]
    legal_hold: bool
    retention_class: RetentionClass


class ExcludedItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: UUID
    reason: Literal["above_classification_ceiling"]


class ExportManifest(BaseModel):
    """Manifest only. Producing an export file is out of scope (ENG-024)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    manifest_id: UUID
    tenant_id: UUID
    requester_actor_id: UUID
    requester_membership_id: UUID
    purpose: str
    classification_ceiling: Classification
    generated_at: AwareDatetime
    items: tuple[ExportItem, ...]
    excluded: tuple[ExcludedItem, ...]
    manifest_digest: Digest

    def recompute_digest(self) -> str:
        return sha256_hex(self.model_dump(mode="json", exclude={"manifest_digest"}))
