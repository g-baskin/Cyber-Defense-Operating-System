"""Immutable catalog record contracts for product/event-family profiles and mappings.

Records are public, tenant-agnostic, CDOS-authored metadata. They never carry tenant data,
credentials or copied vendor documentation text. Each revision is immutable; lifecycle changes
create a new revision (see ``lifecycle``).
"""

from __future__ import annotations

import hashlib
import json
from datetime import date
from enum import StrEnum
from typing import Annotated, Any, Final, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    StrictBool,
    StrictInt,
    StrictStr,
    model_serializer,
    model_validator,
)

from cdos.catalog.conditions import (
    ApplicabilityRule,
    ConditionError,
    ConditionErrorCode,
    check_rule,
)
from cdos.catalog.errors import CatalogError, CatalogErrorCode

PROFILE_RECORD_FORMAT: Final = "cdos.catalog.profile/v1"
MAPPING_RECORD_FORMAT: Final = "cdos.catalog.mapping/v1"

_ID_PATTERN = r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?){0,4}$"
_PATH_PATTERN = r"^[A-Za-z0-9_][A-Za-z0-9_.\[\]-]{0,199}$"
_ACTOR_PATTERN = r"^[a-z0-9][a-z0-9:._-]{2,99}$"
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_SPDX_PATTERN = r"^[A-Za-z0-9.+-]{2,64}$"

RecordId = Annotated[str, Field(min_length=1, max_length=100, pattern=_ID_PATTERN)]
ActorId = Annotated[str, Field(pattern=_ACTOR_PATTERN)]
ShortText = Annotated[str, Field(min_length=1, max_length=200)]
NoteText = Annotated[str, Field(min_length=1, max_length=500)]
Sha256 = Annotated[str, Field(pattern=_SHA256_PATTERN)]


def _sorted_unique(values: tuple[str, ...]) -> tuple[str, ...]:
    if list(values) != sorted(set(values)):
        raise ValueError("values must be unique and sorted")
    return values


SortedUnique = Annotated[tuple[str, ...], AfterValidator(_sorted_unique)]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=False)


class EventFamily(StrEnum):
    NETWORK_TRAFFIC = "network_traffic"
    AUTHENTICATION = "authentication"
    CLOUD_AUDIT = "cloud_audit"
    AI_OPERATION = "ai_operation"


class NativeFormat(StrEnum):
    JSON = "json"
    CSV = "csv"
    SYSLOG = "syslog"
    KEY_VALUE = "key_value"


class Cadence(StrEnum):
    EVENT_DRIVEN = "event_driven"
    PERIODIC = "periodic"
    SCHEDULED = "scheduled"
    UNKNOWN = "unknown"


class FieldKind(StrEnum):
    """Which layer a native field describes; only native event semantics are event content."""

    NATIVE_EVENT = "native_event"
    COLLECTION_STORAGE = "collection_storage"
    TRANSPORT_PROCESS = "transport_process"


class SemanticRole(StrEnum):
    EVENT_TIME = "event_time"
    RECEIPT_TIME = "receipt_time"
    OBSERVER_IDENTITY = "observer_identity"
    SOURCE_ADDRESS = "source_address"
    SOURCE_PORT = "source_port"
    DESTINATION_ADDRESS = "destination_address"
    DESTINATION_PORT = "destination_port"
    TRANSLATED_SOURCE_ADDRESS = "translated_source_address"
    TRANSLATED_DESTINATION_ADDRESS = "translated_destination_address"
    NETWORK_PROTOCOL = "network_protocol"
    POLICY_ACTION = "policy_action"
    RULE_IDENTIFIER = "rule_identifier"
    SESSION_IDENTIFIER = "session_identifier"
    EVENT_STAGE = "event_stage"
    BYTES_TO_DESTINATION = "bytes_to_destination"
    BYTES_TO_SOURCE = "bytes_to_source"
    COLLECTOR_IDENTITY = "collector_identity"
    # ENG-017 authentication and cloud audit roles. Actor (who acted) and target (whose account
    # was authenticated) are distinct roles and are never merged.
    INGESTION_TIME = "ingestion_time"
    ACTOR_USER = "actor_user"
    ACTOR_ROLE = "actor_role"
    ACTOR_SESSION = "actor_session"
    PRINCIPAL_TYPE = "principal_type"
    TARGET_USER = "target_user"
    AUTH_PROTOCOL = "auth_protocol"
    AUTH_FACTOR = "auth_factor"
    MFA_USED = "mfa_used"
    OUTCOME = "outcome"
    OUTCOME_REASON = "outcome_reason"
    SERVICE_NAME = "service_name"
    OPERATION = "operation"
    ACTIVITY = "activity"
    RESOURCE_IDENTIFIER = "resource_identifier"
    CLOUD_REGION = "cloud_region"
    REQUEST_IDENTIFIER = "request_identifier"
    RESPONSE_STATUS = "response_status"
    # ENG-031 AI operation/agent activity roles. Agent, model, tool, memory and approval are
    # separate assets; a model or tool reference is never an authorization.
    AGENT_IDENTITY = "agent_identity"
    AGENT_VERSION = "agent_version"
    AGENT_RUN = "agent_run"
    MODEL_IDENTITY = "model_identity"
    MODEL_VERSION = "model_version"
    MODEL_PROVIDER = "model_provider"
    TOOL_IDENTITY = "tool_identity"
    TOOL_VERSION = "tool_version"
    TOOL_DECISION = "tool_decision"
    POLICY_DECISION = "policy_decision"
    APPROVAL_REQUIRED = "approval_required"
    APPROVAL_REFERENCE = "approval_reference"
    MEMORY_STORE = "memory_store"
    MEMORY_ACCESS = "memory_access"
    TOKEN_COUNT = "token_count"  # noqa: S105 - a semantic role name, not a credential
    LATENCY = "latency"
    OTHER = "other"


class DataType(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    BOOLEAN = "boolean"
    IP_ADDRESS = "ip_address"
    PORT = "port"
    TIMESTAMP = "timestamp"
    ENUM = "enum"


class Conditionality(StrEnum):
    REQUIRED = "required"
    CONDITIONAL = "conditional"
    OPTIONAL = "optional"


class TimestampSemantics(_Frozen):
    origin: Literal["source_device", "receiver", "collector", "storage"]
    timezone: Literal["utc", "offset_in_value", "device_local", "unknown"]
    precision: Literal["second", "millisecond", "microsecond", "unknown"]


class NativeField(_Frozen):
    path: str = Field(pattern=_PATH_PATTERN)
    kind: FieldKind
    semantic_role: SemanticRole
    data_type: DataType
    conditionality: Conditionality
    condition: NoteText | None = None
    nullable: bool = False
    unit: ShortText | None = None
    enum_values: SortedUnique = ()
    timestamp: TimestampSemantics | None = None
    editions: SortedUnique = ()
    """Editions this field applies to; empty means every edition listed on the profile."""
    meaning: NoteText
    applicability_rule: ApplicabilityRule | None = None
    """ENG-021 machine-evaluable condition for a conditional field. None means the prose
    condition cannot be decided from record content, so a missing value stays ``unknown``."""

    @model_serializer(mode="wrap")
    def _omit_absent_rule(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        # Revisions written before ENG-021 have no rule key; omitting None keeps their
        # canonical bytes and content digests unchanged so they stay replayable.
        data: dict[str, Any] = handler(self)
        if self.applicability_rule is None:
            data.pop("applicability_rule", None)
        return data

    @model_validator(mode="after")
    def check_semantics(self) -> Self:
        if self.conditionality is Conditionality.CONDITIONAL and self.condition is None:
            raise ValueError("conditional fields must document their condition")
        if self.conditionality is not Conditionality.CONDITIONAL and self.condition is not None:
            raise ValueError("only conditional fields carry a condition")
        if (
            self.conditionality is not Conditionality.CONDITIONAL
            and self.applicability_rule is not None
        ):
            raise ConditionError(ConditionErrorCode.RULE_ON_NON_CONDITIONAL, self.path)
        if (self.data_type is DataType.ENUM) != bool(self.enum_values):
            raise ValueError("enum_values are required for, and only for, enum fields")
        if (self.data_type is DataType.TIMESTAMP) != (self.timestamp is not None):
            raise ValueError("timestamp semantics are required for, and only for, timestamps")
        storage_only = {SemanticRole.COLLECTOR_IDENTITY, SemanticRole.OTHER}
        if self.kind is FieldKind.COLLECTION_STORAGE and self.semantic_role not in storage_only:
            raise ValueError("collection/storage metadata cannot claim an event semantic role")
        return self


class RightsStatus(StrEnum):
    """Permission to hold source content in this public catalog."""

    CDOS_ORIGINAL = "cdos_original"
    OPEN_LICENSE = "open_license"
    METADATA_ONLY = "metadata_only"
    UNKNOWN = "unknown"
    RESTRICTED = "restricted"


PERMITTED_RIGHTS = frozenset(
    {RightsStatus.CDOS_ORIGINAL, RightsStatus.OPEN_LICENSE, RightsStatus.METADATA_ONLY}
)


class SourceReference(_Frozen):
    """Pointer to an authoritative source. Never a copy of its text."""

    url: str = Field(min_length=12, max_length=500, pattern=r"^https://[^\s<>\"']+$")
    title: ShortText
    publisher: ShortText
    document_version: ShortText | None = None
    retrieved_on: date
    access: Literal["public", "authenticated"]
    rights: RightsStatus
    license_spdx: str | None = Field(default=None, pattern=_SPDX_PATTERN)
    snapshot_sha256: Sha256 | None = None
    """Digest of a permitted local snapshot; not allowed for metadata-only sources."""

    @model_validator(mode="after")
    def check_rights(self) -> Self:
        if self.rights is RightsStatus.RESTRICTED:
            raise ValueError("restricted sources may not be referenced from the public catalog")
        if (self.rights is RightsStatus.OPEN_LICENSE) != (self.license_spdx is not None):
            raise ValueError("license_spdx is required for, and only for, open_license sources")
        if self.rights is RightsStatus.METADATA_ONLY and self.snapshot_sha256 is not None:
            raise ValueError("metadata-only sources cannot carry a content snapshot")
        return self


class ReviewStatus(StrEnum):
    """Stored statuses are candidate/approved/rejected/retired.

    ``superseded`` is derived by the catalog for an approved revision that a later approved
    revision replaced; it is never written into a record, so old revisions stay byte-identical.
    """

    CANDIDATE = "candidate"
    APPROVED = "approved"
    REJECTED = "rejected"
    SUPERSEDED = "superseded"
    RETIRED = "retired"


class Review(_Frozen):
    status: ReviewStatus
    author: ActorId
    reviewer: ActorId | None = None
    reviewed_on: date | None = None
    decision_note: NoteText | None = None

    @model_validator(mode="after")
    def check_review(self) -> Self:
        if self.status is ReviewStatus.SUPERSEDED:
            raise ValueError("superseded is derived and cannot be stored")
        decided = self.status is not ReviewStatus.CANDIDATE
        if decided and (self.reviewer is None or self.reviewed_on is None):
            raise ValueError("a review decision requires reviewer and reviewed_on")
        if not decided and (self.reviewer is not None or self.reviewed_on is not None):
            raise ValueError("a candidate has no reviewer decision")
        if self.reviewer is not None and self.reviewer == self.author:
            raise ValueError("authors cannot review their own record")
        return self


class _VersionedRecord(_Frozen):
    revision: int = Field(ge=1, le=10_000)
    supersedes: int | None = Field(default=None, ge=1)
    synthetic: bool
    sources: tuple[SourceReference, ...] = Field(max_length=20)
    limitations: tuple[NoteText, ...] = Field(default=(), max_length=20)
    review: Review
    content_digest: Sha256

    @model_validator(mode="after")
    def check_revision_link(self) -> Self:
        expected = None if self.revision == 1 else self.revision - 1
        if self.supersedes != expected:
            raise ValueError("supersedes must name the immediately preceding revision")
        return self

    def computed_digest(self) -> str:
        return content_digest(self)

    @property
    def record_id(self) -> str:
        raise NotImplementedError


class ProfileVersion(_VersionedRecord):
    record_format: Literal["cdos.catalog.profile/v1"] = PROFILE_RECORD_FORMAT
    profile_id: RecordId
    vendor: ShortText
    product: ShortText
    product_versions: SortedUnique = Field(min_length=1, max_length=50)
    editions: SortedUnique = Field(min_length=1, max_length=20)
    event_family: EventFamily
    native_event_type: ShortText
    native_format: NativeFormat
    cadence: Cadence
    documented_conditions: tuple[NoteText, ...] = Field(default=(), max_length=20)
    fields: tuple[NativeField, ...] = Field(max_length=200)

    @property
    def record_id(self) -> str:
        return self.profile_id

    @model_validator(mode="after")
    def check_fields(self) -> Self:
        paths = [field.path for field in self.fields]
        if len(paths) != len(set(paths)):
            raise ValueError("native field paths must be unique")
        unknown = {e for field in self.fields for e in field.editions} - set(self.editions)
        if unknown:
            raise ValueError("field editions must be declared on the profile")
        by_path = {field.path: field for field in self.fields}
        for field in self.fields:
            if field.applicability_rule is not None:
                check_rule(field.path, field.applicability_rule, by_path)
        return self

    def fields_for(self, product_version: str, edition: str) -> tuple[NativeField, ...]:
        """Return fields documented for an exact product version and edition."""
        if product_version not in self.product_versions or edition not in self.editions:
            raise CatalogError(
                CatalogErrorCode.UNSUPPORTED_VERSION,
                f"{self.profile_id} r{self.revision} does not document that version/edition",
            )
        return tuple(f for f in self.fields if not f.editions or edition in f.editions)


class TargetSchema(_Frozen):
    name: Literal["ocsf"]
    version: Annotated[str, Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")]
    artifact_commit: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
    class_ref: ShortText


class Transform(StrEnum):
    DIRECT = "direct"
    TYPE_CONVERSION = "type_conversion"
    ENUM_TRANSLATION = "enum_translation"
    TIME_NORMALIZATION = "time_normalization"
    IP_VALIDATION = "ip_validation"


ConstantValue = StrictBool | StrictInt | StrictStr


class EnumEntry(_Frozen):
    """One native enum value and the target value it projects to (ENG-013)."""

    native: Annotated[str, Field(min_length=1, max_length=200)]
    target: StrictInt | StrictStr


class ConstantAssignment(_Frozen):
    """A fixed target value declared by the mapping, never derived from native content."""

    target_attribute: ShortText
    value: ConstantValue


class FieldMapping(_Frozen):
    native_path: str = Field(pattern=_PATH_PATTERN)
    target_attribute: ShortText
    transform: Transform
    semantic_loss: NoteText | None = None
    enum_map: tuple[EnumEntry, ...] = Field(default=(), max_length=100)
    """Closed native-to-target table; required for, and only for, enum_translation."""

    @model_validator(mode="after")
    def check_enum_map(self) -> Self:
        if (self.transform is Transform.ENUM_TRANSLATION) != bool(self.enum_map):
            raise ValueError("enum_map is required for, and only for, enum_translation")
        natives = [entry.native for entry in self.enum_map]
        if natives != sorted(set(natives)):
            raise ValueError("enum_map native values must be unique and sorted")
        return self


class MappingVersion(_VersionedRecord):
    record_format: Literal["cdos.catalog.mapping/v1"] = MAPPING_RECORD_FORMAT
    mapping_id: RecordId
    profile_id: RecordId
    profile_revision: int = Field(ge=1)
    target_schema: TargetSchema
    field_mappings: tuple[FieldMapping, ...] = Field(max_length=200)
    unmapped_native_paths: SortedUnique = ()
    constants: tuple[ConstantAssignment, ...] = Field(default=(), max_length=50)
    ocsf_profiles: SortedUnique = Field(default=(), max_length=10)
    """OCSF profiles the mapped event declares in ``metadata.profiles`` (ENG-031).

    Empty means the mapping declares none; it is then omitted from the canonical content so
    revisions written before this field existed keep their digests.
    """

    @model_serializer(mode="wrap")
    def _omit_empty_profiles(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """Omit an empty profile list so revisions written before ENG-031 dump byte-identically
        and keep their content digests."""
        data: dict[str, Any] = handler(self)
        if not self.ocsf_profiles:
            data.pop("ocsf_profiles", None)
        return data

    @property
    def record_id(self) -> str:
        return self.mapping_id

    @model_validator(mode="after")
    def check_mappings(self) -> Self:
        mapped = [m.native_path for m in self.field_mappings]
        if len(mapped) != len(set(mapped)):
            raise ValueError("a native path may be mapped only once")
        if set(mapped) & set(self.unmapped_native_paths):
            raise ValueError("a native path cannot be both mapped and unmapped")
        targets = [m.target_attribute for m in self.field_mappings]
        targets += [c.target_attribute for c in self.constants]
        if len(targets) != len(set(targets)):
            raise ValueError("a target attribute may be assigned only once")
        return self


CatalogRecord = ProfileVersion | MappingVersion


def canonical_bytes(record: _VersionedRecord) -> bytes:
    """Deterministic JSON of every field except ``content_digest``."""
    payload = record.model_dump(mode="json", exclude={"content_digest"})
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def content_digest(record: _VersionedRecord) -> str:
    return hashlib.sha256(canonical_bytes(record)).hexdigest()


def seal[R: (ProfileVersion, MappingVersion)](record: R) -> R:
    """Return a copy whose ``content_digest`` matches its content."""
    return record.model_copy(update={"content_digest": content_digest(record)})
