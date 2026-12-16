"""Typed inventory records, closed status vocabularies and redacted error codes."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from cdos.connectors.capabilities import (
    Identifier,
    SourceFormat,
    SourceInventory,
    VersionLabel,
)

DisplayName = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,119}$", max_length=120)
]
EnvironmentLabel = Annotated[
    str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,39}$", max_length=40)
]
# Catalog profile identifiers (dotted); never a path or URL.
ProfileId = Annotated[
    str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.-]{0,99}$", max_length=100)
]
OwnerLabel = Annotated[
    str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.:-]{0,99}$", max_length=100)
]
# Opaque evidence reference; no free text, URLs or paths.
EvidenceRef = Annotated[
    str, StringConstraints(pattern=r"^evidence:[a-z0-9][a-z0-9_.:-]{0,118}$", max_length=128)
]

MAX_PAGE_SIZE = 100


class Eligibility(StrEnum):
    ELIGIBLE = "eligible"
    INELIGIBLE = "ineligible"
    UNKNOWN = "unknown"


class EligibilityReason(StrEnum):
    IN_AUTHORIZED_SCOPE = "in_authorized_scope"
    OUT_OF_SCOPE = "out_of_scope"
    PROFILE_NOT_APPLICABLE = "profile_not_applicable"
    AWAITING_REVIEW = "awaiting_review"
    IDENTITY_UNRESOLVED = "identity_unresolved"


ELIGIBILITY_REASONS: dict[Eligibility, frozenset[EligibilityReason]] = {
    Eligibility.ELIGIBLE: frozenset({EligibilityReason.IN_AUTHORIZED_SCOPE}),
    Eligibility.INELIGIBLE: frozenset(
        {EligibilityReason.OUT_OF_SCOPE, EligibilityReason.PROFILE_NOT_APPLICABLE}
    ),
    Eligibility.UNKNOWN: frozenset(
        {EligibilityReason.AWAITING_REVIEW, EligibilityReason.IDENTITY_UNRESOLVED}
    ),
}


class OwnerStatus(StrEnum):
    ASSIGNED = "assigned"
    UNASSIGNED = "unassigned"


class Resolution(StrEnum):
    RESOLVED = "resolved"
    AMBIGUOUS = "ambiguous"
    DUPLICATE_CANDIDATE = "duplicate_candidate"
    UNKNOWN = "unknown"


class Origin(StrEnum):
    DECLARED = "declared"
    DISCOVERED = "discovered"


class OwnerAction(StrEnum):
    ASSIGNED = "assigned"
    UNASSIGNED = "unassigned"


class InventoryErrorCode(StrEnum):
    SOURCE_NOT_FOUND = "source_not_found"
    OWNER_NOT_FOUND = "owner_not_found"
    OWNER_LABEL_TAKEN = "owner_label_taken"
    PROFILE_NOT_APPROVED = "profile_not_approved"
    PROFILE_NOT_BOUND = "profile_not_bound"
    CAPABILITY_UNSUPPORTED = "capability_unsupported"
    ENVIRONMENT_OUT_OF_SCOPE = "environment_out_of_scope"
    INVALID_TRANSITION = "invalid_transition"
    EVIDENCE_REQUIRED = "evidence_required"
    ELIGIBILITY_REQUIRES_RESOLUTION = "eligibility_requires_resolution"
    INVALID_REASON = "invalid_reason"
    FIXTURE_UNKNOWN = "fixture_unknown"
    ALREADY_REGISTERED = "already_registered"


class InventoryError(ValueError):
    """Fixed, redacted rejection; never echoes caller input, SQL or another tenant's data."""

    def __init__(self, code: InventoryErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class ProfileBinding(_Frozen):
    """Server-configured, reviewed statement that a connector capability serves a profile."""

    connector_id: Identifier
    profile_id: ProfileId


class InventoryScope(_Frozen):
    """Server-configured environments a tenant is authorized to inventory."""

    tenant_id: UUID
    environments: frozenset[EnvironmentLabel] = Field(min_length=1)


class SourceDeclaration(_Frozen):
    """Caller-supplied declared source; tenant is never accepted from the caller."""

    display_name: DisplayName
    connector_id: Identifier
    profile_id: ProfileId
    profile_revision: int = Field(ge=1)
    environment: EnvironmentLabel
    source_format: SourceFormat


class OwnerRecord(_Frozen):
    tenant_id: UUID
    owner_id: UUID
    owner_label: OwnerLabel
    created_at: AwareDatetime


class SourceRecord(_Frozen):
    tenant_id: UUID
    source_id: UUID
    display_name: DisplayName
    connector_id: Identifier
    capability_version: VersionLabel
    profile_id: ProfileId
    profile_revision: int = Field(ge=1)
    environment: EnvironmentLabel
    source_format: SourceFormat
    origin: Origin
    discovery_key: Identifier | None = None
    eligibility: Eligibility
    eligibility_reason: EligibilityReason
    owner_status: OwnerStatus
    owner_id: UUID | None = None
    resolution: Resolution
    resolution_evidence_ref: EvidenceRef | None = None
    row_version: int = Field(ge=1)
    created_at: AwareDatetime
    updated_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.owner_status is OwnerStatus.ASSIGNED) != (self.owner_id is not None):
            raise ValueError("owner status and owner reference disagree")
        if self.eligibility_reason not in ELIGIBILITY_REASONS[self.eligibility]:
            raise ValueError("eligibility reason does not match eligibility")
        if self.eligibility is Eligibility.ELIGIBLE and self.resolution is not Resolution.RESOLVED:
            raise ValueError("only resolved sources can be eligible")
        if (self.origin is Origin.DISCOVERED) != (self.discovery_key is not None):
            raise ValueError("discovery key is required exactly for discovered sources")
        return self


class OwnerHistoryEntry(_Frozen):
    tenant_id: UUID
    entry_id: UUID
    source_id: UUID
    sequence: int = Field(ge=1)
    action: OwnerAction
    owner_id: UUID | None = None
    actor_id: UUID
    request_id: UUID
    recorded_at: AwareDatetime

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.action is OwnerAction.ASSIGNED) != (self.owner_id is not None):
            raise ValueError("owner reference is required exactly for assignments")
        return self


class SourceFilter(_Frozen):
    """Bounded list filter: closed enumerations only, combined with AND; no free-form text."""

    eligibility: Eligibility | None = None
    owner_status: OwnerStatus | None = None
    resolution: Resolution | None = None
    source_format: SourceFormat | None = None


class SourcePage(_Frozen):
    items: tuple[SourceRecord, ...]
    next_after: UUID | None = None


@dataclass(frozen=True)
class QueryInventoryResult:
    """ENG-006 lookup plus completeness; ``truncated`` means partial, never verified absence."""

    inventory: SourceInventory
    exported: int
    truncated: bool


class SkippedCandidate(_Frozen):
    discovery_key: Identifier
    reason: InventoryErrorCode


class DiscoveryReport(_Frozen):
    fixture: str
    registered: tuple[SourceRecord, ...]
    skipped: tuple[SkippedCandidate, ...]


def display_name_key(display_name: str) -> str:
    """Collision key: case-folded with collapsed whitespace."""
    return " ".join(display_name.casefold().split())
