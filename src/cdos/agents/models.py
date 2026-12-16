"""Typed, immutable tool, skill and agent definitions (ENG-033; AGT-001, AI-005).

Every lifecycle step creates a new revision sealed with a SHA-256 content digest. Free-text
fields (``description``, ``purpose``) are inert: no validation or authorization code reads them.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date
from enum import StrEnum
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from cdos.connectors.capabilities import (
    FieldName,
    Identifier,
    QueryOperation,
    VersionLabel,
    VersionRef,
)
from cdos.connectors.limits import P1_MAX_RESULT_BYTES, P1_MAX_SAMPLE_ROWS

InertText = Annotated[str, StringConstraints(min_length=1, max_length=1000)]
ActorId = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,199}$", max_length=200)
]
TenantId = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,199}$", max_length=200)
]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]

# Contract-level P1 agent ceilings chosen for ENG-033 (not measured capacity). Rows and bytes
# reuse the ENG-006 query ceilings so an agent budget can never exceed one bounded query.
P1_MAX_AGENT_STEPS = 20
P1_MAX_AGENT_TOOL_CALLS = 10
P1_MAX_AGENT_ROWS = P1_MAX_SAMPLE_ROWS
P1_MAX_AGENT_BYTES = P1_MAX_RESULT_BYTES


class DefinitionKind(StrEnum):
    TOOL = "tool"
    SKILL = "skill"
    AGENT = "agent"


class SideEffectClass(StrEnum):
    NONE = "none"
    READ = "read"
    NOTIFY = "notify"
    CONTAIN = "contain"
    REMEDIATE = "remediate"


P1_PUBLISHABLE_SIDE_EFFECTS = frozenset({SideEffectClass.NONE, SideEffectClass.READ})


class DataClassification(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


CLASSIFICATION_RANK: dict[DataClassification, int] = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.RESTRICTED: 3,
}


class RiskTier(StrEnum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"


class ReviewStatus(StrEnum):
    DRAFT = "draft"
    VALIDATED = "validated"
    APPROVED = "approved"
    RETIRED = "retired"


class DefinitionRef(BaseModel):
    """Version-pinned reference to a definition of a known kind."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    definition_id: Identifier
    version: VersionLabel


class Review(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    status: ReviewStatus = ReviewStatus.DRAFT
    author: ActorId
    validated_by: ActorId | None = None
    reviewer: ActorId | None = None
    decided_on: date | None = None


class Budget(BaseModel):
    """Declared per-run budget. Values above the P1 ceilings are representable so that
    publish-time validation can reject them with a stable code."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_steps: int = Field(ge=1, le=1_000_000)
    max_tool_calls: int = Field(ge=1, le=1_000_000)
    max_rows: int = Field(ge=0, le=10**12)
    max_bytes: int = Field(ge=1, le=10**15)

    def within_p1(self) -> bool:
        return (
            self.max_steps <= P1_MAX_AGENT_STEPS
            and self.max_tool_calls <= P1_MAX_AGENT_TOOL_CALLS
            and self.max_rows <= P1_MAX_AGENT_ROWS
            and self.max_bytes <= P1_MAX_AGENT_BYTES
        )


class _Definition(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    definition_id: Identifier
    version: VersionLabel
    owner_id: ActorId
    description: InertText
    revision: int = Field(default=1, ge=1)
    supersedes: int | None = None
    review: Review
    content_digest: Sha256

    @model_validator(mode="after")
    def _revision_link(self) -> Self:
        expected = None if self.revision == 1 else self.revision - 1
        if self.supersedes != expected:
            raise ValueError("supersedes must name the immediately preceding revision")
        return self

    @property
    def ref(self) -> DefinitionRef:
        return DefinitionRef(definition_id=self.definition_id, version=self.version)


class ToolDefinition(_Definition):
    """A narrow typed tool bound to one read-only ENG-006 capability operation."""

    kind: Literal[DefinitionKind.TOOL] = DefinitionKind.TOOL
    input_schema: VersionRef
    output_schema: VersionRef
    connector_id: Identifier
    capability_version: VersionLabel
    operation: QueryOperation
    side_effect: SideEffectClass
    readable_fields: frozenset[FieldName] = Field(min_length=1)
    max_classification: DataClassification


class SkillDefinition(_Definition):
    """A versioned unit of expertise: required data, permitted tools and required evidence."""

    kind: Literal[DefinitionKind.SKILL] = DefinitionKind.SKILL
    purpose: InertText
    required_event_families: frozenset[Identifier] = Field(min_length=1)
    required_fields: frozenset[FieldName] = Field(min_length=1)
    tool_refs: frozenset[DefinitionRef] = Field(min_length=1)
    evidence_requirements: frozenset[Identifier] = Field(min_length=1)


class AgentDefinition(_Definition):
    """A non-human role definition with no inherent authority beyond its approved scope."""

    kind: Literal[DefinitionKind.AGENT] = DefinitionKind.AGENT
    role: Identifier
    purpose: InertText
    skill_refs: frozenset[DefinitionRef] = Field(min_length=1)
    tool_refs: frozenset[DefinitionRef] = Field(min_length=1)
    tenant_scope: frozenset[TenantId] = Field(min_length=1)
    budget: Budget
    approval_required_for: frozenset[SideEffectClass] = Field(default_factory=frozenset)
    evidence_requirements: frozenset[Identifier] = Field(min_length=1)
    risk_tier: RiskTier
    max_classification: DataClassification


type Definition = ToolDefinition | SkillDefinition | AgentDefinition


def _normalize(value: Any) -> Any:
    # All collection fields are sets, so list order carries no meaning and is sorted.
    if isinstance(value, dict):
        return {key: _normalize(item) for key, item in value.items()}
    if isinstance(value, list):
        items = [_normalize(item) for item in value]
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True))
    return value


def canonical_bytes(model: BaseModel, exclude: set[str] | None = None) -> bytes:
    payload = _normalize(model.model_dump(mode="json", exclude=exclude))
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def content_digest(record: _Definition) -> str:
    return hashlib.sha256(canonical_bytes(record, exclude={"content_digest"})).hexdigest()


def seal[D: _Definition](record: D) -> D:
    return record.model_copy(update={"content_digest": content_digest(record)})


def new_draft[D: (ToolDefinition, SkillDefinition, AgentDefinition)](
    model: type[D], author: str, **fields: Any
) -> D:
    """Build and seal a revision-1 draft authored by ``author``."""
    record = model.model_validate(
        {**fields, "review": Review(author=author), "content_digest": "0" * 64}
    )
    return seal(record)
