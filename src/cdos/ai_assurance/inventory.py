"""Versioned AI inventory records (ENG-029; AI-001, AI-004; A01-A03).

Each AI asset (system, use case, provider, model, memory/retrieval store, evaluation) has a
stable tenant-scoped ID and an append-only chain of immutable versions. Unknown values are
explicit: a missing owner, purpose or data classes, an unassessed risk tier or an ``unknown``/
``shadow`` inventory state is recorded, never inferred. Records hold governance metadata only:
prompts, model outputs, secrets and reasoning traces are rejected by schema (AI-004).
"""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

from cdos.ai_assurance.models import LifecycleState

Label = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.:-]{0,99}$", max_length=100)]
DisplayName = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,119}$", max_length=120)
]
# One bounded line stating intent; not a prompt, instruction template or output.
Purpose = Annotated[
    str, StringConstraints(pattern=r"^[^\r\n\t]{1,300}$", min_length=1, max_length=300)
]
EvidenceLabel = Annotated[
    str, StringConstraints(pattern=r"^evidence:[a-z0-9][a-z0-9_.:-]{0,118}$", max_length=128)
]
DefinitionId = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,199}$", max_length=200)
]

MAX_PAGE_SIZE = 100
MAX_RELATIONS = 20
MAX_REFERENCES = 20
SENSITIVE_FIELD_MESSAGE = "sensitive_field_rejected"

# AI-004: key names that would carry prompt/output content, private reasoning or secrets. Matched
# case-insensitively anywhere in a declaration, independent of ``extra="forbid"``.
FORBIDDEN_FIELD_NAMES = frozenset(
    {
        "prompt",
        "prompts",
        "raw_prompt",
        "system_prompt",
        "user_prompt",
        "instructions",
        "messages",
        "input_text",
        "output",
        "outputs",
        "output_text",
        "completion",
        "response_text",
        "model_output",
        "chain_of_thought",
        "reasoning",
        "reasoning_trace",
        "thoughts",
        "scratchpad",
        "secret",
        "secrets",
        "api_key",
        "password",
        "token",
        "access_token",
        "credential",
        "credentials",
        "private_key",
        "connection_string",
    }
)


def find_forbidden_keys(value: Any, depth: int = 0) -> bool:
    """True when any mapping key at any depth names forbidden sensitive content."""
    if depth > 8:
        return True
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and key.strip().lower() in FORBIDDEN_FIELD_NAMES:
                return True
            if find_forbidden_keys(item, depth + 1):
                return True
    elif isinstance(value, list | tuple):
        return any(find_forbidden_keys(item, depth + 1) for item in value)
    return False


class AssetKind(StrEnum):
    AI_SYSTEM = "ai_system"
    USE_CASE = "use_case"
    PROVIDER = "provider"
    MODEL = "model"
    MEMORY_STORE = "memory_store"
    EVALUATION = "evaluation"


class InventoryState(StrEnum):
    """``declared`` = governed record; ``unknown`` = unresolved identity/attributes;
    ``shadow`` = use reported outside governance. Unknown and shadow are unresolved risk,
    neither approved nor prohibited."""

    DECLARED = "declared"
    UNKNOWN = "unknown"
    SHADOW = "shadow"


class RiskTier(StrEnum):
    NOT_ASSESSED = "not_assessed"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"


class DataClass(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"
    PERSONAL_DATA = "personal_data"
    SECURITY_TELEMETRY = "security_telemetry"
    SOURCE_CODE = "source_code"
    REGULATED_FINANCIAL = "regulated_financial"


class UnknownField(StrEnum):
    """Explicit unknowns. The first four are derived; the rest may be declared."""

    OWNER = "owner"
    PURPOSE = "purpose"
    DATA_CLASSES = "data_classes"
    RISK_TIER = "risk_tier"
    PROVIDER = "provider"
    MODEL_REVISION = "model_revision"
    TRAINING_DATA = "training_data"
    REGION = "region"
    DEPLOYMENT = "deployment"
    TOOLS = "tools"
    MEMORY_SOURCES = "memory_sources"
    EVALUATION = "evaluation"


DERIVED_UNKNOWNS = frozenset(
    {UnknownField.OWNER, UnknownField.PURPOSE, UnknownField.DATA_CLASSES, UnknownField.RISK_TIER}
)


class RelationType(StrEnum):
    PART_OF = "part_of"
    USES_MODEL = "uses_model"
    USES_PROVIDER = "uses_provider"
    PROVIDED_BY = "provided_by"
    USES_MEMORY = "uses_memory"
    EVALUATES = "evaluates"


# (source kind, relation) -> permitted target kinds.
ALLOWED_RELATIONS: dict[tuple[AssetKind, RelationType], frozenset[AssetKind]] = {
    (AssetKind.USE_CASE, RelationType.PART_OF): frozenset({AssetKind.AI_SYSTEM}),
    (AssetKind.USE_CASE, RelationType.USES_MODEL): frozenset({AssetKind.MODEL}),
    (AssetKind.USE_CASE, RelationType.USES_MEMORY): frozenset({AssetKind.MEMORY_STORE}),
    (AssetKind.AI_SYSTEM, RelationType.USES_MODEL): frozenset({AssetKind.MODEL}),
    (AssetKind.AI_SYSTEM, RelationType.USES_PROVIDER): frozenset({AssetKind.PROVIDER}),
    (AssetKind.AI_SYSTEM, RelationType.USES_MEMORY): frozenset({AssetKind.MEMORY_STORE}),
    (AssetKind.MODEL, RelationType.PROVIDED_BY): frozenset({AssetKind.PROVIDER}),
    (AssetKind.MEMORY_STORE, RelationType.USES_MODEL): frozenset({AssetKind.MODEL}),
    (AssetKind.EVALUATION, RelationType.EVALUATES): frozenset(
        {AssetKind.AI_SYSTEM, AssetKind.USE_CASE, AssetKind.MODEL, AssetKind.MEMORY_STORE}
    ),
}


class AIInventoryErrorCode(StrEnum):
    ASSET_NOT_FOUND = "asset_not_found"
    TARGET_NOT_FOUND = "target_not_found"
    RELATION_NOT_ALLOWED = "relation_not_allowed"
    KIND_MISMATCH = "kind_mismatch"
    VERSION_CONFLICT = "version_conflict"
    UNRESOLVED_REGISTRY_REFERENCE = "unresolved_registry_reference"
    REGISTRY_REFERENCE_NOT_ALLOWED = "registry_reference_not_allowed"
    SENSITIVE_FIELD_REJECTED = "sensitive_field_rejected"
    INVALID_DECLARATION = "invalid_declaration"
    DECLARED_REQUIRES_OWNER = "declared_requires_owner"
    NO_CHANGE = "no_change"


class AIInventoryError(ValueError):
    """Fixed, redacted rejection; never echoes caller input or another tenant's data."""

    def __init__(self, code: AIInventoryErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


# -- kind-specific attributes (typed, closed vocabularies; no free text) ----------------------


class AISystemAttributes(_Frozen):
    kind: Literal["ai_system"] = "ai_system"
    deployment: Literal["internal", "external_facing", "vendor_embedded", "unknown"] = "unknown"
    regions: frozenset[Label] = Field(default_factory=frozenset, max_length=10)


class UseCaseAttributes(_Frozen):
    kind: Literal["use_case"] = "use_case"
    human_role: Literal["decision_support", "human_approval", "autonomous", "unknown"] = "unknown"
    consequence: Literal["low", "moderate", "high", "unknown"] = "unknown"


class ProviderAttributes(_Frozen):
    kind: Literal["provider"] = "provider"
    provider_type: Literal["external_api", "self_hosted", "vendor_embedded", "unknown"] = "unknown"
    terms_reviewed: bool = False


class ModelAttributes(_Frozen):
    kind: Literal["model"] = "model"
    model_family: Label | None = None
    revision: Label | None = None
    hosting: Literal["external_api", "self_hosted", "vendor_embedded", "unknown"] = "unknown"


class MemoryStoreAttributes(_Frozen):
    kind: Literal["memory_store"] = "memory_store"
    store_type: Literal["vector_index", "document_store", "key_value", "unknown"] = "unknown"
    retention_days: int | None = Field(default=None, ge=1, le=3650)


class EvaluationAttributes(_Frozen):
    kind: Literal["evaluation"] = "evaluation"
    evaluation_status: Literal["planned", "completed", "failed", "blocked"] = "planned"
    suite_version: Label | None = None
    evidence_ref: EvidenceLabel | None = None


Attributes = Annotated[
    AISystemAttributes
    | UseCaseAttributes
    | ProviderAttributes
    | ModelAttributes
    | MemoryStoreAttributes
    | EvaluationAttributes,
    Field(discriminator="kind"),
]


class Relation(_Frozen):
    relation: RelationType
    target_asset_id: UUID


class AIAssetDeclaration(_Frozen):
    """Caller-supplied content of one version; tenant, IDs, version and actor are server-derived."""

    kind: AssetKind
    display_name: DisplayName
    inventory_state: InventoryState = InventoryState.UNKNOWN
    owner_ref: Label | None = None
    purpose: Purpose | None = None
    data_classes: frozenset[DataClass] = Field(default_factory=frozenset)
    risk_tier: RiskTier = RiskTier.NOT_ASSESSED
    lifecycle: LifecycleState = LifecycleState.UNKNOWN
    declared_unknowns: frozenset[UnknownField] = Field(default_factory=frozenset)
    attributes: Attributes
    relations: tuple[Relation, ...] = Field(default=(), max_length=MAX_RELATIONS)
    # ENG-033 registry references (definition IDs); allowed on AI systems and use cases only.
    agent_definition_ids: frozenset[DefinitionId] = Field(
        default_factory=frozenset, max_length=MAX_REFERENCES
    )
    tool_definition_ids: frozenset[DefinitionId] = Field(
        default_factory=frozenset, max_length=MAX_REFERENCES
    )

    @model_validator(mode="before")
    @classmethod
    def _reject_sensitive(cls, data: Any) -> Any:
        if find_forbidden_keys(data):
            raise ValueError(SENSITIVE_FIELD_MESSAGE)
        return data

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.attributes.kind != self.kind.value:
            raise ValueError("attributes do not match kind")
        if self.declared_unknowns & DERIVED_UNKNOWNS:
            raise ValueError("owner/purpose/data_classes/risk_tier unknowns are derived")
        if len({(r.relation, r.target_asset_id) for r in self.relations}) != len(self.relations):
            raise ValueError("duplicate relation")
        return self

    def unknowns(self) -> tuple[UnknownField, ...]:
        derived: set[UnknownField] = set(self.declared_unknowns)
        if self.owner_ref is None:
            derived.add(UnknownField.OWNER)
        if self.purpose is None:
            derived.add(UnknownField.PURPOSE)
        if not self.data_classes:
            derived.add(UnknownField.DATA_CLASSES)
        if self.risk_tier is RiskTier.NOT_ASSESSED:
            derived.add(UnknownField.RISK_TIER)
        return tuple(sorted(derived))


class AIAssetVersion(_Frozen):
    """One immutable version. ``content_digest`` covers the declared content and relations."""

    tenant_id: UUID
    asset_id: UUID
    version: int = Field(ge=1)
    kind: AssetKind
    display_name: DisplayName
    inventory_state: InventoryState
    owner_ref: Label | None
    purpose: Purpose | None
    data_classes: tuple[DataClass, ...]
    risk_tier: RiskTier
    lifecycle: LifecycleState
    unknowns: tuple[UnknownField, ...]
    attributes: dict[str, Any]
    relations: tuple[Relation, ...]
    agent_definition_ids: tuple[str, ...]
    tool_definition_ids: tuple[str, ...]
    recorded_by: UUID
    request_id: UUID
    recorded_at: AwareDatetime
    content_digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class AIAssetPage(_Frozen):
    items: tuple[AIAssetVersion, ...]
    next_after: UUID | None = None


def declaration_digest(declaration: AIAssetDeclaration) -> str:
    body = declaration.model_dump(mode="json")
    for key in ("data_classes", "declared_unknowns", "agent_definition_ids", "tool_definition_ids"):
        body[key] = sorted(body[key])
    if "regions" in body["attributes"]:
        body["attributes"]["regions"] = sorted(body["attributes"]["regions"])
    body["relations"] = sorted(
        body["relations"], key=lambda r: (r["relation"], r["target_asset_id"])
    )
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()
