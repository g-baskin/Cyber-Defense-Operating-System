"""AI framework register and reviewed candidate mappings (ENG-029; AI-002, V17).

The register is metadata only: framework, edition, status (final/draft/community), release date,
official URL and an identifier pattern. No framework text is stored. ``link_only`` entries (for
example ISO/IEC 42001) carry no identifiers and cannot be mapped. A mapping states that an AI
evidence type is *relevant to* a framework identifier; it never states conformance, and the
assessment reports evidence status per identifier with no score. The mapping lifecycle and the
no-self-review rule reuse the ENG-010/ENG-039 catalog review pattern.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from datetime import date, datetime
from enum import StrEnum
from functools import cache
from importlib.resources import files
from typing import Annotated, Any, Final, Literal, Self
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from cdos.catalog.errors import CatalogError
from cdos.catalog.lifecycle import check_transition
from cdos.catalog.models import Review, ReviewStatus
from cdos.compliance.assessment import (
    DISCLAIMER,
    EvidenceInput,
    EvidenceStatus,
    NotAssessedReason,
)

REGISTER_FILE: Final = "ai-framework-register-1.0.0.json"
# Integrity pin for the packaged register (recompute and review when the register changes).
REGISTER_SHA256: Final = "c7ab4f0b78d6354a279f44310f233615192465f43fa4a7aa97d9d3cb979dac6c"
MAPPING_FILE: Final = "cdos-ai-evidence-frameworks-1.0.0.json"
# V17/G0-07: identifiers extracted from the digest-pinned official NIST PDFs
# (scripts/ai_framework_import.py); recompute and review when the catalog changes.
IDENTIFIERS_FILE: Final = "ai-framework-identifiers-1.0.0.json"
IDENTIFIERS_SHA256: Final = "c6de184db88e945b25c22c1b74370aee0fa69115b297a7510c0dbf156283808a"
CATALOG_SOURCE_HOSTS: Final = frozenset({"nvlpubs.nist.gov"})
_MAX_BYTES: Final = 256 * 1024
# Official publisher hosts only; anything else is rejected.
OFFICIAL_HOSTS: Final = frozenset(
    {
        "www.nist.gov",
        "doi.org",
        "csrc.nist.gov",
        "github.com",
        "atlas.mitre.org",
        "genai.owasp.org",
        "owasp.org",
        "www.iso.org",
    }
)
AI_ASSESSMENT_SCHEMA: Final = "cdos.ai-framework-evidence-status/1"

FrameworkId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{2,39}$")]
Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9.:()\-]{0,39}$")]
Text = Annotated[str, Field(min_length=10, max_length=600)]


class AIFrameworkErrorCode(StrEnum):
    REGISTER_INVALID = "register_invalid"
    DIGEST_MISMATCH = "digest_mismatch"
    UNKNOWN_FRAMEWORK = "unknown_framework"
    EDITION_NOT_PINNED = "edition_not_pinned"
    LINK_ONLY_FRAMEWORK = "link_only_framework"
    DRAFT_FRAMEWORK = "draft_framework"
    IDENTIFIER_INVALID = "identifier_invalid"
    IDENTIFIER_NOT_IN_CATALOG = "identifier_not_in_catalog"
    RECORD_INVALID = "record_invalid"
    SELF_REVIEW_DENIED = "self_review_denied"
    TRANSITION_DENIED = "transition_denied"
    CROSS_TENANT_EVIDENCE = "cross_tenant_evidence"
    DUPLICATE_EVIDENCE = "duplicate_evidence"


class AIFrameworkError(Exception):
    """Stable, machine-readable rejection; never echoes evidence content."""

    def __init__(self, code: AIFrameworkErrorCode, detail: str) -> None:
        super().__init__(f"{code.value}: {detail}")
        self.code = code


class FrameworkStatus(StrEnum):
    FINAL = "final"
    DRAFT = "draft"
    COMMUNITY = "community"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class FrameworkEntry(_Frozen):
    framework_id: FrameworkId
    title: str = Field(min_length=5, max_length=160)
    publisher: str = Field(min_length=2, max_length=80)
    edition: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")
    document_id: str = Field(min_length=2, max_length=60)
    status: FrameworkStatus
    released_on: date
    official_url: str = Field(max_length=300)
    handling: Literal["metadata_only", "link_only"]
    rights_note: str = Field(min_length=10, max_length=400)
    identifier_pattern: str | None = Field(default=None, max_length=120)

    @model_validator(mode="after")
    def _checks(self) -> Self:
        url = urlsplit(self.official_url)
        if url.scheme != "https" or url.hostname not in OFFICIAL_HOSTS or url.username:
            raise ValueError("official_url must be https on an official publisher host")
        if (self.handling == "link_only") != (self.identifier_pattern is None):
            raise ValueError("link-only entries carry no identifier pattern; others need one")
        if self.identifier_pattern is not None:
            if not (
                self.identifier_pattern.startswith("^") and self.identifier_pattern.endswith("$")
            ):
                raise ValueError("identifier pattern must be anchored")
            re.compile(self.identifier_pattern)
        return self

    def accepts(self, identifier: str) -> bool:
        return self.identifier_pattern is not None and bool(
            re.fullmatch(self.identifier_pattern, identifier)
        )


class FrameworkRegister(_Frozen):
    schema_: Literal["cdos.ai-framework-register/1"] = Field(alias="schema")
    register_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    retrieved_on: date
    entries: tuple[FrameworkEntry, ...] = Field(min_length=1, max_length=50)

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    @model_validator(mode="after")
    def _unique(self) -> Self:
        ids = [e.framework_id for e in self.entries]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate framework_id")
        if any(e.released_on > self.retrieved_on for e in self.entries):
            raise ValueError("release date after retrieval date")
        return self

    def get(self, framework_id: str) -> FrameworkEntry:
        for entry in self.entries:
            if entry.framework_id == framework_id:
                return entry
        raise AIFrameworkError(AIFrameworkErrorCode.UNKNOWN_FRAMEWORK, framework_id)


def parse_register(raw: bytes) -> FrameworkRegister:
    if len(raw) > _MAX_BYTES:
        raise AIFrameworkError(AIFrameworkErrorCode.REGISTER_INVALID, "register too large")
    try:
        return FrameworkRegister.model_validate_json(raw)
    except ValidationError as exc:
        raise AIFrameworkError(
            AIFrameworkErrorCode.REGISTER_INVALID, f"{exc.error_count()} validation error(s)"
        ) from None


@cache
def load_framework_register() -> FrameworkRegister:
    raw = files("cdos.ai_assurance").joinpath("data", REGISTER_FILE).read_bytes()
    if hashlib.sha256(raw).hexdigest() != REGISTER_SHA256:
        raise AIFrameworkError(AIFrameworkErrorCode.DIGEST_MISMATCH, REGISTER_FILE)
    return parse_register(raw)


# -- pinned identifier catalogs ------------------------------------------------------------


class Normalization(_Frozen):
    source_text: str = Field(min_length=1, max_length=40)
    identifier: Identifier
    reason: str = Field(min_length=5, max_length=80)


class IdentifierCatalog(_Frozen):
    framework_id: FrameworkId
    edition: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")
    document_id: str = Field(min_length=2, max_length=60)
    published: str = Field(pattern=r"^\d{4}-\d{2}$")
    doi: str = Field(max_length=120)
    source_url: str = Field(max_length=300)
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_bytes: int = Field(gt=0)
    identifier_kind: Literal["subcategory", "suggested_action"]
    retrieved_on: date
    rights_note: str = Field(min_length=10, max_length=400)
    extraction: str = Field(min_length=5, max_length=120)
    normalizations: tuple[Normalization, ...] = Field(default=(), max_length=20)
    identifier_count: int = Field(gt=0)
    identifiers: tuple[Identifier, ...] = Field(min_length=1, max_length=1000)

    @model_validator(mode="after")
    def _checks(self) -> Self:
        url = urlsplit(self.source_url)
        if url.scheme != "https" or url.hostname not in CATALOG_SOURCE_HOSTS or url.username:
            raise ValueError("source_url must be https on an official NIST host")
        if urlsplit(self.doi).hostname != "doi.org":
            raise ValueError("doi must be a doi.org link")
        if len(set(self.identifiers)) != len(self.identifiers):
            raise ValueError("duplicate identifier")
        if self.identifier_count != len(self.identifiers):
            raise ValueError("identifier_count does not match")
        return self


class IdentifierCatalogSet(_Frozen):
    schema_: Literal["cdos.ai-framework-identifiers/1"] = Field(alias="schema")
    catalog_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    catalogs: tuple[IdentifierCatalog, ...] = Field(min_length=1, max_length=20)

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    def for_framework(self, framework_id: str) -> IdentifierCatalog | None:
        return next((c for c in self.catalogs if c.framework_id == framework_id), None)


def parse_identifier_catalogs(
    raw: bytes, register: FrameworkRegister | None = None
) -> IdentifierCatalogSet:
    """Validate the catalog set against the register: same edition, final, pattern-conformant."""
    if len(raw) > _MAX_BYTES:
        raise AIFrameworkError(AIFrameworkErrorCode.REGISTER_INVALID, "catalog too large")
    try:
        catalogs = IdentifierCatalogSet.model_validate_json(raw)
    except ValidationError as exc:
        raise AIFrameworkError(
            AIFrameworkErrorCode.REGISTER_INVALID, f"{exc.error_count()} validation error(s)"
        ) from None
    reg = register or load_framework_register()
    seen: set[str] = set()
    for catalog in catalogs.catalogs:
        entry = reg.get(catalog.framework_id)
        if catalog.framework_id in seen or entry.edition != catalog.edition:
            raise AIFrameworkError(
                AIFrameworkErrorCode.EDITION_NOT_PINNED, f"{catalog.framework_id} {catalog.edition}"
            )
        seen.add(catalog.framework_id)
        if entry.status is not FrameworkStatus.FINAL or entry.handling != "metadata_only":
            raise AIFrameworkError(AIFrameworkErrorCode.REGISTER_INVALID, catalog.framework_id)
        if catalog.retrieved_on < entry.released_on:
            raise AIFrameworkError(
                AIFrameworkErrorCode.REGISTER_INVALID, "retrieved before release"
            )
        bad = [i for i in catalog.identifiers if not entry.accepts(i)]
        if bad:
            raise AIFrameworkError(AIFrameworkErrorCode.IDENTIFIER_INVALID, bad[0])
    return catalogs


@cache
def load_identifier_catalogs() -> IdentifierCatalogSet:
    raw = files("cdos.ai_assurance").joinpath("data", IDENTIFIERS_FILE).read_bytes()
    if hashlib.sha256(raw).hexdigest() != IDENTIFIERS_SHA256:
        raise AIFrameworkError(AIFrameworkErrorCode.DIGEST_MISMATCH, IDENTIFIERS_FILE)
    return parse_identifier_catalogs(raw)


# -- candidate mapping ---------------------------------------------------------------------


class AIEvidenceType(StrEnum):
    AI_INVENTORY_SNAPSHOT = "ai_inventory_snapshot"
    AI_OWNER_RECORD = "ai_owner_record"
    AI_RISK_TIER_RECORD = "ai_risk_tier_record"
    AI_UNKNOWN_STATE_RECORD = "ai_unknown_state_record"
    AI_EVALUATION_RECORD = "ai_evaluation_record"
    AI_PROVIDER_RECORD = "ai_provider_record"
    AI_MEMORY_STORE_RECORD = "ai_memory_store_record"
    AI_MODEL_DISABLED_POLICY_TEST = "ai_model_disabled_policy_test"
    AI_EVIDENCE_MINIMIZATION_TEST = "ai_evidence_minimization_test"


class FrameworkRef(_Frozen):
    framework_id: FrameworkId
    identifier: Identifier

    @property
    def key(self) -> str:
        return f"{self.framework_id}:{self.identifier}"


class AIMappingEntry(_Frozen):
    entry_id: str = Field(pattern=r"^m-\d{3}$")
    evidence_type: AIEvidenceType
    refs: tuple[FrameworkRef, ...] = Field(min_length=1, max_length=20)
    rationale: Text
    applicability_note: Text

    @model_validator(mode="after")
    def _unique(self) -> Self:
        if len({r.key for r in self.refs}) != len(self.refs):
            raise ValueError(f"{self.entry_id}: duplicate reference")
        return self


class AIFrameworkMappingSet(_Frozen):
    schema_: Literal["cdos.ai-framework-mapping/1"] = Field(alias="schema")
    mapping_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    revision: int = Field(ge=1, le=10_000)
    supersedes: int | None = Field(default=None, ge=1)
    synthetic: Literal[True]
    frameworks: dict[FrameworkId, str] = Field(min_length=1)
    entries: tuple[AIMappingEntry, ...] = Field(min_length=1, max_length=200)
    review: Review
    content_digest: str = Field(pattern=r"^[0-9a-f]{64}$")

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    @model_validator(mode="after")
    def _structure(self) -> Self:
        if self.supersedes != (None if self.revision == 1 else self.revision - 1):
            raise ValueError("supersedes must name the previous revision")
        if len({e.entry_id for e in self.entries}) != len(self.entries):
            raise ValueError("duplicate entry_id")
        for entry in self.entries:
            for ref in entry.refs:
                if ref.framework_id not in self.frameworks:
                    raise ValueError(f"{entry.entry_id}: framework {ref.framework_id} not pinned")
        return self

    def refs(self) -> tuple[FrameworkRef, ...]:
        seen: dict[str, FrameworkRef] = {}
        for entry in self.entries:
            for ref in entry.refs:
                seen.setdefault(ref.key, ref)
        return tuple(seen[k] for k in sorted(seen))


def compute_mapping_digest(mapping: AIFrameworkMappingSet) -> str:
    body = mapping.model_dump(mode="json", by_alias=True, exclude={"content_digest"})
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def seal_mapping(mapping: AIFrameworkMappingSet) -> AIFrameworkMappingSet:
    return mapping.model_copy(update={"content_digest": compute_mapping_digest(mapping)})


def validate_ref(
    ref: FrameworkRef,
    register: FrameworkRegister,
    catalogs: IdentifierCatalogSet | None = None,
) -> None:
    entry = register.get(ref.framework_id)
    if entry.handling == "link_only":
        raise AIFrameworkError(AIFrameworkErrorCode.LINK_ONLY_FRAMEWORK, ref.framework_id)
    if entry.status is FrameworkStatus.DRAFT:
        raise AIFrameworkError(AIFrameworkErrorCode.DRAFT_FRAMEWORK, ref.framework_id)
    if not entry.accepts(ref.identifier):
        raise AIFrameworkError(AIFrameworkErrorCode.IDENTIFIER_INVALID, ref.key)
    catalog = catalogs.for_framework(ref.framework_id) if catalogs is not None else None
    # A pattern match is not enough where a pinned catalog exists: the ID must be published.
    if catalog is not None and ref.identifier not in catalog.identifiers:
        raise AIFrameworkError(AIFrameworkErrorCode.IDENTIFIER_NOT_IN_CATALOG, ref.key)


def validate_ai_mapping(
    mapping: AIFrameworkMappingSet,
    register: FrameworkRegister | None = None,
    catalogs: IdentifierCatalogSet | None = None,
) -> None:
    """Pinned editions, mappable (non-draft, non-link-only) frameworks, valid IDs, digest."""
    reg = register or load_framework_register()
    # The packaged catalogs apply to the packaged register only; tests may pass their own.
    cats = (
        catalogs
        if catalogs is not None
        else (load_identifier_catalogs() if register is None else None)
    )
    for framework_id, edition in mapping.frameworks.items():
        if reg.get(framework_id).edition != edition:
            raise AIFrameworkError(
                AIFrameworkErrorCode.EDITION_NOT_PINNED, f"{framework_id} {edition}"
            )
    for ref in mapping.refs():
        validate_ref(ref, reg, cats)
    if compute_mapping_digest(mapping) != mapping.content_digest:
        raise AIFrameworkError(
            AIFrameworkErrorCode.DIGEST_MISMATCH, f"{mapping.mapping_id} r{mapping.revision}"
        )


def parse_ai_mapping(
    raw: bytes, register: FrameworkRegister | None = None
) -> AIFrameworkMappingSet:
    if len(raw) > _MAX_BYTES:
        raise AIFrameworkError(AIFrameworkErrorCode.RECORD_INVALID, "mapping file too large")
    try:
        mapping = AIFrameworkMappingSet.model_validate_json(raw)
    except ValidationError as exc:
        raise AIFrameworkError(
            AIFrameworkErrorCode.RECORD_INVALID, f"{exc.error_count()} validation error(s)"
        ) from None
    validate_ai_mapping(mapping, register)
    return mapping


@cache
def load_candidate_ai_mapping() -> AIFrameworkMappingSet:
    """The packaged CDOS candidate mapping; not approved until an independent review decides."""
    return parse_ai_mapping(files("cdos.ai_assurance").joinpath("data", MAPPING_FILE).read_bytes())


def _decide(
    mapping: AIFrameworkMappingSet,
    status: ReviewStatus,
    reviewer: str,
    reviewed_on: date,
    note: str | None,
) -> AIFrameworkMappingSet:
    label = f"{mapping.mapping_id} r{mapping.revision}"
    validate_ai_mapping(mapping)
    try:
        check_transition(mapping.review.status, status, label)
    except CatalogError:
        raise AIFrameworkError(AIFrameworkErrorCode.TRANSITION_DENIED, label) from None
    if reviewer == mapping.review.author:
        raise AIFrameworkError(AIFrameworkErrorCode.SELF_REVIEW_DENIED, label)
    data = mapping.model_dump(mode="python", by_alias=True, exclude={"review", "supersedes"})
    data.update(
        revision=mapping.revision + 1,
        supersedes=mapping.revision,
        review=Review(
            status=status,
            author=mapping.review.author,
            reviewer=reviewer,
            reviewed_on=reviewed_on,
            decision_note=note,
        ),
        content_digest="0" * 64,
    )
    return seal_mapping(AIFrameworkMappingSet.model_validate(data))


def approve_ai_mapping(
    mapping: AIFrameworkMappingSet, reviewer: str, reviewed_on: date, note: str | None = None
) -> AIFrameworkMappingSet:
    """Approval records review of the mapping, never conformance with any framework."""
    return _decide(mapping, ReviewStatus.APPROVED, reviewer, reviewed_on, note)


def reject_ai_mapping(
    mapping: AIFrameworkMappingSet, reviewer: str, reviewed_on: date, note: str | None = None
) -> AIFrameworkMappingSet:
    return _decide(mapping, ReviewStatus.REJECTED, reviewer, reviewed_on, note)


# -- assessment (evidence status per identifier; no score) ----------------------------------


class FrameworkRefStatus(_Frozen):
    ref: FrameworkRef
    framework_status: FrameworkStatus
    status: EvidenceStatus
    evidence_ids: tuple[str, ...] = ()
    expected_evidence_types: tuple[AIEvidenceType, ...] = ()
    mapping_entry_ids: tuple[str, ...] = ()
    not_assessed_reason: NotAssessedReason | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.status is EvidenceStatus.EVIDENCE_PRESENT) != bool(self.evidence_ids):
            raise ValueError("evidence_present requires evidence and only it carries evidence")
        if (self.status is EvidenceStatus.NOT_ASSESSED) != (self.not_assessed_reason is not None):
            raise ValueError("not_assessed requires a reason and only it carries one")
        return self


class AIFrameworkEvidenceReport(_Frozen):
    schema_: Literal["cdos.ai-framework-evidence-status/1"] = Field(
        default=AI_ASSESSMENT_SCHEMA, alias="schema"
    )
    tenant_id: str
    evaluated_at: datetime
    mapping_id: str
    mapping_version: str
    mapping_revision: int
    mapping_review_status: ReviewStatus
    mapping_eligible: bool
    mapping_digest: str
    register_version: str
    frameworks: dict[str, str]
    results: tuple[FrameworkRefStatus, ...]
    unmapped_evidence_ids: tuple[str, ...]
    disclaimer: str = DISCLAIMER

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)


def assess_ai_framework_evidence(
    mapping: AIFrameworkMappingSet,
    tenant_id: str,
    evidence: Iterable[EvidenceInput],
    evaluated_at: datetime,
    *,
    allow_candidate: bool = False,
) -> AIFrameworkEvidenceReport:
    """Per-identifier evidence status for one tenant. Deterministic; no score or roll-up.

    Only an approved mapping determines status unless ``allow_candidate`` is set; other
    mappings report every identifier as ``not_assessed`` (``mapping_not_eligible``).
    """
    register = load_framework_register()
    validate_ai_mapping(mapping, register)
    if evaluated_at.tzinfo is None:
        raise AIFrameworkError(AIFrameworkErrorCode.RECORD_INVALID, "evaluated_at must be aware")
    mstatus = mapping.review.status
    eligible = mstatus is ReviewStatus.APPROVED or (
        allow_candidate and mstatus is ReviewStatus.CANDIDATE
    )
    records = tuple(evidence)
    ids = [r.evidence_id for r in records]
    if len(set(ids)) != len(ids):
        raise AIFrameworkError(AIFrameworkErrorCode.DUPLICATE_EVIDENCE, "duplicate evidence_id")
    if any(r.tenant_id != tenant_id for r in records):
        raise AIFrameworkError(
            AIFrameworkErrorCode.CROSS_TENANT_EVIDENCE, "evidence outside tenant"
        )
    by_type: dict[str, list[str]] = {}
    for r in records:
        by_type.setdefault(r.evidence_type, []).append(r.evidence_id)
    mapped_types = {e.evidence_type.value for e in mapping.entries}
    results: list[FrameworkRefStatus] = []
    for ref in mapping.refs():
        entries = [e for e in mapping.entries if any(r.key == ref.key for r in e.refs)]
        types = tuple(sorted({e.evidence_type for e in entries}))
        common: dict[str, Any] = {
            "ref": ref,
            "framework_status": register.get(ref.framework_id).status,
            "expected_evidence_types": types,
            "mapping_entry_ids": tuple(e.entry_id for e in entries),
        }
        if not eligible:
            results.append(
                FrameworkRefStatus(
                    **common,
                    status=EvidenceStatus.NOT_ASSESSED,
                    not_assessed_reason=NotAssessedReason.MAPPING_NOT_ELIGIBLE,
                )
            )
            continue
        found = sorted(i for t in types for i in by_type.get(t.value, ()))
        results.append(
            FrameworkRefStatus(
                **common,
                status=EvidenceStatus.EVIDENCE_PRESENT
                if found
                else EvidenceStatus.EVIDENCE_MISSING,
                evidence_ids=tuple(found),
            )
        )
    return AIFrameworkEvidenceReport(
        tenant_id=tenant_id,
        evaluated_at=evaluated_at,
        mapping_id=mapping.mapping_id,
        mapping_version=mapping.version,
        mapping_revision=mapping.revision,
        mapping_review_status=mstatus,
        mapping_eligible=eligible,
        mapping_digest=mapping.content_digest,
        register_version=register.register_version,
        frameworks=dict(mapping.frameworks),
        results=tuple(results),
        unmapped_evidence_ids=tuple(
            sorted(r.evidence_id for r in records if r.evidence_type not in mapped_types)
        ),
    )
