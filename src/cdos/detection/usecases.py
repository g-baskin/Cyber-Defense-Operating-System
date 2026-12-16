"""Independent detection use-case requirements (ENG-020; DET-001, KNOW-001; V12, V13, S10, S11).

A use case is a CDOS-authored, versioned, immutable statement of *what data a detection idea
needs*: ATT&CK technique IDs from the pinned 20.1 subset, the event families and semantic roles
it depends on (required versus helpful), the OCSF 1.10.0 class/attribute each role is expected
in, the minimum time quality and the platforms/environments where it applies.

It is a requirement, not a rule: it carries no query, threshold logic or analytic text, and a
packaged or approved use case is never evidence that a detection is configured, effective or
tested (ENG-022/ENG-038 keep those states separate). Approval needs a reviewer who is not the
author, and every decision appends a new revision.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import date
from enum import StrEnum
from functools import cache
from importlib.resources import files
from typing import Annotated, Final, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError, model_validator

from cdos.catalog.models import EventFamily, Review, ReviewStatus, SemanticRole
from cdos.knowledge.attack import (
    ATTACK_ENTERPRISE_VERSION,
    AttackKnowledge,
    InactiveTechniqueError,
    UnknownTechniqueError,
    load_attack_knowledge,
)
from cdos.schema.ocsf import OCSF_VERSION, OcsfSchema, load_ocsf_schema

LIBRARY_FORMAT: Final = "cdos.detection-usecases/1"
CANDIDATE_LIBRARY_FILE: Final = "cdos-detection-usecases-1.0.0.json"
_MAX_BYTES: Final = 512 * 1024

#: The OCSF class each implemented event family is normalized into (ENG-013, ENG-017).
FAMILY_OCSF_CLASS: Final[dict[EventFamily, str]] = {
    EventFamily.NETWORK_TRAFFIC: "network_activity",
    EventFamily.AUTHENTICATION: "authentication",
    EventFamily.CLOUD_AUDIT: "api_activity",
}


class UseCaseErrorCode(StrEnum):
    UNKNOWN_TECHNIQUE = "unknown_technique"
    INACTIVE_TECHNIQUE = "inactive_technique"
    UNSUPPORTED_ATTACK_VERSION = "unsupported_attack_version"
    UNSUPPORTED_OCSF_VERSION = "unsupported_ocsf_version"
    UNSUPPORTED_EVENT_FAMILY = "unsupported_event_family"
    UNKNOWN_OCSF_CLASS = "unknown_ocsf_class"
    INVALID_OCSF_ATTRIBUTE = "invalid_ocsf_attribute"
    INVALID_APPLICABILITY = "invalid_applicability"
    DIGEST_MISMATCH = "digest_mismatch"
    RECORD_INVALID = "record_invalid"
    SELF_REVIEW_DENIED = "self_review_denied"
    TRANSITION_DENIED = "transition_denied"


class UseCaseError(Exception):
    """Stable machine-readable rejection."""

    def __init__(self, code: UseCaseErrorCode, detail: str) -> None:
        super().__init__(f"{code.value}: {detail}")
        self.code = code


def _sorted_unique(values: tuple[str, ...]) -> tuple[str, ...]:
    if not values or list(values) != sorted(set(values)):
        raise ValueError("values must be non-empty, unique and sorted")
    return values


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


TechniqueId = Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]
UseCaseId = Annotated[str, Field(pattern=r"^uc-[a-z0-9]+(?:-[a-z0-9]+){1,8}$")]
OcsfPath = Annotated[str, Field(pattern=r"^[a-z_]{1,40}(?:\.[a-z_]{1,40}){0,4}$")]
ShortText = Annotated[str, Field(min_length=5, max_length=120)]
NoteText = Annotated[str, Field(min_length=10, max_length=400)]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class Necessity(StrEnum):
    REQUIRED = "required"
    """Without it the use case cannot be evaluated at all."""
    HELPFUL = "helpful"
    """Improves precision or triage; absence narrows rather than blocks the use case."""


class FieldRequirement(_Frozen):
    role: SemanticRole
    ocsf_attribute: OcsfPath
    necessity: Necessity
    purpose: ShortText


class FamilyRequirement(_Frozen):
    event_family: EventFamily
    ocsf_class: str = Field(pattern=r"^[a-z_]{3,40}$")
    fields: tuple[FieldRequirement, ...] = Field(min_length=1, max_length=20)

    @model_validator(mode="after")
    def check_fields(self) -> Self:
        roles = [f.role for f in self.fields]
        if len(set(roles)) != len(roles):
            raise ValueError(f"{self.event_family.value}: duplicate semantic role")
        if SemanticRole.OTHER in roles:
            raise ValueError("'other' is not a usable requirement role")
        if not any(f.necessity is Necessity.REQUIRED for f in self.fields):
            raise ValueError(f"{self.event_family.value}: no required field")
        if not any(f.role is SemanticRole.EVENT_TIME for f in self.fields):
            raise ValueError(f"{self.event_family.value}: event_time must be listed")
        return self

    def required_roles(self) -> tuple[SemanticRole, ...]:
        return tuple(f.role for f in self.fields if f.necessity is Necessity.REQUIRED)


class TimeQuality(_Frozen):
    """Minimum event-time quality a source must document for the use case to be applicable."""

    min_precision: Literal["second", "millisecond"]
    timezone_known: Literal[True] = True
    max_clock_skew_seconds: int = Field(ge=1, le=3600)


class Environment(StrEnum):
    IDENTITY_PROVIDER = "identity_provider"
    CLOUD_CONTROL_PLANE = "cloud_control_plane"
    ENTERPRISE_NETWORK = "enterprise_network"
    NETWORK_PERIMETER = "network_perimeter"


class Applicability(_Frozen):
    platforms: Annotated[tuple[str, ...], AfterValidator(_sorted_unique)]
    """ATT&CK platform names; each must belong to a referenced technique."""
    environments: tuple[Environment, ...] = Field(min_length=1)
    conditions: tuple[NoteText, ...] = ()
    """Tenant-supplied context the use case depends on (lists, baselines, scopes)."""


class DetectionUseCase(_Frozen):
    use_case_id: UseCaseId
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    revision: int = Field(ge=1, le=10_000)
    supersedes: int | None = Field(default=None, ge=1)
    title: ShortText
    objective: NoteText
    techniques: Annotated[tuple[TechniqueId, ...], AfterValidator(_sorted_unique)]
    data: tuple[FamilyRequirement, ...] = Field(min_length=1, max_length=4)
    minimum_time_quality: TimeQuality
    applicability: Applicability
    limitations: tuple[NoteText, ...] = Field(min_length=1, max_length=10)
    review: Review
    content_digest: Sha256

    @model_validator(mode="after")
    def structure(self) -> Self:
        expected = None if self.revision == 1 else self.revision - 1
        if self.supersedes != expected:
            raise ValueError("supersedes must name the previous revision")
        families = [d.event_family for d in self.data]
        if len(set(families)) != len(families):
            raise ValueError("duplicate event family")
        if self.review.status is ReviewStatus.SUPERSEDED:
            raise ValueError("superseded is not a use-case status")
        return self

    @property
    def event_families(self) -> tuple[EventFamily, ...]:
        return tuple(sorted(d.event_family for d in self.data))

    def computed_digest(self) -> str:
        return hashlib.sha256(canonical_bytes(self)).hexdigest()


class CoverageGap(_Frozen):
    """A detection need CDOS cannot yet express because the data model does not support it."""

    gap_id: Annotated[str, Field(pattern=r"^gap-[a-z0-9]+(?:-[a-z0-9]+){1,8}$")]
    event_family: EventFamily
    title: ShortText
    reason: NoteText
    blocked_by: tuple[Annotated[str, Field(pattern=r"^ENG-\d{3}$")], ...] = Field(min_length=1)


class UseCaseLibrary(_Frozen):
    schema_: Literal["cdos.detection-usecases/1"] = Field(alias="schema")
    library_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,63}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    synthetic: Literal[True]
    attack_version: str
    ocsf_version: str
    use_cases: tuple[DetectionUseCase, ...] = Field(min_length=1, max_length=200)
    gaps: tuple[CoverageGap, ...] = ()

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    @model_validator(mode="after")
    def unique(self) -> Self:
        ids = [u.use_case_id for u in self.use_cases]
        if ids != sorted(set(ids)):
            raise ValueError("use_case_id values must be unique and sorted")
        gap_ids = [g.gap_id for g in self.gaps]
        if gap_ids != sorted(set(gap_ids)):
            raise ValueError("gap_id values must be unique and sorted")
        return self

    def get(self, use_case_id: str) -> DetectionUseCase:
        for use_case in self.use_cases:
            if use_case.use_case_id == use_case_id:
                return use_case
        raise KeyError(use_case_id)

    def for_technique(self, technique_id: str) -> tuple[DetectionUseCase, ...]:
        """Use cases that name the technique, or (for a parent ID) any of its sub-techniques."""
        return tuple(
            u
            for u in self.use_cases
            if any(t == technique_id or t.startswith(f"{technique_id}.") for t in u.techniques)
        )

    def for_family(self, family: EventFamily) -> tuple[DetectionUseCase, ...]:
        return tuple(u for u in self.use_cases if family in u.event_families)


def canonical_bytes(use_case: DetectionUseCase) -> bytes:
    body = use_case.model_dump(mode="json", exclude={"content_digest"})
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def seal(use_case: DetectionUseCase) -> DetectionUseCase:
    return use_case.model_copy(update={"content_digest": use_case.computed_digest()})


def resolve_ocsf_attribute(schema: OcsfSchema, class_name: str, path: str) -> bool:
    """True when the dotted path names an attribute of the class (through nested objects)."""
    definition = schema.classes.get(class_name)
    if definition is None:
        return False
    attributes: dict[str, dict[str, object]] = definition["attributes"]
    parts = path.split(".")
    for index, part in enumerate(parts):
        spec = attributes.get(part)
        if spec is None:
            return False
        if index == len(parts) - 1:
            return True
        type_name = spec.get("type")
        nested = schema.objects.get(type_name) if isinstance(type_name, str) else None
        if nested is None:
            return False
        attributes = nested["attributes"]
    return False


def validate_use_case(
    use_case: DetectionUseCase,
    *,
    attack: AttackKnowledge | None = None,
    ocsf: OcsfSchema | None = None,
) -> None:
    """Current ATT&CK IDs, valid OCSF class/attributes, consistent applicability, sealed digest."""
    attack = attack or load_attack_knowledge()
    ocsf = ocsf or load_ocsf_schema()
    label = f"{use_case.use_case_id} r{use_case.revision}"
    platforms: set[str] = set()
    for technique_id in use_case.techniques:
        try:
            technique = attack.technique(technique_id)
        except InactiveTechniqueError as exc:
            replacement = f" (replaced by {exc.replacement_id})" if exc.replacement_id else ""
            raise UseCaseError(
                UseCaseErrorCode.INACTIVE_TECHNIQUE, f"{label}: {technique_id}{replacement}"
            ) from None
        except UnknownTechniqueError:
            raise UseCaseError(
                UseCaseErrorCode.UNKNOWN_TECHNIQUE, f"{label}: {technique_id}"
            ) from None
        platforms.update(technique.platforms)
    outside = set(use_case.applicability.platforms) - platforms
    if outside:
        raise UseCaseError(
            UseCaseErrorCode.INVALID_APPLICABILITY,
            f"{label}: platform(s) {sorted(outside)} not listed for the techniques",
        )
    for family in use_case.data:
        expected_class = FAMILY_OCSF_CLASS.get(family.event_family)
        if expected_class is None:
            raise UseCaseError(
                UseCaseErrorCode.UNSUPPORTED_EVENT_FAMILY, f"{label}: {family.event_family.value}"
            )
        if family.ocsf_class not in ocsf.classes or family.ocsf_class != expected_class:
            raise UseCaseError(
                UseCaseErrorCode.UNKNOWN_OCSF_CLASS,
                f"{label}: {family.ocsf_class} for {family.event_family.value}",
            )
        for requirement in family.fields:
            if not resolve_ocsf_attribute(ocsf, family.ocsf_class, requirement.ocsf_attribute):
                raise UseCaseError(
                    UseCaseErrorCode.INVALID_OCSF_ATTRIBUTE,
                    f"{label}: {family.ocsf_class}.{requirement.ocsf_attribute}",
                )
    if use_case.computed_digest() != use_case.content_digest:
        raise UseCaseError(UseCaseErrorCode.DIGEST_MISMATCH, label)


def validate_library(library: UseCaseLibrary) -> None:
    if library.attack_version != ATTACK_ENTERPRISE_VERSION:
        raise UseCaseError(UseCaseErrorCode.UNSUPPORTED_ATTACK_VERSION, library.attack_version)
    if library.ocsf_version != OCSF_VERSION:
        raise UseCaseError(UseCaseErrorCode.UNSUPPORTED_OCSF_VERSION, library.ocsf_version)
    attack, ocsf = load_attack_knowledge(), load_ocsf_schema()
    for use_case in library.use_cases:
        validate_use_case(use_case, attack=attack, ocsf=ocsf)


def parse_library(raw: bytes) -> UseCaseLibrary:
    if len(raw) > _MAX_BYTES:
        raise UseCaseError(UseCaseErrorCode.RECORD_INVALID, "library file too large")
    try:
        library = UseCaseLibrary.model_validate_json(raw)
    except ValidationError as exc:
        raise UseCaseError(
            UseCaseErrorCode.RECORD_INVALID, f"{exc.error_count()} validation error(s)"
        ) from None
    validate_library(library)
    return library


@cache
def load_candidate_library() -> UseCaseLibrary:
    """The packaged CDOS candidate library. Nothing in it is approved until reviewed."""
    raw = files("cdos.detection").joinpath("data", CANDIDATE_LIBRARY_FILE).read_bytes()
    return parse_library(raw)


def library_digest(library: UseCaseLibrary) -> str:
    body = library.model_dump(mode="json", by_alias=True)
    data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(data).hexdigest()


class LibrarySummary(_Frozen):
    use_cases: int
    by_family: dict[str, int]
    by_tactic: dict[str, int]
    """Use cases touching each ATT&CK tactic (a use case may touch several)."""
    techniques: tuple[str, ...]
    by_status: dict[str, int]
    gaps: int


def summarize(library: UseCaseLibrary) -> LibrarySummary:
    attack = load_attack_knowledge()
    families: Counter[str] = Counter()
    tactics: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    techniques: set[str] = set()
    for use_case in library.use_cases:
        families.update(f.value for f in use_case.event_families)
        statuses[use_case.review.status.value] += 1
        techniques.update(use_case.techniques)
        tactics.update(
            {tactic for t in use_case.techniques for tactic in attack.technique(t).tactics}
        )
    return LibrarySummary(
        use_cases=len(library.use_cases),
        by_family=dict(sorted(families.items())),
        by_tactic=dict(sorted(tactics.items())),
        techniques=tuple(sorted(techniques)),
        by_status=dict(sorted(statuses.items())),
        gaps=len(library.gaps),
    )


# --- review lifecycle -------------------------------------------------------------------------

_TRANSITIONS: Final[dict[ReviewStatus, frozenset[ReviewStatus]]] = {
    ReviewStatus.CANDIDATE: frozenset({ReviewStatus.APPROVED, ReviewStatus.REJECTED}),
    ReviewStatus.APPROVED: frozenset({ReviewStatus.RETIRED}),
    ReviewStatus.REJECTED: frozenset(),
    ReviewStatus.RETIRED: frozenset(),
}


def _decide(
    use_case: DetectionUseCase,
    status: ReviewStatus,
    reviewer: str,
    reviewed_on: date,
    note: str | None,
) -> DetectionUseCase:
    label = f"{use_case.use_case_id} r{use_case.revision}"
    validate_use_case(use_case)
    if status not in _TRANSITIONS.get(use_case.review.status, frozenset()):
        raise UseCaseError(
            UseCaseErrorCode.TRANSITION_DENIED,
            f"{label}: {use_case.review.status.value} cannot become {status.value}",
        )
    if reviewer == use_case.review.author:
        raise UseCaseError(UseCaseErrorCode.SELF_REVIEW_DENIED, label)
    data = use_case.model_dump(mode="python", exclude={"review", "supersedes"})
    data.update(
        revision=use_case.revision + 1,
        supersedes=use_case.revision,
        review=Review(
            status=status,
            author=use_case.review.author,
            reviewer=reviewer,
            reviewed_on=reviewed_on,
            decision_note=note,
        ),
        content_digest="0" * 64,
    )
    try:
        decided = DetectionUseCase.model_validate(data)
    except ValidationError:
        raise UseCaseError(UseCaseErrorCode.RECORD_INVALID, label) from None
    return seal(decided)


def approve(
    use_case: DetectionUseCase, reviewer: str, reviewed_on: date, note: str | None = None
) -> DetectionUseCase:
    """Approve the requirement as a new revision. Not a statement that any detection works."""
    return _decide(use_case, ReviewStatus.APPROVED, reviewer, reviewed_on, note)


def reject(
    use_case: DetectionUseCase, reviewer: str, reviewed_on: date, note: str | None = None
) -> DetectionUseCase:
    return _decide(use_case, ReviewStatus.REJECTED, reviewer, reviewed_on, note)


def retire(
    use_case: DetectionUseCase, reviewer: str, reviewed_on: date, note: str | None = None
) -> DetectionUseCase:
    """Withdraw an approved use case from new use; earlier revisions remain for replay."""
    return _decide(use_case, ReviewStatus.RETIRED, reviewer, reviewed_on, note)
