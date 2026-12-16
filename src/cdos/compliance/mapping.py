"""Mapping validation, packaged loading and the review lifecycle (no self-review)."""

from __future__ import annotations

from datetime import date
from functools import cache
from importlib.resources import files
from typing import Final

from pydantic import ValidationError

from cdos.catalog.errors import CatalogError
from cdos.catalog.lifecycle import check_transition
from cdos.catalog.models import Review, ReviewStatus
from cdos.compliance.models import (
    ComplianceError,
    ComplianceErrorCode,
    ControlMappingSet,
    ControlRef,
    compute_digest,
    seal,
)
from cdos.knowledge.controls import (
    CATALOG_VERSIONS,
    UnknownControlError,
    WithdrawnControlError,
    load_control_catalog,
)

CANDIDATE_MAPPING_FILE: Final = "cdos-evidence-controls-1.0.0.json"
_MAX_BYTES: Final = 512 * 1024


def validate_control_ref(ref: ControlRef) -> None:
    """Reject identifiers that are unknown or withdrawn in the pinned catalog."""
    try:
        load_control_catalog(ref.framework).current(ref.control_id)
    except WithdrawnControlError:
        raise ComplianceError(ComplianceErrorCode.WITHDRAWN_CONTROL, ref.key) from None
    except UnknownControlError:
        raise ComplianceError(ComplianceErrorCode.UNKNOWN_CONTROL, ref.key) from None


def validate_mapping(mapping: ControlMappingSet) -> None:
    """Pinned catalog versions, current control IDs and a matching content digest."""
    for framework, version in mapping.catalogs.items():
        if CATALOG_VERSIONS.get(framework) != version:
            raise ComplianceError(
                ComplianceErrorCode.UNSUPPORTED_CATALOG_VERSION, f"{framework.value} {version}"
            )
    for ref in mapping.controls():
        validate_control_ref(ref)
    if compute_digest(mapping) != mapping.content_digest:
        raise ComplianceError(
            ComplianceErrorCode.DIGEST_MISMATCH, f"{mapping.mapping_id} r{mapping.revision}"
        )


def parse_mapping(raw: bytes) -> ControlMappingSet:
    if len(raw) > _MAX_BYTES:
        raise ComplianceError(ComplianceErrorCode.RECORD_INVALID, "mapping file too large")
    try:
        mapping = ControlMappingSet.model_validate_json(raw)
    except ValidationError as exc:
        raise ComplianceError(
            ComplianceErrorCode.RECORD_INVALID, f"{exc.error_count()} validation error(s)"
        ) from None
    validate_mapping(mapping)
    return mapping


@cache
def load_candidate_mapping() -> ControlMappingSet:
    """The packaged CDOS candidate mapping; not approved until an independent review decides."""
    raw = files("cdos.compliance").joinpath("data", CANDIDATE_MAPPING_FILE).read_bytes()
    return parse_mapping(raw)


def _decide(
    mapping: ControlMappingSet,
    status: ReviewStatus,
    reviewer: str,
    reviewed_on: date,
    note: str | None,
) -> ControlMappingSet:
    label = f"{mapping.mapping_id} r{mapping.revision}"
    validate_mapping(mapping)
    try:
        check_transition(mapping.review.status, status, label)
    except CatalogError:
        raise ComplianceError(ComplianceErrorCode.TRANSITION_DENIED, label) from None
    if reviewer == mapping.review.author:
        raise ComplianceError(ComplianceErrorCode.SELF_REVIEW_DENIED, label)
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
    return seal(ControlMappingSet.model_validate(data))


def approve(
    mapping: ControlMappingSet, reviewer: str, reviewed_on: date, note: str | None = None
) -> ControlMappingSet:
    """Approve as a new revision. Approval records review of the mapping, not of any control."""
    return _decide(mapping, ReviewStatus.APPROVED, reviewer, reviewed_on, note)


def reject(
    mapping: ControlMappingSet, reviewer: str, reviewed_on: date, note: str | None = None
) -> ControlMappingSet:
    return _decide(mapping, ReviewStatus.REJECTED, reviewer, reviewed_on, note)


def retire(
    mapping: ControlMappingSet, reviewer: str, reviewed_on: date, note: str | None = None
) -> ControlMappingSet:
    return _decide(mapping, ReviewStatus.RETIRED, reviewer, reviewed_on, note)
