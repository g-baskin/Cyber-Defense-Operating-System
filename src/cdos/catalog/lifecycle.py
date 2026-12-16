"""Review lifecycle: every decision appends a new immutable revision.

These are pure functions with no I/O. A decided revision reaches the shipped catalog only through
a reviewed change to the approved directory; nothing here writes files or promotes automatically.
"""

from __future__ import annotations

from datetime import date

from cdos.catalog.errors import CatalogError, CatalogErrorCode
from cdos.catalog.models import (
    PERMITTED_RIGHTS,
    CatalogRecord,
    Conditionality,
    MappingVersion,
    ProfileVersion,
    Review,
    ReviewStatus,
    seal,
)

_ALLOWED_TRANSITIONS: dict[ReviewStatus, frozenset[ReviewStatus]] = {
    ReviewStatus.CANDIDATE: frozenset(
        {ReviewStatus.CANDIDATE, ReviewStatus.APPROVED, ReviewStatus.REJECTED}
    ),
    ReviewStatus.APPROVED: frozenset({ReviewStatus.CANDIDATE, ReviewStatus.RETIRED}),
    ReviewStatus.REJECTED: frozenset({ReviewStatus.CANDIDATE}),
    ReviewStatus.RETIRED: frozenset(),
}


def check_transition(previous: ReviewStatus, following: ReviewStatus, label: str) -> None:
    if following not in _ALLOWED_TRANSITIONS.get(previous, frozenset()):
        raise CatalogError(
            CatalogErrorCode.TRANSITION_DENIED,
            f"{label}: {previous.value} cannot be followed by {following.value}",
        )


def check_approvable(record: CatalogRecord) -> None:
    """Completeness and rights rules that every approved revision must satisfy."""
    label = f"{record.record_id} r{record.revision}"
    if not record.sources:
        raise CatalogError(CatalogErrorCode.INCOMPLETE_RECORD, f"{label}: no source reference")
    if any(source.rights not in PERMITTED_RIGHTS for source in record.sources):
        raise CatalogError(
            CatalogErrorCode.RIGHTS_NOT_PERMITTED, f"{label}: source rights are not permitted"
        )
    if isinstance(record, ProfileVersion):
        if not record.fields:
            raise CatalogError(CatalogErrorCode.INCOMPLETE_RECORD, f"{label}: no native fields")
        if not any(f.conditionality is Conditionality.REQUIRED for f in record.fields):
            raise CatalogError(
                CatalogErrorCode.INCOMPLETE_RECORD, f"{label}: no required native field"
            )
    elif not record.field_mappings:
        raise CatalogError(CatalogErrorCode.INCOMPLETE_RECORD, f"{label}: no field mappings")


def _decide[R: (ProfileVersion, MappingVersion)](
    record: R,
    status: ReviewStatus,
    reviewer: str,
    reviewed_on: date,
    note: str | None,
) -> R:
    label = f"{record.record_id} r{record.revision}"
    check_transition(record.review.status, status, label)
    if reviewer == record.review.author:
        raise CatalogError(
            CatalogErrorCode.SELF_APPROVAL_DENIED, f"{label}: author cannot review own record"
        )
    if status is ReviewStatus.APPROVED:
        check_approvable(record)
    data = record.model_dump(mode="python", exclude={"content_digest", "review", "supersedes"})
    data.update(
        revision=record.revision + 1,
        supersedes=record.revision,
        review=Review(
            status=status,
            author=record.review.author,
            reviewer=reviewer,
            reviewed_on=reviewed_on,
            decision_note=note,
        ),
        content_digest="0" * 64,
    )
    return seal(type(record).model_validate(data))


def promote[R: (ProfileVersion, MappingVersion)](
    record: R, reviewer: str, reviewed_on: date, note: str | None = None
) -> R:
    """Approve a candidate as a new revision; the candidate revision is unchanged."""
    return _decide(record, ReviewStatus.APPROVED, reviewer, reviewed_on, note)


def reject[R: (ProfileVersion, MappingVersion)](
    record: R, reviewer: str, reviewed_on: date, note: str | None = None
) -> R:
    return _decide(record, ReviewStatus.REJECTED, reviewer, reviewed_on, note)


def retire[R: (ProfileVersion, MappingVersion)](
    record: R, reviewer: str, reviewed_on: date, note: str | None = None
) -> R:
    """Withdraw an approved revision from new use; earlier revisions remain for replay."""
    return _decide(record, ReviewStatus.RETIRED, reviewer, reviewed_on, note)
