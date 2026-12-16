"""Immutable, tenant-agnostic catalog of profile and mapping revisions."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Literal

from cdos.catalog.errors import CatalogError, CatalogErrorCode
from cdos.catalog.lifecycle import check_approvable, check_transition
from cdos.catalog.models import (
    CatalogRecord,
    MappingVersion,
    ProfileVersion,
    ReviewStatus,
)

RecordKind = Literal["profile", "mapping"]


def kind_of(record: CatalogRecord) -> RecordKind:
    return "profile" if isinstance(record, ProfileVersion) else "mapping"


class Catalog:
    """Validated set of revision chains. Instances are never mutated; ``with_record`` copies."""

    __slots__ = ("_chains",)

    _chains: Mapping[tuple[RecordKind, str], tuple[CatalogRecord, ...]]

    def __init__(self, records: Iterable[CatalogRecord] = ()) -> None:
        grouped: dict[tuple[RecordKind, str], list[CatalogRecord]] = {}
        for record in records:
            grouped.setdefault((kind_of(record), record.record_id), []).append(record)
        chains: dict[tuple[RecordKind, str], tuple[CatalogRecord, ...]] = {}
        for key, items in grouped.items():
            items.sort(key=lambda item: item.revision)
            chains[key] = tuple(items)
        object.__setattr__(self, "_chains", MappingProxyType(chains))
        for chain in chains.values():
            self._validate_chain(chain)
        for chain in chains.values():
            for record in chain:
                if isinstance(record, MappingVersion):
                    self._validate_mapping_reference(record)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Catalog is immutable")

    @staticmethod
    def _validate_chain(chain: tuple[CatalogRecord, ...]) -> None:
        for index, record in enumerate(chain):
            label = f"{record.record_id} r{record.revision}"
            if record.content_digest != record.computed_digest():
                raise CatalogError(CatalogErrorCode.DIGEST_MISMATCH, f"{label}: content digest")
            if record.revision != index + 1:
                code = (
                    CatalogErrorCode.DUPLICATE_REVISION
                    if index and chain[index - 1].revision == record.revision
                    else CatalogErrorCode.REVISION_CHAIN_BROKEN
                )
                raise CatalogError(code, f"{label}: revisions must be contiguous from r1")
            if record.review.status is ReviewStatus.APPROVED:
                check_approvable(record)
            if index:
                previous = chain[index - 1]
                check_transition(previous.review.status, record.review.status, label)
                if type(previous) is not type(record):
                    raise CatalogError(CatalogErrorCode.REVISION_CHAIN_BROKEN, label)

    def _validate_mapping_reference(self, mapping: MappingVersion) -> None:
        label = f"{mapping.mapping_id} r{mapping.revision}"
        profile = self._find("profile", mapping.profile_id, mapping.profile_revision)
        if not isinstance(profile, ProfileVersion):
            raise CatalogError(CatalogErrorCode.UNKNOWN_REFERENCE, f"{label}: profile revision")
        if mapping.synthetic != profile.synthetic:
            raise CatalogError(CatalogErrorCode.RECORD_INVALID, f"{label}: synthetic flag differs")
        native = {field.path for field in profile.fields}
        referenced = {m.native_path for m in mapping.field_mappings}
        referenced |= set(mapping.unmapped_native_paths)
        if not referenced <= native:
            raise CatalogError(CatalogErrorCode.UNKNOWN_REFERENCE, f"{label}: native path")
        if (
            mapping.review.status is ReviewStatus.APPROVED
            and profile.review.status is not ReviewStatus.APPROVED
        ):
            raise CatalogError(
                CatalogErrorCode.NOT_APPROVED, f"{label}: referenced profile is not approved"
            )

    def _find(self, kind: RecordKind, record_id: str, revision: int) -> CatalogRecord | None:
        chain = self._chains.get((kind, record_id), ())
        return chain[revision - 1] if 1 <= revision <= len(chain) else None

    def with_record(self, record: CatalogRecord) -> Catalog:
        """Return a new catalog with one appended revision; existing revisions are untouched."""
        existing = self._find(kind_of(record), record.record_id, record.revision)
        if existing is not None:
            raise CatalogError(
                CatalogErrorCode.DUPLICATE_REVISION,
                f"{record.record_id} r{record.revision}: revision already exists",
            )
        return Catalog((*self.records(), record))

    def records(self) -> tuple[CatalogRecord, ...]:
        return tuple(record for chain in self._chains.values() for record in chain)

    def revisions(self, kind: RecordKind, record_id: str) -> tuple[CatalogRecord, ...]:
        return self._chains.get((kind, record_id), ())

    def get(self, kind: RecordKind, record_id: str, revision: int) -> CatalogRecord:
        """Exact revision in any status; used for replay of earlier assessments."""
        record = self._find(kind, record_id, revision)
        if record is None:
            raise CatalogError(
                CatalogErrorCode.UNKNOWN_REFERENCE, f"{record_id} r{revision}: not in catalog"
            )
        return record

    def current_approved(self, kind: RecordKind, record_id: str) -> CatalogRecord | None:
        """Newest approved revision eligible for new use.

        None if there is none, the chain is retired, or (for a mapping) the pinned profile
        revision is no longer effectively approved.
        """
        for record in reversed(self._chains.get((kind, record_id), ())):
            if record.review.status is ReviewStatus.RETIRED:
                return None
            if record.review.status is ReviewStatus.APPROVED:
                return record if self._dependencies_eligible(record) else None
        return None

    def require_approved(self, kind: RecordKind, record_id: str, revision: int) -> CatalogRecord:
        """Exact revision only if it and its dependencies are eligible for new use.

        ``get`` still returns any historical revision for replay.
        """
        record = self.get(kind, record_id, revision)
        if self.status_of(kind, record_id, revision) is not ReviewStatus.APPROVED:
            raise CatalogError(
                CatalogErrorCode.NOT_APPROVED,
                f"{record_id} r{revision}: not approved for new use",
            )
        if not self._dependencies_eligible(record):
            raise CatalogError(
                CatalogErrorCode.NOT_APPROVED,
                f"{record_id} r{revision}: referenced profile revision is not approved for new use",
            )
        return record

    def _dependencies_eligible(self, record: CatalogRecord) -> bool:
        """A mapping is usable only while its pinned profile revision is effectively approved."""
        if not isinstance(record, MappingVersion):
            return True
        status = self.status_of("profile", record.profile_id, record.profile_revision)
        return status is ReviewStatus.APPROVED

    def status_of(self, kind: RecordKind, record_id: str, revision: int) -> ReviewStatus:
        """Effective status; an approved revision replaced by a later one reads superseded."""
        record = self.get(kind, record_id, revision)
        if record.review.status is not ReviewStatus.APPROVED:
            return record.review.status
        later = {r.review.status for r in self._chains[(kind, record_id)][revision:]}
        if ReviewStatus.APPROVED in later:
            return ReviewStatus.SUPERSEDED
        if ReviewStatus.RETIRED in later:
            return ReviewStatus.RETIRED
        return ReviewStatus.APPROVED
