"""Documentation version lifecycle for catalog profiles (ENG-019).

Inputs are a documentation source manifest and a permitted local snapshot: a CDOS-authored,
metadata-level summary of a documented product version (fields, types, roles, conditions). The
snapshot never holds vendor text and is passed in as bytes; this module performs no file or
network access and has no crawler.

An import produces a structured diff and a *candidate* profile revision appended to an
immutable catalog. Nothing here approves automatically: approval and rejection reuse the ENG-010
lifecycle (distinct reviewer, new revision per decision), and rollback appends a new candidate
that restores earlier approved content for review. Mapping impact runs ``verify_mapping`` for
every mapping chain pinned to the profile. ``replay_catalog`` rebuilds the catalog prefix an
earlier assessment used so old mapping revisions stay usable for replay only.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date, timedelta
from enum import StrEnum
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from cdos.catalog.errors import CatalogError, CatalogErrorCode
from cdos.catalog.lifecycle import promote, reject
from cdos.catalog.models import (
    PERMITTED_RIGHTS,
    ActorId,
    EventFamily,
    MappingVersion,
    NativeField,
    NoteText,
    ProfileVersion,
    RecordId,
    Review,
    ReviewStatus,
    RightsStatus,
    Sha256,
    ShortText,
    SortedUnique,
    SourceReference,
    seal,
)
from cdos.catalog.store import Catalog
from cdos.normalize.spec import MappingSpecError, verify_mapping

SOURCE_MANIFEST_FORMAT: Final = "cdos-source-manifest/v1"
SNAPSHOT_FORMAT: Final = "cdos-doc-snapshot/v1"
MAX_SNAPSHOT_BYTES: Final = 128 * 1024
FAMILY_DEPRECATED_NOTE: Final = (
    "Source documentation marks this event family deprecated; plan retirement after review."
)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class SourceManifest(_Frozen):
    """Where one profile's documentation comes from and which local snapshot summarises it."""

    manifest_format: Literal["cdos-source-manifest/v1"]
    manifest_id: RecordId
    profile_id: RecordId
    vendor: ShortText
    product: ShortText
    official_url: str = Field(min_length=12, max_length=500, pattern=r"^https://[^\s<>\"']+$")
    title: ShortText
    publisher: ShortText
    document_version: ShortText
    editions: SortedUnique = Field(min_length=1, max_length=20)
    retrieved_on: date
    access: Literal["public", "authenticated"]
    rights: RightsStatus
    license_spdx: str | None = Field(default=None, pattern=r"^[A-Za-z0-9.+-]{2,64}$")
    snapshot_kind: Literal["cdos_metadata_summary"]
    snapshot_sha256: Sha256
    review_interval_days: int = Field(ge=1, le=730)

    @model_validator(mode="after")
    def check_rights(self) -> Self:
        if self.rights is RightsStatus.RESTRICTED:
            raise ValueError("restricted sources may not be listed")
        if (self.rights is RightsStatus.OPEN_LICENSE) != (self.license_spdx is not None):
            raise ValueError("license_spdx is required for, and only for, open_license sources")
        return self

    def source_reference(self) -> SourceReference:
        """Catalog pointer to the source; metadata-only sources carry no snapshot digest."""
        keep_digest = self.rights != RightsStatus.METADATA_ONLY
        return SourceReference(
            url=self.official_url,
            title=self.title,
            publisher=self.publisher,
            document_version=self.document_version,
            retrieved_on=self.retrieved_on,
            access=self.access,
            rights=self.rights,
            license_spdx=self.license_spdx,
            snapshot_sha256=self.snapshot_sha256 if keep_digest else None,
        )


class DocumentationSnapshot(_Frozen):
    """CDOS-authored metadata summary of one documented version. Never vendor text."""

    snapshot_format: Literal["cdos-doc-snapshot/v1"]
    manifest_id: RecordId
    profile_id: RecordId
    document_version: ShortText
    captured_on: date
    contains_vendor_text: Literal[False]
    synthetic: bool
    event_family: EventFamily
    event_family_status: Literal["active", "deprecated"]
    product_versions: SortedUnique = Field(min_length=1, max_length=50)
    editions: SortedUnique = Field(min_length=1, max_length=20)
    documented_conditions: tuple[NoteText, ...] = Field(default=(), max_length=20)
    fields: tuple[NativeField, ...] = Field(max_length=200)
    deprecated_fields: SortedUnique = Field(default=(), max_length=200)
    """Paths the documentation still names but marks deprecated; they leave the profile."""

    @model_validator(mode="after")
    def check_paths(self) -> Self:
        paths = {f.path for f in self.fields}
        if len(paths) != len(self.fields):
            raise ValueError("snapshot field paths must be unique")
        if paths & set(self.deprecated_fields):
            raise ValueError("a deprecated path cannot also be a current field")
        return self


def parse_source_manifest(payload: object) -> SourceManifest:
    try:
        return SourceManifest.model_validate(payload)
    except ValidationError as exc:
        fields = sorted({".".join(str(p) for p in err["loc"]) for err in exc.errors()})[:5]
        raise CatalogError(
            CatalogErrorCode.MANIFEST_INVALID, f"source manifest: invalid fields {fields}"
        ) from exc


def load_snapshot(manifest: SourceManifest, data: bytes) -> DocumentationSnapshot:
    """Verify size, digest, identity and rights of a local snapshot, then parse it."""
    label = f"{manifest.manifest_id} snapshot"
    if manifest.rights not in PERMITTED_RIGHTS:
        raise CatalogError(CatalogErrorCode.RIGHTS_NOT_PERMITTED, f"{label}: rights not permitted")
    if len(data) > MAX_SNAPSHOT_BYTES:
        raise CatalogError(CatalogErrorCode.OVERSIZE, f"{label}: exceeds size limit")
    if hashlib.sha256(data).hexdigest() != manifest.snapshot_sha256:
        raise CatalogError(CatalogErrorCode.DIGEST_MISMATCH, f"{label}: digest differs")
    try:
        snapshot = DocumentationSnapshot.model_validate(json.loads(data.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        raise CatalogError(CatalogErrorCode.SNAPSHOT_INVALID, f"{label}: invalid") from exc
    if (snapshot.manifest_id, snapshot.profile_id, snapshot.document_version) != (
        manifest.manifest_id,
        manifest.profile_id,
        manifest.document_version,
    ):
        raise CatalogError(CatalogErrorCode.SNAPSHOT_INVALID, f"{label}: identity differs")
    return snapshot


# --- structured diff -----------------------------------------------------------------------


class ChangeKind(StrEnum):
    FIELD_ADDED = "field_added"
    FIELD_REMOVED = "field_removed"
    FIELD_DEPRECATED = "field_deprecated"
    DATA_TYPE_CHANGED = "data_type_changed"
    SEMANTIC_ROLE_CHANGED = "semantic_role_changed"
    CONDITIONALITY_CHANGED = "conditionality_changed"
    FIELD_DETAIL_CHANGED = "field_detail_changed"
    EVENT_FAMILY_DEPRECATED = "event_family_deprecated"
    PRODUCT_VERSIONS_CHANGED = "product_versions_changed"
    EDITIONS_CHANGED = "editions_changed"
    CONDITIONS_CHANGED = "conditions_changed"


class Change(_Frozen):
    kind: ChangeKind
    path: str | None = None
    before: str | None = None
    after: str | None = None


class ProfileDiff(_Frozen):
    profile_id: str
    base_revision: int | None
    base_digest: str | None
    candidate_revision: int
    candidate_digest: str
    previous_snapshot_digests: tuple[str, ...]
    snapshot_digest: str
    changes: tuple[Change, ...]

    @property
    def snapshot_digest_changed(self) -> bool:
        return self.snapshot_digest not in self.previous_snapshot_digests

    @property
    def changed_paths(self) -> frozenset[str]:
        return frozenset(c.path for c in self.changes if c.path is not None)


def _field_changes(
    before: tuple[NativeField, ...],
    after: tuple[NativeField, ...],
    deprecated: tuple[str, ...] = (),
) -> list[Change]:
    old = {f.path: f for f in before}
    new = {f.path: f for f in after}
    changes: list[Change] = []
    for path in sorted(old.keys() | new.keys()):
        a, b = old.get(path), new.get(path)
        if a is None:
            changes.append(Change(kind=ChangeKind.FIELD_ADDED, path=path))
        elif b is None:
            kind = ChangeKind.FIELD_DEPRECATED if path in deprecated else ChangeKind.FIELD_REMOVED
            changes.append(Change(kind=kind, path=path))
        else:
            pairs = (
                (ChangeKind.DATA_TYPE_CHANGED, a.data_type, b.data_type),
                (ChangeKind.SEMANTIC_ROLE_CHANGED, a.semantic_role, b.semantic_role),
                (ChangeKind.CONDITIONALITY_CHANGED, a.conditionality, b.conditionality),
            )
            specific = [Change(kind=k, path=path, before=x, after=y) for k, x, y in pairs if x != y]
            changes.extend(specific)
            core = {"data_type", "semantic_role", "conditionality"}
            if not specific and a.model_dump(exclude=core) != b.model_dump(exclude=core):
                changes.append(Change(kind=ChangeKind.FIELD_DETAIL_CHANGED, path=path))
    return changes


def diff_profiles(
    base: ProfileVersion | None,
    candidate: ProfileVersion,
    snapshot_digest: str,
    family_deprecated: bool = False,
    deprecated_fields: tuple[str, ...] = (),
) -> ProfileDiff:
    """Structured, deterministic diff between two revisions of one profile."""
    changes = _field_changes(base.fields if base else (), candidate.fields, deprecated_fields)
    if base is not None:
        for kind, x, y in (
            (
                ChangeKind.PRODUCT_VERSIONS_CHANGED,
                base.product_versions,
                candidate.product_versions,
            ),
            (ChangeKind.EDITIONS_CHANGED, base.editions, candidate.editions),
        ):
            if x != y:
                changes.append(Change(kind=kind, before=",".join(x), after=",".join(y)))
        if base.documented_conditions != candidate.documented_conditions:
            changes.append(Change(kind=ChangeKind.CONDITIONS_CHANGED))
    if family_deprecated:
        changes.append(
            Change(kind=ChangeKind.EVENT_FAMILY_DEPRECATED, after=candidate.event_family.value)
        )
    previous = tuple(
        sorted({s.snapshot_sha256 for s in base.sources if s.snapshot_sha256} if base else ())
    )
    return ProfileDiff(
        profile_id=candidate.profile_id,
        base_revision=base.revision if base else None,
        base_digest=base.content_digest if base else None,
        candidate_revision=candidate.revision,
        candidate_digest=candidate.content_digest,
        previous_snapshot_digests=previous,
        snapshot_digest=snapshot_digest,
        changes=tuple(changes),
    )


# --- mapping impact --------------------------------------------------------------------------


class MappingImpact(_Frozen):
    mapping_id: str
    mapping_revision: int
    role: Literal["approved", "pending"]
    """``approved`` is the revision in use; ``pending`` an unreviewed newer candidate."""
    pinned_profile_revision: int
    outcome: Literal["compatible", "breaks"]
    error_code: str | None
    affected_fields: tuple[str, ...]
    notify: str
    """Author of the mapping revision; the notice is a report entry, never an outbound message."""
    replay_only_after_approval: bool


class ImpactReport(_Frozen):
    profile_id: str
    candidate_revision: int
    mappings: tuple[MappingImpact, ...]

    @property
    def breaking(self) -> tuple[MappingImpact, ...]:
        return tuple(m for m in self.mappings if m.outcome == "breaks")


def _content_of(profile: ProfileVersion) -> dict[str, object]:
    return profile.model_dump(
        mode="json", exclude={"revision", "supersedes", "review", "content_digest"}
    )


def _in_use(chain: tuple[object, ...]) -> MappingVersion | None:
    """Newest stored-approved revision unless the chain was retired after it."""
    for record in reversed(chain):
        if not isinstance(record, MappingVersion):  # pragma: no cover - kind-keyed lookup
            return None
        if record.review.status is ReviewStatus.RETIRED:
            return None
        if record.review.status is ReviewStatus.APPROVED:
            return record
    return None


def _assess_mapping(
    mapping: MappingVersion,
    role: Literal["approved", "pending"],
    candidate: ProfileVersion,
    diff: ProfileDiff,
) -> MappingImpact:
    repinned = mapping.model_copy(update={"profile_revision": candidate.revision})
    error: str | None = None
    try:
        verify_mapping(repinned, candidate)
    except MappingSpecError as exc:
        error = exc.code.value
    native = {f.path for f in candidate.fields}
    if error is None and not set(mapping.unmapped_native_paths) <= native:
        error = "profile_pin_mismatch"
    used = {m.native_path for m in mapping.field_mappings} | set(mapping.unmapped_native_paths)
    return MappingImpact(
        mapping_id=mapping.mapping_id,
        mapping_revision=mapping.revision,
        role=role,
        pinned_profile_revision=mapping.profile_revision,
        outcome="breaks" if error else "compatible",
        error_code=error,
        affected_fields=tuple(sorted(used & diff.changed_paths)),
        notify=mapping.review.author,
        replay_only_after_approval=mapping.profile_revision != candidate.revision,
    )


def mapping_impact(catalog: Catalog, candidate: ProfileVersion, diff: ProfileDiff) -> ImpactReport:
    """Verify every mapping chain pinned to the profile against the candidate.

    The approved revision in use is always evaluated; a newer pending candidate revision is
    reported separately so it can never mask breakage of the approved one.
    """
    impacts: list[MappingImpact] = []
    chains = sorted({r.record_id for r in catalog.records() if isinstance(r, MappingVersion)})
    for mapping_id in chains:
        chain = catalog.revisions("mapping", mapping_id)
        approved = _in_use(chain)
        latest = chain[-1]
        pending = (
            latest
            if isinstance(latest, MappingVersion)
            and latest.review.status is ReviewStatus.CANDIDATE
            and latest is not approved
            else None
        )
        roles: tuple[tuple[MappingVersion | None, Literal["approved", "pending"]], ...] = (
            (approved, "approved"),
            (pending, "pending"),
        )
        for mapping, role in roles:
            if mapping is not None and mapping.profile_id == candidate.profile_id:
                impacts.append(_assess_mapping(mapping, role, candidate, diff))
    return ImpactReport(
        profile_id=candidate.profile_id,
        candidate_revision=candidate.revision,
        mappings=tuple(impacts),
    )


# --- import, review and rollback --------------------------------------------------------------


class ChangeCandidate(_Frozen):
    model_config = ConfigDict(frozen=True, extra="forbid", arbitrary_types_allowed=True)

    catalog: Catalog
    candidate: ProfileVersion
    diff: ProfileDiff
    impact: ImpactReport


def _latest_profile(catalog: Catalog, profile_id: str) -> ProfileVersion:
    chain = catalog.revisions("profile", profile_id)
    if not chain or not isinstance(chain[-1], ProfileVersion):
        raise CatalogError(CatalogErrorCode.UNKNOWN_REFERENCE, f"{profile_id}: no profile chain")
    return chain[-1]


def _approved_base(catalog: Catalog, profile_id: str) -> ProfileVersion | None:
    base = catalog.current_approved("profile", profile_id)
    return base if isinstance(base, ProfileVersion) else None


def _append_candidate(
    catalog: Catalog, content: dict[str, object], author: str, note: str | None
) -> tuple[Catalog, ProfileVersion]:
    latest = _latest_profile(catalog, str(content["profile_id"]))
    record = ProfileVersion.model_validate(
        {
            **content,
            "revision": latest.revision + 1,
            "supersedes": latest.revision,
            "review": Review(status=ReviewStatus.CANDIDATE, author=author, decision_note=note),
            "content_digest": "0" * 64,
        }
    )
    record = seal(record)
    return catalog.with_record(record), record


def import_change_candidate(
    catalog: Catalog,
    manifest: SourceManifest,
    snapshot_bytes: bytes,
    author: ActorId,
) -> ChangeCandidate:
    """Turn a verified local snapshot into a candidate revision; never promotes it."""
    snapshot = load_snapshot(manifest, snapshot_bytes)
    latest = _latest_profile(catalog, manifest.profile_id)
    base = _approved_base(catalog, manifest.profile_id) or latest
    label = f"{manifest.profile_id} import"
    if (snapshot.event_family, snapshot.synthetic, manifest.vendor, manifest.product) != (
        base.event_family,
        base.synthetic,
        base.vendor,
        base.product,
    ):
        raise CatalogError(CatalogErrorCode.SNAPSHOT_INVALID, f"{label}: profile identity differs")
    family_deprecated = snapshot.event_family_status == "deprecated"
    limitations = list(base.limitations)
    if family_deprecated and FAMILY_DEPRECATED_NOTE not in limitations:
        limitations.append(FAMILY_DEPRECATED_NOTE)
    source = manifest.source_reference()
    sources = [s for s in base.sources if s.url != source.url] + [source]
    content = {
        **_content_of(base),
        "product_versions": snapshot.product_versions,
        "editions": snapshot.editions,
        "documented_conditions": snapshot.documented_conditions,
        "fields": tuple(f.model_dump(mode="json") for f in snapshot.fields),
        "sources": tuple(s.model_dump(mode="json") for s in sources),
        "limitations": tuple(limitations),
    }
    try:
        new_catalog, candidate = _append_candidate(
            catalog, content, author, f"Imported from {manifest.manifest_id}."
        )
    except ValidationError as exc:
        raise CatalogError(
            CatalogErrorCode.SNAPSHOT_INVALID, f"{label}: candidate invalid"
        ) from exc
    if _content_of(candidate) == _content_of(base):
        raise CatalogError(CatalogErrorCode.NO_CHANGE, f"{label}: no documented change")
    diff = diff_profiles(
        base, candidate, manifest.snapshot_sha256, family_deprecated, snapshot.deprecated_fields
    )
    return ChangeCandidate(
        catalog=new_catalog,
        candidate=candidate,
        diff=diff,
        impact=mapping_impact(new_catalog, candidate, diff),
    )


def _pending(catalog: Catalog, profile_id: str) -> ProfileVersion:
    latest = _latest_profile(catalog, profile_id)
    if latest.review.status is not ReviewStatus.CANDIDATE:
        raise CatalogError(
            CatalogErrorCode.TRANSITION_DENIED, f"{profile_id}: latest revision is not a candidate"
        )
    return latest


def approve_candidate(
    catalog: Catalog, profile_id: str, reviewer: ActorId, reviewed_on: date, note: str | None = None
) -> Catalog:
    """Human review decision via ENG-010 ``promote``; authors cannot approve their own import."""
    return catalog.with_record(promote(_pending(catalog, profile_id), reviewer, reviewed_on, note))


def reject_candidate(
    catalog: Catalog, profile_id: str, reviewer: ActorId, reviewed_on: date, note: str | None = None
) -> Catalog:
    return catalog.with_record(reject(_pending(catalog, profile_id), reviewer, reviewed_on, note))


def rollback(
    catalog: Catalog, profile_id: str, to_revision: int, author: ActorId
) -> tuple[Catalog, ProfileVersion]:
    """Append a candidate restoring an earlier approved revision's content; history is kept."""
    target = catalog.get("profile", profile_id, to_revision)
    if not isinstance(target, ProfileVersion) or target.review.status is not ReviewStatus.APPROVED:
        raise CatalogError(
            CatalogErrorCode.NOT_APPROVED, f"{profile_id} r{to_revision}: rollback target"
        )
    return _append_candidate(
        catalog, _content_of(target), author, f"Rollback to approved r{to_revision}."
    )


# --- stale flag and replay ---------------------------------------------------------------------


class StaleReason(StrEnum):
    NO_APPROVED_REVISION = "no_approved_revision"
    SOURCE_NEWER = "source_newer"
    SNAPSHOT_DIGEST_CHANGED = "snapshot_digest_changed"
    REVIEW_OVERDUE = "review_overdue"


class StaleStatus(_Frozen):
    profile_id: str
    approved_revision: int | None
    stale: bool
    reasons: tuple[StaleReason, ...]


def stale_status(catalog: Catalog, manifest: SourceManifest, today: date) -> StaleStatus:
    """Whether the approved revision lags its source manifest or its review interval."""
    approved = _approved_base(catalog, manifest.profile_id)
    reasons: list[StaleReason] = []
    if approved is None:
        reasons.append(StaleReason.NO_APPROVED_REVISION)
    else:
        same = [s for s in approved.sources if s.url == manifest.official_url]
        cited = [s for s in same if s.document_version == manifest.document_version]
        newest = max((s.retrieved_on for s in same), default=None)
        if not cited and (newest is None or manifest.retrieved_on >= newest):
            reasons.append(StaleReason.SOURCE_NEWER)
        digests = {s.snapshot_sha256 for s in cited if s.snapshot_sha256}
        if digests and manifest.snapshot_sha256 not in digests:
            reasons.append(StaleReason.SNAPSHOT_DIGEST_CHANGED)
        decided = approved.review.reviewed_on
        if decided and today > decided + timedelta(days=manifest.review_interval_days):
            reasons.append(StaleReason.REVIEW_OVERDUE)
    return StaleStatus(
        profile_id=manifest.profile_id,
        approved_revision=approved.revision if approved else None,
        stale=bool(reasons),
        reasons=tuple(reasons),
    )


Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


def replay_catalog(
    catalog: Catalog,
    mapping_id: str,
    mapping_revision: int,
    mapping_digest: Digest | None = None,
    profile_digest: Digest | None = None,
) -> Catalog:
    """The catalog prefix an earlier assessment used, for replay only.

    Contains the mapping chain up to ``mapping_revision`` and, for every profile pinned by any
    revision in that prefix (including rejected candidates), the profile chain up to the highest
    pinned revision, so reference validation holds. Those records already existed when the
    replayed revision was created. Digests recorded with the assessment are checked when supplied.
    """
    mapping = catalog.get("mapping", mapping_id, mapping_revision)
    if not isinstance(mapping, MappingVersion):  # pragma: no cover - kind-keyed lookup
        raise CatalogError(CatalogErrorCode.RECORD_INVALID, f"{mapping_id}: not a mapping")
    profile = catalog.get("profile", mapping.profile_id, mapping.profile_revision)
    for record, expected in ((mapping, mapping_digest), (profile, profile_digest)):
        if expected is not None and record.content_digest != expected:
            raise CatalogError(
                CatalogErrorCode.DIGEST_MISMATCH, f"{record.record_id} r{record.revision}: replay"
            )
    mappings = catalog.revisions("mapping", mapping_id)[:mapping_revision]
    highest: dict[str, int] = {}
    for item in mappings:
        if isinstance(item, MappingVersion):
            highest[item.profile_id] = max(highest.get(item.profile_id, 0), item.profile_revision)
    profiles = [
        record
        for profile_id, top in sorted(highest.items())
        for record in catalog.revisions("profile", profile_id)[:top]
    ]
    return Catalog((*profiles, *mappings))
