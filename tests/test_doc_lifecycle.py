"""ENG-019 tests: documentation version lifecycle over the F08 profile-revision fixtures.

Trace: V09 (change candidates from approved local snapshots, diff, review status, stale flag,
independent mapping verification, immutable history, rollback, replay with original versions,
no automatic promotion), V12 (pinned provenance, unsupported/unlicensed content rejected),
S07b (tamper and unapproved revisions refused), S10a (rights recorded, unknown rights refused,
no network or crawler). All content is CDOS-authored and describes a fictional product.
"""

from __future__ import annotations

import ast
import hashlib
import json
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from cdos.catalog import (
    Catalog,
    CatalogError,
    CatalogErrorCode,
    MappingVersion,
    ProfileVersion,
    ReviewStatus,
    RightsStatus,
    load_approved_catalog,
    promote,
    reject,
    seal,
)
from cdos.catalog.changes import (
    FAMILY_DEPRECATED_NOTE,
    ChangeKind,
    SourceManifest,
    StaleReason,
    approve_candidate,
    import_change_candidate,
    load_snapshot,
    parse_source_manifest,
    reject_candidate,
    replay_catalog,
    rollback,
    stale_status,
)
from cdos.catalog.models import Review
from cdos.normalize import normalize_record

ROOT = Path(__file__).resolve().parents[1]
F08 = ROOT / "fixtures/f08"
PROFILE_ID = "synthetic-firewall.network-traffic"
MAPPING_ID = "synthetic-firewall.network-traffic.ocsf-network-activity"
IMPORTER = "cdos:eng-019-importer"
REVIEWER = "maintainer:catalog-reviewer"
DAY = date(2026, 12, 21)


def manifest(name: str) -> SourceManifest:
    return parse_source_manifest(json.loads((F08 / f"manifests/{name}.json").read_text()))


def snapshot_bytes(name: str) -> bytes:
    return (F08 / f"snapshots/{name}.json").read_bytes()


def baseline() -> Catalog:
    """Shipped candidates approved in memory: profile r2 approved, mapping r3 approved on r2."""
    _, catalog = load_approved_catalog()
    profile = catalog.get("profile", PROFILE_ID, 1)
    mapping = catalog.get("mapping", MAPPING_ID, 1)
    assert isinstance(profile, ProfileVersion) and isinstance(mapping, MappingVersion)
    approved = promote(profile, REVIEWER, date(2026, 12, 16))
    repinned = seal(
        mapping.model_copy(update={"revision": 2, "supersedes": 1, "profile_revision": 2})
    )
    final = promote(repinned, REVIEWER, date(2026, 12, 16))
    return catalog.with_record(approved).with_record(repinned).with_record(final)


def native(**changes: object) -> dict[str, Any]:
    record: dict[str, Any] = {
        "evt_time": "2026-01-15T12:01:05.250Z",
        "rcv_time": "2026-01-15T12:01:06.000Z",
        "observer_id": "fw-synthetic-01.example",
        "stage": "end",
        "src_addr": "192.0.2.10",
        "src_port": 51514,
        "dst_addr": "198.51.100.20",
        "dst_port": 443,
        "proto": "tcp",
        "verdict": "allow",
        "session_ref": "s-0001",
        "bytes_to_dst": 1200,
        "bytes_to_src": 5400,
    }
    record.update(changes)
    return record


def assess(catalog: Catalog, mapping_revision: int) -> Any:
    return normalize_record(
        native(),
        catalog=catalog,
        mapping_id=MAPPING_ID,
        mapping_revision=mapping_revision,
        product_version="1.1",
        edition="enterprise",
    )


# --- manifests and snapshots (V12, S10a, S07b) -------------------------------------------------


def test_f08_index_digests_match_the_snapshot_files() -> None:
    index = json.loads((F08 / "manifest.json").read_text())
    assert index["synthetic"] is True and index["contains_vendor_text"] is False
    for name, digest in index["snapshot_sha256"].items():
        assert hashlib.sha256(snapshot_bytes(name)).hexdigest() == digest


def test_source_manifest_records_url_version_date_rights_and_digest() -> None:
    m = manifest("docs-1-2")
    assert m.official_url.startswith("https://") and m.document_version == "1.2"
    assert m.retrieved_on == date(2026, 12, 21) and m.rights.value == "cdos_original"
    ref = m.source_reference()
    assert ref.snapshot_sha256 == m.snapshot_sha256 and ref.document_version == "1.2"
    metadata_only = m.model_copy(update={"rights": RightsStatus.METADATA_ONLY})
    assert metadata_only.source_reference().snapshot_sha256 is None


@pytest.mark.parametrize(
    "change",
    [
        {"rights": "restricted"},
        {"rights": "open_license"},
        {"official_url": "http://docs.synthetic-firewall.example/x"},
        {"snapshot_kind": "vendor_copy"},
        {"crawl": True},
    ],
)
def test_invalid_source_manifest_is_rejected(change: dict[str, object]) -> None:
    payload = {**json.loads((F08 / "manifests/docs-1-2.json").read_text()), **change}
    with pytest.raises(CatalogError) as err:
        parse_source_manifest(payload)
    assert err.value.code is CatalogErrorCode.MANIFEST_INVALID


def test_f08b_wrong_snapshot_digest_is_rejected() -> None:
    with pytest.raises(CatalogError) as err:
        load_snapshot(manifest("docs-1-2-wrong-digest"), snapshot_bytes("docs-1-2"))
    assert err.value.code is CatalogErrorCode.DIGEST_MISMATCH


def test_f08d_unknown_rights_import_is_rejected_before_any_revision() -> None:
    catalog = baseline()
    with pytest.raises(CatalogError) as err:
        import_change_candidate(
            catalog, manifest("docs-1-2-unknown-rights"), snapshot_bytes("docs-1-2"), IMPORTER
        )
    assert err.value.code is CatalogErrorCode.RIGHTS_NOT_PERMITTED
    assert len(catalog.revisions("profile", PROFILE_ID)) == 2


def _with_digest(m: SourceManifest, data: bytes) -> SourceManifest:
    return m.model_copy(update={"snapshot_sha256": hashlib.sha256(data).hexdigest()})


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda s: {**s, "contains_vendor_text": True}, CatalogErrorCode.SNAPSHOT_INVALID),
        (lambda s: {**s, "manifest_id": "other.docs"}, CatalogErrorCode.SNAPSHOT_INVALID),
        (lambda s: {**s, "event_family": "authentication"}, CatalogErrorCode.SNAPSHOT_INVALID),
        (lambda s: {**s, "padding": "x" * 140_000}, CatalogErrorCode.OVERSIZE),
    ],
)
def test_tampered_or_mismatched_snapshot_is_rejected(mutate: Any, code: CatalogErrorCode) -> None:
    data = json.dumps(mutate(json.loads(snapshot_bytes("docs-1-2")))).encode()
    with pytest.raises(CatalogError) as err:
        import_change_candidate(
            baseline(), _with_digest(manifest("docs-1-2"), data), data, IMPORTER
        )
    assert err.value.code is code


# --- F08a/F08c: diff, impact, unreviewed candidate (V09) --------------------------------------


def test_f08a_updated_and_deprecated_fields_produce_a_structured_diff() -> None:
    result = import_change_candidate(
        baseline(), manifest("docs-1-2"), snapshot_bytes("docs-1-2"), IMPORTER
    )
    changes = {(c.kind, c.path) for c in result.diff.changes}
    assert changes == {
        (ChangeKind.FIELD_ADDED, "app_name"),
        (ChangeKind.FIELD_DEPRECATED, "session_ref"),
        (ChangeKind.DATA_TYPE_CHANGED, "bytes_to_dst"),
        (ChangeKind.CONDITIONALITY_CHANGED, "src_port"),
        (ChangeKind.PRODUCT_VERSIONS_CHANGED, None),
    }
    assert result.diff.base_revision == 2 and result.diff.candidate_revision == 3
    assert result.diff.base_digest != result.diff.candidate_digest
    assert result.diff.snapshot_digest_changed


def test_f08a_mapping_impact_reports_breaks_and_affected_fields() -> None:
    result = import_change_candidate(
        baseline(), manifest("docs-1-2"), snapshot_bytes("docs-1-2"), IMPORTER
    )
    (impact,) = result.impact.mappings
    assert impact.mapping_id == MAPPING_ID and impact.mapping_revision == 3
    assert impact.role == "approved"
    assert impact.outcome == "breaks" and impact.error_code == "transform_incompatible"
    assert impact.affected_fields == ("bytes_to_dst", "session_ref", "src_port")
    assert impact.notify == "cdos:eng-013-builder" and impact.replay_only_after_approval
    assert result.impact.breaking == (impact,)


def test_f08c_import_is_an_unreviewed_candidate_and_never_auto_promoted() -> None:
    catalog = baseline()
    result = import_change_candidate(
        catalog, manifest("docs-1-2"), snapshot_bytes("docs-1-2"), IMPORTER
    )
    again = import_change_candidate(
        result.catalog, manifest("docs-1-2"), snapshot_bytes("docs-1-2"), IMPORTER
    )
    for view, revision in ((result.catalog, 3), (again.catalog, 4)):
        assert view.status_of("profile", PROFILE_ID, revision) is ReviewStatus.CANDIDATE
        assert view.current_approved("profile", PROFILE_ID) == catalog.get("profile", PROFILE_ID, 2)
        with pytest.raises(CatalogError) as err:
            view.require_approved("profile", PROFILE_ID, revision)
        assert err.value.code is CatalogErrorCode.NOT_APPROVED
    assert result.candidate.review.author == IMPORTER and result.candidate.review.reviewer is None
    flag = stale_status(again.catalog, manifest("docs-1-2"), DAY)
    assert flag.stale and flag.approved_revision == 2
    assert StaleReason.SOURCE_NEWER in flag.reasons
    # The original approved mapping keeps working until a reviewer approves the change.
    assert assess(again.catalog, 3).status == "accepted"


# --- review workflow (V09, S07b) ---------------------------------------------------------------


def test_importer_cannot_approve_own_candidate() -> None:
    result = import_change_candidate(
        baseline(), manifest("docs-1-2"), snapshot_bytes("docs-1-2"), IMPORTER
    )
    with pytest.raises(CatalogError) as err:
        approve_candidate(result.catalog, PROFILE_ID, IMPORTER, DAY)
    assert err.value.code is CatalogErrorCode.SELF_APPROVAL_DENIED


def test_f08d_reviewer_rejection_keeps_the_approved_revision() -> None:
    result = import_change_candidate(
        baseline(), manifest("docs-1-2"), snapshot_bytes("docs-1-2"), IMPORTER
    )
    rejected = reject_candidate(result.catalog, PROFILE_ID, REVIEWER, DAY, "Breaks mapping.")
    assert rejected.status_of("profile", PROFILE_ID, 4) is ReviewStatus.REJECTED
    assert rejected.current_approved("profile", PROFILE_ID).revision == 2  # type: ignore[union-attr]
    with pytest.raises(CatalogError) as err:
        approve_candidate(rejected, PROFILE_ID, REVIEWER, DAY)
    assert err.value.code is CatalogErrorCode.TRANSITION_DENIED
    reimport = import_change_candidate(
        rejected, manifest("docs-1-2"), snapshot_bytes("docs-1-2"), IMPORTER
    )
    assert reimport.candidate.revision == 5


def test_approval_supersedes_and_withdraws_old_mapping_for_new_use_only() -> None:
    result = import_change_candidate(
        baseline(), manifest("docs-1-1"), snapshot_bytes("docs-1-1"), IMPORTER
    )
    assert result.impact.mappings[0].outcome == "compatible"
    catalog = approve_candidate(result.catalog, PROFILE_ID, REVIEWER, DAY)
    assert catalog.status_of("profile", PROFILE_ID, 2) is ReviewStatus.SUPERSEDED
    assert catalog.current_approved("mapping", MAPPING_ID) is None
    with pytest.raises(CatalogError):
        assess(catalog, 3)


# --- F08b stale flag -------------------------------------------------------------------------


def test_f08b_changed_snapshot_digest_and_review_interval_mark_stale() -> None:
    result = import_change_candidate(
        baseline(), manifest("docs-1-1"), snapshot_bytes("docs-1-1"), IMPORTER
    )
    catalog = approve_candidate(result.catalog, PROFILE_ID, REVIEWER, DAY)
    current = stale_status(catalog, manifest("docs-1-1"), DAY + timedelta(days=1))
    assert not current.stale and current.approved_revision == 4
    recaptured = stale_status(catalog, manifest("docs-1-1-recapture"), DAY + timedelta(days=1))
    assert recaptured.reasons == (StaleReason.SNAPSHOT_DIGEST_CHANGED,)
    overdue = stale_status(catalog, manifest("docs-1-1"), DAY + timedelta(days=181))
    assert overdue.reasons == (StaleReason.REVIEW_OVERDUE,)
    change = import_change_candidate(
        catalog, manifest("docs-1-1-recapture"), snapshot_bytes("docs-1-1-recapture"), IMPORTER
    )
    assert [c.kind for c in change.diff.changes] == [ChangeKind.CONDITIONS_CHANGED]
    assert change.diff.snapshot_digest_changed
    assert change.impact.mappings[0].outcome == "compatible"


def test_no_approved_revision_is_stale() -> None:
    _, shipped = load_approved_catalog()
    flag = stale_status(shipped, manifest("docs-1-1"), DAY)
    assert flag.reasons == (StaleReason.NO_APPROVED_REVISION,)


def test_f08f_event_family_deprecation_is_flagged_not_retired() -> None:
    result = import_change_candidate(
        baseline(),
        manifest("docs-1-3-family-deprecated"),
        snapshot_bytes("docs-1-3-family-deprecated"),
        IMPORTER,
    )
    kinds = {c.kind for c in result.diff.changes}
    assert ChangeKind.EVENT_FAMILY_DEPRECATED in kinds
    assert FAMILY_DEPRECATED_NOTE in result.candidate.limitations
    assert result.catalog.current_approved("profile", PROFILE_ID).revision == 2  # type: ignore[union-attr]


# --- F08e immutable history, rollback and replay --------------------------------------------


def test_f08e_rollback_appends_reviewed_revision_and_replays_original_versions() -> None:
    catalog = baseline()
    original = assess(catalog, 3)
    history = [r.model_dump_json() for r in catalog.records()]

    change = import_change_candidate(
        catalog, manifest("docs-1-2"), snapshot_bytes("docs-1-2"), IMPORTER
    )
    catalog = approve_candidate(change.catalog, PROFILE_ID, REVIEWER, DAY)
    with pytest.raises(CatalogError) as err:
        rollback(catalog, PROFILE_ID, 3, IMPORTER)  # r3 was a candidate, never approved
    assert err.value.code is CatalogErrorCode.NOT_APPROVED
    catalog, restored = rollback(catalog, PROFILE_ID, 2, IMPORTER)
    assert restored.revision == 5 and restored.review.status is ReviewStatus.CANDIDATE
    catalog = approve_candidate(catalog, PROFILE_ID, REVIEWER, DAY)
    r2 = catalog.get("profile", PROFILE_ID, 2)
    r6 = catalog.get("profile", PROFILE_ID, 6)
    assert isinstance(r2, ProfileVersion) and isinstance(r6, ProfileVersion)
    assert r6.fields == r2.fields and r6.sources == r2.sources
    assert r6.content_digest != r2.content_digest

    # Immutable history: every earlier revision is byte-identical and cannot be overwritten.
    for record in history:
        assert record in {r.model_dump_json() for r in catalog.records()}
    with pytest.raises(CatalogError) as dup:
        catalog.with_record(r2)
    assert dup.value.code is CatalogErrorCode.DUPLICATE_REVISION

    # Old mapping is withdrawn for new use, but replays with its original versions.
    with pytest.raises(CatalogError):
        assess(catalog, 3)
    ref = original.mapping
    view = replay_catalog(catalog, MAPPING_ID, 3, ref.mapping_digest, ref.profile_digest)
    assert assess(view, 3) == original
    with pytest.raises(CatalogError) as bad:
        replay_catalog(catalog, MAPPING_ID, 3, "0" * 64)
    assert bad.value.code is CatalogErrorCode.DIGEST_MISMATCH


def test_pending_mapping_revision_does_not_mask_breakage_of_the_approved_one() -> None:
    catalog = baseline()
    approved = catalog.get("mapping", MAPPING_ID, 3)
    assert isinstance(approved, MappingVersion)
    kept = tuple(
        m for m in approved.field_mappings if m.native_path not in {"bytes_to_dst", "session_ref"}
    )
    pending = seal(
        approved.model_copy(
            update={
                "revision": 4,
                "supersedes": 3,
                "field_mappings": kept,
                "unmapped_native_paths": tuple(
                    sorted((*approved.unmapped_native_paths, "bytes_to_dst"))
                ),
                "review": Review(status=ReviewStatus.CANDIDATE, author="cdos:eng-019-mapper"),
            }
        )
    )
    catalog = catalog.with_record(pending)
    result = import_change_candidate(
        catalog, manifest("docs-1-2"), snapshot_bytes("docs-1-2"), IMPORTER
    )
    by_role = {m.role: m for m in result.impact.mappings}
    assert set(by_role) == {"approved", "pending"}
    assert by_role["approved"].mapping_revision == 3
    assert by_role["approved"].outcome == "breaks"
    assert by_role["approved"].error_code == "transform_incompatible"
    assert by_role["pending"].mapping_revision == 4
    assert by_role["pending"].outcome == "compatible"
    assert by_role["pending"].notify == "cdos:eng-019-mapper"
    assert result.impact.breaking == (by_role["approved"],)


def test_replay_includes_profiles_pinned_by_earlier_rejected_mapping_revisions() -> None:
    catalog = baseline()  # profile r2 approved; mapping r3 approved on profile r2
    change = import_change_candidate(
        catalog, manifest("docs-1-1"), snapshot_bytes("docs-1-1"), IMPORTER
    )
    catalog = change.catalog  # profile r3 candidate
    approved = catalog.get("mapping", MAPPING_ID, 3)
    assert isinstance(approved, MappingVersion)
    newer = seal(
        approved.model_copy(
            update={
                "revision": 4,
                "supersedes": 3,
                "profile_revision": 3,
                "review": Review(status=ReviewStatus.CANDIDATE, author="cdos:eng-019-mapper"),
            }
        )
    )
    catalog = catalog.with_record(newer).with_record(reject(newer, REVIEWER, DAY))
    older = seal(
        approved.model_copy(
            update={
                "revision": 6,
                "supersedes": 5,
                "profile_revision": 2,
                "review": Review(status=ReviewStatus.CANDIDATE, author="cdos:eng-019-mapper"),
            }
        )
    )
    final = promote(older, REVIEWER, DAY)
    catalog = catalog.with_record(older).with_record(final)
    original = assess(catalog, 7)
    catalog = approve_candidate(catalog, PROFILE_ID, REVIEWER, DAY)  # later profile change
    view = replay_catalog(
        catalog, MAPPING_ID, 7, original.mapping.mapping_digest, original.mapping.profile_digest
    )
    assert [r.revision for r in view.revisions("profile", PROFILE_ID)] == [1, 2, 3]
    assert assess(view, 7) == original


def test_replay_refuses_a_mapping_revision_that_was_never_approved() -> None:
    view = replay_catalog(baseline(), MAPPING_ID, 2)
    with pytest.raises(CatalogError) as err:
        assess(view, 2)
    assert err.value.code is CatalogErrorCode.NOT_APPROVED


# --- no crawler or network (S10b) --------------------------------------------------------------


def test_lifecycle_module_has_no_network_file_or_process_access() -> None:
    source = (ROOT / "src/cdos/catalog/changes.py").read_text()
    imported: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"open", "exec", "eval", "__import__"}
    assert imported <= {
        "__future__",
        "hashlib",
        "json",
        "datetime",
        "enum",
        "typing",
        "pydantic",
        "cdos",
    }
