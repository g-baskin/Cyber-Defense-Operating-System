"""ENG-010 offline approved catalog: V01, V09/V12 catalog-metadata portions, S07b, S10a."""

from __future__ import annotations

import hashlib
import inspect
import json
import shutil
import socket
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from cdos.catalog import (
    Catalog,
    CatalogError,
    CatalogErrorCode,
    MappingVersion,
    ProfileVersion,
    ReviewStatus,
    load_approved_catalog,
    promote,
    reject,
    retire,
    seal,
)
from cdos.catalog.loader import APPROVED_CATALOG_DIR, MAX_FILE_BYTES, _read_catalog
from cdos.catalog.schema import catalog_json_schemas

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PROFILE_ID = "synthetic-firewall.network-traffic"
REVIEWER = "maintainer:catalog-reviewer"
DAY = date(2026, 12, 15)


def shipped_profile() -> ProfileVersion:
    _, catalog = load_approved_catalog()
    record = catalog.get("profile", PROFILE_ID, 1)
    assert isinstance(record, ProfileVersion)
    return record


def profile_data(**changes: Any) -> dict[str, Any]:
    data = shipped_profile().model_dump(mode="json")
    data.update(changes)
    return data


def build_profile(**changes: Any) -> ProfileVersion:
    return seal(ProfileVersion.model_validate(profile_data(**changes)))


def build_mapping(profile: ProfileVersion, **changes: Any) -> MappingVersion:
    ocsf = json.loads((REPOSITORY_ROOT / "schemas/ocsf/manifest.json").read_text())
    data: dict[str, Any] = {
        "mapping_id": "synthetic-firewall.network-traffic.test-mapping",
        "revision": 1,
        "supersedes": None,
        "synthetic": True,
        "profile_id": profile.profile_id,
        "profile_revision": profile.revision,
        # Placeholder target names: test-only, deliberately not OCSF attribute names.
        "target_schema": {
            "name": "ocsf",
            "version": "1.10.0",
            "artifact_commit": ocsf["commit"],
            "class_ref": "test-placeholder-class",
        },
        "field_mappings": [
            {"native_path": "src_addr", "target_attribute": "test.initiator", "transform": "direct"}
        ],
        "unmapped_native_paths": ["collector_tag"],
        "sources": profile.model_dump(mode="json")["sources"],
        "review": {"status": "candidate", "author": "cdos:eng-010-builder"},
        "content_digest": "0" * 64,
    }
    data.update(changes)
    return seal(MappingVersion.model_validate(data))


# --- shipped catalog -------------------------------------------------------------------------


def test_shipped_catalog_is_synthetic_candidate_and_not_usable() -> None:
    manifest, catalog = load_approved_catalog()
    profile = shipped_profile()

    assert manifest.contains_tenant_data is False
    assert profile.synthetic is True
    assert profile.review.status is ReviewStatus.CANDIDATE
    assert profile.content_digest == profile.computed_digest()
    assert all(source.rights == "cdos_original" for source in profile.sources)
    assert catalog.current_approved("profile", PROFILE_ID) is None
    with pytest.raises(CatalogError) as caught:
        catalog.require_approved("profile", PROFILE_ID, 1)
    assert caught.value.code is CatalogErrorCode.NOT_APPROVED


def test_loader_has_no_path_parameter_and_makes_no_network_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert inspect.signature(load_approved_catalog).parameters == {}

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    _, catalog = _read_catalog(APPROVED_CATALOG_DIR)
    assert catalog.records()


def test_checked_in_json_schemas_match_models_and_validate_shipped_files() -> None:
    root = REPOSITORY_ROOT / "schemas/catalog"
    for name, generated in catalog_json_schemas().items():
        checked_in = json.loads((root / f"{name}.schema.json").read_text())
        assert checked_in == generated
        Draft202012Validator.check_schema(checked_in)

    manifest_schema = json.loads((root / "catalog-manifest-v1.schema.json").read_text())
    record_schemas = {
        kind: json.loads((root / f"{kind}-version-v1.schema.json").read_text())
        for kind in ("profile", "mapping")
    }
    manifest = json.loads((APPROVED_CATALOG_DIR / "catalog-manifest.json").read_text())
    Draft202012Validator(manifest_schema).validate(manifest)
    for entry in manifest["entries"]:
        record = json.loads((APPROVED_CATALOG_DIR / entry["path"]).read_text())
        Draft202012Validator(record_schemas[entry["kind"]]).validate(record)


# --- V01 record completeness -----------------------------------------------------------------


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d["fields"][5].pop("condition"), id="conditional-without-condition"),
        pytest.param(lambda d: d["fields"][3].update(enum_values=[]), id="enum-without-values"),
        pytest.param(lambda d: d["fields"][0].pop("timestamp"), id="timestamp-without-semantics"),
        pytest.param(
            lambda d: d["fields"][16].update(semantic_role="source_address"),
            id="storage-metadata-as-source-address",
        ),
        pytest.param(lambda d: d["fields"].append(dict(d["fields"][0])), id="duplicate-path"),
        pytest.param(
            lambda d: d["fields"][9].update(editions=["undeclared"]), id="undeclared-edition"
        ),
        pytest.param(lambda d: d.update(product_versions=[]), id="no-product-version"),
        pytest.param(lambda d: d.update(product_versions=["1.1", "1.0"]), id="unsorted-versions"),
        pytest.param(lambda d: d.pop("event_family"), id="no-event-family"),
        pytest.param(lambda d: d.update(revision=2), id="revision-without-supersedes"),
        pytest.param(lambda d: d.update(unexpected="x"), id="unknown-field"),
        pytest.param(lambda d: d["sources"][0].update(url="http://x.example/a"), id="non-https"),
        pytest.param(lambda d: d["sources"][0].pop("retrieved_on"), id="no-retrieval-date"),
        pytest.param(lambda d: d["sources"][0].update(rights="restricted"), id="restricted"),
        pytest.param(lambda d: d["sources"][0].update(rights="open_license"), id="license-no-spdx"),
        pytest.param(
            lambda d: d["sources"][0].update(rights="metadata_only", snapshot_sha256="a" * 64),
            id="metadata-only-with-snapshot",
        ),
        pytest.param(
            lambda d: d["review"].update(status="superseded", reviewer=REVIEWER, reviewed_on=DAY),
            id="stored-superseded",
        ),
        pytest.param(lambda d: d["review"].update(status="approved"), id="approved-no-reviewer"),
        pytest.param(
            lambda d: d["review"].update(
                status="approved", reviewer="cdos:eng-010-builder", reviewed_on=DAY
            ),
            id="self-reviewed",
        ),
    ],
)
def test_incomplete_or_invalid_profile_is_rejected(mutate: Any) -> None:
    data = profile_data()
    mutate(data)
    with pytest.raises(ValidationError):
        ProfileVersion.model_validate(data)


def test_version_and_edition_specific_field_rules() -> None:
    profile = shipped_profile()
    standard = {f.path for f in profile.fields_for("1.0", "standard")}
    enterprise = {f.path for f in profile.fields_for("1.1", "enterprise")}

    assert "xlat_src_addr" not in standard
    assert {"xlat_src_addr", "xlat_dst_addr"} <= enterprise
    assert standard < enterprise
    for version, edition in (("2.0", "standard"), ("1.0", "unknown")):
        with pytest.raises(CatalogError) as caught:
            profile.fields_for(version, edition)
        assert caught.value.code is CatalogErrorCode.UNSUPPORTED_VERSION


# --- lifecycle, immutability and preservation -------------------------------------------------


def test_promotion_creates_new_revision_and_leaves_candidate_unchanged() -> None:
    candidate = shipped_profile()
    before = candidate.model_dump_json()
    approved = promote(candidate, REVIEWER, DAY)

    assert candidate.model_dump_json() == before
    assert (approved.revision, approved.supersedes) == (2, 1)
    assert approved.review.status is ReviewStatus.APPROVED
    assert approved.content_digest == approved.computed_digest() != candidate.content_digest

    catalog = Catalog([candidate]).with_record(approved)
    assert catalog.require_approved("profile", PROFILE_ID, 2) is approved
    assert catalog.status_of("profile", PROFILE_ID, 1) is ReviewStatus.CANDIDATE


def test_records_and_catalog_are_immutable() -> None:
    profile = shipped_profile()
    catalog = Catalog([profile])
    with pytest.raises(ValidationError):
        profile.revision = 9  # type: ignore[misc]
    with pytest.raises(AttributeError):
        catalog._chains = {}  # type: ignore[misc]
    with pytest.raises(CatalogError) as caught:
        catalog.with_record(profile)
    assert caught.value.code is CatalogErrorCode.DUPLICATE_REVISION
    assert catalog.records() == (profile,)


def test_superseded_and_retired_revisions_are_preserved_for_replay() -> None:
    r1 = shipped_profile()
    r2 = promote(r1, REVIEWER, DAY)
    r3 = seal(
        ProfileVersion.model_validate(
            profile_data(
                revision=3,
                supersedes=2,
                product_versions=["1.0", "1.1", "1.2"],
                content_digest="0" * 64,
            )
        )
    )
    r4 = promote(r3, REVIEWER, DAY)
    r5 = retire(r4, REVIEWER, DAY, "Synthetic product line withdrawn.")
    chain = [r1, r2, r3, r4, r5]
    catalog = Catalog(chain)

    assert catalog.status_of("profile", PROFILE_ID, 2) is ReviewStatus.SUPERSEDED
    assert catalog.status_of("profile", PROFILE_ID, 4) is ReviewStatus.RETIRED
    assert catalog.current_approved("profile", PROFILE_ID) is None
    for revision in (2, 4, 5):
        with pytest.raises(CatalogError):
            catalog.require_approved("profile", PROFILE_ID, revision)
    assert [r.content_digest for r in catalog.revisions("profile", PROFILE_ID)] == [
        r.content_digest for r in chain
    ]
    assert catalog.get("profile", PROFILE_ID, 2) is r2

    with pytest.raises(CatalogError) as caught:
        Catalog([r1, r2, r3, r5])
    assert caught.value.code is CatalogErrorCode.REVISION_CHAIN_BROKEN


@pytest.mark.parametrize(
    ("prepare", "reviewer", "code"),
    [
        (lambda p: p, "cdos:eng-010-builder", CatalogErrorCode.SELF_APPROVAL_DENIED),
        (lambda p: reject(p, REVIEWER, DAY), REVIEWER, CatalogErrorCode.TRANSITION_DENIED),
        (
            lambda p: retire(promote(p, REVIEWER, DAY), REVIEWER, DAY),
            REVIEWER,
            CatalogErrorCode.TRANSITION_DENIED,
        ),
        (lambda p: promote(p, REVIEWER, DAY), REVIEWER, CatalogErrorCode.TRANSITION_DENIED),
        (
            lambda p: build_profile(
                sources=[dict(p.model_dump(mode="json")["sources"][0], rights="unknown")]
            ),
            REVIEWER,
            CatalogErrorCode.RIGHTS_NOT_PERMITTED,
        ),
        (lambda p: build_profile(sources=[]), REVIEWER, CatalogErrorCode.INCOMPLETE_RECORD),
        (lambda p: build_profile(fields=[]), REVIEWER, CatalogErrorCode.INCOMPLETE_RECORD),
    ],
    ids=["self", "rejected", "retired", "approved", "unlicensed", "no-source", "no-fields"],
)
def test_promotion_is_refused(prepare: Any, reviewer: str, code: CatalogErrorCode) -> None:
    with pytest.raises(CatalogError) as caught:
        promote(prepare(shipped_profile()), reviewer, DAY)
    assert caught.value.code is code


def test_hand_written_approved_successor_of_approved_is_refused() -> None:
    r2 = promote(shipped_profile(), REVIEWER, DAY)
    data = r2.model_dump(mode="json")
    data.update(revision=3, supersedes=2, content_digest="0" * 64)
    r3 = seal(ProfileVersion.model_validate(data))
    with pytest.raises(CatalogError) as caught:
        Catalog([shipped_profile(), r2, r3])
    assert caught.value.code is CatalogErrorCode.TRANSITION_DENIED


def test_mapping_references_are_checked() -> None:
    profile = shipped_profile()
    mapping = build_mapping(profile)
    assert Catalog([profile, mapping]).get("mapping", mapping.mapping_id, 1) is mapping

    with pytest.raises(CatalogError) as caught:
        Catalog([profile, build_mapping(profile, unmapped_native_paths=["no_such_path"])])
    assert caught.value.code is CatalogErrorCode.UNKNOWN_REFERENCE

    with pytest.raises(CatalogError) as caught:
        Catalog([profile, build_mapping(profile, profile_revision=7)])
    assert caught.value.code is CatalogErrorCode.UNKNOWN_REFERENCE

    approved_mapping = promote(mapping, REVIEWER, DAY)
    with pytest.raises(CatalogError) as caught:
        Catalog([profile, mapping, approved_mapping])
    assert caught.value.code is CatalogErrorCode.NOT_APPROVED


# --- digest verification and fixed-directory loading -----------------------------------------


def test_tampered_record_fails_content_digest() -> None:
    profile = shipped_profile()
    tampered = profile.model_copy(update={"vendor": "Altered"})
    with pytest.raises(CatalogError) as caught:
        Catalog([tampered])
    assert caught.value.code is CatalogErrorCode.DIGEST_MISMATCH


def copy_catalog(tmp_path: Path) -> Path:
    root = tmp_path / "catalog"
    shutil.copytree(APPROVED_CATALOG_DIR, root)
    return root


def rewrite_manifest(root: Path, **entry_changes: Any) -> None:
    manifest_path = root / "catalog-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["entries"][0].update(entry_changes)
    manifest_path.write_text(json.dumps(manifest))


def record_path(root: Path) -> Path:
    return root / "profiles" / PROFILE_ID / "r1.json"


def test_copied_catalog_loads_identically(tmp_path: Path) -> None:
    _, catalog = _read_catalog(copy_catalog(tmp_path))
    assert catalog.records() == load_approved_catalog()[1].records()


def test_file_byte_tamper_fails_manifest_digest(tmp_path: Path) -> None:
    root = copy_catalog(tmp_path)
    path = record_path(root)
    path.write_bytes(path.read_bytes().replace(b"Synthetic Firewall", b"Synthetic Firewalls"))
    with pytest.raises(CatalogError) as caught:
        _read_catalog(root)
    assert caught.value.code is CatalogErrorCode.DIGEST_MISMATCH


def test_content_tamper_with_refreshed_file_hash_fails_content_digest(tmp_path: Path) -> None:
    root = copy_catalog(tmp_path)
    path = record_path(root)
    data = path.read_bytes().replace(b"Synthetic Firewall", b"Synthetic Firewalls")
    path.write_bytes(data)
    rewrite_manifest(root, sha256=hashlib.sha256(data).hexdigest())
    with pytest.raises(CatalogError) as caught:
        _read_catalog(root)
    assert caught.value.code is CatalogErrorCode.DIGEST_MISMATCH


@pytest.mark.parametrize(
    "path",
    [
        "../outside.json",
        "/etc/hosts",
        "profiles/../../outside.json",
        "profiles\\..\\outside.json",
        "profiles//synthetic-firewall.network-traffic/r1.json",
        "./profiles/synthetic-firewall.network-traffic/r1.json",
        "profiles/other/r1.json",
    ],
)
def test_path_traversal_and_non_canonical_paths_are_rejected(tmp_path: Path, path: str) -> None:
    root = copy_catalog(tmp_path)
    (tmp_path / "outside.json").write_text("{}")
    rewrite_manifest(root, path=path)
    with pytest.raises(CatalogError) as caught:
        _read_catalog(root)
    assert caught.value.code is CatalogErrorCode.PATH_REJECTED


def test_symlinked_record_is_rejected(tmp_path: Path) -> None:
    root = copy_catalog(tmp_path)
    path = record_path(root)
    outside = tmp_path / "outside.json"
    outside.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(outside)
    with pytest.raises(CatalogError) as caught:
        _read_catalog(root)
    assert caught.value.code is CatalogErrorCode.PATH_REJECTED


def test_oversize_and_malformed_files_are_rejected(tmp_path: Path) -> None:
    root = copy_catalog(tmp_path)
    record_path(root).write_bytes(b" " * (MAX_FILE_BYTES + 1))
    with pytest.raises(CatalogError) as caught:
        _read_catalog(root)
    assert caught.value.code is CatalogErrorCode.OVERSIZE

    (root / "catalog-manifest.json").write_bytes(b"{not json")
    with pytest.raises(CatalogError) as caught:
        _read_catalog(root)
    assert caught.value.code is CatalogErrorCode.MANIFEST_INVALID


@pytest.mark.parametrize(
    "change",
    [
        {"contains_tenant_data": True},
        {"license": "Proprietary"},
        {"manifest_format": "cdos.catalog.manifest/v0"},
    ],
)
def test_manifest_policy_fields_are_enforced(tmp_path: Path, change: dict[str, Any]) -> None:
    root = copy_catalog(tmp_path)
    manifest_path = root / "catalog-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest.update(change)
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(CatalogError) as caught:
        _read_catalog(root)
    assert caught.value.code is CatalogErrorCode.MANIFEST_INVALID


def test_manifest_identity_must_match_record(tmp_path: Path) -> None:
    root = copy_catalog(tmp_path)
    target = root / "profiles" / "synthetic-firewall.other" / "r1.json"
    target.parent.mkdir()
    shutil.copy(record_path(root), target)
    rewrite_manifest(
        root, record_id="synthetic-firewall.other", path="profiles/synthetic-firewall.other/r1.json"
    )
    with pytest.raises(CatalogError) as caught:
        _read_catalog(root)
    assert caught.value.code is CatalogErrorCode.MANIFEST_INVALID


def test_wheel_configuration_ships_the_approved_catalog_directory() -> None:
    import tomllib

    config = tomllib.loads((REPOSITORY_ROOT / "pyproject.toml").read_text())
    wheel = config["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel["packages"] == ["src/cdos"]
    assert not {"exclude", "only-include", "artifacts"} & set(wheel)
    assert APPROVED_CATALOG_DIR.is_relative_to(REPOSITORY_ROOT / "src/cdos")
    gitignore = (REPOSITORY_ROOT / ".gitignore").read_text()
    assert "*.json" not in gitignore and "approved" not in gitignore


def approved_profile_and_mapping() -> tuple[list[Any], MappingVersion]:
    r1 = shipped_profile()
    r2 = promote(r1, REVIEWER, DAY)
    m1 = build_mapping(r2)
    m2 = promote(m1, REVIEWER, DAY)
    return [r1, r2, m1, m2], m2


def test_mapping_is_usable_while_pinned_profile_is_approved() -> None:
    records, mapping = approved_profile_and_mapping()
    catalog = Catalog(records)
    assert catalog.current_approved("mapping", mapping.mapping_id) is mapping
    assert catalog.require_approved("mapping", mapping.mapping_id, 2) is mapping


def test_mapping_not_usable_after_pinned_profile_is_retired() -> None:
    records, mapping = approved_profile_and_mapping()
    retired = retire(records[1], REVIEWER, DAY)
    catalog = Catalog([*records, retired])

    assert catalog.status_of("profile", PROFILE_ID, 2) is ReviewStatus.RETIRED
    assert catalog.current_approved("mapping", mapping.mapping_id) is None
    with pytest.raises(CatalogError) as caught:
        catalog.require_approved("mapping", mapping.mapping_id, 2)
    assert caught.value.code is CatalogErrorCode.NOT_APPROVED
    assert catalog.get("mapping", mapping.mapping_id, 2) is mapping


def test_mapping_not_usable_after_pinned_profile_is_superseded() -> None:
    records, mapping = approved_profile_and_mapping()
    data = records[1].model_dump(mode="json")
    data.update(
        revision=3,
        supersedes=2,
        review={"status": "candidate", "author": "cdos:eng-010-builder"},
        content_digest="0" * 64,
    )
    r3 = seal(ProfileVersion.model_validate(data))
    r4 = promote(r3, REVIEWER, DAY)
    catalog = Catalog([*records, r3, r4])

    assert catalog.status_of("profile", PROFILE_ID, 2) is ReviewStatus.SUPERSEDED
    assert catalog.current_approved("mapping", mapping.mapping_id) is None
    with pytest.raises(CatalogError) as caught:
        catalog.require_approved("mapping", mapping.mapping_id, 2)
    assert caught.value.code is CatalogErrorCode.NOT_APPROVED
    assert catalog.get("mapping", mapping.mapping_id, 2) is mapping
    assert catalog.get("profile", PROFILE_ID, 2) is records[1]


def test_pending_profile_candidate_does_not_revoke_pinned_mapping() -> None:
    records, mapping = approved_profile_and_mapping()
    data = records[1].model_dump(mode="json")
    data.update(
        revision=3,
        supersedes=2,
        review={"status": "candidate", "author": "cdos:eng-010-builder"},
        content_digest="0" * 64,
    )
    catalog = Catalog([*records, seal(ProfileVersion.model_validate(data))])
    assert catalog.require_approved("mapping", mapping.mapping_id, 2) is mapping
