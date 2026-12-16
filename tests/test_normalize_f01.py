"""ENG-013 F01 tests: the ENG-009 harness records through the harness OCSF mapping.

Every F01 record for tenants A and B either maps and validates against the pinned OCSF 1.10.0
network_activity class, or is quarantined with the reason the independent ENG-009 oracle
expects. Trace: V05, V06, V08 (time portion), S07.
"""

from __future__ import annotations

import json
from datetime import date, datetime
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
    load_approved_catalog,
    promote,
    seal,
)
from cdos.normalize import FieldOutcome, NormalizedEvent, normalize_records, verify_mapping

ROOT = Path(__file__).resolve().parents[1]
PROFILE_ID = "cdos-harness.network-traffic"
MAPPING_ID = "cdos-harness.network-traffic.ocsf-network-activity"
AUTHOR = "cdos:eng-013-builder"
REVIEWER = "maintainer:schema-reviewer"
DAY = date(2026, 12, 16)
# Oracle defect kinds that the engine reports under a more general stable reason.
ORACLE_TO_ENGINE = {"invalid_address": "invalid_value"}


def promoted() -> tuple[Catalog, int]:
    _, catalog = load_approved_catalog()
    profile = promote(catalog.get("profile", PROFILE_ID, 1), REVIEWER, DAY)  # type: ignore[type-var]
    catalog = catalog.with_record(profile)
    mapping = catalog.get("mapping", MAPPING_ID, 1)
    assert isinstance(mapping, MappingVersion)
    repinned = seal(
        mapping.model_copy(
            update={"revision": 2, "supersedes": 1, "profile_revision": profile.revision}
        )
    )
    final = promote(repinned, REVIEWER, DAY)
    return catalog.with_record(repinned).with_record(final), final.revision


def run(tenant: str) -> tuple[list[dict[str, Any]], dict[str, Any], tuple[NormalizedEvent, ...]]:
    natives = json.loads((ROOT / f"fixtures/records/f01/tenant-{tenant}-v1.json").read_text())
    expected = json.loads((ROOT / f"fixtures/expected/f01/tenant-{tenant}-v1.json").read_text())
    catalog, revision = promoted()
    results = normalize_records(
        natives,
        catalog=catalog,
        mapping_id=MAPPING_ID,
        mapping_revision=revision,
        product_version="1",
        edition="standard",
    )
    return natives, expected, results


def oracle_reasons(defects: list[str]) -> set[tuple[str, str]]:
    out = set()
    for defect in defects:
        kind, pointer = defect.split(":", 1)
        out.add((ORACLE_TO_ENGINE.get(kind, kind), pointer.strip("/").replace("/", ".")))
    return out


def test_shipped_harness_profile_and_mapping_are_pinned_candidates() -> None:
    _, catalog = load_approved_catalog()
    profile = catalog.get("profile", PROFILE_ID, 1)
    mapping = catalog.get("mapping", MAPPING_ID, 1)
    assert isinstance(profile, ProfileVersion) and isinstance(mapping, MappingVersion)
    for record in (profile, mapping):
        assert record.synthetic and record.review.status is ReviewStatus.CANDIDATE
        assert record.review.reviewer is None
        assert record.content_digest == record.computed_digest()
    assert all(s.rights == "cdos_original" for s in profile.sources)
    assert (mapping.profile_id, mapping.profile_revision) == (PROFILE_ID, 1)
    assert (mapping.target_schema.version, mapping.target_schema.class_ref) == (
        "1.10.0",
        "network_activity",
    )
    verify_mapping(mapping, profile)
    with pytest.raises(CatalogError) as caught:
        normalize_records(
            [],
            catalog=catalog,
            mapping_id=MAPPING_ID,
            mapping_revision=1,
            product_version="1",
            edition="standard",
        )
    assert caught.value.code is CatalogErrorCode.NOT_APPROVED


def test_harness_promotion_rejects_self_approval() -> None:
    _, catalog = load_approved_catalog()
    with pytest.raises(CatalogError) as caught:
        promote(catalog.get("mapping", MAPPING_ID, 1), AUTHOR, DAY)  # type: ignore[type-var]
    assert caught.value.code is CatalogErrorCode.SELF_APPROVAL_DENIED


@pytest.mark.parametrize("tenant", ["a", "b"])
def test_every_f01_record_maps_or_is_quarantined_as_the_oracle_expects(tenant: str) -> None:
    natives, expected, results = run(tenant)
    assert len(results) == len(natives) == expected["record_count"]
    accepted = 0
    for native, want, got in zip(natives, expected["records"], results, strict=True):
        assert native["record_id"] == want["record_id"]
        assert got.mapping.mapping_id == MAPPING_ID and got.mapping.mapping_digest
        if want["status"] == "invalid":
            assert got.status == "quarantined" and got.ocsf_event is None
            got_reasons = {(i.reason.value, i.native_path) for i in got.quarantine}
            assert got_reasons == oracle_reasons(want["defects"]), want["record_id"]
            continue
        accepted += 1
        assert got.status == "accepted", (want["record_id"], got.quarantine)
        assert got.validation is not None and got.validation.fully_mapped
        event = got.ocsf_event
        assert event is not None
        assert event["class_uid"] == 4001 and event["type_uid"] == 400100
        assert event["src_endpoint"]["ip"] == native["src"]["ip"]
        assert event["dst_endpoint"]["ip"] == native["dst"]["ip"]
        assert event["device"]["uid"] == want["observer_id"]
        assert event["metadata"]["original_event_uid"] == want["record_id"]
    assert accepted == expected["status_counts"]["valid"] + expected["status_counts"].get(
        "out_of_window", 0
    )


@pytest.mark.parametrize("tenant", ["a", "b"])
def test_f01_time_roles_and_unmapped_fields_match_the_oracle(tenant: str) -> None:
    _, expected, results = run(tenant)
    for want, got in zip(expected["records"], results, strict=True):
        label = want["record_id"]
        event_time = got.time.event_time
        if want["event_time_utc"] is None:
            assert event_time is None, label
        else:
            assert event_time is not None, label
            instant = datetime.fromisoformat(want["event_time_utc"])
            assert event_time.epoch_ms == int(instant.timestamp() * 1000), label
            assert event_time.original_offset == want["event_time_original_offset"], label
            assert event_time.offset_source == "value"
        assert got.time.receipt_delay_ms == want["receipt_delay_ms"], label
        assert got.roles.observer == want["observer_id"], label
        assert got.roles.collector == want["collector_id"], label
        assert (got.roles.translation.source_ip is not None) == want["translated_source_present"], (
            label
        )
        assert (got.roles.translation.destination_ip is not None) == want[
            "translated_destination_present"
        ], label
        undeclared = {u.path.split(".")[0] for u in got.unmapped_native if u.reason == "undeclared"}
        assert undeclared == set(want["unmapped_fields"]), label
        for parent in want["null_optional"]:
            children = [f for f in got.field_outcomes if f.native_path.startswith(f"{parent}.")]
            assert children and all(f.outcome is FieldOutcome.EXPLICIT_NULL for f in children)
        if got.ocsf_event is not None:
            text = json.dumps(got.ocsf_event)
            for kept_apart in filter(None, [got.roles.collector, got.roles.translation.source_ip]):
                assert kept_apart not in text, label


def test_f01_storage_and_collector_are_not_projected_as_endpoints() -> None:
    _, _, results = run("a")
    first = results[0]
    kinds = {f.native_path: f.outcome for f in first.field_outcomes}
    for path in ("observer.collector_id", "storage.index", "storage.source_host", "nat.src_ip"):
        assert kinds[path] is FieldOutcome.NOT_PROJECTED
    assert first.ocsf_event is not None
    assert "collector-01.tenant-a.example" not in json.dumps(first.ocsf_event)


def test_f01_mapping_is_deterministic_across_runs() -> None:
    assert run("b")[2] == run("b")[2]
