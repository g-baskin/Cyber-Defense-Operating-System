"""ENG-013 tests: versioned synthetic-firewall to OCSF 1.10.0 network_activity mapping.

Trace: V05 (field outcomes, roles), V06 (pinned schema validation, quarantine, unmapped),
V08 time portion (event/receipt time, timezone, precision), S07 (unapproved/retired refused,
mapping version and digest on every output). Records below are CDOS-authored synthetic values
in documentation address ranges.
"""

from __future__ import annotations

import copy
import json
from datetime import date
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
    retire,
    seal,
)
from cdos.catalog.models import FieldKind
from cdos.normalize import (
    REDACTION_MARKER,
    FieldOutcome,
    MappingSpecError,
    MappingSpecErrorCode,
    NormalizedEvent,
    normalize_record,
    normalize_records,
    verify_mapping,
)
from cdos.schema.ocsf import load_ocsf_schema, validate_event

ROOT = Path(__file__).resolve().parents[1]
PROFILE_ID = "synthetic-firewall.network-traffic"
MAPPING_ID = "synthetic-firewall.network-traffic.ocsf-network-activity"
AUTHOR = "cdos:eng-013-builder"
REVIEWER = "maintainer:schema-reviewer"
DAY = date(2026, 12, 16)
DROP = object()


def shipped() -> tuple[Catalog, ProfileVersion, MappingVersion]:
    _, catalog = load_approved_catalog()
    profile = catalog.get("profile", PROFILE_ID, 1)
    mapping = catalog.get("mapping", MAPPING_ID, 1)
    assert isinstance(profile, ProfileVersion) and isinstance(mapping, MappingVersion)
    return catalog, profile, mapping


def approved(field_changes: dict[str, dict[str, Any]] | None = None) -> tuple[Catalog, int]:
    """Promote the shipped profile and a re-pinned mapping in memory with a distinct reviewer."""
    catalog, profile, mapping = shipped()
    if field_changes:
        fields = [
            type(f).model_validate({**f.model_dump(), **field_changes.get(f.path, {})})
            for f in profile.fields
        ]
        profile = seal(
            profile.model_copy(update={"revision": 2, "supersedes": 1, "fields": tuple(fields)})
        )
        catalog = catalog.with_record(profile)
    profile = promote(profile, REVIEWER, DAY)
    catalog = catalog.with_record(profile)
    repinned = seal(
        mapping.model_copy(
            update={"revision": 2, "supersedes": 1, "profile_revision": profile.revision}
        )
    )
    final = promote(repinned, REVIEWER, DAY)
    catalog = catalog.with_record(repinned).with_record(final)
    return catalog, final.revision


def record(**changes: object) -> dict[str, Any]:
    base: dict[str, Any] = {
        "evt_time": "2026-01-15T12:01:05.250Z",
        "rcv_time": "2026-01-15T12:01:06.000Z",
        "observer_id": "fw-synthetic-01.example",
        "stage": "end",
        "src_addr": "192.0.2.10",
        "src_port": 51514,
        "dst_addr": "198.51.100.20",
        "dst_port": 443,
        "proto": "tcp",
        "xlat_src_addr": "203.0.113.10",
        "verdict": "allow",
        "rule_ref": "rule-7",
        "session_ref": "s-0001",
        "bytes_to_dst": 1200,
        "bytes_to_src": 5400,
        "collector_tag": "collector-synthetic-01",
    }
    for key, value in changes.items():
        if value is DROP:
            base.pop(key)
        else:
            base[key] = value
    return base


def run(
    native: object, catalog: Catalog | None = None, revision: int | None = None, **kw: str
) -> NormalizedEvent:
    if catalog is None:
        catalog, revision = approved()
    assert revision is not None
    return normalize_record(
        native,
        catalog=catalog,
        mapping_id=MAPPING_ID,
        mapping_revision=revision,
        product_version=kw.get("product_version", "1.1"),
        edition=kw.get("edition", "enterprise"),
    )


def outcome(result: NormalizedEvent, path: str) -> FieldOutcome:
    return next(f.outcome for f in result.field_outcomes if f.native_path == path)


def reasons(result: NormalizedEvent) -> set[tuple[str, str | None]]:
    return {(issue.reason.value, issue.native_path) for issue in result.quarantine}


# --- catalog pinning and lifecycle (S07, V06) -----------------------------------------------


def test_shipped_mapping_is_a_pinned_candidate_that_verifies_against_the_exact_schema() -> None:
    catalog, profile, mapping = shipped()
    ocsf = json.loads((ROOT / "schemas/ocsf/1.10.0/manifest.json").read_text())
    assert mapping.review.status is ReviewStatus.CANDIDATE
    assert mapping.review.reviewer is None and mapping.review.author == AUTHOR
    assert (mapping.profile_id, mapping.profile_revision) == (PROFILE_ID, 1)
    assert mapping.target_schema.version == "1.10.0"
    assert mapping.target_schema.class_ref == "network_activity"
    assert mapping.target_schema.artifact_commit == ocsf["commit"]
    assert mapping.content_digest == mapping.computed_digest()
    assert mapping.synthetic is True
    verify_mapping(mapping, profile)
    assert catalog.current_approved("mapping", MAPPING_ID) is None


def test_candidate_mapping_is_refused() -> None:
    catalog, _, _ = shipped()
    with pytest.raises(CatalogError) as caught:
        run(record(), catalog, 1)
    assert caught.value.code is CatalogErrorCode.NOT_APPROVED


def test_promotion_requires_a_reviewer_other_than_the_author() -> None:
    _, _, mapping = shipped()
    with pytest.raises(CatalogError) as caught:
        promote(mapping, AUTHOR, DAY)
    assert caught.value.code is CatalogErrorCode.SELF_APPROVAL_DENIED


def test_retired_and_superseded_mappings_are_refused() -> None:
    catalog, revision = approved()
    assert run(record(), catalog, revision).status == "accepted"
    final = catalog.get("mapping", MAPPING_ID, revision)
    assert isinstance(final, MappingVersion)
    retired = catalog.with_record(retire(final, REVIEWER, DAY))
    for rev in (1, 2, revision, revision + 1):
        with pytest.raises(CatalogError) as caught:
            run(record(), retired, rev)
        assert caught.value.code is CatalogErrorCode.NOT_APPROVED


def test_unknown_mapping_revision_and_unsupported_edition_are_refused() -> None:
    catalog, revision = approved()
    with pytest.raises(CatalogError) as caught:
        run(record(), catalog, 99)
    assert caught.value.code is CatalogErrorCode.UNKNOWN_REFERENCE
    with pytest.raises(CatalogError) as caught:
        run(record(), catalog, revision, product_version="9.9")
    assert caught.value.code is CatalogErrorCode.UNSUPPORTED_VERSION


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (
            {"target_schema": {"class_ref": "process_activity"}},
            MappingSpecErrorCode.SCHEMA_PIN_MISMATCH,
        ),
        (
            {"target_schema": {"class_ref": "authentication"}},
            MappingSpecErrorCode.UNKNOWN_TARGET,
        ),
        ({"target_schema": {"version": "1.9.0"}}, MappingSpecErrorCode.SCHEMA_PIN_MISMATCH),
        (
            {"target_schema": {"artifact_commit": "0" * 40}},
            MappingSpecErrorCode.SCHEMA_PIN_MISMATCH,
        ),
        ({"profile_revision": 2}, MappingSpecErrorCode.PROFILE_PIN_MISMATCH),
        ({"field": ("src_addr", "src_endpoint.address")}, MappingSpecErrorCode.UNKNOWN_TARGET),
        ({"field": ("src_addr", "src_endpoint")}, MappingSpecErrorCode.UNKNOWN_TARGET),
        ({"field": ("src_addr", "type_uid")}, MappingSpecErrorCode.RESERVED_TARGET),
        (
            {"field": ("src_addr", "firewall_rule.uid_numeric")},
            MappingSpecErrorCode.TRANSFORM_INCOMPATIBLE,
        ),
        ({"enum": ("verdict", "allow", 7)}, MappingSpecErrorCode.ENUM_TABLE_INVALID),
        ({"enum": ("verdict", "permit", 1)}, MappingSpecErrorCode.ENUM_TABLE_INVALID),
        ({"constant": ("severity_id", "high")}, MappingSpecErrorCode.CONSTANT_INVALID),
        ({"constant": ("class_uid", 4001)}, MappingSpecErrorCode.RESERVED_TARGET),
    ],
)
def test_non_executable_mapping_is_rejected(
    change: dict[str, Any], code: MappingSpecErrorCode
) -> None:
    _, profile, mapping = shipped()
    data = mapping.model_dump(mode="json")
    if "target_schema" in change:
        data["target_schema"].update(change["target_schema"])
    if "profile_revision" in change:
        data["profile_revision"] = change["profile_revision"]
    if "field" in change:
        path, target = change["field"]
        next(m for m in data["field_mappings"] if m["native_path"] == path)["target_attribute"] = (
            target
        )
    if "enum" in change:
        path, native, target = change["enum"]
        item = next(m for m in data["field_mappings"] if m["native_path"] == path)
        item["enum_map"] = sorted(
            [*item["enum_map"][1:], {"native": native, "target": target}],
            key=lambda e: e["native"],
        )
    if "constant" in change:
        target, value = change["constant"]
        data["constants"] = [c for c in data["constants"] if c["target_attribute"] != target] + [
            {"target_attribute": target, "value": value}
        ]
    candidate = seal(MappingVersion.model_validate(data))
    with pytest.raises(MappingSpecError) as caught:
        verify_mapping(candidate, profile)
    assert caught.value.code is code


def test_enum_translation_requires_a_sorted_table() -> None:
    _, _, mapping = shipped()
    data = mapping.model_dump(mode="json")
    next(m for m in data["field_mappings"] if m["native_path"] == "stage")["enum_map"] = []
    with pytest.raises(ValueError, match="enum_map"):
        MappingVersion.model_validate(data)


# --- positive mapping, roles and determinism (V05, V06) -------------------------------------


def test_complete_record_maps_validates_and_records_the_mapping_version() -> None:
    catalog, revision = approved()
    final = catalog.get("mapping", MAPPING_ID, revision)
    result = run(record(), catalog, revision)
    assert result.status == "accepted" and result.quarantine == ()
    assert result.validation is not None and result.validation.fully_mapped
    assert validate_event(result.ocsf_event, class_name="network_activity").conforms
    event = result.ocsf_event
    assert event is not None
    assert (event["class_uid"], event["category_uid"], event["activity_id"]) == (4001, 4, 2)
    assert event["type_uid"] == 400102
    assert event["time"] == 1768478465250
    assert event["metadata"]["received_time"] == 1768478466000
    assert event["metadata"]["version"] == "1.10.0"
    assert event["src_endpoint"] == {"ip": "192.0.2.10", "port": 51514}
    assert event["dst_endpoint"] == {"ip": "198.51.100.20", "port": 443}
    assert event["device"] == {"uid": "fw-synthetic-01.example", "type_id": 9}
    assert event["action_id"] == 1 and event["connection_info"]["protocol_num"] == 6
    assert event["traffic"] == {"bytes_out": 1200, "bytes_in": 5400}
    ref = result.mapping
    assert (ref.mapping_id, ref.mapping_revision) == (MAPPING_ID, revision)
    assert ref.mapping_digest == final.content_digest
    assert (ref.profile_id, ref.ocsf_version, ref.class_uid) == (PROFILE_ID, "1.10.0", 4001)


def test_observer_collector_and_translation_roles_stay_separate_from_endpoints() -> None:
    result = run(record(xlat_dst_addr="203.0.113.99"))
    roles = result.roles
    assert roles.observer == "fw-synthetic-01.example"
    assert roles.collector == "collector-synthetic-01"
    assert roles.source.ip == "192.0.2.10" and roles.destination.ip == "198.51.100.20"
    assert roles.translation.source_ip == "203.0.113.10"
    assert roles.translation.destination_ip == "203.0.113.99"
    event = json.dumps(result.ocsf_event)
    for kept_apart in ("203.0.113.10", "203.0.113.99", "collector-synthetic-01"):
        assert kept_apart not in event
    assert {u.path: u.reason for u in result.unmapped_native} == {
        "collector_tag": "declared_unmapped",
        "xlat_dst_addr": "declared_unmapped",
        "xlat_src_addr": "declared_unmapped",
    }
    storage = next(f for f in result.field_outcomes if f.native_path == "collector_tag")
    assert storage.kind is FieldKind.COLLECTION_STORAGE
    assert storage.outcome is FieldOutcome.NOT_PROJECTED


def test_same_input_and_mapping_give_byte_identical_output() -> None:
    catalog, revision = approved()
    native = record(extra={"note": "x"})
    first = run(native, catalog, revision)
    second = run(copy.deepcopy(native), catalog, revision)
    batch = normalize_records(
        [native, native],
        catalog=catalog,
        mapping_id=MAPPING_ID,
        mapping_revision=revision,
        product_version="1.1",
        edition="enterprise",
    )
    assert first == second == batch[0] == batch[1]
    assert first.model_dump_json() == second.model_dump_json()
    assert native == record(extra={"note": "x"})


def test_semantic_loss_is_carried_on_lossy_projections() -> None:
    result = run(record(verdict="drop"))
    verdict = next(f for f in result.field_outcomes if f.native_path == "verdict")
    assert result.ocsf_event is not None and result.ocsf_event["action_id"] == 2
    assert verdict.outcome is FieldOutcome.MAPPED and verdict.semantic_loss


# --- F04-style field outcomes (V05, V06) ----------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "path", "expected", "quarantine"),
    [
        ({"dst_port": DROP}, "dst_port", FieldOutcome.MISSING_CONDITIONAL, None),
        ({"rcv_time": DROP}, "rcv_time", FieldOutcome.ABSENT_OPTIONAL, None),
        ({"rule_ref": None}, "rule_ref", FieldOutcome.EXPLICIT_NULL, None),
        ({"session_ref": None}, "session_ref", FieldOutcome.EXPLICIT_NULL, None),
        ({"session_ref": ""}, "session_ref", FieldOutcome.EMPTY, None),
        ({"session_ref": REDACTION_MARKER}, "session_ref", FieldOutcome.REDACTED, None),
        ({"src_port": "51514"}, "src_port", FieldOutcome.MAPPED, None),
        ({"proto": "other"}, "proto", FieldOutcome.UNMAPPED_VALUE, None),
        ({"dst_addr": DROP}, "dst_addr", FieldOutcome.MISSING_REQUIRED, "missing_required"),
        ({"observer_id": None}, "observer_id", FieldOutcome.EXPLICIT_NULL, "required_null"),
        ({"observer_id": ""}, "observer_id", FieldOutcome.EMPTY, "empty_required"),
        ({"src_port": "port-1"}, "src_port", FieldOutcome.INVALID_TYPE, "invalid_type"),
        ({"src_port": True}, "src_port", FieldOutcome.INVALID_TYPE, "invalid_type"),
        ({"src_port": 70000}, "src_port", FieldOutcome.INVALID_VALUE, "invalid_value"),
        ({"bytes_to_dst": -1}, "bytes_to_dst", FieldOutcome.INVALID_VALUE, "invalid_value"),
        ({"src_addr": "198.51.100.300"}, "src_addr", FieldOutcome.INVALID_VALUE, "invalid_value"),
        ({"src_addr": 3232235777}, "src_addr", FieldOutcome.INVALID_TYPE, "invalid_type"),
        ({"verdict": "permit"}, "verdict", FieldOutcome.INVALID_VALUE, "invalid_value"),
    ],
)
def test_field_outcomes_are_distinguished(
    changes: dict[str, object], path: str, expected: FieldOutcome, quarantine: str | None
) -> None:
    result = run(record(**changes))
    assert outcome(result, path) is expected
    if quarantine is None:
        assert result.status == "accepted", result.quarantine
        assert result.validation is not None and result.validation.conforms
    else:
        assert result.status == "quarantined" and result.ocsf_event is None
        assert reasons(result) == {(quarantine, path)}


def test_declared_conversion_is_explicit_and_unmapped_values_are_retained() -> None:
    converted = run(record(src_port="51514"))
    assert converted.ocsf_event is not None
    assert converted.ocsf_event["src_endpoint"]["port"] == 51514
    other = run(record(proto="other"))
    assert other.ocsf_event is not None
    assert "protocol_num" not in other.ocsf_event["connection_info"]
    assert ("proto", "unmapped_value") in {(u.path, u.reason) for u in other.unmapped_native}


def test_redacted_observer_is_not_guessed_and_fails_the_ocsf_device_constraint() -> None:
    result = run(record(observer_id=REDACTION_MARKER))
    assert outcome(result, "observer_id") is FieldOutcome.REDACTED
    assert result.roles.observer is None and result.ocsf_event is None
    assert reasons(result) == {("schema_invalid", None)}
    assert result.validation is not None
    assert [issue.path for issue in result.validation.errors] == ["device"]


def test_undeclared_and_edition_excluded_fields_are_retained_as_unmapped() -> None:
    result = run(record(vendor={"label": "synthetic", "id": 3}), edition="standard")
    assert result.status == "accepted"
    undeclared = {u.path for u in result.unmapped_native if u.reason == "undeclared"}
    assert undeclared == {"vendor.id", "vendor.label", "xlat_src_addr"}
    assert result.roles.translation.source_ip is None


def test_multiple_defects_are_all_reported_and_nothing_is_emitted() -> None:
    result = run(record(dst_addr=DROP, verdict="permit", evt_time="bad"))
    assert result.ocsf_event is None
    assert reasons(result) == {
        ("missing_required", "dst_addr"),
        ("invalid_value", "verdict"),
        ("invalid_timestamp", "evt_time"),
    }


@pytest.mark.parametrize(
    ("native", "reason"),
    [
        ([record()], "not_an_object"),
        ("evt_time=2026", "not_an_object"),
        (record(deep={"a": {"b": {"c": {"d": 1}}}}), "record_too_large"),
        (record(**{f"x{i}": i for i in range(201)}), "record_too_large"),
    ],
)
def test_malformed_or_oversized_records_are_quarantined(native: object, reason: str) -> None:
    result = run(native)
    assert result.status == "quarantined" and reasons(result) == {(reason, None)}
    assert result.mapping.mapping_id == MAPPING_ID


# --- F05-style time semantics (V08 time portion) ---------------------------------------------


def test_event_and_receipt_time_are_kept_separately() -> None:
    result = run(record())
    event, received = result.time.event_time, result.time.received_time
    assert event is not None and received is not None
    assert (event.native_path, event.origin) == ("evt_time", "source_device")
    assert (received.native_path, received.origin) == ("rcv_time", "receiver")
    assert event.utc == "2026-01-15T12:01:05.250000Z"
    assert event.original == "2026-01-15T12:01:05.250Z" and event.original_offset == "+00:00"
    assert (event.declared_precision, event.observed_precision) == ("millisecond", "millisecond")
    assert result.time.receipt_delay_ms == 750


def test_receipt_before_event_is_reported_not_corrected() -> None:
    result = run(record(rcv_time="2026-01-15T12:01:04.000Z"))
    assert result.status == "accepted" and result.time.receipt_delay_ms == -1250


def test_naive_time_uses_the_declared_utc_timezone() -> None:
    result = run(record(evt_time="2026-01-15T12:07:00"))
    event = result.time.event_time
    assert result.status == "accepted" and event is not None
    assert (event.offset_source, event.original_offset) == ("declared", None)
    assert event.observed_precision == "second"


@pytest.mark.parametrize(
    ("value", "reason", "expected"),
    [
        ("2026-01-15T25:61:00Z", "invalid_timestamp", FieldOutcome.INVALID_VALUE),
        ("2026-02-30T12:00:00Z", "invalid_timestamp", FieldOutcome.INVALID_VALUE),
        ("15/01/2026 12:00", "invalid_timestamp", FieldOutcome.INVALID_VALUE),
        ("2026-01-15T14:03:00.000+02:00", "timezone_conflict", FieldOutcome.INVALID_VALUE),
        ("2026-01-15T12:00:00.123456Z", "precision_exceeds_declared", FieldOutcome.INVALID_VALUE),
        (1768478465250, "invalid_type", FieldOutcome.INVALID_TYPE),
    ],
)
def test_bad_event_times_are_quarantined_with_stable_reasons(
    value: object, reason: str, expected: FieldOutcome
) -> None:
    result = run(record(evt_time=value))
    assert reasons(result) == {(reason, "evt_time")}
    assert outcome(result, "evt_time") is expected
    assert result.time.event_time is None and result.ocsf_event is None


def test_offset_in_value_profile_requires_an_offset_and_converts_to_utc() -> None:
    tz = {"origin": "source_device", "timezone": "offset_in_value", "precision": "millisecond"}
    catalog, revision = approved({"evt_time": {"timestamp": tz}})
    naive = run(record(evt_time="2026-01-15T12:07:00"), catalog, revision)
    assert reasons(naive) == {("ambiguous_timezone", "evt_time")}
    offset = run(record(evt_time="2026-01-15T14:03:00.000+02:00"), catalog, revision)
    event = offset.time.event_time
    assert offset.status == "accepted" and event is not None
    assert event.utc == "2026-01-15T12:03:00.000000Z"
    assert (event.original_offset, event.offset_source) == ("+02:00", "value")


# --- F01 harness records (contract mismatch is refused, not coerced) -------------------------


@pytest.mark.parametrize("tenant", ["a", "b"])
def test_f01_records_do_not_match_this_profile_and_are_quarantined(tenant: str) -> None:
    """F01 uses the ENG-009 harness contract, not the synthetic-firewall profile.

    Each F01 record is therefore refused as missing required profile fields, and its native
    fields are retained as undeclared rather than guessed into OCSF attributes.
    """
    natives = json.loads((ROOT / f"fixtures/records/f01/tenant-{tenant}-v1.json").read_text())
    catalog, revision = approved()
    results = normalize_records(
        natives,
        catalog=catalog,
        mapping_id=MAPPING_ID,
        mapping_revision=revision,
        product_version="1.1",
        edition="enterprise",
    )
    assert len(results) == len(natives) >= 5
    for native, result in zip(natives, results, strict=True):
        assert result.status == "quarantined" and result.ocsf_event is None
        assert ("missing_required", "evt_time") in reasons(result)
        undeclared = {u.path.split(".")[0] for u in result.unmapped_native}
        assert set(native) <= undeclared


def test_ocsf_subset_still_digest_verified() -> None:
    assert load_ocsf_schema().manifest["version"] == "1.10.0"


# --- PR #12 review fixes: overflow-safe time parsing and full-range decimal conversion ------


@pytest.mark.parametrize("value", ["9999-12-31T23:59:59-01:00", "0001-01-01T00:00:00+01:00"])
def test_out_of_range_utc_conversion_is_quarantined_not_raised(value: str) -> None:
    tz = {"origin": "source_device", "timezone": "offset_in_value", "precision": "millisecond"}
    catalog, revision = approved({"evt_time": {"timestamp": tz}})
    result = run(record(evt_time=value), catalog, revision)
    assert reasons(result) == {("invalid_timestamp", "evt_time")}
    assert result.time.event_time is None and result.ocsf_event is None


def test_one_overflowing_timestamp_does_not_abort_the_batch() -> None:
    tz = {"origin": "source_device", "timezone": "offset_in_value", "precision": "millisecond"}
    catalog, revision = approved({"evt_time": {"timestamp": tz}})
    natives = [record(), record(evt_time="9999-12-31T23:59:59-01:00"), record(src_port=40000)]
    results = normalize_records(
        natives,
        catalog=catalog,
        mapping_id=MAPPING_ID,
        mapping_revision=revision,
        product_version="1.1",
        edition="enterprise",
    )
    assert [r.status for r in results] == ["accepted", "quarantined", "accepted"]
    assert reasons(results[1]) == {("invalid_timestamp", "evt_time")}


@pytest.mark.parametrize(
    ("value", "expected", "projected"),
    [
        ("10000000000", FieldOutcome.MAPPED, 10_000_000_000),
        (str(2**63 - 1), FieldOutcome.MAPPED, 2**63 - 1),
        (str(2**63), FieldOutcome.INVALID_VALUE, None),
        (2**63, FieldOutcome.INVALID_VALUE, None),
        ("1" * 21, FieldOutcome.INVALID_TYPE, None),
    ],
)
def test_decimal_conversion_covers_the_full_supported_integer_range(
    value: object, expected: FieldOutcome, projected: int | None
) -> None:
    result = run(record(bytes_to_dst=value))
    assert outcome(result, "bytes_to_dst") is expected
    if projected is None:
        assert result.status == "quarantined"
        assert {r for r, _ in reasons(result)} == {expected.value}
    else:
        assert result.status == "accepted" and result.ocsf_event is not None
        assert result.ocsf_event["traffic"]["bytes_out"] == projected
