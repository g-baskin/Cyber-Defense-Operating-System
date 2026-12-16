"""ENG-017 tests: synthetic authentication and cloud audit families through OCSF 1.10.0.

Every F02/F03/F04 record for tenants A and B either maps and validates against the pinned
authentication (3002) or api_activity (6003) class, or is quarantined with the hand-authored
expected reason. Trace: V01 (catalog candidates, review lifecycle), V05 (field outcomes and
roles), V06 (pinned validation, quarantine, unmapped), V08 (event/receipt/ingestion time), S07.
Expected outputs are hand-authored in ``fixtures/expected``; they are not engine output.
"""

from __future__ import annotations

import json
from datetime import date, datetime
from typing import Any

import pytest
from harness import FIXTURES_ROOT, FixtureCatalog
from harness.scanner import catalog_tokens, scan_tree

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
from cdos.catalog.models import EventFamily
from cdos.normalize import (
    MappingSpecError,
    MappingSpecErrorCode,
    NormalizedEvent,
    normalize_record,
    normalize_records,
    verify_mapping,
)

AUTH_PROFILE = "synthetic-idp.authentication"
AUTH_MAPPING = "synthetic-idp.authentication.ocsf-authentication"
CLOUD_PROFILE = "synthetic-cloud.audit"
CLOUD_MAPPING = "synthetic-cloud.audit.ocsf-api-activity"
PAIRS = ((AUTH_PROFILE, AUTH_MAPPING), (CLOUD_PROFILE, CLOUD_MAPPING))
AUTHOR = "cdos:eng-017-builder"
REVIEWER = "maintainer:schema-reviewer"
DAY = date(2026, 12, 16)
FIXTURE_IDS = (
    "F02-authentication-tenant-a-v1",
    "F02-authentication-tenant-b-v1",
    "F03-cloud-audit-tenant-a-v1",
    "F03-cloud-audit-tenant-b-v1",
    "F04-authentication-annotated-tenant-a-v1",
    "F04-cloud-audit-annotated-tenant-a-v1",
)
F04_CASES = {
    "conditional_missing",
    "required_missing",
    "explicit_null_optional",
    "explicit_null_required",
    "empty_conditional",
    "redacted_optional",
    "redacted_required",
    "malformed_type",
    "unmapped_value",
    "undeclared_field",
    "unknown_enum_value",
}


def promoted() -> Catalog:
    """Approve both r1 candidates in memory with a reviewer who is not the author.

    ENG-021 ships r2 candidates; this replay starts from the r1 baseline so the ENG-017 oracle
    keeps exercising exactly the r1 revisions.
    """
    _, shipped = load_approved_catalog()
    ids = {record_id for pair in PAIRS for record_id in pair}
    catalog = Catalog([r for r in shipped.records() if r.record_id not in ids or r.revision == 1])
    for profile_id, mapping_id in PAIRS:
        profile = promote(catalog.get("profile", profile_id, 1), REVIEWER, DAY)  # type: ignore[type-var]
        catalog = catalog.with_record(profile)
        mapping = catalog.get("mapping", mapping_id, 1)
        assert isinstance(mapping, MappingVersion)
        repinned = seal(
            mapping.model_copy(
                update={"revision": 2, "supersedes": 1, "profile_revision": profile.revision}
            )
        )
        catalog = catalog.with_record(repinned).with_record(promote(repinned, REVIEWER, DAY))
    return catalog


CATALOG = promoted()
FIXTURES = FixtureCatalog.load(FIXTURES_ROOT)


def run(fixture_id: str) -> tuple[Any, dict[str, Any], tuple[NormalizedEvent, ...]]:
    fixture = FIXTURES.get(fixture_id)
    expected = dict(fixture.expected)
    results = normalize_records(
        [dict(r) for r in fixture.records],
        catalog=CATALOG,
        mapping_id=expected["mapping_id"],
        mapping_revision=3,
        product_version=expected["product_version"],
        edition=expected["edition"],
    )
    return fixture, expected, results


def dotted(event: dict[str, Any], path: str) -> object:
    node: object = event
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return KeyError
        node = node[part]
    return node


def assert_subset(event: dict[str, Any], want: dict[str, Any], label: str) -> None:
    """Expected OCSF values are a nested subset of the emitted event."""
    for key, value in want.items():
        assert key in event, (label, key)
        if isinstance(value, dict):
            assert isinstance(event[key], dict), (label, key)
            assert_subset(event[key], value, label)
        else:
            assert event[key] == value, (label, key)


def epoch_ms(text: str) -> int:
    return int(datetime.fromisoformat(text).timestamp() * 1000)


# --- catalog candidates and review lifecycle (V01) -------------------------------------------


@pytest.mark.parametrize(("profile_id", "mapping_id"), PAIRS)
def test_shipped_records_are_pinned_original_candidates(profile_id: str, mapping_id: str) -> None:
    _, catalog = load_approved_catalog()
    profile = catalog.get("profile", profile_id, 1)
    mapping = catalog.get("mapping", mapping_id, 1)
    assert isinstance(profile, ProfileVersion) and isinstance(mapping, MappingVersion)
    for record in (profile, mapping):
        assert record.synthetic and record.review.status is ReviewStatus.CANDIDATE
        assert record.review.reviewer is None and record.review.author == AUTHOR
        assert record.content_digest == record.computed_digest()
    assert all(s.rights == "cdos_original" for s in profile.sources)
    assert profile.event_family in (EventFamily.AUTHENTICATION, EventFamily.CLOUD_AUDIT)
    assert all(f.condition for f in profile.fields if f.conditionality == "conditional")
    verify_mapping(mapping, profile)
    with pytest.raises(CatalogError) as caught:
        normalize_record(
            {},
            catalog=catalog,
            mapping_id=mapping_id,
            mapping_revision=1,
            product_version=profile.product_versions[0],
            edition="standard",
        )
    assert caught.value.code is CatalogErrorCode.NOT_APPROVED
    with pytest.raises(CatalogError) as denied:
        promote(mapping, AUTHOR, DAY)
    assert denied.value.code is CatalogErrorCode.SELF_APPROVAL_DENIED


def test_unsupported_product_version_is_refused() -> None:
    with pytest.raises(CatalogError) as caught:
        normalize_record(
            {},
            catalog=CATALOG,
            mapping_id=AUTH_MAPPING,
            mapping_revision=3,
            product_version="9.9",
            edition="standard",
        )
    assert caught.value.code is CatalogErrorCode.UNSUPPORTED_VERSION


@pytest.mark.parametrize(
    ("mapping_id", "native", "target", "code"),
    [
        (AUTH_MAPPING, "mfa.factor", "auth_factors", MappingSpecErrorCode.UNKNOWN_TARGET),
        (AUTH_MAPPING, "target.user_id", "user.name", MappingSpecErrorCode.TRANSFORM_INCOMPATIBLE),
        (CLOUD_MAPPING, "resource.id", "resources", MappingSpecErrorCode.UNKNOWN_TARGET),
    ],
)
def test_array_and_typed_targets_are_not_projected(
    mapping_id: str, native: str, target: str, code: MappingSpecErrorCode
) -> None:
    _, catalog = load_approved_catalog()
    mapping = catalog.get("mapping", mapping_id, 1)
    assert isinstance(mapping, MappingVersion)
    profile = catalog.get("profile", mapping.profile_id, 1)
    assert isinstance(profile, ProfileVersion)
    data = mapping.model_dump(mode="json")
    data["unmapped_native_paths"] = [p for p in data["unmapped_native_paths"] if p != native]
    data["field_mappings"] = [m for m in data["field_mappings"] if m["native_path"] != native]
    data["field_mappings"].append(
        {"native_path": native, "target_attribute": target, "transform": "direct"}
    )
    with pytest.raises(MappingSpecError) as caught:
        verify_mapping(seal(MappingVersion.model_validate(data)), profile)
    assert caught.value.code is code


# --- every fixture record against the hand-authored expectation (V05, V06, V08) --------------


@pytest.mark.parametrize("fixture_id", FIXTURE_IDS)
def test_every_record_maps_or_is_quarantined_as_expected(fixture_id: str) -> None:
    fixture, expected, results = run(fixture_id)
    assert expected["fixture_id"] == fixture_id
    assert fixture.manifest.engineering_task_ids == ("ENG-017",)
    assert len(results) == expected["record_count"] == len(expected["records"])
    counts = {"accepted": 0, "quarantined": 0}
    for native, want, got in zip(fixture.records, expected["records"], results, strict=True):
        label = want["record_id"]
        assert native["record_id"] == label
        counts[got.status] += 1
        assert got.status == want["status"], (label, got.quarantine)
        assert got.mapping.mapping_id == expected["mapping_id"]
        assert got.mapping.mapping_digest
        reasons = {(i.reason.value, i.native_path) for i in got.quarantine}
        assert reasons == {(r, p) for r, p in want["quarantine"]}, label
        outcomes = {f.native_path: f.outcome.value for f in got.field_outcomes}
        for path, outcome in want["field_outcomes"].items():
            assert outcomes[path] == outcome, (label, path)
        if got.status == "quarantined":
            assert got.ocsf_event is None
            continue
        event = got.ocsf_event
        assert event is not None and got.validation is not None
        assert got.validation.fully_mapped, (label, got.validation.errors)
        assert event["metadata"]["original_event_uid"] == label
        assert_subset(event, want["ocsf"], label)
        for parts in want["absent_ocsf"]:
            assert dotted(event, ".".join(parts)) is KeyError, (label, parts)
        assert got.subjects.model_dump(mode="json") == want["subjects"], label
        time = want["time"]
        assert got.time.event_time is not None
        assert got.time.event_time.epoch_ms == epoch_ms(time["event_time_utc"]) == event["time"]
        assert got.time.receipt_delay_ms == time["receipt_delay_ms"], label
        assert got.time.ingestion_delay_ms == time["ingestion_delay_ms"], label
        unmapped = sorted([u.path, u.reason] for u in got.unmapped_native)
        assert unmapped == sorted(want["unmapped"]), label
    assert counts == expected["status_counts"]


def test_f04_cases_cover_every_annotated_condition() -> None:
    seen = set()
    for fixture_id in FIXTURE_IDS[4:]:
        _, expected, _ = run(fixture_id)
        seen |= {r["case"] for r in expected["records"]}
    assert seen >= F04_CASES


# --- actor/target separation, outcomes and time ----------------------------------------------


@pytest.mark.parametrize("fixture_id", FIXTURE_IDS[:2])
def test_actor_and_target_are_never_merged(fixture_id: str) -> None:
    fixture, _, results = run(fixture_id)
    delegated = 0
    for native, got in zip(fixture.records, results, strict=True):
        if got.ocsf_event is None:
            continue
        event = got.ocsf_event
        assert event["user"]["uid"] == native["target"]["user_id"] == got.subjects.target_user
        if "actor" in native:
            delegated += 1
            assert event["actor"]["user"]["uid"] == native["actor"]["user_id"]
            assert event["actor"]["user"]["uid"] != event["user"]["uid"]
        else:
            # Absent actor is an explicit unknown; the target is never promoted to actor.
            assert "actor" not in event
            assert got.subjects.actor_user is None and "actor_user" in got.subjects.unknown
    assert delegated == 1


def test_outcome_semantics_are_kept_distinct() -> None:
    status = {"success": 1, "failure": 2, "unknown": 0, "succeeded": 1, "denied": 2, "error": 2}
    seen = set()
    for fixture_id in FIXTURE_IDS[:4]:
        fixture, _, results = run(fixture_id)
        for native, got in zip(fixture.records, results, strict=True):
            if got.ocsf_event is None:
                continue
            native_outcome = native.get("result", native.get("outcome"))
            seen.add(native_outcome)
            assert got.ocsf_event["status_id"] == status[native_outcome]
            # Denied and error share Failure in OCSF; the native outcome is retained.
            assert got.subjects.outcome == native_outcome
            if "result" in native:
                has_detail = "status_detail" in got.ocsf_event
                assert has_detail == (native_outcome == "failure")
    assert {"success", "failure", "unknown", "succeeded", "denied", "error"} <= seen


def test_event_receipt_and_ingestion_times_stay_separate() -> None:
    _, _, results = run("F03-cloud-audit-tenant-a-v1")
    first, fifth = results[0], results[4]
    times = first.time
    assert times.event_time and times.received_time and times.ingested_time
    assert len({times.event_time.epoch_ms, times.received_time.epoch_ms}) == 2
    assert times.ingested_time.origin == "storage" and times.received_time.origin == "receiver"
    event = first.ocsf_event
    assert event is not None
    assert event["time"] == times.event_time.epoch_ms
    assert event["metadata"]["received_time"] == times.received_time.epoch_ms
    assert event["metadata"]["processed_time"] == times.ingested_time.epoch_ms
    # Ingestion recorded before receipt is reported as observed, never corrected.
    assert fifth.time.ingestion_delay_ms == -1000 and fifth.status == "accepted"


def test_absent_cloud_context_is_an_explicit_unknown() -> None:
    _, _, results = run("F03-cloud-audit-tenant-a-v1")
    global_call = results[2]
    assert global_call.subjects.region is None and "region" in global_call.subjects.unknown
    assert global_call.subjects.principal_type == "unknown"
    assert global_call.ocsf_event is not None
    assert global_call.ocsf_event["actor"]["user"]["type_id"] == 0
    assert "region" not in global_call.ocsf_event["cloud"]


def test_family_mismatch_is_quarantined_not_coerced() -> None:
    fixture = FIXTURES.get("F02-authentication-tenant-a-v1")
    result = normalize_record(
        dict(fixture.records[0]),
        catalog=CATALOG,
        mapping_id=CLOUD_MAPPING,
        mapping_revision=3,
        product_version="2026.1",
        edition="standard",
    )
    assert result.status == "quarantined" and result.ocsf_event is None
    assert ("missing_required", "principal.id") in {
        (i.reason.value, i.native_path) for i in result.quarantine
    }


# --- determinism and fixture hygiene ---------------------------------------------------------


@pytest.mark.parametrize("fixture_id", FIXTURE_IDS)
def test_mapping_is_deterministic(fixture_id: str) -> None:
    first, second = run(fixture_id)[2], run(fixture_id)[2]
    assert first == second
    dump = [json.dumps(r.model_dump(mode="json"), sort_keys=True) for r in first]
    assert dump == [json.dumps(r.model_dump(mode="json"), sort_keys=True) for r in second]


def test_eng017_fixtures_pass_the_scanner_and_are_synthetic() -> None:
    tokens = catalog_tokens()
    for family in ("f02", "f03", "f04"):
        for kind in ("records", "expected"):
            findings, scanned = scan_tree(FIXTURES_ROOT / kind / family, ignored_tokens=tokens)
            assert scanned == 2 and findings == []
    # Manifests are covered by the harness full-tree scan (principal keys + catalog tokens).
    for fixture_id in FIXTURE_IDS:
        manifest = FIXTURES.get(fixture_id).manifest
        assert manifest.contains_real_data is False and manifest.external_network is False
