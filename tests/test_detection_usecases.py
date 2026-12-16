"""ENG-020 detection use-case requirement tests (DET-001 portion; V12, V13, S10, S11)."""

import json
from datetime import date
from importlib.resources import files

import pytest

from cdos.catalog import ProfileVersion, load_approved_catalog
from cdos.catalog.models import EventFamily, ReviewStatus, SemanticRole
from cdos.detection import (
    FAMILY_OCSF_CLASS,
    DetectionUseCase,
    Necessity,
    UseCaseError,
    UseCaseErrorCode,
    UseCaseLibrary,
    approve,
    library_digest,
    load_candidate_library,
    parse_library,
    reject,
    resolve_ocsf_attribute,
    retire,
    seal,
    summarize,
    validate_use_case,
)
from cdos.detection.usecases import CANDIDATE_LIBRARY_FILE
from cdos.knowledge.attack import load_attack_knowledge
from cdos.schema.ocsf import load_ocsf_schema

ON = date(2026, 12, 15)
AUTHOR = "cdos:eng-020-builder"


def _raw() -> bytes:
    return files("cdos.detection").joinpath("data", CANDIDATE_LIBRARY_FILE).read_bytes()


def _variant(use_case: DetectionUseCase, **changes: object) -> DetectionUseCase:
    data = use_case.model_dump(mode="python")
    data.update(changes)
    return seal(DetectionUseCase.model_validate(data))


def _with_field(use_case: DetectionUseCase, attribute: str) -> DetectionUseCase:
    data = use_case.model_dump(mode="python")
    data["data"][0]["fields"][0]["ocsf_attribute"] = attribute
    return seal(DetectionUseCase.model_validate(data))


@pytest.fixture(scope="module")
def library() -> UseCaseLibrary:
    return load_candidate_library()


@pytest.fixture
def spray(library: UseCaseLibrary) -> DetectionUseCase:
    return library.get("uc-auth-password-spraying")


# --- packaged library ---------------------------------------------------------------------


def test_every_packaged_use_case_validates(library: UseCaseLibrary) -> None:
    assert 25 <= len(library.use_cases) <= 40
    attack, ocsf = load_attack_knowledge(), load_ocsf_schema()
    for use_case in library.use_cases:
        validate_use_case(use_case, attack=attack, ocsf=ocsf)
        assert use_case.review.status is ReviewStatus.CANDIDATE
        assert use_case.review.reviewer is None
        for technique_id in use_case.techniques:
            assert attack.technique(technique_id).is_current


def test_packaged_library_covers_the_three_implemented_families(library: UseCaseLibrary) -> None:
    summary = summarize(library)
    assert set(summary.by_family) == {"authentication", "cloud_audit", "network_traffic"}
    assert all(count >= 5 for count in summary.by_family.values())
    assert summary.by_status == {"candidate": len(library.use_cases)}
    assert sum(1 for u in library.use_cases if len(u.data) > 1) >= 1


def test_required_roles_exist_in_a_catalog_profile_of_the_family(library: UseCaseLibrary) -> None:
    _, catalog = load_approved_catalog()
    available: dict[EventFamily, set[SemanticRole]] = {}
    for record in catalog.records():
        if isinstance(record, ProfileVersion):
            roles = {f.semantic_role for f in record.fields}
            available.setdefault(record.event_family, set()).update(roles)
    for use_case in library.use_cases:
        for family in use_case.data:
            missing = set(family.required_roles()) - available[family.event_family]
            assert not missing, (use_case.use_case_id, missing)


def test_requested_technique_areas_are_present(library: UseCaseLibrary) -> None:
    for technique_id in (
        "T1110.003", "T1078", "T1621", "T1098", "T1685.002", "T1048", "T1571", "T1021", "T1046"
    ):  # fmt: skip
        assert library.for_technique(technique_id), technique_id


def test_ai_operation_is_reported_as_gaps_not_use_cases(library: UseCaseLibrary) -> None:
    assert not library.for_family(EventFamily.AI_OPERATION)
    assert library.gaps
    assert {g.event_family for g in library.gaps} == {EventFamily.AI_OPERATION}
    assert EventFamily.AI_OPERATION not in FAMILY_OCSF_CLASS


def test_use_cases_carry_requirements_not_rule_logic(library: UseCaseLibrary) -> None:
    body = json.loads(_raw())
    forbidden = {"query", "rule", "search", "sigma", "condition_logic", "threshold"}
    for use_case in body["use_cases"]:
        assert not forbidden & set(use_case)
    for use_case in library.use_cases:
        for family in use_case.data:
            assert any(f.necessity is Necessity.HELPFUL for f in family.fields) or len(
                family.fields
            ) == len(family.required_roles())


# --- ATT&CK validation ----------------------------------------------------------------------


def test_unknown_technique_is_rejected(spray: DetectionUseCase) -> None:
    with pytest.raises(UseCaseError) as exc:
        validate_use_case(_variant(spray, techniques=("T9999",)))
    assert exc.value.code is UseCaseErrorCode.UNKNOWN_TECHNIQUE


def test_revoked_technique_is_rejected_with_replacement(library: UseCaseLibrary) -> None:
    logging = library.get("uc-cloud-audit-logging-impaired")
    with pytest.raises(UseCaseError) as exc:
        validate_use_case(_variant(logging, techniques=("T1562.008",)))
    assert exc.value.code is UseCaseErrorCode.INACTIVE_TECHNIQUE
    assert "T1685.002" in str(exc.value)


def test_platform_outside_the_techniques_is_rejected(spray: DetectionUseCase) -> None:
    applicability = spray.applicability.model_copy(update={"platforms": ("PRE",)})
    with pytest.raises(UseCaseError) as exc:
        validate_use_case(_variant(spray, applicability=applicability))
    assert exc.value.code is UseCaseErrorCode.INVALID_APPLICABILITY


def test_malformed_technique_id_fails_schema(spray: DetectionUseCase) -> None:
    with pytest.raises(ValueError):
        _variant(spray, techniques=("T1110.3",))


# --- OCSF metadata check ------------------------------------------------------------------


def test_invalid_ocsf_attribute_is_rejected(spray: DetectionUseCase) -> None:
    for bad in ("not_an_attribute", "user.no_such_field", "time.value", "src_endpoint.ip.x"):
        with pytest.raises(UseCaseError) as exc:
            validate_use_case(_with_field(spray, bad))
        assert exc.value.code is UseCaseErrorCode.INVALID_OCSF_ATTRIBUTE, bad


def test_attribute_valid_in_another_class_is_rejected_for_declared_class(
    spray: DetectionUseCase,
) -> None:
    ocsf = load_ocsf_schema()
    assert resolve_ocsf_attribute(ocsf, "network_activity", "traffic.bytes_out")
    assert not resolve_ocsf_attribute(ocsf, "authentication", "traffic.bytes_out")
    with pytest.raises(UseCaseError) as exc:
        validate_use_case(_with_field(spray, "traffic.bytes_out"))
    assert exc.value.code is UseCaseErrorCode.INVALID_OCSF_ATTRIBUTE


def test_wrong_or_unknown_ocsf_class_is_rejected(spray: DetectionUseCase) -> None:
    for class_name in ("network_activity", "process_activity"):
        data = spray.model_dump(mode="python")
        data["data"][0]["ocsf_class"] = class_name
        with pytest.raises(UseCaseError) as exc:
            validate_use_case(seal(DetectionUseCase.model_validate(data)))
        assert exc.value.code is UseCaseErrorCode.UNKNOWN_OCSF_CLASS


def test_unimplemented_event_family_is_rejected(spray: DetectionUseCase) -> None:
    data = spray.model_dump(mode="python")
    data["data"][0]["event_family"] = "ai_operation"
    with pytest.raises(UseCaseError) as exc:
        validate_use_case(seal(DetectionUseCase.model_validate(data)))
    assert exc.value.code is UseCaseErrorCode.UNSUPPORTED_EVENT_FAMILY


def test_family_without_required_field_or_time_fails_schema(spray: DetectionUseCase) -> None:
    data = spray.model_dump(mode="python")
    for field in data["data"][0]["fields"]:
        field["necessity"] = "helpful"
    with pytest.raises(ValueError):
        DetectionUseCase.model_validate(data)
    data = spray.model_dump(mode="python")
    data["data"][0]["fields"] = [f for f in data["data"][0]["fields"] if f["role"] != "event_time"]
    with pytest.raises(ValueError):
        DetectionUseCase.model_validate(data)


# --- integrity and lifecycle --------------------------------------------------------------


def test_tampered_content_fails_digest(spray: DetectionUseCase) -> None:
    tampered = spray.model_copy(update={"title": "Edited without resealing"})
    with pytest.raises(UseCaseError) as exc:
        validate_use_case(tampered)
    assert exc.value.code is UseCaseErrorCode.DIGEST_MISMATCH


def test_library_with_unpinned_versions_is_rejected() -> None:
    body = json.loads(_raw())
    for key, value, code in (
        ("attack_version", "19.0", UseCaseErrorCode.UNSUPPORTED_ATTACK_VERSION),
        ("ocsf_version", "1.9.0", UseCaseErrorCode.UNSUPPORTED_OCSF_VERSION),
    ):
        changed = dict(body, **{key: value})
        with pytest.raises(UseCaseError) as exc:
            parse_library(json.dumps(changed).encode())
        assert exc.value.code is code
    with pytest.raises(UseCaseError) as exc:
        parse_library(b"{" + b" " * (600 * 1024) + b"}")
    assert exc.value.code is UseCaseErrorCode.RECORD_INVALID


def test_self_approval_is_rejected(spray: DetectionUseCase) -> None:
    with pytest.raises(UseCaseError) as exc:
        approve(spray, AUTHOR, ON)
    assert exc.value.code is UseCaseErrorCode.SELF_REVIEW_DENIED


def test_candidate_approved_then_retired_by_independent_reviewer(spray: DetectionUseCase) -> None:
    approved = approve(spray, "reviewer:detection-lead", ON, "Requirement reviewed.")
    assert approved.revision == spray.revision + 1
    assert approved.supersedes == spray.revision
    assert approved.review.status is ReviewStatus.APPROVED
    assert approved.review.author == AUTHOR
    validate_use_case(approved)
    assert spray.review.status is ReviewStatus.CANDIDATE  # prior revision unchanged
    retired = retire(approved, "reviewer:detection-lead", ON)
    assert retired.review.status is ReviewStatus.RETIRED
    validate_use_case(retired)
    with pytest.raises(UseCaseError) as exc:
        approve(retired, "reviewer:other", ON)
    assert exc.value.code is UseCaseErrorCode.TRANSITION_DENIED
    with pytest.raises(UseCaseError) as exc:
        retire(approved, AUTHOR, ON)
    assert exc.value.code is UseCaseErrorCode.SELF_REVIEW_DENIED


def test_invalid_transitions_are_denied(spray: DetectionUseCase) -> None:
    with pytest.raises(UseCaseError) as exc:
        retire(spray, "reviewer:detection-lead", ON)
    assert exc.value.code is UseCaseErrorCode.TRANSITION_DENIED
    rejected = reject(spray, "reviewer:detection-lead", ON, "Needs narrower scope.")
    with pytest.raises(UseCaseError) as exc:
        approve(rejected, "reviewer:other", ON)
    assert exc.value.code is UseCaseErrorCode.TRANSITION_DENIED


def test_records_are_immutable(spray: DetectionUseCase) -> None:
    with pytest.raises(ValueError):
        spray.title = "changed"  # type: ignore[misc]


def test_loading_is_deterministic(library: UseCaseLibrary) -> None:
    first = parse_library(_raw())
    second = parse_library(_raw())
    assert first == second == library
    assert library_digest(first) == library_digest(second)
    assert summarize(first) == summarize(second)
    assert [u.content_digest for u in first.use_cases] == [
        u.computed_digest() for u in first.use_cases
    ]
    decided = [approve(u, "reviewer:a", ON).content_digest for u in (first.use_cases[0],) * 2]
    assert decided[0] == decided[1]


def _builder() -> object:
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "scripts" / "build_detection_usecases.py"
    spec = importlib.util.spec_from_file_location("build_detection_usecases", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_builder_reproduces_packaged_library_byte_for_byte() -> None:
    builder = _builder()
    first = builder.build()  # type: ignore[attr-defined]
    assert first == builder.build()  # type: ignore[attr-defined]
    assert first == _raw()
    assert builder.main(["--check"]) == 0  # type: ignore[attr-defined]


def test_volume_and_resource_dependent_use_cases_require_those_fields(
    library: UseCaseLibrary,
) -> None:
    expectations = {
        "uc-net-non-application-protocol": SemanticRole.BYTES_TO_DESTINATION,
        "uc-net-large-outbound-transfer": SemanticRole.BYTES_TO_DESTINATION,
        "uc-cloud-storage-bulk-access": SemanticRole.RESOURCE_IDENTIFIER,
    }
    for use_case_id, role in expectations.items():
        (family,) = library.get(use_case_id).data
        assert role in family.required_roles(), use_case_id
