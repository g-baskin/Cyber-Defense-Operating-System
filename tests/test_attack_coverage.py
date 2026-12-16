"""ENG-038 ATT&CK assurance view, Navigator layer and rule metadata tests (synthetic only).

Trace: V13 (DET-002 per-technique states, DET-003 metadata portion), S11 (no coverage claim from
mapping or telemetry alone), S01 (cross-tenant). Per-technique oracles are hand-derived from the
ENG-020 use-case technique lists and the ENG-022 data states of both tenants' F01/F02/F03 records;
they are not computed by the code under test.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import replace
from typing import Any
from uuid import UUID

import pytest
import test_detection_applicability as da
import test_workspace_api as wa

from cdos.detection.applicability import EvidenceState
from cdos.detection.coverage import (
    EVALUATOR_VERSION,
    AssuranceState,
    AssuranceStore,
    CoverageError,
    MappingState,
    TechniqueStatus,
    TelemetryState,
    TenantAttackAssurance,
    assurance_digest,
    assurance_state,
    build_attack_assurance,
)
from cdos.detection.layer import (
    LAYER_FORMAT_VERSION,
    NOTE,
    SPEC_URL,
    LayerValidationError,
    build_layer,
    validate_layer,
)
from cdos.detection.rule_metadata import SIGMA_SPEC_VERSION, library_rule_metadata, rule_metadata

A, B = da.TENANT_A, da.TENANT_B
VIEW_A = build_attack_assurance(da.run(A), da.ATTACK)
VIEW_B = build_attack_assurance(da.run(B), da.ATTACK)
ADQ, PAR, INS, NA = (
    "telemetry_adequate",
    "telemetry_partial",
    "telemetry_insufficient",
    "not_applicable",
)

# -- hand-authored oracles -----------------------------------------------------------------------
# Tenant A: cloud and identity use cases are mostly data_applicable; network use cases are scoped
# to network_perimeter (A's F01) so lateral-movement-only techniques are not_applicable.
ORACLE_A = {
    "T1078.004": ADQ,
    "T1098.003": ADQ,
    "T1578.002": ADQ,
    "T1110.003": PAR,
    "T1046": PAR,
    "T1535": PAR,
    "T1621": INS,
    "T1530": INS,
    "T1021.001": NA,
}
# Tenant B: every assessed family has partial quality; B's F01 is enterprise_network, so the
# internal-movement technique is assessed and the perimeter-only technique is not_applicable.
ORACLE_B = {
    "T1078.004": PAR,
    "T1098.003": PAR,
    "T1046": PAR,
    "T1021.001": PAR,
    "T1621": INS,
    "T1530": INS,
    "T1133": NA,
}
SUMMARY = {
    A: ({ADQ: 18, PAR: 14, INS: 2, NA: 3}, 18),
    B: ({PAR: 30, INS: 2, NA: 5}, 0),
}
FORBIDDEN = re.compile(r"\b(covered|detected|protected)\b", re.IGNORECASE)


def by_id(view: TenantAttackAssurance) -> dict[str, Any]:
    return {t.technique_id: t for t in view.techniques}


@pytest.mark.parametrize(("view", "oracle"), [(VIEW_A, ORACLE_A), (VIEW_B, ORACLE_B)])
def test_per_technique_telemetry_matches_hand_oracle(
    view: TenantAttackAssurance, oracle: dict[str, str]
) -> None:
    techniques = by_id(view)
    assert {k: techniques[k].telemetry.value for k in oracle} == oracle
    for item in view.techniques:
        assert item.mapping is MappingState.MAPPED and item.status is TechniqueStatus.CURRENT
        assert item.configured is item.tested is EvidenceState.NOT_ASSESSED
        assert item.assurance is AssuranceState.NOT_ESTABLISHED
        assert "configuration_evidence_absent" in item.assurance_gaps
        assert "test_evidence_absent" in item.assurance_gaps
        assert item.use_cases == tuple(sorted(item.telemetry_by_use_case))


@pytest.mark.parametrize("view", [VIEW_A, VIEW_B])
def test_summary_counts_and_explicit_denominator(view: TenantAttackAssurance) -> None:
    by_telemetry, adequate = SUMMARY[view.tenant_id]
    summary = view.summary
    assert summary.by_telemetry == by_telemetry
    assert summary.techniques_listed == summary.mapped_current == 37
    assert summary.inactive_mappings == 0
    assert (
        summary.telemetry_adequate_of_mapped.numerator,
        summary.telemetry_adequate_of_mapped.denominator,
    ) == (adequate, 37)  # noqa: E501
    assert summary.configured_assessed == summary.tested_assessed == 0
    assert summary.assurance_established == 0
    assert summary.inventory_complete is True
    assert summary.attack_current_techniques == len(da.ATTACK.current_techniques())
    assert view.evaluator == EVALUATOR_VERSION and view.attack_version == "20.1"


def test_partial_inventory_makes_denominator_unknown() -> None:
    view = build_attack_assurance(da.run(A, scope=da.scope(A, complete=False)), da.ATTACK)
    assert view.summary.inventory_complete is False
    assert view.summary.telemetry_adequate_of_mapped.denominator is None


def test_parent_technique_state_is_not_inferred_from_subtechniques() -> None:
    techniques = by_id(VIEW_A)
    assert "T1078.004" in techniques
    assert techniques["T1078.004"].is_subtechnique is True
    # Only IDs named by a use case are listed; a parent is never filled in from its children.
    named = {t for u in da.APPROVED.use_cases for t in u.techniques}
    assert set(techniques) == named


def test_revoked_technique_is_inactive_and_excluded_from_layer() -> None:
    use_case = da.APPROVED.get("uc-cloud-audit-logging-impaired")
    revoked = use_case.model_copy(update={"techniques": ("T1562.008",)})
    library = da.APPROVED.model_copy(update={"use_cases": (revoked,)})
    view = build_attack_assurance(da.run(A, library=library), da.ATTACK)
    (item,) = view.techniques
    assert (item.technique_id, item.status, item.mapping) == (
        "T1562.008",
        TechniqueStatus.REVOKED,
        MappingState.INACTIVE_MAPPING,
    )
    assert item.replacement_id == "T1685.002"
    assert item.assurance_gaps[0] == "mapping:inactive_mapping"
    # Telemetry is never transferred to the replacement technique.
    assert "T1685.002" not in by_id(view)
    assert view.summary.mapped_current == 0 and view.summary.inactive_mappings == 1
    assert view.summary.telemetry_adequate_of_mapped.denominator == 0
    layer = build_layer(view)
    validate_layer(layer)
    assert layer["techniques"] == []
    assert {"name": "inactive T1562.008", "value": "replacement T1685.002"} in layer["metadata"]


def test_assurance_needs_configuration_and_test_evidence() -> None:
    state, gaps = assurance_state(
        TelemetryState.ADEQUATE, EvidenceState.NOT_ASSESSED, EvidenceState.NOT_ASSESSED
    )
    assert state is AssuranceState.NOT_ESTABLISHED
    assert gaps == ("configuration_evidence_absent", "test_evidence_absent")
    state, gaps = assurance_state(
        TelemetryState.PARTIAL, EvidenceState.NOT_ASSESSED, EvidenceState.NOT_ASSESSED
    )
    assert gaps[0] == "telemetry:telemetry_partial"


def test_unsealed_assessment_and_wrong_attack_version_are_rejected() -> None:
    assessment = da.run(A)
    with pytest.raises(CoverageError, match="assessment_unsealed"):
        build_attack_assurance(
            assessment.model_copy(update={"assessment_digest": "0" * 64}), da.ATTACK
        )
    other = da.ATTACK.model_copy(
        update={"source": da.ATTACK.source.model_copy(update={"version": "19.0"})}
    )
    with pytest.raises(CoverageError, match="unsupported_attack_version"):
        build_attack_assurance(assessment, other)


def test_view_is_deterministic_and_digest_sealed() -> None:
    again = build_attack_assurance(da.run(A), da.ATTACK)
    reordered = build_attack_assurance(
        da.run(A, sources=[da.source_input(A, f) for f in reversed(tuple(da.PAIRS))]), da.ATTACK
    )
    assert again == VIEW_A == reordered
    assert VIEW_A.digest == assurance_digest(VIEW_A) and len(VIEW_A.digest) == 64
    assert VIEW_A.digest != VIEW_B.digest
    assert build_layer(again) == build_layer(VIEW_A)
    assert library_rule_metadata(da.APPROVED, da.ATTACK) == library_rule_metadata(
        da.APPROVED, da.ATTACK
    )


@pytest.mark.parametrize("view", [VIEW_A, VIEW_B])
def test_layer_is_structurally_valid_and_carries_digest_and_note(
    view: TenantAttackAssurance,
) -> None:
    layer = build_layer(view)
    validate_layer(layer)
    validate_layer(json.loads(json.dumps(layer)))
    assert layer["versions"] == {
        "attack": "20",
        "navigator": "5.3.2",
        "layer": LAYER_FORMAT_VERSION,
    }
    assert layer["domain"] == "enterprise-attack" and layer["description"] == NOTE
    meta = {m["name"]: m["value"] for m in layer["metadata"] if "name" in m}
    assert meta["note"] == NOTE and "Not a coverage claim" in NOTE
    assert meta["cdos_digest"] == view.digest
    assert meta["cdos_applicability_digest"] == view.applicability_digest
    assert meta["tenant_id"] == str(view.tenant_id)
    assert layer["links"] == [{"label": "Layer format 4.5", "url": SPEC_URL}]
    scores = {t["techniqueID"]: t.get("score") for t in layer["techniques"]}
    oracle = ORACLE_A if view.tenant_id == A else ORACLE_B
    expected = {ADQ: 3, PAR: 2, INS: 1, NA: None}
    assert {k: scores[k] for k in oracle} == {k: expected[v] for k, v in oracle.items()}
    disabled = {t["techniqueID"] for t in layer["techniques"] if not t["enabled"]}
    assert disabled == {k for k, t in by_id(view).items() if t.telemetry.value == NA}


def _broken(path: str, value: Any) -> dict[str, Any]:
    layer = copy.deepcopy(build_layer(VIEW_A))
    target: Any = layer
    *parents, leaf = path.split(".")
    for key in parents:
        target = target[int(key)] if key.isdigit() else target[key]
    target[leaf] = value
    return layer


@pytest.mark.parametrize(
    ("path", "value", "error"),
    [
        ("unknownProperty", 1, "unknownProperty"),
        ("domain", "enterprise", "domain"),
        ("name", "", "name"),
        ("versions.layer", "4.4", "versions.layer"),
        ("versions.navigator", "4.8.9", "versions.navigator"),
        ("versions.attack", 20, "versions.attack"),
        ("sorting", 7, "sorting"),
        ("hideDisabled", "no", "hideDisabled"),
        ("gradient.maxValue", 1, "gradient.maxValue"),
        ("gradient.colors", ["#fff"], "gradient.colors"),
        ("techniques.0.techniqueID", "T12", "techniques[0].techniqueID"),
        ("techniques.0.score", True, "techniques[0].score"),
        ("techniques.0.color", "blue", "techniques[0].color"),
        ("techniques.0.enabled", "yes", "techniques[0].enabled"),
        ("techniques.0.coverage", 1, "techniques[0]"),
        ("metadata.0.value", 3, "metadata[0]"),
        ("links.0.url", "javascript:alert(1)", "links[0]"),
    ],
)
def test_malformed_layers_are_rejected_by_property(path: str, value: Any, error: str) -> None:
    with pytest.raises(LayerValidationError) as raised:
        validate_layer(_broken(path, value))
    assert str(raised.value) == f"invalid layer property: {error}"


def test_non_object_layer_is_rejected() -> None:
    with pytest.raises(LayerValidationError, match=r"\$"):
        validate_layer([])


def test_rule_metadata_is_tagged_and_never_executable() -> None:
    records = library_rule_metadata(da.APPROVED, da.ATTACK)
    assert len(records) == len(da.APPROVED.use_cases)
    tag = re.compile(r"^attack\.(t\d{4}(\.\d{3})?|[a-z-]+)$")
    for record in records:
        assert record.executable is False and record.sigma.status == "unsupported"
        assert record.sigma_spec_version == SIGMA_SPEC_VERSION == "2.1.0"
        assert all(tag.match(t) for t in record.sigma.tags)
        assert record.sigma.tags == tuple(sorted(record.sigma.tags))
        assert record.inactive_techniques == ()
        dumped = record.sigma.model_dump()
        assert set(dumped) == {"title", "id", "status", "description", "tags"}
    spraying = next(r for r in records if r.use_case_id == "uc-auth-password-spraying")
    assert {"attack.t1110.003", "attack.credential-access"} <= set(spraying.attack_tags)
    assert spraying.required_data[0].event_family == "authentication"
    revoked = da.APPROVED.get("uc-cloud-audit-logging-impaired").model_copy(
        update={"techniques": ("T1562.008",)}
    )
    meta = rule_metadata(revoked, da.ATTACK)
    assert meta.attack_tags == () and meta.inactive_techniques == ("T1562.008",)


def test_outputs_never_use_coverage_claim_wording() -> None:
    payloads = [
        VIEW_A.model_dump(mode="json"),
        VIEW_B.model_dump(mode="json"),
        build_layer(VIEW_A),
        build_layer(VIEW_B),
        [r.model_dump(mode="json") for r in library_rule_metadata(da.APPROVED, da.ATTACK)],
    ]
    for payload in payloads:
        text = json.dumps(payload)
        assert FORBIDDEN.search(text) is None, FORBIDDEN.search(text)


# -- API ------------------------------------------------------------------------------------------
STORE = AssuranceStore([da.run(A), da.run(B)], da.ATTACK)
ONLY_A = AssuranceStore([da.run(A)], da.ATTACK)


def client(store: Any) -> tuple[Any, Any]:
    return wa.make(replace(wa.KNOWLEDGE, coverage=store))


def test_store_rejects_duplicate_tenant() -> None:
    with pytest.raises(ValueError, match="one assessment per tenant"):
        AssuranceStore([da.run(A), da.run(A)], da.ATTACK)


@pytest.mark.parametrize("key", ["a.admin", "a.analyst", "a.worker"])
def test_coverage_read_is_audited_in_callers_tenant(key: str) -> None:
    api, appender = client(STORE)
    response = api.get("/api/v1/coverage", headers=wa.headers(key))
    assert response.status_code == 200
    body = response.json()
    assert body["tenant_id"] == wa.TENANT_A and body["digest"] == VIEW_A.digest
    assert TenantAttackAssurance.model_validate(body) == VIEW_A
    assert [(r.phase, r.result) for r in appender.records] == [
        ("decision", "allowed"),
        ("outcome", "succeeded"),
    ]
    assert {(str(r.tenant_id), r.resource_type, r.operation) for r in appender.records} == {
        (wa.TENANT_A, "assessment", "read")
    }


def test_layer_endpoint_returns_validated_layer_for_own_tenant() -> None:
    api, _ = client(STORE)
    response = api.get("/api/v1/coverage/layer", headers=wa.headers("b.analyst"))
    assert response.status_code == 200
    validate_layer(response.json())
    assert response.json() == build_layer(VIEW_B)


@pytest.mark.parametrize("path", ["/api/v1/coverage", "/api/v1/coverage/layer"])
def test_cross_tenant_is_uniform_not_found(path: str) -> None:
    api, appender = client(ONLY_A)
    other = api.get(path, headers=wa.headers("b.analyst"))
    empty, _ = client(AssuranceStore([], da.ATTACK))
    absent = empty.get(path, headers=wa.headers("b.analyst"))
    assert other.status_code == absent.status_code == 404
    assert wa.without_request_id(other) == wa.without_request_id(absent)
    assert wa.TENANT_A not in other.text
    assert [(r.phase, r.result) for r in appender.records] == [
        ("decision", "allowed"),
        ("outcome", "failed"),
    ]


class _Leaky:
    """A misbehaving reader that returns another tenant's view; the route must not serve it."""

    def for_tenant(self, tenant_id: UUID) -> TenantAttackAssurance | None:
        return VIEW_A


def test_route_rechecks_view_tenant() -> None:
    api, _ = client(_Leaky())
    response = api.get("/api/v1/coverage", headers=wa.headers("b.analyst"))
    assert response.status_code == 404 and wa.TENANT_A not in response.text


@pytest.mark.parametrize("key", ["a.reviewer", "a.catalog", "a.approver"])
def test_disallowed_roles_get_audited_denial(key: str) -> None:
    api, appender = client(STORE)
    response = api.get("/api/v1/coverage", headers=wa.headers(key))
    assert (response.status_code, wa.code(response)) == (403, "authorization_denied")
    assert [(r.phase, r.result) for r in appender.records] == [("decision", "denied")]


def test_coverage_unconfigured_fails_closed_and_unauthenticated_is_401() -> None:
    api, appender = client(None)
    response = api.get("/api/v1/coverage", headers=wa.headers("a.analyst"))
    assert (response.status_code, wa.code(response)) == (503, "service_unavailable")
    anonymous = api.get("/api/v1/coverage/layer")
    assert (anonymous.status_code, wa.code(anonymous)) == (401, "identity_missing")
    assert appender.records == []
