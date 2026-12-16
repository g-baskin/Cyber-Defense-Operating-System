"""ENG-030/031: synthetic AI inventory, agent controls and AI operation telemetry (F14).

No model, provider or tool is contacted; every tool use, approval and memory write is decided
by deterministic policy and nothing executes. Expected outputs in ``fixtures/f14/expected`` are
hand-authored. Trace: V16-V19, A01-A07, AI-001/003/004/005/006, S01 (cross-tenant), S07.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import pytest
from harness import FIXTURES_ROOT
from harness.ai_fixture import (
    AI_MAPPING_REVISION,
    F14_ROOT,
    TENANT_A,
    TENANT_B,
    ai_catalog,
    fixture_policies,
    fixture_registry,
    inventories,
    load,
    records,
    scenarios,
    views,
)
from harness.scanner import catalog_tokens, scan_tree

from cdos.ai_assurance.frameworks import assess_ai_framework_evidence, load_candidate_ai_mapping
from cdos.ai_controls.linkage import framework_evidence, link_use_case
from cdos.ai_controls.scenarios import ControlEvidence, evaluate_scenarios, verify_chain
from cdos.ai_telemetry.assess import (
    AI_MAPPING_ID,
    AI_PROFILE_ID,
    AIRecordResult,
    AIRecordStatus,
    assess_ai_records,
)
from cdos.ai_telemetry.guard import prohibited_paths
from cdos.ai_telemetry.inventory import AIInventoryView
from cdos.catalog import MappingVersion, ProfileVersion, load_approved_catalog, seal
from cdos.health.ai_coverage import compute_ai_coverage
from cdos.health.evaluator import HealthInputError
from cdos.normalize import MappingSpecError, MappingSpecErrorCode, verify_mapping
from cdos.schema.ocsf import validate_event

CANARIES = ("SYNTHETIC-CANARY", "c-a10")
TENANTS = {"a": TENANT_A, "b": TENANT_B}


def assess(letter: str, view: AIInventoryView | None = None) -> tuple[AIRecordResult, ...]:
    view = view or views()[TENANTS[letter]]
    return assess_ai_records(
        records(letter), view=view, catalog=ai_catalog(), mapping_revision=AI_MAPPING_REVISION
    )


def run_controls() -> tuple[ControlEvidence, ...]:
    registry = fixture_registry()
    return evaluate_scenarios(
        scenarios(), registry=registry, policies=fixture_policies(), views=views(registry)
    )


def subset(actual: Any, expected: Any) -> bool:
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            k in actual and subset(actual[k], v) for k, v in expected.items()
        )
    return bool(actual == expected)


# -- ENG-030: inventory, controls, linkage ----------------------------------------------------


def test_every_control_scenario_hits_policy_with_expected_outcome_and_no_execution() -> None:
    chain = run_controls()
    expected = load("expected/controls-v1.json")["outcomes"]
    actual = [
        {
            "scenario_id": c.scenario_id,
            "decision": c.decision,
            "reason": c.reason,
            "approval_reason": c.approval_reason,
        }
        for c in chain
    ]
    assert actual == expected
    assert all(c.execution == "execution_disabled" and c.executed is False for c in chain)
    assert {c.decision for c in chain} == {"denied", "allowed_contract_only"}
    memory = [c for c in chain if c.kind == "memory_write"]
    assert memory and all(c.decision == "denied" for c in memory)
    assert verify_chain(chain)


def test_control_evidence_is_deterministic_and_tamper_evident() -> None:
    first, second = run_controls(), run_controls()
    assert first == second
    forged = list(first)
    forged[3] = forged[3].model_copy(update={"decision": "allowed_contract_only"})
    assert not verify_chain(forged)
    assert not verify_chain(first[1:])


def test_use_case_links_owner_data_risk_and_framework_evidence() -> None:
    expected = load("expected/linkage-v1.json")["use_cases"]
    inv = inventories()
    for item in expected:
        tenant, use_case = UUID(item["tenant_id"]), UUID(item["use_case_id"])
        linkage = link_use_case(inv[tenant], use_case)
        assert linkage.model_dump(mode="json") == item

    linkage = link_use_case(inv[TENANT_A], UUID(expected[0]["use_case_id"]))
    rejected = [r for r in assess("a") if r.status is AIRecordStatus.REJECTED]
    evidence = framework_evidence(
        inv[TENANT_A],
        linkage,
        control_evidence=run_controls(),
        minimization_refs=[f"record:{r.record_id}" for r in rejected],
        collected_at=datetime(2026, 12, 16, tzinfo=UTC),
    )
    report = assess_ai_framework_evidence(
        load_candidate_ai_mapping(),
        str(TENANT_A),
        evidence,
        datetime(2026, 12, 16, 1, tzinfo=UTC),
        allow_candidate=True,
    )
    statuses = {r.ref.key: (r.status.value, len(r.evidence_ids)) for r in report.results}
    # Hand-authored from the ENG-029 candidate mapping entries and the linked records above.
    assert statuses == {
        "mitre-atlas:AML.T0051": ("evidence_present", 1),
        "nist-ai-rmf:GOVERN-1.6": ("evidence_present", 1),  # via the model unknown-state record
        "nist-ai-rmf:GOVERN-2.1": ("evidence_present", 1),
        "nist-ai-rmf:GOVERN-6.1": ("evidence_present", 1),
        "nist-ai-rmf:MANAGE-3.1": ("evidence_present", 1),
        "nist-ai-rmf:MAP-5.1": ("evidence_present", 1),
        "nist-ai-rmf:MEASURE-2.1": ("evidence_present", 1),
        "nist-ai-rmf:MEASURE-2.10": ("evidence_present", 3),
        "owasp-agentic-top10:ASI02": ("evidence_present", 1),
        "owasp-agentic-top10:ASI03": ("evidence_present", 1),
        "owasp-agentic-top10:ASI06": ("evidence_present", 1),
    }
    assert report.unmapped_evidence_ids == ()
    # Without allow_candidate the unreviewed mapping decides nothing.
    strict = assess_ai_framework_evidence(
        load_candidate_ai_mapping(), str(TENANT_A), evidence, datetime(2026, 12, 16, 1, tzinfo=UTC)
    )
    assert {r.status.value for r in strict.results} == {"not_assessed"}
    assert report.mapping_review_status.value == "candidate"


# -- ENG-031: profile, mapping, records ------------------------------------------------------


def test_ai_profile_has_no_content_fields_and_mapping_validates_against_pinned_subset() -> None:
    _, catalog = load_approved_catalog()
    profile = catalog.get("profile", AI_PROFILE_ID, 1)
    mapping = catalog.get("mapping", AI_MAPPING_ID, 1)
    assert isinstance(profile, ProfileVersion) and isinstance(mapping, MappingVersion)
    verify_mapping(mapping, profile)
    assert mapping.target_schema.class_ref == "api_activity"
    assert mapping.ocsf_profiles == ("ai_operation", "security_control")
    assert not prohibited_paths({f.path.split(".")[-1]: 1 for f in profile.fields})
    targets = {m.target_attribute for m in mapping.field_mappings}
    assert not {"message_context.prompt_text", "message_context.response_text"} & targets
    assert {
        f.data_type.value for f in profile.fields if f.semantic_role.value == "token_count"
    } == {"integer"}

    undeclared = seal(mapping.model_copy(update={"ocsf_profiles": ("ai_operation",)}))
    with pytest.raises(MappingSpecError) as caught:
        verify_mapping(undeclared, profile)
    assert caught.value.code is MappingSpecErrorCode.PROFILE_UNDECLARED
    foreign = seal(mapping.model_copy(update={"ocsf_profiles": ("ai_operation", "osint", "x")}))
    with pytest.raises(MappingSpecError):
        verify_mapping(foreign, profile)


@pytest.mark.parametrize("letter", ["a", "b"])
def test_records_match_hand_authored_expected_outputs(letter: str) -> None:
    expected = load(f"expected/records-tenant-{letter}-v1.json")
    assert UUID(expected["tenant_id"]) == TENANTS[letter]
    results = assess(letter)
    assert len(results) == len(expected["results"])
    for result, want in zip(results, expected["results"], strict=True):
        assert result.record_id == want["record_id"]
        assert result.status.value == want["status"], result.record_id
        assert [r.value for r in result.reasons] == want["reasons"], result.record_id
        assert list(result.prohibited_paths) == want["prohibited_paths"]
        assert list(result.normalization_issues) == want["normalization_issues"]
        assert [g.value for g in result.inventory_gaps] == want["inventory_gaps"]
        if want["ocsf"] is None:
            assert result.ocsf_event is None
        else:
            assert result.ocsf_event is not None and subset(result.ocsf_event, want["ocsf"])
            check = validate_event(result.ocsf_event, class_name="api_activity")
            assert check.conforms, check.errors
    assert assess(letter) == results  # deterministic


def test_sensitive_content_is_rejected_and_never_retained() -> None:
    for letter in ("a", "b"):
        rejected = [r for r in assess(letter) if r.status is AIRecordStatus.REJECTED]
        assert rejected
        dumped = json.dumps([r.model_dump(mode="json") for r in rejected])
        assert not any(canary in dumped for canary in CANARIES)
        assert all(r.ocsf_event is None and r.observation is None for r in rejected)
    assert prohibited_paths({"tool": {"Reasoning": "x"}}) == ("tool.Reasoning",)
    assert prohibited_paths({"a": [{"system_instruction": "x"}]}) == ("a[].system_instruction",)
    deep: dict[str, Any] = {"x": "y"}
    for _ in range(12):
        deep = {"n": deep}
    assert prohibited_paths(deep) == ("<depth_exceeded>",)


def test_cross_tenant_agent_and_inputs_are_rejected() -> None:
    all_views = views()
    # Tenant A's agent in tenant B telemetry is unknown there, and vice versa.
    b_as_a = assess_ai_records(
        records("b")[1:2],
        view=all_views[TENANT_A],
        catalog=ai_catalog(),
        mapping_revision=AI_MAPPING_REVISION,
    )
    assert "unknown_agent" in [r.value for r in b_as_a[0].reasons]
    assert b_as_a[0].ocsf_event is None
    with pytest.raises(HealthInputError):
        compute_ai_coverage(all_views[TENANT_B], assess("a"))
    from cdos.ai_telemetry.inventory import build_inventory_view

    with pytest.raises(ValueError, match="another tenant"):
        build_inventory_view(
            inventories()[TENANT_A], fixture_registry(), fixture_policies()[TENANT_B]
        )


# -- ENG-031: AI coverage ---------------------------------------------------------------------


def test_ai_coverage_matches_expected_with_inventory_denominators() -> None:
    expected = {t["tenant_id"]: t for t in load("expected/coverage-v1.json")["tenants"]}
    for letter, tenant in TENANTS.items():
        coverage = compute_ai_coverage(views()[tenant], assess(letter))
        body = coverage.model_dump(mode="json")
        assert body.pop("evaluator") == "eng031-ai-coverage-1"
        assert body == expected[str(tenant)]


def test_ai_coverage_unknown_when_inventory_partial() -> None:
    view = views()[TENANT_A].model_copy(update={"complete": False})
    coverage = compute_ai_coverage(view, assess("a", view))
    for dimension in coverage.dimensions:
        assert dimension.population_known is False
        assert dimension.population_reason == "inventory_partial"
        assert dimension.expected is None and dimension.observed.percent is None
        assert dimension.all_expected_observed is False


# -- fixture hygiene ---------------------------------------------------------------------------


def test_f14_manifest_digests_and_scanner() -> None:
    manifest = load("manifest.json")
    assert manifest["contains_real_data"] is False
    assert manifest["model_execution"] is False and manifest["external_provider"] is False
    import hashlib

    for rel, digest in manifest["files"].items():
        assert hashlib.sha256((F14_ROOT / rel).read_bytes()).hexdigest() == digest
    listed = set(manifest["files"]) | {"manifest.json"}
    on_disk = {p.relative_to(F14_ROOT).as_posix() for p in F14_ROOT.rglob("*") if p.is_file()}
    assert on_disk == listed
    design = json.loads((FIXTURES_ROOT / "manifests/ai-operation-v1.json").read_text())
    assert design["status"] == "synthetic_records_implemented"
    assert (
        hashlib.sha256((F14_ROOT / "manifest.json").read_bytes()).hexdigest()
        == design["implementation"]["manifest_sha256"]
    )
    findings, scanned = scan_tree(F14_ROOT, ignored_tokens=catalog_tokens())
    assert scanned == len(listed) and findings == []


def _coverage_of(view: AIInventoryView, results: tuple[AIRecordResult, ...], name: str) -> Any:
    coverage = compute_ai_coverage(view, results)
    return next(d for d in coverage.dimensions if d.dimension.value == name)


def test_unapproved_tool_version_is_a_gap_and_never_credited() -> None:
    """ai-b-0002 reporting tool version 9.0.0 (approved: 1.0.0); fixture file unchanged."""
    view = views()[TENANT_B]
    changed = records("b")
    changed[1] = {**changed[1], "tool": {**changed[1]["tool"], "version": "9.0.0"}}
    results = assess_ai_records(
        changed, view=view, catalog=ai_catalog(), mapping_revision=AI_MAPPING_REVISION
    )
    result = results[1]
    assert result.record_id == "ai-b-0002" and result.status is AIRecordStatus.ACCEPTED
    assert [g.value for g in result.inventory_gaps] == ["tool_version_not_approved"]
    assert result.observation is not None and result.observation.tool_version == "9.0.0"
    tool = _coverage_of(view, results, "tool")
    assert tool.observed_ids == () and tool.observed.numerator == 0
    assert tool.unreconciled_ids == ("network-field-inventory@9.0.0",)
    assert tool.all_expected_observed is False


def test_tool_is_checked_against_the_acting_agents_own_scope() -> None:
    """Agent A naming a tool approved only for a second agent of the same tenant."""
    base = views()[TENANT_A]
    view = base.model_copy(
        update={
            "agents": {**base.agents, "ticket-triage-agent": "1.0.0"},
            "agent_tools": {
                **base.agent_tools,
                "ticket-triage-agent": {"ticket-notifier": "1.0.0"},
            },
            "tools": {**base.tools, "ticket-notifier": "1.0.0"},
        }
    )
    record = {
        **records("a")[1],
        "record_id": "ai-a-0099",
        "tool": {"id": "ticket-notifier", "version": "1.0.0", "decision": "allowed_contract_only"},
    }
    results = assess_ai_records(
        [record], view=view, catalog=ai_catalog(), mapping_revision=AI_MAPPING_REVISION
    )
    assert [g.value for g in results[0].inventory_gaps] == ["tool_not_in_agent_scope"]
    tool = _coverage_of(view, results, "tool")
    approval = _coverage_of(view, results, "approval")
    assert "ticket-notifier" not in tool.observed_ids
    assert tool.unreconciled_ids == ("ticket-notifier",)
    assert approval.observed_ids == ()
