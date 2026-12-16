"""ENG-029 unit tests: A01 unknowns, A03 minimization, A04 model-disabled policy, V17 register."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest

from cdos.ai_assurance.frameworks import (
    AIFrameworkError,
    AIFrameworkErrorCode,
    AIFrameworkMappingSet,
    FrameworkStatus,
    approve_ai_mapping,
    assess_ai_framework_evidence,
    load_candidate_ai_mapping,
    load_framework_register,
    parse_ai_mapping,
    parse_register,
    reject_ai_mapping,
    seal_mapping,
    validate_ai_mapping,
)
from cdos.ai_assurance.inventory import (
    FORBIDDEN_FIELD_NAMES,
    AIAssetVersion,
    AIInventoryError,
    AIInventoryErrorCode,
    AssetKind,
    InventoryState,
    Relation,
    RelationType,
    UnknownField,
)
from cdos.ai_assurance.service import MAX_SNAPSHOT_ASSETS, parse_declaration, snapshot_content
from cdos.compliance.assessment import EvidenceInput, EvidenceStatus
from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.evidence.models import (
    MAX_CONTENT_BYTES,
    EvidenceKind,
    canonical_json,
    parse_evidence_draft,
)
from cdos.policy.engine import Operation, PolicyRequest, constraints_for, evaluate

NOW = datetime(2026, 12, 16, tzinfo=UTC)
TENANT = "00000000-0000-4000-8000-00000000000a"


def raw(**changes: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "kind": "use_case",
        "display_name": "Synthetic triage assistant",
        "attributes": {"kind": "use_case"},
    }
    data.update(changes)
    return data


def code_of(call: Any) -> AIInventoryErrorCode:
    with pytest.raises(AIInventoryError) as raised:
        call()
    return raised.value.code


# -- A01: explicit unknowns, owner and shadow state ------------------------------------------


def test_a01_unknowns_are_derived_not_invented() -> None:
    declared = parse_declaration(raw())
    assert declared.inventory_state is InventoryState.UNKNOWN
    assert declared.unknowns() == tuple(
        sorted(
            (
                UnknownField.OWNER,
                UnknownField.PURPOSE,
                UnknownField.DATA_CLASSES,
                UnknownField.RISK_TIER,
            )
        )
    )
    known = parse_declaration(
        raw(
            owner_ref="team:secops",
            purpose="Summarize synthetic alerts for a human analyst.",
            data_classes=["security_telemetry"],
            risk_tier="moderate",
            declared_unknowns=["model_revision"],
            inventory_state="declared",
        )
    )
    assert known.unknowns() == (UnknownField.MODEL_REVISION,)


def test_a01_shadow_state_and_derived_unknowns_cannot_be_hidden() -> None:
    assert parse_declaration(raw(inventory_state="shadow")).inventory_state is InventoryState.SHADOW
    assert code_of(lambda: parse_declaration(raw(declared_unknowns=["owner"]))) is (
        AIInventoryErrorCode.INVALID_DECLARATION
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"kind": "model"},  # attributes do not match kind
        {"attributes": {"kind": "use_case", "free_text": "x"}},
        {"display_name": "../etc/passwd"},
        {"purpose": "line one\nline two"},
        {"owner_ref": "Not A Label"},
        {"relations": [{"relation": "teleports", "target_asset_id": str(uuid4())}]},
    ],
)
def test_invalid_declarations_rejected_without_echo(changes: dict[str, Any]) -> None:
    with pytest.raises(AIInventoryError) as raised:
        parse_declaration(raw(**changes))
    assert raised.value.code is AIInventoryErrorCode.INVALID_DECLARATION
    assert str(raised.value) == "invalid_declaration"


# -- A03: prompts, outputs, secrets and reasoning rejected by schema --------------------------


@pytest.mark.parametrize("field", sorted(FORBIDDEN_FIELD_NAMES))
def test_a03_forbidden_sensitive_fields_rejected_at_any_depth(field: str) -> None:
    assert code_of(lambda: parse_declaration(raw(**{field: "x"}))) is (
        AIInventoryErrorCode.SENSITIVE_FIELD_REJECTED
    )
    nested = raw(attributes={"kind": "use_case", field.upper(): "x"})
    assert code_of(lambda: parse_declaration(nested)) is (
        AIInventoryErrorCode.SENSITIVE_FIELD_REJECTED
    )


def _record(index: int, relations: int = 0, kind: AssetKind = AssetKind.MODEL) -> AIAssetVersion:
    return AIAssetVersion(
        tenant_id=TENANT,
        asset_id=uuid4(),
        version=1,
        kind=kind,
        display_name=f"asset-{index}",
        inventory_state=InventoryState.UNKNOWN,
        owner_ref=None,
        purpose="Secret purpose text that must not reach the snapshot.",
        data_classes=(),
        risk_tier="not_assessed",
        lifecycle="unknown",
        unknowns=(UnknownField.OWNER,),
        attributes={"kind": kind.value},
        relations=tuple(
            Relation(relation=RelationType.USES_MODEL, target_asset_id=uuid4())
            for _ in range(relations)
        ),
        agent_definition_ids=(),
        tool_definition_ids=(),
        recorded_by=uuid4(),
        request_id=uuid4(),
        recorded_at=NOW,
        content_digest="a" * 64,
    )


def _sealable(content: dict[str, Any]) -> None:
    draft = parse_evidence_draft(
        {
            "kind": "ai_inventory_snapshot",
            "classification": "internal",
            "job_id": str(uuid4()),
            "profile_version": "ai-inventory-1",
            "mapping_version": "not-applicable",
            "schema_version": "cdos.ai-inventory-snapshot.1",
            "source_ref": "cdos:ai-inventory",
            "window_start": "2026-12-01T00:00:00Z",
            "window_end": "2026-12-02T00:00:00Z",
            "retention_class": "eval_90d",
            "content": content,
        }
    )
    assert draft.kind is EvidenceKind.AI_INVENTORY_SNAPSHOT
    assert len(canonical_json(content)) <= MAX_CONTENT_BYTES


def test_a03_snapshot_is_minimized_and_fits_evidence_contract() -> None:
    small = snapshot_content([_record(i) for i in range(3)], False)
    _sealable(small)
    assert small["truncated"] is False and small["asset_count"] == 3
    assert small["owner_unknown_count"] == 3
    content = snapshot_content([_record(i) for i in range(MAX_SNAPSHOT_ASSETS)], True)
    text = canonical_json(content).decode()
    assert "Secret purpose text" not in text and "purpose" not in text
    _sealable(content)
    assert content["truncated"] is True and content["more_available"] is True


def test_snapshot_bounded_by_serialized_size_with_relation_heavy_use_cases() -> None:
    records = [_record(i, relations=20, kind=AssetKind.USE_CASE) for i in range(20)]
    content = snapshot_content(records, False)
    _sealable(content)
    included = content["asset_count"]
    assert 0 < included < 20
    assert content["truncated"] is True and content["more_available"] is False
    assert content["omitted_for_size_count"] == 20 - included
    assert content["counts_by_kind"] == {"use_case": included}
    assert [a["asset_id"] for a in content["assets"]] == [
        str(r.asset_id) for r in records[:included]
    ]
    assert all(len(a["relations"]) == 20 for a in content["assets"])


# -- A04: the model cannot authorize itself (existing policy interface) ----------------------


def principal(roles: frozenset[Role]) -> PrincipalContext:
    return PrincipalContext(
        actor_id=str(uuid4()),
        tenant_id=TENANT,
        membership_id=str(uuid4()),
        membership_version=1,
        session_id=str(uuid4()),
        request_id=str(uuid4()),
        roles=roles,
        purpose="synthetic-evaluation",
        policy_version="p1-evaluation-v1",
        issued_at=NOW,
        expires_at=NOW + timedelta(hours=1),
    )


@pytest.mark.parametrize("operation", [Operation.CREATE, Operation.UPDATE, Operation.READ])
def test_a04_model_requested_inventory_operation_denied(operation: Operation) -> None:
    admin = principal(frozenset({Role.FIXTURE_TENANT_ADMIN}))
    request = PolicyRequest(
        principal=admin,
        operation=operation,
        resource=TenantResource(
            tenant_id=TENANT, resource_id=str(uuid4()), resource_type="ai_inventory"
        ),
        model_requested=True,
    )
    decision = evaluate(request, constraints_for(admin), decision_id="d-1")
    assert not decision.allowed and decision.reason == "model_execution_disabled"
    human = evaluate(
        request.model_copy(update={"model_requested": False}),
        constraints_for(admin),
        decision_id="d-2",
    )
    assert human.allowed


def test_policy_scopes_ai_inventory_roles() -> None:
    for roles, operation, allowed in (
        ({Role.ANALYST}, Operation.READ, True),
        ({Role.ANALYST}, Operation.CREATE, False),
        ({Role.RUNTIME_WORKER}, Operation.READ, False),
        ({Role.CATALOG_REVIEWER}, Operation.LIST, False),
    ):
        actor = principal(frozenset(roles))
        request = PolicyRequest(
            principal=actor,
            operation=operation,
            resource=TenantResource(
                tenant_id=TENANT, resource_id="x", resource_type="ai_inventory"
            ),
        )
        assert evaluate(request, constraints_for(actor), decision_id="d").allowed is allowed


# -- V17: framework register and candidate mapping --------------------------------------------


def test_register_pins_versions_status_and_official_urls() -> None:
    register = load_framework_register()
    pinned = {e.framework_id: (e.edition, e.status, e.handling) for e in register.entries}
    assert pinned == {
        "nist-ai-rmf": ("1.0", FrameworkStatus.FINAL, "metadata_only"),
        "nist-ai-rmf-2-draft": ("2.0-draft", FrameworkStatus.DRAFT, "metadata_only"),
        "nist-ai-600-1": ("600-1", FrameworkStatus.FINAL, "metadata_only"),
        "mitre-atlas": ("v2026.11", FrameworkStatus.COMMUNITY, "metadata_only"),
        "owasp-llm-top10": ("2026", FrameworkStatus.COMMUNITY, "metadata_only"),
        "owasp-agentic-top10": ("2026", FrameworkStatus.COMMUNITY, "metadata_only"),
        "iso-iec-42001": ("2023", FrameworkStatus.FINAL, "link_only"),
    }
    assert all(e.official_url.startswith("https://") for e in register.entries)


def _register(**entry_changes: Any) -> bytes:
    data = json.loads(
        (
            __import__("importlib.resources").resources.files("cdos.ai_assurance")
            / "data"
            / "ai-framework-register-1.0.0.json"
        ).read_text()
    )
    data["entries"][0].update(entry_changes)
    return json.dumps(data).encode()


@pytest.mark.parametrize(
    "changes",
    [
        {"official_url": "http://www.nist.gov/itl/ai-risk-management-framework"},
        {"official_url": "https://example.com/ai-rmf"},
        {"status": "approved"},
        {"identifier_pattern": None},
        {"identifier_pattern": "GOVERN.*"},
        {"released_on": "2027-01-01"},
        {"framework_id": "mitre-atlas"},
        {"framework_text": "copied text"},
    ],
)
def test_register_validation_rejects_bad_entries(changes: dict[str, Any]) -> None:
    with pytest.raises(AIFrameworkError) as raised:
        parse_register(_register(**changes))
    assert raised.value.code is AIFrameworkErrorCode.REGISTER_INVALID


def _mapping(refs: list[dict[str, str]], frameworks: dict[str, str]) -> AIFrameworkMappingSet:
    base = load_candidate_ai_mapping().model_dump(mode="json", by_alias=True)
    base["frameworks"] = frameworks
    base["entries"] = [dict(base["entries"][0], refs=refs)]
    return seal_mapping(AIFrameworkMappingSet.model_validate(base))


@pytest.mark.parametrize(
    ("refs", "frameworks", "code"),
    [
        (
            [{"framework_id": "iso-iec-42001", "identifier": "A.2"}],
            {"iso-iec-42001": "2023"},
            AIFrameworkErrorCode.LINK_ONLY_FRAMEWORK,
        ),
        (
            [{"framework_id": "nist-ai-rmf", "identifier": "GOVERN-1.6"}],
            {"nist-ai-rmf": "2.0"},
            AIFrameworkErrorCode.EDITION_NOT_PINNED,
        ),
        (
            [{"framework_id": "owasp-agentic-top10", "identifier": "ASI11"}],
            {"owasp-agentic-top10": "2026"},
            AIFrameworkErrorCode.IDENTIFIER_INVALID,
        ),
        (
            [{"framework_id": "unknown-framework", "identifier": "X-1"}],
            {"unknown-framework": "1"},
            AIFrameworkErrorCode.UNKNOWN_FRAMEWORK,
        ),
    ],
)
def test_mapping_validation(
    refs: list[dict[str, str]], frameworks: dict[str, str], code: AIFrameworkErrorCode
) -> None:
    with pytest.raises(AIFrameworkError) as raised:
        validate_ai_mapping(_mapping(refs, frameworks))
    assert raised.value.code is code


def test_mapping_to_draft_framework_rejected() -> None:
    register_bytes = _register(status="draft")
    from cdos.ai_assurance.frameworks import parse_register as parse

    draft_register = parse(register_bytes)
    mapping = load_candidate_ai_mapping()
    with pytest.raises(AIFrameworkError) as raised:
        validate_ai_mapping(mapping, draft_register)
    assert raised.value.code is AIFrameworkErrorCode.DRAFT_FRAMEWORK


def test_mapping_digest_and_lifecycle_deny_self_review() -> None:
    mapping = load_candidate_ai_mapping()
    assert mapping.review.status.value == "candidate"
    tampered = mapping.model_copy(update={"version": "1.0.1"})
    with pytest.raises(AIFrameworkError) as raised:
        validate_ai_mapping(tampered)
    assert raised.value.code is AIFrameworkErrorCode.DIGEST_MISMATCH
    with pytest.raises(AIFrameworkError) as raised:
        approve_ai_mapping(mapping, mapping.review.author, date(2026, 12, 16))
    assert raised.value.code is AIFrameworkErrorCode.SELF_REVIEW_DENIED
    approved = approve_ai_mapping(mapping, "maintainer:ai-reviewer", date(2026, 12, 16))
    assert (approved.revision, approved.supersedes) == (2, 1)
    with pytest.raises(AIFrameworkError) as raised:
        reject_ai_mapping(approved, "maintainer:other", date(2026, 12, 16))
    assert raised.value.code is AIFrameworkErrorCode.TRANSITION_DENIED
    assert (
        parse_ai_mapping(json.dumps(approved.model_dump(mode="json", by_alias=True)).encode())
        == approved
    )


def _evidence(evidence_id: str, evidence_type: str, tenant: str = "tenant-a") -> EvidenceInput:
    return EvidenceInput(
        evidence_id=evidence_id,
        evidence_type=evidence_type,
        tenant_id=tenant,
        collected_at=NOW,
        reference="synthetic-ref",
    )


def test_assessment_reports_status_per_identifier_without_score() -> None:
    candidate = load_candidate_ai_mapping()
    gated = assess_ai_framework_evidence(candidate, "tenant-a", [], NOW)
    assert not gated.mapping_eligible
    assert {r.status for r in gated.results} == {EvidenceStatus.NOT_ASSESSED}

    approved = approve_ai_mapping(candidate, "maintainer:ai-reviewer", date(2026, 12, 16))
    report = assess_ai_framework_evidence(
        approved,
        "tenant-a",
        [_evidence("ev-001", "ai_inventory_snapshot"), _evidence("ev-002", "unrelated_type")],
        NOW,
    )
    by_key = {r.ref.key: r for r in report.results}
    assert by_key["nist-ai-rmf:GOVERN-1.6"].status is EvidenceStatus.EVIDENCE_PRESENT
    assert by_key["owasp-agentic-top10:ASI02"].status is EvidenceStatus.EVIDENCE_MISSING
    assert report.unmapped_evidence_ids == ("ev-002",)
    dumped = json.dumps(report.model_dump(mode="json", by_alias=True)).lower()
    for word in ("score", "compliant", "conformant", "certified", "percent"):
        assert f'"{word}' not in dumped
    assert "not an audit opinion" in report.disclaimer
    with pytest.raises(AIFrameworkError) as raised:
        assess_ai_framework_evidence(
            approved, "tenant-a", [_evidence("ev-003", "ai_owner_record", "tenant-b")], NOW
        )
    assert raised.value.code is AIFrameworkErrorCode.CROSS_TENANT_EVIDENCE
