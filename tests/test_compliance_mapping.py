"""Evidence-to-control mapping and evidence status tests (ENG-039, GRC-001, AI-002, REG-11)."""

import json
from datetime import UTC, date, datetime

import pytest

from cdos.compliance import (
    DISCLAIMER,
    ComplianceError,
    ComplianceErrorCode,
    ControlEvidenceReport,
    ControlMappingSet,
    ControlRef,
    EvidenceInput,
    EvidenceStatus,
    NotApplicableDecision,
    NotAssessedReason,
    approve,
    assess_control_evidence,
    load_candidate_mapping,
    parse_mapping,
    reject,
    retire,
    seal,
    validate_mapping,
)
from cdos.knowledge.controls import ControlFramework

AT = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
SP = ControlFramework.NIST_SP800_53_R5
CSF = ControlFramework.NIST_CSF_2_0
FORBIDDEN = ("compliant", "compliance score", "certified", "certification", "conformant", "score")


def ev(eid: str, etype: str, tenant: str = "tenant-a") -> EvidenceInput:
    return EvidenceInput(
        evidence_id=eid,
        evidence_type=etype,
        tenant_id=tenant,
        collected_at=AT,
        reference="sha256:" + "a" * 64,
    )


def status_of(report: ControlEvidenceReport, fw: ControlFramework, cid: str) -> EvidenceStatus:
    return next(
        r for r in report.results if r.control == ControlRef(framework=fw, control_id=cid)
    ).status


def with_control(mapping: ControlMappingSet, cid: str) -> ControlMappingSet:
    data = mapping.model_dump(mode="json", by_alias=True)
    data["entries"][0]["controls"].append({"framework": SP.value, "control_id": cid})
    return seal(ControlMappingSet.model_validate(data))


def test_candidate_mapping_loads_and_is_bounded() -> None:
    m = load_candidate_mapping()
    assert m.review.status == "candidate" and m.review.reviewer is None
    assert 20 <= len(m.controls()) <= 40
    keys = {c.key for c in m.controls()}
    assert {"nist-sp800-53-r5:AU-9", "nist-sp800-53-r5:SR-3", "nist-csf-2.0:DE.CM-01"} <= keys
    assert all(e.rationale and e.applicability_note for e in m.entries)


def test_unknown_control_rejected() -> None:
    with pytest.raises(ComplianceError) as exc:
        validate_mapping(with_control(load_candidate_mapping(), "ZZ-99"))
    assert exc.value.code is ComplianceErrorCode.UNKNOWN_CONTROL


def test_withdrawn_control_rejected() -> None:
    with pytest.raises(ComplianceError) as exc:
        validate_mapping(with_control(load_candidate_mapping(), "SA-12"))
    assert exc.value.code is ComplianceErrorCode.WITHDRAWN_CONTROL


def test_unversioned_or_other_catalog_version_rejected() -> None:
    data = load_candidate_mapping().model_dump(mode="json", by_alias=True)
    data["catalogs"][SP.value] = "5.1.1"
    with pytest.raises(ComplianceError) as exc:
        validate_mapping(seal(ControlMappingSet.model_validate(data)))
    assert exc.value.code is ComplianceErrorCode.UNSUPPORTED_CATALOG_VERSION
    del data["catalogs"][SP.value]
    with pytest.raises(ComplianceError) as bad:
        parse_mapping(json.dumps(data).encode())
    assert bad.value.code is ComplianceErrorCode.RECORD_INVALID


def test_tampered_digest_rejected() -> None:
    data = load_candidate_mapping().model_dump(mode="json", by_alias=True)
    data["entries"][0]["rationale"] = "Edited without resealing the mapping record."
    with pytest.raises(ComplianceError) as exc:
        parse_mapping(json.dumps(data).encode())
    assert exc.value.code is ComplianceErrorCode.DIGEST_MISMATCH


def test_self_approval_rejected_and_independent_approval_is_new_revision() -> None:
    m = load_candidate_mapping()
    with pytest.raises(ComplianceError) as exc:
        approve(m, m.review.author, date(2026, 12, 15))
    assert exc.value.code is ComplianceErrorCode.SELF_REVIEW_DENIED
    approved = approve(m, "reviewer:independent", date(2026, 12, 15))
    assert (approved.revision, approved.supersedes, approved.review.status) == (2, 1, "approved")
    validate_mapping(approved)
    assert m.revision == 1 and m.review.status == "candidate"
    with pytest.raises(ComplianceError) as again:
        approve(approved.model_copy(), "reviewer:other", date(2026, 12, 16))
    assert again.value.code is ComplianceErrorCode.TRANSITION_DENIED


def test_status_reflects_evidence_and_never_claims_compliance() -> None:
    m = load_candidate_mapping()
    report = assess_control_evidence(
        m,
        "tenant-a",
        [ev("ev-audit-1", "protected_audit_record"), ev("ev-iso-1", "tenant_isolation_test")],
        AT,
        allow_candidate=True,
        scope=[ControlRef(framework=SP, control_id="AC-2")],
        not_applicable=[
            NotApplicableDecision(
                control=ControlRef(framework=SP, control_id="SC-7"),
                reason="Boundary devices are outside this synthetic deployment.",
                decided_by="reviewer:independent",
            )
        ],
    )
    assert status_of(report, SP, "AU-9") is EvidenceStatus.EVIDENCE_PRESENT
    assert status_of(report, SP, "AC-3") is EvidenceStatus.EVIDENCE_PRESENT
    assert status_of(report, SP, "RA-5") is EvidenceStatus.EVIDENCE_MISSING
    assert status_of(report, SP, "AC-2") is EvidenceStatus.NOT_ASSESSED
    assert status_of(report, SP, "SC-7") is EvidenceStatus.NOT_APPLICABLE
    au9 = next(r for r in report.results if r.control.control_id == "AU-9")
    assert au9.evidence_ids == ("ev-audit-1",)
    assert report.disclaimer == DISCLAIMER
    assert {s.value for s in EvidenceStatus} == {
        "evidence_present",
        "evidence_missing",
        "not_assessed",
        "not_applicable",
    }
    body = report.model_dump_json(by_alias=True).lower()
    for word in FORBIDDEN:
        assert word not in body
    assert "score" not in ControlEvidenceReport.model_fields


def test_unknown_evidence_type_stays_not_assessed_or_missing() -> None:
    report = assess_control_evidence(
        load_candidate_mapping(),
        "tenant-a",
        [ev("ev-x-1", "vendor_attestation_letter")],
        AT,
        allow_candidate=True,
        scope=[ControlRef(framework=CSF, control_id="GV.OC-01")],
    )
    assert report.unmapped_evidence_ids == ("ev-x-1",)
    assert all(r.status is not EvidenceStatus.EVIDENCE_PRESENT for r in report.results)
    assert status_of(report, CSF, "GV.OC-01") is EvidenceStatus.NOT_ASSESSED


def test_cross_tenant_and_duplicate_evidence_fail_closed() -> None:
    m = load_candidate_mapping()
    with pytest.raises(ComplianceError) as exc:
        assess_control_evidence(m, "tenant-a", [ev("ev-1", "evidence_record", "tenant-b")], AT)
    assert exc.value.code is ComplianceErrorCode.CROSS_TENANT_EVIDENCE
    with pytest.raises(ComplianceError) as dup:
        assess_control_evidence(
            m, "tenant-a", [ev("ev-1", "evidence_record"), ev("ev-1", "evidence_record")], AT
        )
    assert dup.value.code is ComplianceErrorCode.DUPLICATE_EVIDENCE


def test_scope_with_unknown_control_rejected_and_output_deterministic() -> None:
    m = load_candidate_mapping()
    with pytest.raises(ComplianceError):
        assess_control_evidence(
            m, "tenant-a", [], AT, scope=[ControlRef(framework=SP, control_id="ZZ-1")]
        )
    a = assess_control_evidence(m, "tenant-a", [ev("e-2", "telemetry_health_result")], AT)
    b = assess_control_evidence(m, "tenant-a", [ev("e-2", "telemetry_health_result")], AT)
    assert a.model_dump_json() == b.model_dump_json()


AUDIT = [
    EvidenceInput(
        evidence_id="ev-audit-1",
        evidence_type="protected_audit_record",
        tenant_id="tenant-a",
        collected_at=AT,
        reference="sha256:" + "a" * 64,
    )
]


def test_candidate_needs_explicit_opt_in_and_is_labelled() -> None:
    m = load_candidate_mapping()
    blocked = assess_control_evidence(m, "tenant-a", AUDIT, AT)
    assert blocked.mapping_eligible is False
    assert all(r.status is EvidenceStatus.NOT_ASSESSED for r in blocked.results)
    assert {r.not_assessed_reason for r in blocked.results} == {
        NotAssessedReason.MAPPING_NOT_ELIGIBLE
    }
    allowed = assess_control_evidence(m, "tenant-a", AUDIT, AT, allow_candidate=True)
    assert allowed.mapping_eligible is True
    assert all(r.mapping_status == "candidate" for r in allowed.results)
    assert status_of(allowed, SP, "AU-9") is EvidenceStatus.EVIDENCE_PRESENT


def test_approved_mapping_determines_status_without_flag() -> None:
    approved = approve(load_candidate_mapping(), "reviewer:independent", date(2026, 12, 15))
    report = assess_control_evidence(approved, "tenant-a", AUDIT, AT)
    assert report.mapping_eligible is True
    assert status_of(report, SP, "AU-9") is EvidenceStatus.EVIDENCE_PRESENT
    assert all(r.mapping_status == "approved" for r in report.results)


@pytest.mark.parametrize("decision", ["rejected", "retired"])
def test_rejected_or_retired_mapping_never_determines_status(decision: str) -> None:
    m = load_candidate_mapping()
    day = date(2026, 12, 15)
    if decision == "rejected":
        ineligible = reject(m, "reviewer:independent", day)
    else:
        ineligible = retire(approve(m, "reviewer:independent", day), "reviewer:other", day)
    na = NotApplicableDecision(
        control=ControlRef(framework=SP, control_id="SC-7"),
        reason="Boundary devices are outside this synthetic deployment.",
        decided_by="reviewer:independent",
    )
    report = assess_control_evidence(
        ineligible, "tenant-a", AUDIT, AT, allow_candidate=True, not_applicable=[na]
    )
    assert report.mapping_eligible is False
    for r in report.results:
        assert r.status is not EvidenceStatus.EVIDENCE_PRESENT
        assert r.status is not EvidenceStatus.EVIDENCE_MISSING
        assert r.evidence_ids == ()
        assert r.mapping_status == decision
    assert status_of(report, SP, "AU-9") is EvidenceStatus.NOT_ASSESSED
    assert status_of(report, SP, "SC-7") is EvidenceStatus.NOT_APPLICABLE


def test_scope_framework_not_pinned_by_mapping_rejected() -> None:
    data = load_candidate_mapping().model_dump(mode="json", by_alias=True)
    data["entries"] = [
        e for e in data["entries"] if all(c["framework"] == SP.value for c in e["controls"])
    ]
    del data["catalogs"][CSF.value]
    sp_only = seal(ControlMappingSet.model_validate(data))
    validate_mapping(sp_only)
    for kwargs in (
        {"scope": [ControlRef(framework=CSF, control_id="DE.CM-01")]},
        {
            "not_applicable": [
                NotApplicableDecision(
                    control=ControlRef(framework=CSF, control_id="DE.CM-01"),
                    reason="Out of scope for this synthetic deployment.",
                    decided_by="reviewer:independent",
                )
            ]
        },
    ):
        with pytest.raises(ComplianceError) as exc:
            assess_control_evidence(
                sp_only,
                "tenant-a",
                [],
                AT,
                allow_candidate=True,
                **kwargs,  # type: ignore[arg-type]
            )
        assert exc.value.code is ComplianceErrorCode.FRAMEWORK_NOT_PINNED
    report = assess_control_evidence(sp_only, "tenant-a", [], AT, allow_candidate=True)
    assert {r.control.framework for r in report.results} <= set(report.catalogs)
