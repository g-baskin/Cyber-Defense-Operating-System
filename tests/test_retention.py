"""ENG-024 unit tests: retention contracts, evaluation precedence and tombstone digests.

Trace: S05 (records lifecycle), S12 (restricted scope); TM-14; POL-10; REG-05/12. Synthetic only.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from cdos.audit.service import AuditPhase, AuditRecord, AuditResult
from cdos.domain.identity import Role
from cdos.evidence.models import Classification, EvidenceKind, RetentionClass
from cdos.policy.engine import ROLE_GRANTS, Operation
from cdos.retention.models import (
    ApprovedPolicy,
    DispositionRequest,
    DispositionStatus,
    ExportSelection,
    HoldScope,
    ItemFacts,
    RecordClass,
    RetentionPolicyDraft,
    effective_policies,
    evaluate,
    record_class_for,
    seal_tombstone,
    verify_tombstone,
)
from cdos.retention.reasons import RETENTION_AUDIT_REASONS

NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
TENANT = UUID("00000000-0000-4000-8000-0000000000a1")
POLICY = {
    RecordClass.EVIDENCE_ASSESSMENT_OUTPUT: ApprovedPolicy(
        record_class=RecordClass.EVIDENCE_ASSESSMENT_OUTPUT, version=2, retention_days=60
    )
}


def facts(**overrides: object) -> ItemFacts:
    values: dict[str, object] = {
        "evidence_id": uuid4(),
        "kind": EvidenceKind.ASSESSMENT_OUTPUT,
        "retention_class": RetentionClass.EVAL_30D,
        "sealed_at": NOW - timedelta(days=400),
        "held": False,
        "has_successor": False,
    }
    return ItemFacts.model_validate(values | overrides)


def test_record_classes_map_evidence_kinds_and_keep_audit_non_disposable() -> None:
    assert record_class_for(EvidenceKind.REPORT) is RecordClass.FINDINGS_REPORT
    assert {record_class_for(kind) for kind in EvidenceKind} == {
        c for c in RecordClass if c.disposable
    }
    assert not RecordClass.AUDIT_EVENT.disposable


def test_evaluation_is_deny_by_default_with_hold_precedence() -> None:
    assert evaluate(facts(), POLICY, NOW).status is DispositionStatus.ELIGIBLE
    assert evaluate(facts(held=True), POLICY, NOW).status is DispositionStatus.HELD
    # A hold wins even where no policy exists.
    assert evaluate(facts(held=True), {}, NOW).status is DispositionStatus.HELD
    assert evaluate(facts(), {}, NOW).status is DispositionStatus.UNKNOWN_CLASS
    report = facts(kind=EvidenceKind.REPORT)
    assert evaluate(report, POLICY, NOW).status is DispositionStatus.UNKNOWN_CLASS
    chain = evaluate(facts(has_successor=True), POLICY, NOW)
    assert chain.status is DispositionStatus.CHAIN_DEPENDENCY
    young = evaluate(facts(sealed_at=NOW - timedelta(days=59)), POLICY, NOW)
    assert young.status is DispositionStatus.NOT_YET_ELIGIBLE


def test_policy_cannot_shorten_the_sealed_label() -> None:
    result = evaluate(
        facts(retention_class=RetentionClass.EVAL_365D, sealed_at=NOW - timedelta(days=100)),
        POLICY,
        NOW,
    )
    assert result.retention_days == 365
    assert result.status is DispositionStatus.NOT_YET_ELIGIBLE


def test_latest_approved_version_wins() -> None:
    cls = RecordClass.FINDINGS_REPORT
    rows = [
        ApprovedPolicy(record_class=cls, version=1, retention_days=10),
        ApprovedPolicy(record_class=cls, version=3, retention_days=30),
        ApprovedPolicy(record_class=cls, version=2, retention_days=20),
    ]
    assert effective_policies(rows)[cls].version == 3


@pytest.mark.parametrize(
    "scope",
    [
        {},
        {"evidence_ids": (uuid4(),), "job_id": uuid4()},
        {"record_class": "audit_event"},
        {"sealed_from": NOW, "sealed_to": NOW},
        {"evidence_ids": (TENANT, TENANT)},
        {"evidence_ids": tuple(uuid4() for _ in range(51))},
    ],
)
def test_invalid_hold_scopes_are_rejected(scope: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        HoldScope.model_validate(scope)


def test_valid_hold_scopes() -> None:
    assert HoldScope(evidence_ids=(uuid4(),)).kind == "items"
    assert HoldScope(record_class=RecordClass.FINDINGS_REPORT).kind == "query"


def test_request_bounds() -> None:
    with pytest.raises(ValidationError):
        RetentionPolicyDraft(
            tenant_id=TENANT, record_class=RecordClass.FINDINGS_REPORT, retention_days=0
        )
    with pytest.raises(ValidationError):
        DispositionRequest(tenant_id=TENANT, evidence_ids=())
    with pytest.raises(ValidationError):
        DispositionRequest.model_validate(
            {"tenant_id": TENANT, "evidence_ids": [uuid4()], "reason": "anything"}
        )
    with pytest.raises(ValidationError):
        ExportSelection(tenant_id=TENANT, evidence_ids=(TENANT, TENANT))


def test_tombstone_digest_verifies_and_detects_change() -> None:
    tombstone = seal_tombstone(
        {
            "tenant_id": TENANT,
            "evidence_id": uuid4(),
            "version": 1,
            "kind": EvidenceKind.ASSESSMENT_OUTPUT,
            "record_class": RecordClass.EVIDENCE_ASSESSMENT_OUTPUT,
            "classification": Classification.INTERNAL,
            "content_digest": "a" * 64,
            "record_digest": "b" * 64,
            "sealed_at": NOW - timedelta(days=400),
            "policy_version": 1,
            "retention_days": 60,
            "eligible_at": NOW - timedelta(days=340),
            "run_id": uuid4(),
            "reason_code": "retention_expired",
            "disposed_by": uuid4(),
            "disposed_membership_id": uuid4(),
            "disposed_at": NOW,
        }
    )
    assert verify_tombstone(tombstone)
    assert not verify_tombstone(tombstone.model_copy(update={"record_digest": "c" * 64}))


def test_retention_operations_are_granted_to_no_role_and_reasons_fit_audit() -> None:
    retention_ops = {
        Operation.RETENTION_PROPOSE,
        Operation.RETENTION_APPROVE,
        Operation.HOLD_PLACE,
        Operation.HOLD_RELEASE,
        Operation.DISPOSITION_PLAN,
        Operation.DISPOSITION_EXECUTE,
    }
    assert all(not (grants & retention_ops) for grants in ROLE_GRANTS.values())
    assert Role.RECORDS_CUSTODIAN not in ROLE_GRANTS
    for reason in RETENTION_AUDIT_REASONS:
        AuditRecord(
            event_id=uuid4(),
            tenant_id=TENANT,
            actor_id=uuid4(),
            membership_id=uuid4(),
            membership_version=1,
            session_id=uuid4(),
            request_id=uuid4(),
            decision_id=uuid4(),
            phase=AuditPhase.DECISION,
            result=AuditResult.DENIED,
            operation=Operation.DISPOSITION_EXECUTE,
            resource_type="disposition_run",
            resource_id=uuid4(),
            purpose="synthetic telemetry assessment",
            policy_version="p1-evaluation-v1",
            reason=reason,
            event_at=NOW,
        )
