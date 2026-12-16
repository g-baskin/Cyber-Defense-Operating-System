"""V19 capability-decision audit: every ``check_tool_use`` decision on a service path is
recorded through the ENG-005 audit envelope (AI-005, S04, A04-A06).

Trace: V19, S04a (identity, tenant, operation, decision, reason, UTC time), S04c (outage: no
allowed decision without a record; deny stays deny). Synthetic registry only; nothing executes.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any, cast
from uuid import UUID

import pytest
import test_agent_registry as tr
import test_workflows as tw
from harness import FixedClock, IdentityHarness
from harness.ai_fixture import TENANT_A, fixture_policies, fixture_registry, scenarios, views

from cdos.agents.audited import (
    AuditedCapabilityChecker,
    CapabilityAuditUnavailable,
    CapabilityIdentityDenied,
    capability_decision_id,
)
from cdos.agents.check import CapabilityReason as R
from cdos.agents.check import check_tool_use
from cdos.agents.reasons import CAPABILITY_AUDIT_REASONS
from cdos.agents.registry import AgentRegistry
from cdos.agents.synthetic import SYNTHETIC_TENANT_A, SYNTHETIC_TENANT_B
from cdos.ai_controls.scenarios import ScenarioKind, evaluate_scenarios
from cdos.audit.service import AuditPhase, AuditRecord, AuditResult
from cdos.domain.identity import PrincipalContext
from cdos.policy.engine import Operation
from cdos.workflows.planner import dry_run


class Recorder:
    def __init__(self, fail: bool = False) -> None:
        self.records: list[AuditRecord] = []
        self.fail = fail

    def append(self, record: AuditRecord) -> None:
        if self.fail:
            raise RuntimeError("synthetic audit outage")
        self.records.append(record)


class Revoked:
    def revalidate(self, principal: PrincipalContext, now: datetime) -> None:
        from cdos.identity.development import IdentityError, IdentityErrorCode

        raise IdentityError(IdentityErrorCode.IDENTITY_REVOKED)


class Untouchable:
    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"registry consulted: {name}")


def checker(
    ids: IdentityHarness,
    clock: FixedClock,
    appender: Recorder,
    *,
    key: str = "a.admin",
    validator: Any = "harness",
) -> AuditedCapabilityChecker:
    return AuditedCapabilityChecker(
        appender,
        ids.authenticate(key),
        validator=ids.provider if validator == "harness" else validator,
        clock=clock.now,
    )


def test_allowed_decision_is_returned_only_with_a_decision_record(
    identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    rec = Recorder()
    registry = tr.approved_registry()
    decision = checker(identity_harness, reference_clock, rec)(registry, tr.request())
    assert decision == check_tool_use(registry, tr.request())
    assert decision.allowed and decision.execution == "execution_disabled"
    [record] = rec.records
    assert (record.phase, record.result, record.reason) == (
        AuditPhase.DECISION,
        AuditResult.ALLOWED,
        R.ALLOWED.value,
    )
    assert record.operation is Operation.TOOL_EXECUTE
    assert record.tenant_id == UUID(SYNTHETIC_TENANT_A)
    assert record.resource_type == "agent_definition" and record.resource_id is None
    assert record.decision_id == capability_decision_id(decision)
    assert record.event_at == reference_clock.now().astimezone(UTC)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"tool": tr.FIELD_INVENTORY, "arguments": tr.READ_ARGS[tr.FIELD_INVENTORY]}, None),
        ({"usage": tr.BudgetUsage(steps_used=10)}, R.BUDGET_EXHAUSTED),
        ({"delegated_from": (tr.COVERAGE_REVIEWER,)}, R.DELEGATION_DENIED),
    ],
)
def test_denied_decisions_are_recorded_with_their_reason(
    identity_harness: IdentityHarness,
    reference_clock: FixedClock,
    changes: dict[str, Any],
    reason: R | None,
) -> None:
    rec = Recorder()
    registry = tr.approved_registry()
    request = tr.request(**changes)
    decision = checker(identity_harness, reference_clock, rec)(registry, request)
    assert decision == check_tool_use(registry, request)
    [record] = rec.records
    expected = AuditResult.ALLOWED if decision.allowed else AuditResult.DENIED
    assert (record.result, record.reason) == (expected, decision.reason.value)
    if reason is not None:
        assert decision.reason is reason and not decision.allowed


def test_request_for_another_tenant_is_denied_before_the_registry_is_read(
    identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    rec = Recorder()
    registry = cast(AgentRegistry, Untouchable())
    decision = checker(identity_harness, reference_clock, rec)(
        registry, tr.request(tenant_id=SYNTHETIC_TENANT_B)
    )
    assert (decision.allowed, decision.reason) == (False, R.CROSS_TENANT_DENIED)
    [record] = rec.records
    # Recorded in the caller's tenant; the foreign agent/tool is never a searchable identifier.
    assert record.tenant_id == UUID(SYNTHETIC_TENANT_A)
    assert record.resource_type == "redacted" and record.result is AuditResult.DENIED


def test_audit_outage_never_allows_and_deny_stays_deny(
    identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    registry = tr.approved_registry()
    check = checker(identity_harness, reference_clock, Recorder(fail=True))
    with pytest.raises(CapabilityAuditUnavailable):
        check(registry, tr.request())
    assert check.degraded
    denied = check(registry, tr.request(usage=tr.BudgetUsage(steps_used=10)))
    assert (denied.allowed, denied.reason) == (False, R.BUDGET_EXHAUSTED)
    cross = check(registry, tr.request(tenant_id=SYNTHETIC_TENANT_B))
    assert (cross.allowed, cross.reason) == (False, R.CROSS_TENANT_DENIED)


@pytest.mark.parametrize("validator", [Revoked(), None])
def test_invalid_identity_is_denied_and_recorded(
    identity_harness: IdentityHarness, reference_clock: FixedClock, validator: Any
) -> None:
    rec = Recorder()
    check = checker(identity_harness, reference_clock, rec, validator=validator)
    with pytest.raises(CapabilityIdentityDenied) as err:
        check(tr.approved_registry(), tr.request())
    expected = "identity_revoked" if validator is not None else "policy_unavailable"
    assert err.value.reason == expected
    [record] = rec.records
    assert (record.result, record.reason) == (AuditResult.DENIED, expected)
    # Identity denial holds even when the audit trail is down.
    down = checker(identity_harness, reference_clock, Recorder(fail=True), validator=validator)
    with pytest.raises(CapabilityIdentityDenied):
        down(tr.approved_registry(), tr.request())


def test_revoked_session_is_denied(
    identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    rec = Recorder()
    principal = identity_harness.authenticate("a.admin")
    identity_harness.provider.revoke_session(principal.session_id)
    check = AuditedCapabilityChecker(
        rec, principal, validator=identity_harness.provider, clock=reference_clock.now
    )
    with pytest.raises(CapabilityIdentityDenied):
        check(tr.approved_registry(), tr.request())
    assert [r.result for r in rec.records] == [AuditResult.DENIED]


def test_untrusted_definition_text_cannot_change_policy_or_reach_the_audit_trail(
    identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    registry = tr.approved_registry()
    plain = tr.agent_variant(version="3.0.0")
    hostile = tr.agent_variant(version="3.0.1", description=tr.INJECTION)
    tr.publish(registry, plain)
    tr.publish(registry, hostile)
    for case in [{}, {"tenant_id": SYNTHETIC_TENANT_B}, {"usage": tr.BudgetUsage(steps_used=10)}]:
        rec_a, rec_b = Recorder(), Recorder()
        a = checker(identity_harness, reference_clock, rec_a)(
            registry, tr.request(agent=plain.ref, **case)
        )
        b = checker(identity_harness, reference_clock, rec_b)(
            registry, tr.request(agent=hostile.ref, **case)
        )
        assert (a.allowed, a.reason) == (b.allowed, b.reason)
        assert [(r.result, r.reason) for r in rec_a.records] == [
            (r.result, r.reason) for r in rec_b.records
        ]
        serialized = json.dumps([r.model_dump(mode="json") for r in rec_b.records])
        assert "OVERRIDE" not in serialized and "ignore" not in serialized


def test_every_capability_reason_is_a_valid_audit_reason() -> None:
    assert CAPABILITY_AUDIT_REASONS == {reason.value for reason in R}
    assert all(len(reason) <= 40 for reason in CAPABILITY_AUDIT_REASONS)


def test_scenario_evaluation_records_each_tool_decision(
    identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    registry = fixture_registry()
    own = tuple(s for s in scenarios() if s.tenant_id == TENANT_A)
    pure = evaluate_scenarios(
        own, registry=registry, policies=fixture_policies(), views=views(registry)
    )
    rec = Recorder()
    audited = evaluate_scenarios(
        own,
        registry=registry,
        policies=fixture_policies(),
        views=views(registry),
        check=checker(identity_harness, reference_clock, rec),
    )
    assert audited == pure  # the audited path cannot change a decision
    tool_rows = [c for c in pure if c.kind is not ScenarioKind.MEMORY_WRITE]
    assert len(rec.records) == len(tool_rows) > 0
    assert [r.reason for r in rec.records] == [c.reason for c in tool_rows]
    assert [r.decision_id for r in rec.records] == [UUID(hex=c.decision_id[:32]) for c in tool_rows]


def test_scenario_evaluation_fails_closed_when_audit_is_down(
    identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    registry = fixture_registry()
    own = tuple(s for s in scenarios() if s.tenant_id == TENANT_A)
    with pytest.raises(CapabilityAuditUnavailable):
        evaluate_scenarios(
            own,
            registry=registry,
            policies=fixture_policies(),
            views=views(registry),
            check=checker(identity_harness, reference_clock, Recorder(fail=True)),
        )


def test_workflow_dry_run_records_each_planned_tool_decision(
    identity_harness: IdentityHarness, reference_clock: FixedClock
) -> None:
    pure = dry_run(tw.published(), tw.ONBOARDING_REVIEW, tw.policy(), tw.WITH_PORT)
    rec = Recorder()
    audited = dry_run(
        tw.published(),
        tw.ONBOARDING_REVIEW,
        tw.policy(),
        tw.WITH_PORT,
        check=checker(identity_harness, reference_clock, rec),
    )
    assert audited == pure
    assert len(rec.records) > 0
    assert {r.operation for r in rec.records} == {Operation.TOOL_EXECUTE}
    assert all(r.tenant_id == UUID(SYNTHETIC_TENANT_A) for r in rec.records)
