"""ENG-034 approval and autonomy policy contracts (unit; no database, nothing executes).

Trace: AGT-004, AI-018 (contract portion), A04/A06, V19 (stale/reused approval denial).
"""

from __future__ import annotations

import math
from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest
from pydantic import ValidationError

from cdos.agents.check import (
    ApprovalEvidence,
    CapabilityReason,
    ToolArguments,
    ToolUseRequest,
    check_tool_use,
    execute,
)
from cdos.agents.models import DefinitionKind, DefinitionRef, RiskTier, SideEffectClass, seal
from cdos.agents.registry import AgentRegistry
from cdos.agents.synthetic import (
    COVERAGE_REVIEWER,
    SAMPLE_READER,
    SYNTHETIC_TENANT_A,
    SYNTHETIC_TENANT_B,
    synthetic_candidates,
    synthetic_registry,
)
from cdos.approvals.models import (
    ActionClass,
    ApprovalConsumption,
    ApprovalDecision,
    ApprovalRequest,
    ApprovalVerdict,
    AutonomyOutcome,
    AutonomyPolicy,
    AutonomyPolicyRegistry,
    PolicyPublishError,
    PresentedAction,
    Requester,
    RequesterKind,
    arguments_hash,
    effective_outcome,
    p1_default_policy,
    seal_request,
)
from cdos.approvals.reasons import ApprovalReason as AR
from cdos.approvals.verify import verify_approval
from cdos.connectors.capabilities import QueryOperation
from cdos.domain.identity import Role

TENANT = UUID(SYNTHETIC_TENANT_A)
OTHER = UUID(SYNTHETIC_TENANT_B)
NOW = datetime(2026, 12, 15, 20, 0, tzinfo=UTC)
REQUESTER = UUID("00000000-0000-4000-8000-000000000101")
APPROVER_1 = UUID("00000000-0000-4000-8000-000000000102")
APPROVER_2 = UUID("00000000-0000-4000-8000-000000000103")
OWNER = UUID("00000000-0000-4000-8000-000000000104")
MEMBERSHIP = UUID("00000000-0000-4000-8000-000000000199")
APPROVER_ROLES = frozenset({Role.ACTION_APPROVER})
ARGS = {"fields": ["time"], "row_limit": 10}


def policy(**outcomes: AutonomyOutcome) -> AutonomyPolicy:
    base = p1_default_policy(TENANT).model_dump()
    base.update({"read": AutonomyOutcome.REQUIRE_APPROVAL, **outcomes})
    return AutonomyPolicy.model_validate(base)


def make_request(
    pol: AutonomyPolicy | None = None, action: ActionClass = ActionClass.READ, **overrides: Any
) -> ApprovalRequest:
    pol = pol or policy()
    fields: dict[str, Any] = {
        "approval_id": UUID("00000000-0000-4000-8000-0000000000aa"),
        "tenant_id": TENANT,
        "requester": Requester(
            kind=RequesterKind.AGENT,
            actor_id=REQUESTER,
            agent=COVERAGE_REVIEWER,
            agent_digest="a" * 64,
        ),
        "agent_owner_id": str(OWNER),
        "agent_author_id": "synthetic-author",
        "action_class": action,
        "tool": SAMPLE_READER,
        "tool_digest": "b" * 64,
        "target": "source:synthetic-network-a",
        "arguments_hash": arguments_hash(ARGS),
        "evidence_refs": frozenset({"evidence:synthetic-case-1"}),
        "risk_tier": RiskTier.LOW,
        "policy_version": pol.version,
        "policy_digest": pol.digest(),
        "nonce": "c" * 32,
        "created_at": NOW,
        "expires_at": NOW + timedelta(minutes=15),
        "request_digest": "0" * 64,
    }
    fields.update(overrides)
    return seal_request(ApprovalRequest.model_validate(fields))


def presented_for(request: ApprovalRequest, **overrides: Any) -> PresentedAction:
    fields = {
        name: getattr(request, name)
        for name in (
            "approval_id",
            "tenant_id",
            "requester",
            "action_class",
            "tool",
            "tool_digest",
            "target",
            "arguments_hash",
            "nonce",
        )
    }
    fields.update(overrides)
    return PresentedAction.model_validate(fields)


def decision(
    request: ApprovalRequest,
    actor: UUID = APPROVER_1,
    roles: frozenset[Role] = APPROVER_ROLES,
    verdict: ApprovalVerdict = ApprovalVerdict.APPROVE,
    **overrides: Any,
) -> ApprovalDecision:
    fields: dict[str, Any] = {
        "decision_id": UUID(int=actor.int + len(verdict.value)),
        "approval_id": request.approval_id,
        "tenant_id": request.tenant_id,
        "approver_actor_id": actor,
        "approver_membership_id": MEMBERSHIP,
        "approver_roles": roles,
        "verdict": verdict,
        "decided_at": NOW + timedelta(minutes=1),
        "request_digest": request.request_digest,
    }
    fields.update(overrides)
    return ApprovalDecision.model_validate(fields)


def consumed(request: ApprovalRequest) -> ApprovalConsumption:
    return ApprovalConsumption(
        approval_id=request.approval_id,
        tenant_id=request.tenant_id,
        nonce=request.nonce,
        consumer_actor_id=REQUESTER,
        action_hash="d" * 64,
        consumed_at=NOW + timedelta(minutes=2),
    )


def run(
    request: ApprovalRequest,
    presented: PresentedAction | None = None,
    decisions: tuple[ApprovalDecision, ...] | None = None,
    consumption: ApprovalConsumption | None = None,
    pol: AutonomyPolicy | None = None,
    now: datetime = NOW + timedelta(minutes=2),
) -> AR:
    return verify_approval(
        request,
        presented or presented_for(request),
        decisions=decisions if decisions is not None else (decision(request),),
        consumption=consumption,
        policy=pol or policy(),
        now=now,
    ).reason


def test_exact_match_is_valid_and_deterministic() -> None:
    request = make_request()
    first = verify_approval(
        request,
        presented_for(request),
        decisions=(decision(request),),
        consumption=None,
        policy=policy(),
        now=NOW + timedelta(minutes=2),
    )
    assert first.valid and first.reason is AR.APPROVAL_VALID
    assert first.approvers == (APPROVER_1,)
    assert run(request) is AR.APPROVAL_VALID


R0 = make_request()
OTHER_AGENT = Requester(
    kind=RequesterKind.AGENT, actor_id=REQUESTER, agent=COVERAGE_REVIEWER, agent_digest="e" * 64
)

DENIAL_MATRIX: list[tuple[str, dict[str, Any], AR]] = [
    (
        "mismatched_args",
        {"presented": {"arguments_hash": arguments_hash({**ARGS, "row_limit": 11})}},
        AR.ARGUMENTS_MISMATCH,
    ),
    (
        "mismatched_target",
        {"presented": {"target": "source:synthetic-network-b"}},
        AR.TARGET_MISMATCH,
    ),
    ("mismatched_tenant", {"presented": {"tenant_id": OTHER}}, AR.CROSS_TENANT_DENIED),
    (
        "tool_version",
        {
            "presented": {
                "tool": DefinitionRef(definition_id=SAMPLE_READER.definition_id, version="2.0.0")
            }
        },
        AR.TOOL_VERSION_MISMATCH,
    ),
    ("tool_digest", {"presented": {"tool_digest": "f" * 64}}, AR.TOOL_VERSION_MISMATCH),
    ("agent_version", {"presented": {"requester": OTHER_AGENT}}, AR.ACTOR_MISMATCH),
    (
        "human_vs_agent",
        {"presented": {"requester": Requester(kind=RequesterKind.HUMAN, actor_id=REQUESTER)}},
        AR.ACTOR_MISMATCH,
    ),
    (
        "other_actor",
        {"presented": {"requester": R0.requester.model_copy(update={"actor_id": APPROVER_2})}},
        AR.ACTOR_MISMATCH,
    ),
    ("action_class", {"presented": {"action_class": ActionClass.NOTIFY}}, AR.ACTION_MISMATCH),
    ("nonce", {"presented": {"nonce": "1" * 32}}, AR.NONCE_MISMATCH),
    ("other_approval", {"presented": {"approval_id": UUID(int=7)}}, AR.UNKNOWN_APPROVAL),
    ("expired", {"now": R0.expires_at}, AR.APPROVAL_EXPIRED),
    ("approved_after_expiry", {"decisions": [{"decided_at": R0.expires_at}]}, AR.APPROVAL_EXPIRED),
    ("already_consumed", {"consumed": True}, AR.APPROVAL_ALREADY_CONSUMED),
    (
        "wrong_role",
        {"decisions": [{"roles": frozenset({Role.ANALYST})}]},
        AR.APPROVER_ROLE_REQUIRED,
    ),
    (
        "non_human_approver",
        {"decisions": [{"roles": frozenset({Role.ACTION_APPROVER, Role.RUNTIME_WORKER})}]},
        AR.APPROVER_ROLE_REQUIRED,
    ),
    ("self_approval", {"decisions": [{"actor": REQUESTER}]}, AR.SELF_APPROVAL_DENIED),
    ("agent_owner_approval", {"decisions": [{"actor": OWNER}]}, AR.AGENT_OWNER_APPROVAL_DENIED),
    ("cross_tenant_decision", {"decisions": [{"tenant_id": OTHER}]}, AR.CROSS_TENANT_DENIED),
    (
        "decision_for_other_digest",
        {"decisions": [{"request_digest": "9" * 64}]},
        AR.REQUEST_TAMPERED,
    ),
    (
        "revoked",
        {"decisions": [{}, {"verdict": ApprovalVerdict.REVOKE, "actor": APPROVER_2}]},
        AR.APPROVAL_REVOKED,
    ),
    (
        "rejected",
        {"decisions": [{}, {"verdict": ApprovalVerdict.REJECT, "actor": APPROVER_2}]},
        AR.APPROVAL_REJECTED,
    ),
    ("no_approval", {"decisions": []}, AR.APPROVAL_MISSING),
    ("cross_tenant_policy", {"policy_tenant": OTHER}, AR.CROSS_TENANT_DENIED),
    (
        "policy_digest_same_version",
        {"policy_update": {"max_approval_ttl_seconds": 1000}},
        AR.POLICY_VERSION_MISMATCH,
    ),
    ("current_policy_older_than_pin", {"policy_pin": 2}, AR.POLICY_VERSION_MISMATCH),
]


@pytest.mark.parametrize(
    ("case", "change", "expected"), DENIAL_MATRIX, ids=[row[0] for row in DENIAL_MATRIX]
)
def test_denial_matrix(case: str, change: dict[str, Any], expected: AR) -> None:
    request = make_request()
    presented = presented_for(request, **change.get("presented", {}))
    decisions = None
    if "decisions" in change:
        decisions = tuple(decision(request, **item) for item in change["decisions"])
    pol = policy()
    if "policy_tenant" in change:
        pol = pol.model_copy(update={"tenant_id": change["policy_tenant"]})
    if "policy_update" in change:
        pol = pol.model_copy(update=change["policy_update"])
    if "policy_pin" in change:
        request = make_request(policy_version=change["policy_pin"])
        presented = presented_for(request)
        decisions = (decision(request),)
    result = run(
        request,
        presented,
        decisions,
        consumed(request) if change.get("consumed") else None,
        pol,
        change.get("now", NOW + timedelta(minutes=2)),
    )
    assert result is expected, case


def test_author_cannot_approve() -> None:
    request = make_request(agent_author_id=str(APPROVER_1))
    assert run(request) is AR.AGENT_OWNER_APPROVAL_DENIED


def test_tampered_request_is_denied() -> None:
    request = make_request()
    tampered = request.model_copy(update={"target": "source:other"})
    assert run(tampered, presented_for(tampered)) is AR.REQUEST_TAMPERED


def test_policy_outcome_is_rechecked() -> None:
    forbid = policy(read=AutonomyOutcome.FORBID)
    assert run(make_request(forbid), pol=forbid) is AR.FORBIDDEN_BY_POLICY
    auto = policy(read=AutonomyOutcome.AUTO)
    assert run(make_request(auto), pol=auto) is AR.APPROVAL_NOT_REQUIRED


def test_remediate_requires_two_distinct_approvers() -> None:
    pol = policy(remediate=AutonomyOutcome.REQUIRE_APPROVAL)
    request = make_request(pol, ActionClass.REMEDIATE)
    one = (decision(request),)
    same_twice = (decision(request), decision(request, decision_id=UUID(int=99)))
    two = (decision(request), decision(request, APPROVER_2))
    assert run(request, decisions=one, pol=pol) is AR.SECOND_APPROVER_REQUIRED
    assert run(request, decisions=same_twice, pol=pol) is AR.SECOND_APPROVER_REQUIRED
    assert run(request, decisions=two, pol=pol) is AR.APPROVAL_VALID


def test_p1_contain_and_remediate_are_never_automatic() -> None:
    for action in ("contain", "remediate"):
        with pytest.raises(ValidationError):
            policy(**{action: AutonomyOutcome.AUTO})
    default = p1_default_policy(TENANT)
    assert default.outcome(ActionClass.CONTAIN) is AutonomyOutcome.FORBID
    assert default.outcome(ActionClass.REMEDIATE) is AutonomyOutcome.FORBID
    with pytest.raises(ValidationError):
        default.read = AutonomyOutcome.FORBID  # type: ignore[misc]


def test_policy_registry_is_append_only_and_versioned() -> None:
    registry = AutonomyPolicyRegistry()
    first = registry.publish(p1_default_policy(TENANT))
    with pytest.raises(PolicyPublishError):
        registry.publish(p1_default_policy(TENANT))
    with pytest.raises(PolicyPublishError):
        registry.publish(p1_default_policy(TENANT, version=3))
    second = registry.publish(policy().model_copy(update={"version": 2}))
    assert registry.get(TENANT, 1) is first and registry.current(TENANT) is second
    assert first.digest() != second.digest()
    assert registry.current(OTHER) is None and registry.get(TENANT, 0) is None


def test_arguments_hash_is_canonical() -> None:
    assert arguments_hash({"a": 1, "b": [1, 2]}) == arguments_hash({"b": [1, 2], "a": 1})
    assert arguments_hash({"b": [1, 2]}) != arguments_hash({"b": [2, 1]})
    with pytest.raises(ValueError):
        arguments_hash({"x": math.nan})
    with pytest.raises(TypeError):
        arguments_hash({"x": object()})


def test_request_contract_rejects_unbound_or_unbounded_records() -> None:
    with pytest.raises(ValidationError):
        Requester(kind=RequesterKind.AGENT, actor_id=REQUESTER)
    with pytest.raises(ValidationError):
        Requester(kind=RequesterKind.HUMAN, actor_id=REQUESTER, agent=COVERAGE_REVIEWER)
    with pytest.raises(ValidationError):
        make_request(expires_at=NOW + timedelta(hours=2))
    with pytest.raises(ValidationError):
        make_request(evidence_refs=frozenset())
    with pytest.raises(ValidationError):
        make_request(target="Arbitrary Target; DROP")


# ---------------------------------------------------------------- check_tool_use integration

REVIEWER = "reviewer-1"
ON = date(2026, 12, 15)
PRESENTER = UUID("00000000-0000-4000-8000-000000000105")


def approved_registry(read_approval: bool = False) -> AgentRegistry:
    registry = synthetic_registry()
    candidates = list(synthetic_candidates())
    if read_approval:
        agent = candidates.pop()
        registry = AgentRegistry(registry.capabilities)
        candidates.append(
            seal(
                agent.model_copy(
                    update={"approval_required_for": frozenset({SideEffectClass.READ})}
                )
            )
        )
        for record in candidates:
            registry.submit(record)
    for record in candidates:
        registry.validate(record.kind, record.ref, "validator-1", ON)
        registry.approve(record.kind, record.ref, REVIEWER, ON)
    return registry


TOOL_ARGS = ToolArguments(
    operation=QueryOperation.SAMPLE, fields=frozenset({"time"}), row_limit=10, byte_limit=1024
)
TOOL_REQUEST = ToolUseRequest(
    tenant_id=SYNTHETIC_TENANT_A, agent=COVERAGE_REVIEWER, tool=SAMPLE_READER, arguments=TOOL_ARGS
)


def evidence(registry: AgentRegistry, **overrides: Any) -> ApprovalEvidence:
    agent = registry.latest(DefinitionKind.AGENT, COVERAGE_REVIEWER)
    tool = registry.approved_tool(SAMPLE_READER)
    assert agent is not None and tool is not None
    request = make_request(
        requester=Requester(
            kind=RequesterKind.AGENT,
            actor_id=PRESENTER,
            agent=COVERAGE_REVIEWER,
            agent_digest=agent.content_digest,
        ),
        tool_digest=tool.content_digest,
        arguments_hash=arguments_hash(TOOL_ARGS),
    )
    fields: dict[str, Any] = {
        "request": request,
        "decisions": (decision(request),),
        "consumption": None,
        "presenting_actor_id": PRESENTER,
        "target": request.target,
        "nonce": request.nonce,
        "now": NOW + timedelta(minutes=2),
    }
    fields.update(overrides)
    if fields.pop("consumed", False):
        fields["consumption"] = consumed(request)
    return ApprovalEvidence.model_validate(fields)


def test_check_tool_use_requires_matching_unconsumed_approval() -> None:
    registry = approved_registry()
    autonomy = policy()
    missing = check_tool_use(registry, TOOL_REQUEST, autonomy=autonomy)
    assert missing.reason is CapabilityReason.APPROVAL_REQUIRED and not missing.allowed

    granted = check_tool_use(registry, TOOL_REQUEST, autonomy=autonomy, approval=evidence(registry))
    assert granted.allowed and granted.reason is CapabilityReason.ALLOWED
    assert granted.approval_reason is AR.APPROVAL_VALID
    assert granted.execution == "execution_disabled"
    assert execute(granted).executed is False

    cases = {
        AR.APPROVAL_ALREADY_CONSUMED: evidence(registry, consumed=True),
        AR.APPROVAL_EXPIRED: evidence(registry, now=NOW + timedelta(hours=1)),
        AR.TARGET_MISMATCH: evidence(registry, target="source:other"),
        AR.ACTOR_MISMATCH: evidence(registry, presenting_actor_id=APPROVER_2),
        AR.APPROVAL_MISSING: evidence(registry, decisions=()),
    }
    for expected, item in cases.items():
        result = check_tool_use(registry, TOOL_REQUEST, autonomy=autonomy, approval=item)
        assert result.reason is CapabilityReason.APPROVAL_INVALID and not result.allowed
        assert result.approval_reason is expected

    other_args = TOOL_REQUEST.model_copy(
        update={"arguments": TOOL_ARGS.model_copy(update={"row_limit": 11})}
    )
    result = check_tool_use(registry, other_args, autonomy=autonomy, approval=evidence(registry))
    assert result.approval_reason is AR.ARGUMENTS_MISMATCH and not result.allowed


def test_check_tool_use_autonomy_policy_outcomes() -> None:
    registry = approved_registry()
    forbid = check_tool_use(registry, TOOL_REQUEST, autonomy=policy(read=AutonomyOutcome.FORBID))
    assert forbid.reason is CapabilityReason.FORBIDDEN_BY_POLICY
    auto = check_tool_use(registry, TOOL_REQUEST, autonomy=policy(read=AutonomyOutcome.AUTO))
    assert auto.allowed and auto.approval_reason is None
    foreign = policy().model_copy(update={"tenant_id": OTHER})
    assert (
        check_tool_use(registry, TOOL_REQUEST, autonomy=foreign).reason
        is CapabilityReason.CROSS_TENANT_DENIED
    )
    # Without an autonomy policy the ENG-033 behaviour is unchanged.
    assert check_tool_use(registry, TOOL_REQUEST).allowed


# ---------------------------------------------------------------- current policy re-check


def newer(**updates: Any) -> AutonomyPolicy:
    return policy().model_copy(update={"version": 2, **updates})


def test_current_policy_newer_and_stricter_denies() -> None:
    request = make_request()
    assert run(request, pol=newer()) is AR.APPROVAL_VALID
    assert run(request, pol=newer(read=AutonomyOutcome.AUTO)) is AR.APPROVAL_VALID
    assert run(request, pol=newer(read=AutonomyOutcome.FORBID)) is AR.FORBIDDEN_BY_POLICY
    two_person = newer(two_person_classes=frozenset({ActionClass.READ}))
    assert run(request, pol=two_person) is AR.STALE_POLICY
    two = (decision(request), decision(request, APPROVER_2))
    assert run(request, decisions=two, pol=two_person) is AR.APPROVAL_VALID
    assert run(request, pol=newer(max_approval_ttl_seconds=300)) is AR.STALE_POLICY


def test_effective_outcome_is_the_stricter_one() -> None:
    auto = policy(read=AutonomyOutcome.AUTO)
    forbid = policy(read=AutonomyOutcome.FORBID)
    assert effective_outcome(auto, ActionClass.READ, False) is AutonomyOutcome.AUTO
    assert effective_outcome(auto, ActionClass.READ, True) is AutonomyOutcome.REQUIRE_APPROVAL
    assert effective_outcome(forbid, ActionClass.READ, True) is AutonomyOutcome.FORBID
    assert effective_outcome(None, ActionClass.READ, True) is AutonomyOutcome.REQUIRE_APPROVAL
    # verify_approval: an agent read requirement keeps the approval required under 'auto'.
    request = make_request(auto, agent_requires_approval=True)
    assert run(request, pol=auto) is AR.APPROVAL_VALID
    assert run(make_request(auto), pol=auto, now=NOW + timedelta(minutes=2)) is (
        AR.APPROVAL_NOT_REQUIRED
    )
    with pytest.raises(ValidationError):
        make_request(
            agent_requires_approval=True,
            requester=Requester(kind=RequesterKind.HUMAN, actor_id=REQUESTER),
        )


def test_check_tool_use_agent_read_requirement_beats_auto_policy() -> None:
    registry = approved_registry(read_approval=True)
    auto = policy(read=AutonomyOutcome.AUTO)
    missing = check_tool_use(registry, TOOL_REQUEST, autonomy=auto)
    assert missing.reason is CapabilityReason.APPROVAL_REQUIRED and not missing.allowed
    agent = registry.latest(DefinitionKind.AGENT, COVERAGE_REVIEWER)
    tool = registry.approved_tool(SAMPLE_READER)
    assert agent is not None and tool is not None
    request = make_request(
        auto,
        agent_requires_approval=True,
        requester=Requester(
            kind=RequesterKind.AGENT,
            actor_id=PRESENTER,
            agent=COVERAGE_REVIEWER,
            agent_digest=agent.content_digest,
        ),
        tool_digest=tool.content_digest,
        arguments_hash=arguments_hash(TOOL_ARGS),
    )
    approval = ApprovalEvidence(
        request=request,
        decisions=(decision(request),),
        presenting_actor_id=PRESENTER,
        target=request.target,
        nonce=request.nonce,
        now=NOW + timedelta(minutes=2),
    )
    granted = check_tool_use(registry, TOOL_REQUEST, autonomy=auto, approval=approval)
    assert granted.allowed and granted.approval_reason is AR.APPROVAL_VALID
    # Without a current tenant policy the approval cannot be verified.
    unbound = check_tool_use(registry, TOOL_REQUEST, approval=approval)
    assert unbound.approval_reason is AR.POLICY_UNAVAILABLE and not unbound.allowed


def test_check_tool_use_binds_to_current_policy() -> None:
    registry = approved_registry()
    approval = evidence(registry)
    stricter = newer(read=AutonomyOutcome.FORBID)
    assert (
        check_tool_use(registry, TOOL_REQUEST, autonomy=stricter, approval=approval).reason
        is CapabilityReason.FORBIDDEN_BY_POLICY
    )
    two_person = newer(two_person_classes=frozenset({ActionClass.READ}))
    result = check_tool_use(registry, TOOL_REQUEST, autonomy=two_person, approval=approval)
    assert result.approval_reason is AR.STALE_POLICY and not result.allowed
