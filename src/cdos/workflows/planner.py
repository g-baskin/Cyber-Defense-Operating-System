"""Deterministic dry-run planner (ENG-035).

Given an approved workflow, the tenant's current autonomy policy and a synthetic input, produce
an ordered plan: each step's ``check_tool_use`` decision, the approvals needed and the budget it
would consume. It never calls a tool, model, network or executor. Decisions whose operand is not
supplied by the synthetic input are ``unresolved`` and both branches are planned (conservative).
The plan digest covers the workflow, agent, tool and policy digests and the input, so the same
input and versions always give the same plan digest. No clock is read.
"""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from cdos.agents.check import (
    BudgetUsage,
    CapabilityDecision,
    ToolUseCheck,
    ToolUseRequest,
    check_tool_use,
)
from cdos.agents.models import AgentDefinition, DefinitionKind, DefinitionRef, canonical_bytes
from cdos.approvals.models import ActionClass, AutonomyOutcome, AutonomyPolicy
from cdos.workflows.errors import WorkflowError, WorkflowErrorCode
from cdos.workflows.models import (
    OPERATION_OUTPUTS,
    WORKFLOW_INPUT,
    ApprovalGateNode,
    NodeId,
    NodeKind,
    PortName,
    PredicateOp,
    SkillNode,
    TypedValue,
    WorkflowBudget,
    WorkflowDefinition,
    value_matches,
)
from cdos.workflows.registry import WorkflowRegistry
from cdos.workflows.validate import (
    BudgetConsumption,
    analyse_graph,
    covering_gates,
    gate_required,
    worst_case,
)

E = WorkflowErrorCode
PLAN_VERSION = "cdos-workflow-dry-run-v1"


class SyntheticInput(BaseModel):
    """Synthetic run input: workflow inputs plus optional assumed skill outputs (fixtures)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    inputs: dict[PortName, TypedValue] = Field(default_factory=dict)
    assumed_outputs: dict[NodeId, dict[PortName, TypedValue]] = Field(default_factory=dict)


class PlanStep(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    index: int = Field(ge=0)
    node_id: str
    kind: NodeKind
    conditional: bool
    action_class: ActionClass | None = None
    skill: DefinitionRef | None = None
    tool: DefinitionRef | None = None
    capability: CapabilityDecision | None = None
    approval_gates: tuple[str, ...] = ()
    timeout_seconds: int | None = None
    max_retries: int | None = None
    rows: int = 0
    bytes: int = 0
    predicate: PredicateOp | None = None
    branch: Literal["true", "false", "unresolved"] | None = None
    covers: tuple[str, ...] = ()


class ApprovalNeed(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    gate: str
    action_class: ActionClass
    covers: tuple[str, ...]
    conditional: bool


class ExecutionPlan(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    plan_version: str = PLAN_VERSION
    workflow: DefinitionRef
    workflow_digest: str
    tenant_id: str
    agent: DefinitionRef
    agent_digest: str
    policy_version: int
    policy_digest: str
    input_digest: str
    steps: tuple[PlanStep, ...]
    approvals_needed: tuple[ApprovalNeed, ...]
    planned: BudgetConsumption
    worst_case: BudgetConsumption
    budget: WorkflowBudget
    within_budget: bool
    all_tool_checks_allowed: bool
    execution: Literal["execution_disabled"] = "execution_disabled"
    plan_digest: str = Field(pattern=r"^[0-9a-f]{64}$")

    def computed_digest(self) -> str:
        body = canonical_bytes(self, exclude={"plan_digest"})
        return hashlib.sha256(b"cdos.workflow.plan.v1\n" + body).hexdigest()

    def evidence_content(self) -> dict[str, Any]:
        """Bounded JSON content suitable for sealing as ENG-008 assessment output."""
        return self.model_dump(mode="json")


def _check_input(workflow: WorkflowDefinition, data: SyntheticInput) -> None:
    label = f"workflow:{workflow.workflow_id}@{workflow.version}"
    declared = {port.name: port.type for port in workflow.inputs}
    if set(data.inputs) != set(declared) or not all(
        value_matches(data.inputs[name], declared[name]) for name in declared
    ):
        raise WorkflowError(E.INPUT_INVALID, label)
    nodes = workflow.node_map()
    for node_id, outputs in data.assumed_outputs.items():
        node = nodes.get(node_id)
        if not isinstance(node, SkillNode):
            raise WorkflowError(E.INPUT_INVALID, label)
        catalogue = OPERATION_OUTPUTS[node.arguments.operation]
        for port, value in outputs.items():
            if port not in catalogue or not value_matches(value, catalogue[port]):
                raise WorkflowError(E.INPUT_INVALID, label)


def dry_run(
    workflows: WorkflowRegistry,
    ref: DefinitionRef,
    policy: AutonomyPolicy,
    synthetic_input: SyntheticInput,
    *,
    check: ToolUseCheck = check_tool_use,
) -> ExecutionPlan:
    workflow = workflows.approved(ref)
    if workflow is None:
        raise WorkflowError(E.NOT_APPROVED, f"workflow:{ref.definition_id}@{ref.version}")
    label = f"workflow:{workflow.workflow_id}@{workflow.version}"
    # Re-check against the current registry and policy: a retired tool or stricter policy
    # since approval must block the plan rather than be silently planned around.
    codes = workflows.validation_errors(workflow, policy)
    if codes:
        raise WorkflowError(codes[0], label, codes)
    _check_input(workflow, synthetic_input)
    agent = workflows.agents.latest(DefinitionKind.AGENT, workflow.agent)
    if not isinstance(agent, AgentDefinition):  # validation already guarantees this
        raise WorkflowError(E.UNKNOWN_AGENT, label)

    graph = analyse_graph(workflow)
    nodes = workflow.node_map()
    planned: set[str] = set()
    conditional: dict[str, bool] = {}
    selected: dict[str, frozenset[str]] = {}
    unresolved: set[str] = set()
    usage = {"calls": 0, "rows": 0, "bytes": 0}
    steps: list[PlanStep] = []
    runtime: dict[str, int] = {}

    def value_of(source: str, port: str) -> Any:
        if source == WORKFLOW_INPUT:
            return synthetic_input.inputs.get(port)
        return synthetic_input.assumed_outputs.get(source, {}).get(port)

    for node_id in graph.order:
        incoming = [
            (src, branch)
            for src, branch in graph.predecessors[node_id]
            if src in planned and (branch is None or branch.value in selected[src])
        ]
        if node_id != workflow.entry and not incoming:
            continue
        planned.add(node_id)
        conditional[node_id] = node_id != workflow.entry and all(
            conditional[src] or src in unresolved for src, _ in incoming
        )
        is_conditional = conditional[node_id]
        start = max((runtime[src] for src, _ in incoming), default=0)
        node = nodes[node_id]
        index = len(steps)
        if isinstance(node, SkillNode):
            args = node.arguments
            decision = check(
                workflows.agents,
                ToolUseRequest(
                    tenant_id=workflow.tenant_id,
                    agent=workflow.agent,
                    tool=node.tool,
                    arguments=args,
                    usage=BudgetUsage(
                        steps_used=usage["calls"],
                        tool_calls_used=usage["calls"],
                        rows_used=usage["rows"],
                        bytes_used=usage["bytes"],
                    ),
                ),
                autonomy=policy,
            )
            usage["calls"] += 1
            usage["rows"] += args.row_limit
            usage["bytes"] += args.byte_limit
            runtime[node_id] = start + node.timeout_seconds
            needs_gate = gate_required(node.action_class, policy, agent)
            gates = (
                covering_gates(workflow, node_id, node.action_class, graph)
                if needs_gate is AutonomyOutcome.REQUIRE_APPROVAL
                else ()
            )
            steps.append(
                PlanStep(
                    index=index,
                    node_id=node_id,
                    kind=node.kind,
                    conditional=is_conditional,
                    action_class=node.action_class,
                    skill=node.skill,
                    tool=node.tool,
                    capability=decision,
                    approval_gates=gates,
                    timeout_seconds=node.timeout_seconds,
                    max_retries=node.max_retries,
                    rows=args.row_limit,
                    bytes=args.byte_limit,
                )
            )
        elif isinstance(node, ApprovalGateNode):
            runtime[node_id] = start
            steps.append(
                PlanStep(
                    index=index,
                    node_id=node_id,
                    kind=node.kind,
                    conditional=is_conditional,
                    action_class=node.action_class,
                    timeout_seconds=node.timeout_seconds,
                )
            )
        else:
            runtime[node_id] = start
            value = value_of(node.operand.source, node.operand.port)
            if value is None:
                unresolved.add(node_id)
                selected[node_id] = frozenset({"true", "false"})
                branch: Literal["true", "false", "unresolved"] = "unresolved"
            else:
                branch = "true" if node.predicate.evaluate(value) else "false"
                selected[node_id] = frozenset({branch})
            steps.append(
                PlanStep(
                    index=index,
                    node_id=node_id,
                    kind=node.kind,
                    conditional=is_conditional,
                    predicate=node.predicate.op,
                    branch=branch,
                )
            )

    # Gates list exactly the planned skill steps that rely on them.
    covered: dict[str, list[str]] = {}
    for step in steps:
        for gate in step.approval_gates:
            covered.setdefault(gate, []).append(step.node_id)
    final_steps: list[PlanStep] = []
    approvals: list[ApprovalNeed] = []
    for step in steps:
        action = step.action_class
        if step.kind is NodeKind.APPROVAL_GATE and action is not None:
            covers = tuple(sorted(covered.get(step.node_id, [])))
            step = step.model_copy(update={"covers": covers})
            approvals.append(
                ApprovalNeed(
                    gate=step.node_id,
                    action_class=action,
                    covers=covers,
                    conditional=step.conditional,
                )
            )
        final_steps.append(step)

    consumption = BudgetConsumption(
        steps=len(final_steps),
        tool_calls=usage["calls"],
        rows=usage["rows"],
        bytes=usage["bytes"],
        runtime_seconds=max(runtime.values(), default=0),
    )
    ceiling = worst_case(workflow, graph)
    budget = workflow.budget
    within = (
        ceiling.steps <= budget.max_steps
        and ceiling.tool_calls <= budget.max_tool_calls
        and ceiling.rows <= budget.max_rows
        and ceiling.bytes <= budget.max_bytes
        and ceiling.runtime_seconds <= budget.max_runtime_seconds
    )
    plan = ExecutionPlan(
        workflow=workflow.ref,
        workflow_digest=workflow.content_digest,
        tenant_id=workflow.tenant_id,
        agent=workflow.agent,
        agent_digest=agent.content_digest,
        policy_version=policy.version,
        policy_digest=policy.digest(),
        input_digest=hashlib.sha256(canonical_bytes(synthetic_input)).hexdigest(),
        steps=tuple(final_steps),
        approvals_needed=tuple(approvals),
        planned=consumption,
        worst_case=ceiling,
        budget=budget,
        within_budget=within,
        all_tool_checks_allowed=all(
            s.capability.allowed for s in final_steps if s.capability is not None
        ),
        plan_digest="0" * 64,
    )
    return plan.model_copy(update={"plan_digest": plan.computed_digest()})
