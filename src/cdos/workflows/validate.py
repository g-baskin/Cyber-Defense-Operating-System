"""Publish-time static validation for workflow definitions (ENG-035).

Pure and deterministic: reads only typed fields of the workflow, the agent registry's approved
definitions and the tenant's autonomy policy. ``description`` is never read.
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field

from pydantic import BaseModel, ConfigDict, Field

from cdos.agents.models import (
    P1_MAX_AGENT_BYTES,
    P1_MAX_AGENT_ROWS,
    P1_MAX_AGENT_STEPS,
    P1_MAX_AGENT_TOOL_CALLS,
    AgentDefinition,
    DefinitionKind,
    ReviewStatus,
)
from cdos.agents.registry import AgentRegistry
from cdos.approvals.models import (
    SIDE_EFFECT_ACTION,
    ActionClass,
    AutonomyOutcome,
    AutonomyPolicy,
    effective_outcome,
)
from cdos.workflows.errors import WorkflowErrorCode
from cdos.workflows.models import (
    OPERATION_OUTPUTS,
    P1_MAX_FANOUT,
    P1_MAX_GATE_TIMEOUT_SECONDS,
    P1_MAX_NODE_RETRIES,
    P1_MAX_NODE_TIMEOUT_SECONDS,
    P1_MAX_WORKFLOW_DEPTH,
    P1_MAX_WORKFLOW_NODES,
    P1_MAX_WORKFLOW_RUNTIME_SECONDS,
    PREDICATE_OPERAND,
    WORKFLOW_INPUT,
    ApprovalGateNode,
    Branch,
    DecisionNode,
    OutputRef,
    SkillNode,
    ValueType,
    WorkflowDefinition,
)

E = WorkflowErrorCode

ACTION_RANK = {
    ActionClass.READ: 0,
    ActionClass.ENRICH: 1,
    ActionClass.NOTIFY: 2,
    ActionClass.CONTAIN: 3,
    ActionClass.REMEDIATE: 4,
}
# Side-effect classes that always need a dominating approval gate, whatever the policy says.
GATED_ACTIONS = frozenset({ActionClass.NOTIFY, ActionClass.CONTAIN, ActionClass.REMEDIATE})


class BudgetConsumption(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    steps: int = Field(ge=0)
    tool_calls: int = Field(ge=0)
    rows: int = Field(ge=0)
    bytes: int = Field(ge=0)
    runtime_seconds: int = Field(ge=0)


@dataclass
class GraphAnalysis:
    """Structural facts about a well-formed graph (``order`` empty when it is not)."""

    codes: list[WorkflowErrorCode] = field(default_factory=list)
    order: list[str] = field(default_factory=list)
    reachable: set[str] = field(default_factory=set)
    predecessors: dict[str, list[tuple[str, Branch | None]]] = field(default_factory=dict)
    dominators: dict[str, frozenset[str]] = field(default_factory=dict)
    depth: dict[str, int] = field(default_factory=dict)


def analyse_graph(workflow: WorkflowDefinition) -> GraphAnalysis:
    result = GraphAnalysis()
    codes = result.codes
    ids = [node.node_id for node in workflow.nodes]
    if len(ids) != len(set(ids)) or WORKFLOW_INPUT in ids:
        codes.append(E.DUPLICATE_NODE)
    if len(ids) > P1_MAX_WORKFLOW_NODES:
        codes.append(E.NODE_COUNT_EXCEEDS_P1)
    nodes = workflow.node_map()
    if workflow.entry not in nodes:
        codes.append(E.UNKNOWN_NODE)
    successors: dict[str, list[str]] = {node_id: [] for node_id in nodes}
    preds: dict[str, list[tuple[str, Branch | None]]] = {node_id: [] for node_id in nodes}
    seen: set[tuple[str, str]] = set()
    for edge in workflow.edges:
        if edge.source not in nodes or edge.target not in nodes:
            codes.append(E.UNKNOWN_NODE)
            continue
        if (edge.source, edge.target) in seen:
            codes.append(E.DUPLICATE_EDGE)
            continue
        seen.add((edge.source, edge.target))
        is_decision = isinstance(nodes[edge.source], DecisionNode)
        if is_decision != (edge.branch is not None):
            codes.append(E.BRANCH_LABEL_INVALID)
        successors[edge.source].append(edge.target)
        preds[edge.target].append((edge.source, edge.branch))
    for node_id, node in nodes.items():
        if len(successors[node_id]) > P1_MAX_FANOUT:
            codes.append(E.FANOUT_EXCEEDS_P1)
        if isinstance(node, DecisionNode):
            labels = sorted(
                b.value for e in workflow.edges if e.source == node_id for b in [e.branch] if b
            )
            if labels != [Branch.FALSE.value, Branch.TRUE.value]:
                codes.append(E.DECISION_BRANCHES_INVALID)
    if workflow.entry in preds and preds[workflow.entry]:
        codes.append(E.ENTRY_HAS_PREDECESSOR)
    result.predecessors = preds

    # Kahn's algorithm with a sorted ready queue gives one deterministic topological order;
    # any node left over sits on a cycle (no loop construct exists, so loops are cycles).
    indegree = {node_id: len(preds[node_id]) for node_id in nodes}
    ready = [node_id for node_id, degree in indegree.items() if degree == 0]
    heapq.heapify(ready)
    order: list[str] = []
    while ready:
        current = heapq.heappop(ready)
        order.append(current)
        for target in successors[current]:
            indegree[target] -= 1
            if indegree[target] == 0:
                heapq.heappush(ready, target)
    if len(order) != len(nodes):
        codes.append(E.CYCLE_DETECTED)
        return result
    if workflow.entry not in nodes:
        return result

    reachable = {workflow.entry}
    for node_id in order:
        if node_id in reachable:
            reachable.update(successors[node_id])
    if reachable != set(nodes):
        codes.append(E.UNREACHABLE_NODE)
    depth: dict[str, int] = {}
    dominators: dict[str, frozenset[str]] = {}
    for node_id in order:
        if node_id not in reachable:
            continue
        live = [source for source, _ in preds[node_id] if source in reachable]
        if node_id == workflow.entry or not live:
            depth[node_id] = 1
            dominators[node_id] = frozenset({node_id})
            continue
        depth[node_id] = 1 + max(depth[source] for source in live)
        common = frozenset.intersection(*(dominators[source] for source in live))
        dominators[node_id] = common | {node_id}
    if depth and max(depth.values()) > P1_MAX_WORKFLOW_DEPTH:
        codes.append(E.DEPTH_EXCEEDS_P1)
    result.order = [node_id for node_id in order if node_id in reachable]
    result.reachable = reachable
    result.dominators = dominators
    result.depth = depth
    return result


def output_type(workflow: WorkflowDefinition, ref: OutputRef) -> ValueType | None:
    """Type of a binding source, or None when it names nothing that exists."""
    if ref.source == WORKFLOW_INPUT:
        return next((p.type for p in workflow.inputs if p.name == ref.port), None)
    node = workflow.node_map().get(ref.source)
    if not isinstance(node, SkillNode):
        return None
    return OPERATION_OUTPUTS[node.arguments.operation].get(ref.port)


def _binding_codes(
    workflow: WorkflowDefinition,
    consumer: str,
    ref: OutputRef,
    declared: ValueType,
    graph: GraphAnalysis,
) -> list[WorkflowErrorCode]:
    found = output_type(workflow, ref)
    if found is None:
        return [E.BINDING_SOURCE_UNKNOWN]
    codes: list[WorkflowErrorCode] = []
    # A node output is usable only when its producer lies on every path to the consumer.
    if ref.source != WORKFLOW_INPUT and (
        ref.source == consumer or ref.source not in graph.dominators.get(consumer, frozenset())
    ):
        codes.append(E.BINDING_NOT_UPSTREAM)
    if found is not declared:
        codes.append(E.BINDING_TYPE_MISMATCH)
    return codes


def gate_required(
    action: ActionClass, policy: AutonomyPolicy, agent: AgentDefinition
) -> AutonomyOutcome:
    agent_requirement = any(
        SIDE_EFFECT_ACTION[effect] is action for effect in agent.approval_required_for
    )
    outcome = effective_outcome(policy, action, agent_requirement)
    if outcome is AutonomyOutcome.AUTO and action in GATED_ACTIONS:
        return AutonomyOutcome.REQUIRE_APPROVAL
    return outcome


def covering_gates(
    workflow: WorkflowDefinition, node_id: str, action: ActionClass, graph: GraphAnalysis
) -> tuple[str, ...]:
    nodes = workflow.node_map()
    return tuple(
        sorted(
            gate_id
            for gate_id in graph.dominators.get(node_id, frozenset()) - {node_id}
            if isinstance(gate := nodes[gate_id], ApprovalGateNode) and gate.action_class is action
        )
    )


def worst_case(workflow: WorkflowDefinition, graph: GraphAnalysis) -> BudgetConsumption:
    """Conservative ceiling: every reachable node on every branch, every retry used."""
    nodes = workflow.node_map()
    steps = tool_calls = rows = size = 0
    finish: dict[str, int] = {}
    for node_id in graph.order:
        node = nodes[node_id]
        attempts = node.max_retries + 1 if isinstance(node, SkillNode) else 1
        steps += attempts
        cost = 0
        if isinstance(node, SkillNode):
            tool_calls += attempts
            rows += node.arguments.row_limit * attempts
            size += node.arguments.byte_limit * attempts
            cost = node.timeout_seconds * attempts
        before = [finish[s] for s, _ in graph.predecessors[node_id] if s in finish]
        finish[node_id] = max(before, default=0) + cost
    return BudgetConsumption(
        steps=steps,
        tool_calls=tool_calls,
        rows=rows,
        bytes=size,
        runtime_seconds=max(finish.values(), default=0),
    )


def _node_limit_codes(workflow: WorkflowDefinition) -> list[WorkflowErrorCode]:
    codes: list[WorkflowErrorCode] = []
    for node in workflow.nodes:
        if isinstance(node, SkillNode):
            if node.timeout_seconds > P1_MAX_NODE_TIMEOUT_SECONDS:
                codes.append(E.TIMEOUT_EXCEEDS_P1)
            if node.max_retries > P1_MAX_NODE_RETRIES:
                codes.append(E.RETRIES_EXCEED_P1)
        elif isinstance(node, ApprovalGateNode):
            if node.timeout_seconds > P1_MAX_GATE_TIMEOUT_SECONDS:
                codes.append(E.TIMEOUT_EXCEEDS_P1)
    return codes


def _budget_codes(
    workflow: WorkflowDefinition, agent: AgentDefinition | None, graph: GraphAnalysis
) -> list[WorkflowErrorCode]:
    budget = workflow.budget
    codes: list[WorkflowErrorCode] = []
    if (
        budget.max_steps > P1_MAX_AGENT_STEPS
        or budget.max_tool_calls > P1_MAX_AGENT_TOOL_CALLS
        or budget.max_rows > P1_MAX_AGENT_ROWS
        or budget.max_bytes > P1_MAX_AGENT_BYTES
        or budget.max_runtime_seconds > P1_MAX_WORKFLOW_RUNTIME_SECONDS
    ):
        codes.append(E.BUDGET_EXCEEDS_P1)
    if agent is not None and (
        budget.max_steps > agent.budget.max_steps
        or budget.max_tool_calls > agent.budget.max_tool_calls
        or budget.max_rows > agent.budget.max_rows
        or budget.max_bytes > agent.budget.max_bytes
    ):
        codes.append(E.BUDGET_EXCEEDS_AGENT)
    if graph.order:
        need = worst_case(workflow, graph)
        if (
            need.steps > budget.max_steps
            or need.tool_calls > budget.max_tool_calls
            or need.rows > budget.max_rows
            or need.bytes > budget.max_bytes
            or need.runtime_seconds > budget.max_runtime_seconds
        ):
            codes.append(E.BUDGET_INSUFFICIENT)
    return codes


def _skill_codes(
    workflow: WorkflowDefinition,
    node: SkillNode,
    registry: AgentRegistry,
    agent: AgentDefinition | None,
    policy: AutonomyPolicy,
    graph: GraphAnalysis,
) -> list[WorkflowErrorCode]:
    codes: list[WorkflowErrorCode] = []
    skill = registry.approved_skill(node.skill)
    tool = registry.approved_tool(node.tool)
    if skill is None:
        codes.append(E.UNKNOWN_SKILL)
    if tool is None:
        codes.append(E.UNKNOWN_TOOL)
    if skill is not None and node.tool not in skill.tool_refs:
        codes.append(E.TOOL_NOT_IN_SKILL)
    if agent is not None and (
        node.skill not in agent.skill_refs or node.tool not in agent.tool_refs
    ):
        codes.append(E.NOT_IN_AGENT_SCOPE)
    if tool is not None:
        args = node.arguments
        if args.operation is not tool.operation or not args.fields <= tool.readable_fields:
            codes.append(E.ARGUMENTS_MISMATCH)
        if ACTION_RANK[node.action_class] < ACTION_RANK[SIDE_EFFECT_ACTION[tool.side_effect]]:
            codes.append(E.ACTION_CLASS_UNDERDECLARED)
    if agent is not None:
        outcome = gate_required(node.action_class, policy, agent)
        if outcome is AutonomyOutcome.FORBID:
            codes.append(E.FORBIDDEN_BY_POLICY)
        elif outcome is AutonomyOutcome.REQUIRE_APPROVAL and graph.order:
            if not covering_gates(workflow, node.node_id, node.action_class, graph):
                codes.append(E.APPROVAL_GATE_MISSING)
    if graph.order:
        for binding in node.inputs:
            codes += _binding_codes(workflow, node.node_id, binding.source, binding.type, graph)
    return codes


def validation_errors(
    workflow: WorkflowDefinition, registry: AgentRegistry, policy: AutonomyPolicy
) -> tuple[WorkflowErrorCode, ...]:
    """All stable rejection codes for ``workflow``; empty means publishable."""
    graph = analyse_graph(workflow)
    codes = list(graph.codes)
    codes += _node_limit_codes(workflow)
    if str(policy.tenant_id) != workflow.tenant_id:
        codes.append(E.POLICY_TENANT_MISMATCH)

    agent_record = registry.latest(DefinitionKind.AGENT, workflow.agent)
    agent: AgentDefinition | None = None
    if (
        isinstance(agent_record, AgentDefinition)
        and agent_record.review.status is ReviewStatus.APPROVED
    ):
        agent = agent_record
    else:
        codes.append(E.UNKNOWN_AGENT)
    if agent is not None and workflow.tenant_id not in agent.tenant_scope:
        codes.append(E.CROSS_TENANT_DENIED)

    for node in workflow.nodes:
        if isinstance(node, SkillNode):
            codes += _skill_codes(workflow, node, registry, agent, policy, graph)
        elif isinstance(node, ApprovalGateNode):
            if policy.outcome(node.action_class) is AutonomyOutcome.FORBID:
                codes.append(E.FORBIDDEN_BY_POLICY)
        else:
            if PREDICATE_OPERAND[node.predicate.op] is not node.operand_type:
                codes.append(E.PREDICATE_TYPE_MISMATCH)
            if graph.order:
                codes += _binding_codes(
                    workflow, node.node_id, node.operand, node.operand_type, graph
                )
    codes += _budget_codes(workflow, agent, graph)
    return tuple(sorted(set(codes)))
