"""Packaged synthetic workflow candidate (ENG-035). A draft only; nothing here is approved.

'new-source-onboarding-review' runs as the ENG-033 'telemetry-coverage-reviewer' agent over the
synthetic network capability: inventory fields, then either sample and summarise ports, or (when
the port field is missing) pass a human notify gate before preparing an owner notice. Nothing is
sent: execution is disabled and the notice step reads metadata only.
"""

from __future__ import annotations

from cdos.agents.check import ToolArguments
from cdos.agents.models import DataClassification, DefinitionRef
from cdos.agents.synthetic import (
    COVERAGE_REVIEWER,
    FIELD_INVENTORY,
    FIELD_PRESENCE,
    PORT_AGGREGATE,
    PORT_DISTRIBUTION,
    SAMPLE_READER,
    SYNTHETIC_AUTHOR,
    SYNTHETIC_OWNER,
    SYNTHETIC_TENANT_A,
)
from cdos.approvals.models import ActionClass
from cdos.connectors.capabilities import QueryOperation
from cdos.workflows.models import (
    WORKFLOW_INPUT,
    ApprovalGateNode,
    Branch,
    DecisionNode,
    Edge,
    InputBinding,
    OutputRef,
    Port,
    Predicate,
    PredicateOp,
    SkillNode,
    Trigger,
    TriggerKind,
    ValueType,
    WorkflowBudget,
    WorkflowDefinition,
    new_workflow_draft,
)

ONBOARDING_REVIEW = DefinitionRef(definition_id="new-source-onboarding-review", version="1.0.0")


def _fields(node: str) -> InputBinding:
    return InputBinding(
        name="fields_present",
        type=ValueType.STRING_SET,
        source=OutputRef(source=node, port="fields_present"),
    )


def onboarding_review_nodes() -> tuple[SkillNode | ApprovalGateNode | DecisionNode, ...]:
    return (
        SkillNode(
            node_id="inventory",
            skill=FIELD_PRESENCE,
            tool=FIELD_INVENTORY,
            arguments=ToolArguments(operation=QueryOperation.METADATA, byte_limit=8192),
            inputs=(
                InputBinding(
                    name="source_label",
                    type=ValueType.STRING,
                    source=OutputRef(source=WORKFLOW_INPUT, port="source_label"),
                ),
            ),
            timeout_seconds=10,
            max_retries=1,
        ),
        DecisionNode(
            node_id="port_field_present",
            operand=OutputRef(source="inventory", port="fields_present"),
            operand_type=ValueType.STRING_SET,
            predicate=Predicate(op=PredicateOp.SET_CONTAINS, string="dst_endpoint.port"),
        ),
        SkillNode(
            node_id="sample",
            skill=FIELD_PRESENCE,
            tool=SAMPLE_READER,
            arguments=ToolArguments(
                operation=QueryOperation.SAMPLE,
                fields=frozenset({"time", "src_endpoint.ip", "dst_endpoint.port"}),
                row_limit=100,
                byte_limit=65536,
                classification=DataClassification.CONFIDENTIAL,
            ),
            inputs=(_fields("inventory"),),
            timeout_seconds=20,
        ),
        SkillNode(
            node_id="ports",
            skill=PORT_DISTRIBUTION,
            tool=PORT_AGGREGATE,
            arguments=ToolArguments(
                operation=QueryOperation.AGGREGATE,
                fields=frozenset({"dst_endpoint.port"}),
                byte_limit=16384,
            ),
            inputs=(
                InputBinding(
                    name="row_count",
                    type=ValueType.INTEGER,
                    source=OutputRef(source="sample", port="row_count"),
                ),
            ),
            timeout_seconds=10,
        ),
        ApprovalGateNode(
            node_id="owner_notice_gate", action_class=ActionClass.NOTIFY, timeout_seconds=900
        ),
        SkillNode(
            node_id="owner_notice",
            skill=FIELD_PRESENCE,
            tool=FIELD_INVENTORY,
            arguments=ToolArguments(operation=QueryOperation.METADATA, byte_limit=8192),
            action_class=ActionClass.NOTIFY,
            inputs=(_fields("inventory"),),
            timeout_seconds=10,
        ),
    )


def onboarding_review_edges() -> tuple[Edge, ...]:
    return (
        Edge(source="inventory", target="port_field_present"),
        Edge(source="port_field_present", target="sample", branch=Branch.TRUE),
        Edge(source="port_field_present", target="owner_notice_gate", branch=Branch.FALSE),
        Edge(source="sample", target="ports"),
        Edge(source="owner_notice_gate", target="owner_notice"),
    )


def onboarding_review_workflow(**overrides: object) -> WorkflowDefinition:
    """The candidate draft; ``overrides`` replace top-level fields (used by tests)."""
    fields: dict[str, object] = {
        "workflow_id": ONBOARDING_REVIEW.definition_id,
        "version": ONBOARDING_REVIEW.version,
        "owner_id": SYNTHETIC_OWNER,
        "description": "Synthetic review of a newly onboarded network source (dry-run only).",
        "tenant_id": SYNTHETIC_TENANT_A,
        "agent": COVERAGE_REVIEWER,
        "trigger": Trigger(kind=TriggerKind.MANUAL),
        "inputs": (Port(name="source_label", type=ValueType.STRING),),
        "entry": "inventory",
        "nodes": onboarding_review_nodes(),
        "edges": onboarding_review_edges(),
        "budget": WorkflowBudget(
            max_steps=8,
            max_tool_calls=6,
            max_rows=500,
            max_bytes=1024 * 1024,
            max_runtime_seconds=120,
        ),
    }
    fields.update(overrides)
    return new_workflow_draft(SYNTHETIC_AUTHOR, **fields)
