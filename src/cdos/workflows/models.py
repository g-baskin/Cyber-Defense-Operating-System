"""Typed, immutable workflow definitions (ENG-035; AGT-003).

A workflow is a typed DAG with one entry node. Node kinds are closed: skill invocations (pinned
skill and tool versions plus static tool arguments), human-approval gates bound to one action
class, and decision nodes that apply a predicate from a closed set to one typed value. There are
no expressions, templates or code anywhere in a definition. ``description`` is inert text.
"""

from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import Annotated, Any, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    StringConstraints,
    model_validator,
)

from cdos.agents.check import ToolArguments
from cdos.agents.models import (
    ActorId,
    DefinitionRef,
    InertText,
    Review,
    Sha256,
    TenantId,
    canonical_bytes,
)
from cdos.approvals.models import P1_MAX_APPROVAL_TTL_SECONDS, ActionClass
from cdos.connectors.capabilities import Identifier, QueryOperation, VersionLabel
from cdos.jobs.models import P1_MAX_ATTEMPTS, P1_MAX_JOB_SECONDS
from cdos.workflows.errors import WorkflowErrorCode

# Contract-level P1 workflow ceilings chosen for ENG-035 (not measured capacity). Node timeouts
# and retries reuse the ENG-007 job ceilings; gate waits reuse the ENG-034 approval lifetime.
P1_MAX_WORKFLOW_NODES = 25
P1_MAX_WORKFLOW_DEPTH = 10
P1_MAX_FANOUT = 4
P1_MAX_NODE_TIMEOUT_SECONDS = P1_MAX_JOB_SECONDS
P1_MAX_NODE_RETRIES = P1_MAX_ATTEMPTS - 1
P1_MAX_GATE_TIMEOUT_SECONDS = P1_MAX_APPROVAL_TTL_SECONDS
P1_MAX_WORKFLOW_RUNTIME_SECONDS = 300
P1_MAX_BINDINGS_PER_NODE = 10
P1_MAX_WORKFLOW_INPUTS = 10

NodeId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,47}$")]
PortName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,47}$")]
StringConstant = Annotated[str, StringConstraints(min_length=0, max_length=200)]
WORKFLOW_INPUT = "input"  # reserved binding source naming the workflow's declared inputs


class ValueType(StrEnum):
    BOOLEAN = "boolean"
    INTEGER = "integer"
    STRING = "string"
    STRING_SET = "string_set"


type TypedValue = StrictBool | StrictInt | StrictStr | frozenset[StrictStr]


def value_matches(value: object, value_type: ValueType) -> bool:
    if value_type is ValueType.BOOLEAN:
        return isinstance(value, bool)
    if value_type is ValueType.INTEGER:
        return isinstance(value, int) and not isinstance(value, bool)
    if value_type is ValueType.STRING:
        return isinstance(value, str)
    return isinstance(value, frozenset) and all(isinstance(item, str) for item in value)


# Closed typed output catalogue per tool operation. A skill node's outputs are derived from its
# pinned tool's operation; they are never declared free-form.
OPERATION_OUTPUTS: dict[QueryOperation, dict[str, ValueType]] = {
    QueryOperation.METADATA: {
        "result_state": ValueType.STRING,
        "fields_present": ValueType.STRING_SET,
    },
    QueryOperation.SAMPLE: {
        "result_state": ValueType.STRING,
        "row_count": ValueType.INTEGER,
        "fields_present": ValueType.STRING_SET,
    },
    QueryOperation.AGGREGATE: {
        "result_state": ValueType.STRING,
        "group_count": ValueType.INTEGER,
    },
}


class Port(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: PortName
    type: ValueType


class OutputRef(BaseModel):
    """A typed value: a workflow input (``source="input"``) or an upstream node's output."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source: NodeId
    port: PortName


class InputBinding(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: PortName
    type: ValueType
    source: OutputRef


class PredicateOp(StrEnum):
    """Closed predicate set. Each operator takes exactly one operand type."""

    IS_TRUE = "is_true"
    INT_EQ = "int_eq"
    INT_GTE = "int_gte"
    INT_LTE = "int_lte"
    STRING_EQ = "string_eq"
    STRING_IN = "string_in"
    SET_CONTAINS = "set_contains"
    SET_EMPTY = "set_empty"


PREDICATE_OPERAND: dict[PredicateOp, ValueType] = {
    PredicateOp.IS_TRUE: ValueType.BOOLEAN,
    PredicateOp.INT_EQ: ValueType.INTEGER,
    PredicateOp.INT_GTE: ValueType.INTEGER,
    PredicateOp.INT_LTE: ValueType.INTEGER,
    PredicateOp.STRING_EQ: ValueType.STRING,
    PredicateOp.STRING_IN: ValueType.STRING,
    PredicateOp.SET_CONTAINS: ValueType.STRING_SET,
    PredicateOp.SET_EMPTY: ValueType.STRING_SET,
}


class Predicate(BaseModel):
    """One operator plus the constant it needs; the shape is checked per operator."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    op: PredicateOp
    integer: StrictInt | None = None
    string: StringConstant | None = None
    strings: frozenset[StringConstant] | None = Field(default=None, max_length=20)

    @model_validator(mode="after")
    def _constant_shape(self) -> Self:
        needs = {
            PredicateOp.INT_EQ: "integer",
            PredicateOp.INT_GTE: "integer",
            PredicateOp.INT_LTE: "integer",
            PredicateOp.STRING_EQ: "string",
            PredicateOp.SET_CONTAINS: "string",
            PredicateOp.STRING_IN: "strings",
        }.get(self.op)
        present = {
            name for name in ("integer", "string", "strings") if getattr(self, name) is not None
        }
        if present != ({needs} if needs else set()):
            raise ValueError("predicate constant does not match operator")
        return self

    def evaluate(self, value: Any) -> bool:
        op = self.op
        if op is PredicateOp.IS_TRUE:
            return value is True
        if op is PredicateOp.INT_EQ:
            return bool(value == self.integer)
        if op is PredicateOp.INT_GTE:
            return bool(value >= (self.integer or 0))
        if op is PredicateOp.INT_LTE:
            return bool(value <= (self.integer or 0))
        if op is PredicateOp.STRING_EQ:
            return bool(value == self.string)
        if op is PredicateOp.STRING_IN:
            return value in (self.strings or frozenset())
        if op is PredicateOp.SET_CONTAINS:
            return self.string in value
        return len(value) == 0


class NodeKind(StrEnum):
    SKILL = "skill"
    APPROVAL_GATE = "approval_gate"
    DECISION = "decision"


class SkillNode(BaseModel):
    """Invoke one pinned skill through one pinned tool with static, typed arguments.

    ``action_class`` is the declared effect of the step; it may be stricter than the tool's own
    side-effect class (for example a read step that prepares an owner notification) but never
    weaker. Execution is disabled: the dry-run only plans the step.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal[NodeKind.SKILL] = NodeKind.SKILL
    node_id: NodeId
    skill: DefinitionRef
    tool: DefinitionRef
    arguments: ToolArguments
    action_class: ActionClass = ActionClass.READ
    inputs: tuple[InputBinding, ...] = Field(default=(), max_length=P1_MAX_BINDINGS_PER_NODE)
    timeout_seconds: int = Field(ge=1, le=86_400)
    max_retries: int = Field(default=0, ge=0, le=100)

    @model_validator(mode="after")
    def _unique_bindings(self) -> Self:
        names = [binding.name for binding in self.inputs]
        if len(names) != len(set(names)):
            raise ValueError(WorkflowErrorCode.DUPLICATE_INPUT_BINDING.value)
        return self


class ApprovalGateNode(BaseModel):
    """A human-approval step covering one action class for every node it dominates."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal[NodeKind.APPROVAL_GATE] = NodeKind.APPROVAL_GATE
    node_id: NodeId
    action_class: ActionClass
    timeout_seconds: int = Field(ge=1, le=86_400)


class DecisionNode(BaseModel):
    """Branch on one typed value with a closed predicate; exactly one true and one false edge."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal[NodeKind.DECISION] = NodeKind.DECISION
    node_id: NodeId
    operand: OutputRef
    operand_type: ValueType
    predicate: Predicate


type Node = Annotated[SkillNode | ApprovalGateNode | DecisionNode, Field(discriminator="kind")]


class Branch(StrEnum):
    TRUE = "true"
    FALSE = "false"


class Edge(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: NodeId
    target: NodeId
    branch: Branch | None = None


class TriggerKind(StrEnum):
    MANUAL = "manual"
    ALERT_FAMILY = "alert_family"


class Trigger(BaseModel):
    """Declared trigger. Synthetic only: nothing subscribes to alerts or starts runs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: TriggerKind
    alert_family: Identifier | None = None
    synthetic_only: Literal[True] = True

    @model_validator(mode="after")
    def _family(self) -> Self:
        if (self.kind is TriggerKind.ALERT_FAMILY) != (self.alert_family is not None):
            raise ValueError("alert_family is required for, and only for, alert triggers")
        return self


class WorkflowBudget(BaseModel):
    """Declared per-run ceiling; values above P1 are representable so validation rejects them."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_steps: int = Field(ge=1, le=1_000_000)
    max_tool_calls: int = Field(ge=1, le=1_000_000)
    max_rows: int = Field(ge=0, le=10**12)
    max_bytes: int = Field(ge=1, le=10**15)
    max_runtime_seconds: int = Field(ge=1, le=10**9)


class WorkflowDefinition(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    workflow_id: Identifier
    version: VersionLabel
    owner_id: ActorId
    description: InertText
    tenant_id: TenantId
    agent: DefinitionRef
    trigger: Trigger
    inputs: tuple[Port, ...] = Field(default=(), max_length=P1_MAX_WORKFLOW_INPUTS)
    entry: NodeId
    nodes: tuple[Node, ...] = Field(min_length=1, max_length=1000)
    edges: tuple[Edge, ...] = Field(default=(), max_length=4000)
    budget: WorkflowBudget
    revision: int = Field(default=1, ge=1)
    supersedes: int | None = None
    review: Review
    content_digest: Sha256

    @model_validator(mode="after")
    def _unique_inputs(self) -> Self:
        # Duplicate names would make input typing ambiguous (first match wins), so reject them.
        names = [port.name for port in self.inputs]
        if len(names) != len(set(names)):
            raise ValueError(WorkflowErrorCode.DUPLICATE_INPUT_PORT.value)
        return self

    @model_validator(mode="after")
    def _revision_link(self) -> Self:
        expected = None if self.revision == 1 else self.revision - 1
        if self.supersedes != expected:
            raise ValueError("supersedes must name the immediately preceding revision")
        return self

    @property
    def ref(self) -> DefinitionRef:
        return DefinitionRef(definition_id=self.workflow_id, version=self.version)

    def node_map(self) -> dict[str, SkillNode | ApprovalGateNode | DecisionNode]:
        return {node.node_id: node for node in self.nodes}


def _digest_payload(record: WorkflowDefinition) -> bytes:
    # Nodes and edges are tuples whose order carries no meaning; canonical_bytes sorts lists.
    return canonical_bytes(record, exclude={"content_digest"})


def workflow_digest(record: WorkflowDefinition) -> str:
    return hashlib.sha256(_digest_payload(record)).hexdigest()


def seal_workflow(record: WorkflowDefinition) -> WorkflowDefinition:
    return record.model_copy(update={"content_digest": workflow_digest(record)})


def new_workflow_draft(author: str, **fields: Any) -> WorkflowDefinition:
    """Build and seal a revision-1 draft authored by ``author``."""
    record = WorkflowDefinition.model_validate(
        {**fields, "review": Review(author=author), "content_digest": "0" * 64}
    )
    return seal_workflow(record)
