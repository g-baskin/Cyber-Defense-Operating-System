"""Stable, redacted workflow error codes."""

from enum import StrEnum


class WorkflowErrorCode(StrEnum):
    DIGEST_MISMATCH = "digest_mismatch"
    DUPLICATE_DEFINITION = "duplicate_definition"
    REVISION_CHAIN_BROKEN = "revision_chain_broken"
    NOT_FOUND = "not_found"
    NOT_APPROVED = "workflow_not_approved"
    TRANSITION_DENIED = "transition_denied"
    SELF_APPROVAL_DENIED = "self_approval_denied"
    AGENT_REVIEWER_DENIED = "agent_reviewer_denied"
    # graph shape
    DUPLICATE_NODE = "duplicate_node"
    DUPLICATE_INPUT_PORT = "duplicate_input_port"
    DUPLICATE_INPUT_BINDING = "duplicate_input_binding"
    UNKNOWN_NODE = "unknown_node"
    DUPLICATE_EDGE = "duplicate_edge"
    CYCLE_DETECTED = "cycle_detected"
    UNREACHABLE_NODE = "unreachable_node"
    ENTRY_HAS_PREDECESSOR = "entry_has_predecessor"
    DECISION_BRANCHES_INVALID = "decision_branches_invalid"
    BRANCH_LABEL_INVALID = "branch_label_invalid"
    FANOUT_EXCEEDS_P1 = "fanout_exceeds_p1"
    NODE_COUNT_EXCEEDS_P1 = "node_count_exceeds_p1"
    DEPTH_EXCEEDS_P1 = "depth_exceeds_p1"
    TIMEOUT_EXCEEDS_P1 = "timeout_exceeds_p1"
    RETRIES_EXCEED_P1 = "retries_exceed_p1"
    # references and scope
    UNKNOWN_AGENT = "unknown_agent"
    CROSS_TENANT_DENIED = "cross_tenant_denied"
    UNKNOWN_SKILL = "unknown_skill"
    UNKNOWN_TOOL = "unknown_tool"
    TOOL_NOT_IN_SKILL = "tool_not_in_skill"
    NOT_IN_AGENT_SCOPE = "not_in_agent_scope"
    ARGUMENTS_MISMATCH = "arguments_mismatch"
    ACTION_CLASS_UNDERDECLARED = "action_class_underdeclared"
    # bindings and decisions
    BINDING_SOURCE_UNKNOWN = "binding_source_unknown"
    BINDING_NOT_UPSTREAM = "binding_not_upstream"
    BINDING_TYPE_MISMATCH = "binding_type_mismatch"
    PREDICATE_TYPE_MISMATCH = "predicate_type_mismatch"
    # approval and policy
    POLICY_TENANT_MISMATCH = "policy_tenant_mismatch"
    FORBIDDEN_BY_POLICY = "forbidden_by_policy"
    APPROVAL_GATE_MISSING = "approval_gate_missing"
    # budget
    BUDGET_EXCEEDS_P1 = "budget_exceeds_p1"
    BUDGET_EXCEEDS_AGENT = "budget_exceeds_agent"
    BUDGET_INSUFFICIENT = "budget_insufficient"
    # dry run
    INPUT_INVALID = "input_invalid"


class WorkflowError(ValueError):
    """Raised when a workflow, lifecycle step or dry-run is rejected.

    The message carries only stable codes and the workflow identity, never free text.
    """

    def __init__(
        self, code: WorkflowErrorCode, detail: str, codes: tuple[WorkflowErrorCode, ...] = ()
    ) -> None:
        self.code = code
        self.codes = codes or (code,)
        self.detail = detail
        super().__init__(f"{','.join(c.value for c in self.codes)}: {detail}")
