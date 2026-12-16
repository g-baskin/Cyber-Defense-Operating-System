"""Stable capability-check reason codes (ENG-033). No CDOS imports: the audit envelope imports
this module."""

from enum import StrEnum


class CapabilityReason(StrEnum):
    ALLOWED = "allowed_contract_only"
    DELEGATION_DENIED = "delegation_denied"
    UNKNOWN_AGENT = "unknown_agent"
    AGENT_NOT_APPROVED = "agent_not_approved"
    AGENT_RETIRED = "agent_retired"
    CROSS_TENANT_DENIED = "cross_tenant_denied"
    TOOL_NOT_IN_SCOPE = "tool_not_in_scope"
    UNKNOWN_TOOL = "unknown_tool"
    TOOL_NOT_APPROVED = "tool_not_approved"
    TOOL_RETIRED = "tool_retired"
    CAPABILITY_UNAVAILABLE = "capability_unavailable"
    SIDE_EFFECT_DENIED = "side_effect_denied"
    APPROVAL_REQUIRED = "approval_required"
    OPERATION_OUT_OF_SCOPE = "operation_out_of_scope"
    FIELD_OUT_OF_SCOPE = "field_out_of_scope"
    CLASSIFICATION_EXCEEDED = "classification_exceeded"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CAPABILITY_LIMIT_EXCEEDED = "capability_limit_exceeded"
    FORBIDDEN_BY_POLICY = "forbidden_by_policy"
    APPROVAL_INVALID = "approval_invalid"


CAPABILITY_AUDIT_REASONS = frozenset(reason.value for reason in CapabilityReason)
