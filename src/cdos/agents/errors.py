"""Stable, redacted agent registry error codes."""

from enum import StrEnum


class AgentRegistryErrorCode(StrEnum):
    DIGEST_MISMATCH = "digest_mismatch"
    DUPLICATE_DEFINITION = "duplicate_definition"
    REVISION_CHAIN_BROKEN = "revision_chain_broken"
    NOT_FOUND = "not_found"
    TRANSITION_DENIED = "transition_denied"
    SELF_APPROVAL_DENIED = "self_approval_denied"
    AGENT_REVIEWER_DENIED = "agent_reviewer_denied"
    UNKNOWN_CAPABILITY = "unknown_capability"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    FIELD_NOT_IN_CAPABILITY = "field_not_in_capability"
    SIDE_EFFECT_NOT_PERMITTED = "side_effect_not_permitted"
    UNKNOWN_TOOL = "unknown_tool"
    UNKNOWN_SKILL = "unknown_skill"
    REQUIRED_DATA_UNREADABLE = "required_data_unreadable"
    SKILL_TOOL_NOT_IN_SCOPE = "skill_tool_not_in_scope"
    BUDGET_EXCEEDS_P1 = "budget_exceeds_p1"


class AgentRegistryError(ValueError):
    """Raised when a definition or lifecycle step is rejected.

    The message names only the stable code(s) and the definition identity; it never echoes
    descriptions, purposes or other free text from the definition.
    """

    def __init__(
        self,
        code: AgentRegistryErrorCode,
        detail: str,
        codes: tuple[AgentRegistryErrorCode, ...] = (),
    ) -> None:
        self.code = code
        self.codes = codes or (code,)
        self.detail = detail
        super().__init__(f"{','.join(c.value for c in self.codes)}: {detail}")
