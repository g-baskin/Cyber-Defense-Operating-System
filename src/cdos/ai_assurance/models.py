from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class LifecycleState(StrEnum):
    PROPOSED = "proposed"
    EVALUATION = "evaluation"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    RETIRED = "retired"
    UNKNOWN = "unknown"


class RiskState(StrEnum):
    NOT_ASSESSED = "not_assessed"
    ASSESSMENT_PENDING = "assessment_pending"
    ASSESSED = "assessed"
    UNKNOWN = "unknown"


class AIUseCase(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=200)
    system_id: str = Field(min_length=1, max_length=200)
    use_case_id: str = Field(min_length=1, max_length=200)
    owner_id: str | None = Field(default=None, max_length=200)
    purpose: str = Field(min_length=1, max_length=500)
    prohibited_uses: tuple[str, ...] = ()
    lifecycle: LifecycleState = LifecycleState.PROPOSED
    risk_state: RiskState = RiskState.NOT_ASSESSED
    data_classifications: frozenset[str] = Field(default_factory=frozenset)
    provider_id: str | None = Field(default=None, max_length=200)
    model_component_ids: tuple[str, ...] = ()
    agent_definition_ids: tuple[str, ...] = ()
    tool_definition_ids: tuple[str, ...] = ()
    memory_source_ids: tuple[str, ...] = ()
    unknowns: tuple[str, ...] = ()


class AIOperationEvidence(BaseModel):
    """Minimized AI-operation evidence; raw prompts and chain-of-thought are excluded."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=200)
    operation_id: str = Field(min_length=1, max_length=200)
    ai_system_id: str = Field(min_length=1, max_length=200)
    agent_definition_id: str | None = Field(default=None, max_length=200)
    model_component_id: str | None = Field(default=None, max_length=200)
    tool_definition_id: str | None = Field(default=None, max_length=200)
    policy_decision_id: str | None = Field(default=None, max_length=200)
    approval_id: str | None = Field(default=None, max_length=200)
    evidence_refs: tuple[str, ...] = ()
    data_classifications: frozenset[str] = Field(default_factory=frozenset)
    result_state: str = Field(min_length=1, max_length=100)
    limitations: tuple[str, ...] = ()
