from datetime import datetime
from enum import StrEnum

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field


class Role(StrEnum):
    FIXTURE_TENANT_ADMIN = "fixture_tenant_admin"
    ANALYST = "analyst"
    EVIDENCE_REVIEWER = "evidence_reviewer"
    RUNTIME_WORKER = "runtime_worker"
    CATALOG_REVIEWER = "catalog_reviewer"
    # ENG-034: human approver of bound action requests; grants no data operations.
    ACTION_APPROVER = "action_approver"
    # ENG-037: human reviewer of tenant context facts; grants no data operations.
    CONTEXT_STEWARD = "context_steward"
    # ENG-024: human records custodian (retention policy, holds, disposition); no data grants.
    RECORDS_CUSTODIAN = "records_custodian"


class PrincipalContext(BaseModel):
    """Server-derived identity and membership context.

    This model is not accepted directly from an untrusted request body.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    actor_id: str = Field(min_length=1, max_length=200)
    tenant_id: str = Field(min_length=1, max_length=200)
    membership_id: str = Field(min_length=1, max_length=200)
    membership_version: int = Field(ge=1)
    session_id: str = Field(min_length=1, max_length=200)
    request_id: str = Field(min_length=1, max_length=200)
    roles: frozenset[Role] = Field(min_length=1)
    purpose: str = Field(min_length=1, max_length=200)
    policy_version: str = Field(min_length=1, max_length=100)
    issued_at: AwareDatetime
    expires_at: AwareDatetime

    def is_expired(self, now: datetime) -> bool:
        return now >= self.expires_at


class TenantResource(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=200)
    resource_id: str = Field(min_length=1, max_length=200)
    resource_type: str = Field(min_length=1, max_length=100)
