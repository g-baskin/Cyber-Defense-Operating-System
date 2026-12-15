from pydantic import BaseModel, ConfigDict, Field


class PrincipalContext(BaseModel):
    """Server-derived identity and membership context.

    This model is not accepted directly from an untrusted request body.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    actor_id: str = Field(min_length=1, max_length=200)
    tenant_id: str = Field(min_length=1, max_length=200)
    roles: frozenset[str] = Field(default_factory=frozenset)
    purpose: str = Field(min_length=1, max_length=200)
    policy_version: str = Field(min_length=1, max_length=100)


class TenantResource(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=200)
    resource_id: str = Field(min_length=1, max_length=200)
    resource_type: str = Field(min_length=1, max_length=100)
