"""Deterministic, deny-by-default query authorization with paired role grants.

No model participates. A request is allowed only when the base policy engine allows the
source operation for the freshly revalidated principal *and* one single grant, held through
one of the principal's roles, covers the source, operation, every referenced field, the time
window and the budget, and that same role independently permits the source resource type and
operation in the base role grants. Grants and permissions are never merged across roles.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Self
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from cdos.connectors.capabilities import (
    CapabilityRegistry,
    ConnectorCapability,
    FieldName,
    QueryOperation,
    SourceInventory,
    SourceRegistration,
    UnsupportedCapability,
)
from cdos.connectors.limits import (
    P1_MAX_DEADLINE_SECONDS,
    P1_MAX_INTERVAL,
    P1_MAX_RESULT_BYTES,
    P1_MAX_SAMPLE_ROWS,
)
from cdos.connectors.query import QueryBudget, QuerySpec
from cdos.domain.identity import PrincipalContext, Role, TenantResource
from cdos.policy.engine import (
    ROLE_GRANTS,
    ROLE_RESOURCE_TYPES,
    Operation,
    PolicyRequest,
    PrincipalValidator,
    authorize,
)

SOURCE_RESOURCE_TYPE = "source"
POLICY_OPERATION: dict[QueryOperation, Operation] = {
    QueryOperation.METADATA: Operation.READ,
    QueryOperation.SAMPLE: Operation.READ,
    QueryOperation.AGGREGATE: Operation.COUNT,
}


class QueryDenialReason(StrEnum):
    SOURCE_NOT_FOUND = "source_not_found"
    CAPABILITY_UNSUPPORTED = "capability_unsupported"
    FIELD_NOT_SUPPORTED = "field_not_supported"
    QUERY_EXCEEDS_CAPABILITY = "query_exceeds_capability"
    GRANTS_UNAVAILABLE = "grants_unavailable"
    NO_MATCHING_GRANT = "no_matching_grant"
    INTERVAL_NOT_PERMITTED = "interval_not_permitted"


class QueryGrant(BaseModel):
    """One paired role-resource-operation grant with field, time and budget scope."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    grant_id: str = Field(min_length=1, max_length=200)
    role: Role
    operations: frozenset[QueryOperation] = Field(min_length=1)
    source_ids: frozenset[str] = Field(min_length=1)
    fields: frozenset[FieldName] = Field(default_factory=frozenset)
    earliest_start: AwareDatetime | None = None
    max_interval: timedelta = P1_MAX_INTERVAL
    max_rows: int = Field(default=P1_MAX_SAMPLE_ROWS, ge=0, le=P1_MAX_SAMPLE_ROWS)
    max_bytes: int = Field(default=P1_MAX_RESULT_BYTES, ge=1, le=P1_MAX_RESULT_BYTES)
    max_deadline_seconds: int = Field(
        default=P1_MAX_DEADLINE_SECONDS, ge=1, le=P1_MAX_DEADLINE_SECONDS
    )

    @model_validator(mode="after")
    def _bounded(self) -> Self:
        if self.max_interval <= timedelta(0) or self.max_interval > P1_MAX_INTERVAL:
            raise ValueError("grant interval must be positive and at most 31 days")
        if "*" in self.source_ids or "*" in self.fields:
            raise ValueError("wildcard grants are not supported")
        return self

    def covers(self, spec: QuerySpec, referenced: frozenset[str]) -> bool:
        budget = spec.budget
        return (
            spec.operation in self.operations
            and spec.source_id in self.source_ids
            and referenced <= self.fields
            and spec.interval.duration <= self.max_interval
            and (self.earliest_start is None or spec.interval.start >= self.earliest_start)
            and budget.max_rows <= self.max_rows
            and budget.max_bytes <= self.max_bytes
            and budget.deadline_seconds <= self.max_deadline_seconds
        )


class QueryGrantSet(BaseModel):
    """Versioned, tenant-scoped grant set supplied by server configuration, never by callers."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=200)
    policy_version: str = Field(min_length=1, max_length=100)
    grants: tuple[QueryGrant, ...] = ()


class AuthorizedQuery(BaseModel):
    """Server-built query bound to a verified principal, decision and capability version.

    Construct only through :func:`authorize_query`; adapters (later packages) must recheck
    authorization at execution and must not trust a stale instance.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    query_ref: str = Field(min_length=1, max_length=200)
    decision_id: str = Field(min_length=1, max_length=200)
    grant_id: str = Field(min_length=1, max_length=200)
    tenant_id: str = Field(min_length=1, max_length=200)
    actor_id: str = Field(min_length=1, max_length=200)
    membership_version: int = Field(ge=1)
    policy_version: str = Field(min_length=1, max_length=100)
    source: SourceRegistration
    capability: ConnectorCapability
    spec: QuerySpec
    authorized_at: AwareDatetime

    @property
    def budget(self) -> QueryBudget:
        return self.spec.budget


class QueryDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed: bool
    reason: str = Field(pattern=r"^[a-z_]{1,40}$")
    decision_id: str = Field(min_length=1, max_length=200)
    policy_version: str = Field(min_length=1, max_length=100)
    query: AuthorizedQuery | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.allowed != (self.query is not None):
            raise ValueError("authorized query must accompany exactly the allowed decision")
        if self.allowed and self.reason != "authorized":
            raise ValueError("allowed decision must use the authorized reason")
        return self


def role_permits_source_operation(role: Role, operation: QueryOperation) -> bool:
    """The role holding a query grant must itself permit the source operation.

    The base policy unions permissions across a principal's roles; this check prevents one
    role's grant from borrowing another role's resource type or operation permission.
    """
    return SOURCE_RESOURCE_TYPE in ROLE_RESOURCE_TYPES.get(role, frozenset()) and POLICY_OPERATION[
        operation
    ] in ROLE_GRANTS.get(role, frozenset())


def _within_capability(spec: QuerySpec, capability: ConnectorCapability) -> bool:
    limits = capability.limits
    stats = spec.stats()
    return (
        len(spec.fields) <= limits.max_fields
        and stats.predicates <= limits.max_predicates
        and stats.depth <= limits.max_filter_depth
        and spec.interval.duration <= limits.max_interval
        and spec.budget.max_rows <= limits.max_sample_rows
        and spec.budget.max_bytes <= limits.max_result_bytes
        and spec.budget.deadline_seconds <= limits.deadline_seconds
    )


def _fields_supported(spec: QuerySpec, capability: ConnectorCapability) -> bool:
    return (
        frozenset(spec.fields) <= capability.fields
        and spec.stats().fields <= capability.filterable_fields
        and frozenset(spec.group_by) <= capability.groupable_fields
    )


def authorize_query(
    *,
    principal: PrincipalContext,
    spec: QuerySpec,
    inventory: SourceInventory,
    registry: CapabilityRegistry,
    grants: QueryGrantSet | None,
    validator: PrincipalValidator | None,
    now: datetime,
    id_factory: Callable[[], str] = lambda: str(uuid4()),
) -> QueryDecision:
    """Evaluate a validated spec for a server-derived principal; performs no data access."""
    decision_id = id_factory()

    def deny(reason: str) -> QueryDecision:
        return QueryDecision(
            allowed=False,
            reason=reason,
            decision_id=decision_id,
            policy_version=principal.policy_version,
        )

    # Base policy first: identity revalidation, tenant, purpose, role/resource/operation.
    # Tenant comes from the principal only; the caller cannot name a tenant.
    base = authorize(
        PolicyRequest(
            principal=principal,
            resource=TenantResource(
                tenant_id=principal.tenant_id,
                resource_id=spec.source_id,
                resource_type=SOURCE_RESOURCE_TYPE,
            ),
            operation=POLICY_OPERATION[spec.operation],
        ),
        validator=validator,
        now=now,
        decision_id=decision_id,
    )
    if not base.allowed:
        return deny(base.reason)

    source = inventory.lookup(principal.tenant_id, spec.source_id)
    if source is None:
        return deny(QueryDenialReason.SOURCE_NOT_FOUND)
    try:
        capability = registry.require(source.connector_id, spec.operation)
    except UnsupportedCapability:
        return deny(QueryDenialReason.CAPABILITY_UNSUPPORTED)
    if not _fields_supported(spec, capability):
        return deny(QueryDenialReason.FIELD_NOT_SUPPORTED)
    if not _within_capability(spec, capability):
        return deny(QueryDenialReason.QUERY_EXCEEDS_CAPABILITY)
    if spec.interval.end > now:
        return deny(QueryDenialReason.INTERVAL_NOT_PERMITTED)

    if (
        grants is None
        or grants.tenant_id != principal.tenant_id
        or grants.policy_version != principal.policy_version
    ):
        return deny(QueryDenialReason.GRANTS_UNAVAILABLE)
    referenced = spec.referenced_fields()
    matching = sorted(
        (
            grant
            for grant in grants.grants
            if grant.role in principal.roles
            and role_permits_source_operation(grant.role, spec.operation)
            and grant.covers(spec, referenced)
        ),
        key=lambda grant: grant.grant_id,
    )
    if not matching:
        return deny(QueryDenialReason.NO_MATCHING_GRANT)

    query = AuthorizedQuery(
        query_ref=id_factory(),
        decision_id=decision_id,
        grant_id=matching[0].grant_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        membership_version=principal.membership_version,
        policy_version=principal.policy_version,
        source=source,
        capability=capability,
        spec=spec,
        authorized_at=now,
    )
    return QueryDecision(
        allowed=True,
        reason="authorized",
        decision_id=decision_id,
        policy_version=principal.policy_version,
        query=query,
    )
