"""Immutable capability definitions, source registrations and their registries."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from cdos.connectors.limits import P1_LIMITS, QueryLimits

# Identifiers are opaque registry keys: no separators that could form paths, URLs or commands.
Identifier = Annotated[
    str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$", max_length=100)
]
# Dotted semantic field names such as ``src_endpoint.ip``; never an expression.
FieldName = Annotated[
    str,
    StringConstraints(
        pattern=r"^[a-z][a-z0-9_]{0,63}(\.[a-z][a-z0-9_]{0,63}){0,7}$", max_length=200
    ),
]
VersionLabel = Annotated[
    str, StringConstraints(pattern=r"^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$", max_length=64)
]


class QueryOperation(StrEnum):
    METADATA = "metadata"
    SAMPLE = "sample"
    AGGREGATE = "aggregate"


class SourceFormat(StrEnum):
    JSON = "json"
    CSV = "csv"
    SYSLOG = "syslog"
    KEY_VALUE = "key_value"


class VersionRef(BaseModel):
    """Reference to an immutable, versioned profile or schema artifact."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    artifact_id: Identifier
    version: VersionLabel


class UnsupportedCapability(Exception):
    """Unknown connector or unsupported capability; message is fixed and minimized."""

    def __init__(self) -> None:
        super().__init__("Connector capability is not supported.")


class ConnectorCapability(BaseModel):
    """Declared, reviewed capability of a read-only connector type."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    connector_id: Identifier
    capability_version: VersionLabel
    read_only: Literal[True] = True
    operations: frozenset[QueryOperation] = Field(min_length=1)
    formats: frozenset[SourceFormat] = Field(min_length=1)
    fields: frozenset[FieldName] = Field(min_length=1)
    filterable_fields: frozenset[FieldName] = Field(default_factory=frozenset)
    groupable_fields: frozenset[FieldName] = Field(default_factory=frozenset)
    profile_ref: VersionRef
    schema_ref: VersionRef
    limits: QueryLimits = P1_LIMITS

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if not self.filterable_fields <= self.fields:
            raise ValueError("filterable fields must be declared fields")
        if not self.groupable_fields <= self.fields:
            raise ValueError("groupable fields must be declared fields")
        if QueryOperation.AGGREGATE in self.operations and not self.groupable_fields:
            raise ValueError("aggregate capability requires groupable fields")
        return self


class CapabilityRegistry:
    """Explicit, closed registry; there is no dynamic discovery or module loading."""

    def __init__(self, capabilities: Iterable[ConnectorCapability]) -> None:
        entries: dict[str, ConnectorCapability] = {}
        for capability in capabilities:
            if not isinstance(capability, ConnectorCapability):
                raise TypeError("registry accepts only typed capabilities")
            if capability.connector_id in entries:
                raise ValueError("duplicate connector capability")
            entries[capability.connector_id] = capability
        self._entries: Mapping[str, ConnectorCapability] = MappingProxyType(entries)

    def get(self, connector_id: str) -> ConnectorCapability:
        capability = self._entries.get(connector_id)
        if capability is None:
            raise UnsupportedCapability()
        return capability

    def require(self, connector_id: str, operation: str) -> ConnectorCapability:
        capability = self.get(connector_id)
        try:
            parsed = QueryOperation(operation)
        except ValueError:
            raise UnsupportedCapability() from None
        if parsed not in capability.operations:
            raise UnsupportedCapability()
        return capability


class SourceRegistration(BaseModel):
    """Tenant-scoped source inventory entry; carries no secret or endpoint metadata."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=200)
    source_id: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9_-]+$")
    connector_id: Identifier
    source_format: SourceFormat
    profile_ref: VersionRef


class SourceInventory:
    """Closed lookup keyed by (tenant, source); other tenants' sources are indistinguishable
    from absent sources."""

    def __init__(
        self, registrations: Iterable[SourceRegistration], registry: CapabilityRegistry
    ) -> None:
        entries: dict[tuple[str, str], SourceRegistration] = {}
        for registration in registrations:
            capability = registry.get(registration.connector_id)
            if registration.source_format not in capability.formats:
                raise UnsupportedCapability()
            if registration.profile_ref != capability.profile_ref:
                raise UnsupportedCapability()
            key = (registration.tenant_id, registration.source_id)
            if key in entries:
                raise ValueError("duplicate source registration")
            entries[key] = registration
        self._entries: Mapping[tuple[str, str], SourceRegistration] = MappingProxyType(entries)

    def lookup(self, tenant_id: str, source_id: str) -> SourceRegistration | None:
        return self._entries.get((tenant_id, source_id))
