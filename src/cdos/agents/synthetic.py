"""Packaged synthetic candidate set (ENG-033). Drafts only; nothing here is approved.

One read-only synthetic network capability (fixture contract, no adapter), three tools, two
skills and a 'telemetry-coverage-reviewer' agent scoped to the synthetic tenant A.
"""

from __future__ import annotations

from cdos.agents.models import (
    AgentDefinition,
    Budget,
    DataClassification,
    Definition,
    DefinitionRef,
    RiskTier,
    SideEffectClass,
    SkillDefinition,
    ToolDefinition,
    new_draft,
)
from cdos.agents.registry import AgentRegistry
from cdos.connectors.capabilities import (
    CapabilityRegistry,
    ConnectorCapability,
    QueryOperation,
    SourceFormat,
    VersionRef,
)

SYNTHETIC_AUTHOR = "synthetic-author"
SYNTHETIC_OWNER = "synthetic-owner"
SYNTHETIC_TENANT_A = "00000000-0000-4000-8000-00000000000a"
SYNTHETIC_TENANT_B = "00000000-0000-4000-8000-00000000000b"
NETWORK_PROFILE = VersionRef(artifact_id="network-traffic", version="1")
OUTPUT_SCHEMA = VersionRef(artifact_id="cdos-query-result", version="1")

FIELD_INVENTORY = DefinitionRef(definition_id="network-field-inventory", version="1.0.0")
SAMPLE_READER = DefinitionRef(definition_id="network-sample-reader", version="1.0.0")
PORT_AGGREGATE = DefinitionRef(definition_id="network-port-aggregate", version="1.0.0")
FIELD_PRESENCE = DefinitionRef(definition_id="field-presence-review", version="1.0.0")
PORT_DISTRIBUTION = DefinitionRef(definition_id="port-distribution-review", version="1.0.0")
COVERAGE_REVIEWER = DefinitionRef(definition_id="telemetry-coverage-reviewer", version="1.0.0")


def synthetic_capabilities() -> CapabilityRegistry:
    return CapabilityRegistry(
        (
            ConnectorCapability(
                connector_id="synthetic-network",
                capability_version="1.0.0",
                operations=frozenset(QueryOperation),
                formats=frozenset({SourceFormat.JSON}),
                fields=frozenset({"time", "src_endpoint.ip", "dst_endpoint.port", "user.name"}),
                filterable_fields=frozenset({"src_endpoint.ip", "dst_endpoint.port"}),
                groupable_fields=frozenset({"dst_endpoint.port"}),
                profile_ref=NETWORK_PROFILE,
                schema_ref=VersionRef(artifact_id="ocsf", version="1.10.0"),
            ),
        )
    )


def _tool(
    ref: DefinitionRef,
    operation: QueryOperation,
    side_effect: SideEffectClass,
    fields: set[str],
    classification: DataClassification,
) -> ToolDefinition:
    return new_draft(
        ToolDefinition,
        SYNTHETIC_AUTHOR,
        definition_id=ref.definition_id,
        version=ref.version,
        owner_id=SYNTHETIC_OWNER,
        description=f"Synthetic read-only {operation.value} tool over the fixture capability.",
        input_schema=VersionRef(artifact_id=f"cdos-{operation.value}-input", version="1"),
        output_schema=OUTPUT_SCHEMA,
        connector_id="synthetic-network",
        capability_version="1.0.0",
        operation=operation,
        side_effect=side_effect,
        readable_fields=frozenset(fields),
        max_classification=classification,
    )


def synthetic_tools() -> tuple[ToolDefinition, ...]:
    return (
        _tool(
            FIELD_INVENTORY,
            QueryOperation.METADATA,
            SideEffectClass.NONE,
            {"time", "src_endpoint.ip", "dst_endpoint.port", "user.name"},
            DataClassification.INTERNAL,
        ),
        _tool(
            SAMPLE_READER,
            QueryOperation.SAMPLE,
            SideEffectClass.READ,
            {"time", "src_endpoint.ip", "dst_endpoint.port"},
            DataClassification.CONFIDENTIAL,
        ),
        _tool(
            PORT_AGGREGATE,
            QueryOperation.AGGREGATE,
            SideEffectClass.READ,
            {"dst_endpoint.port"},
            DataClassification.INTERNAL,
        ),
    )


def synthetic_skills() -> tuple[SkillDefinition, ...]:
    common = {
        "owner_id": SYNTHETIC_OWNER,
        "required_event_families": frozenset({"network-traffic"}),
    }
    return (
        new_draft(
            SkillDefinition,
            SYNTHETIC_AUTHOR,
            definition_id=FIELD_PRESENCE.definition_id,
            version=FIELD_PRESENCE.version,
            description="Checks that expected network traffic fields are present.",
            purpose="Report field presence for synthetic network traffic with evidence refs.",
            required_fields=frozenset({"time", "src_endpoint.ip", "dst_endpoint.port"}),
            tool_refs=frozenset({FIELD_INVENTORY, SAMPLE_READER}),
            evidence_requirements=frozenset({"query_ref", "result_state", "field_counts"}),
            **common,
        ),
        new_draft(
            SkillDefinition,
            SYNTHETIC_AUTHOR,
            definition_id=PORT_DISTRIBUTION.definition_id,
            version=PORT_DISTRIBUTION.version,
            description="Summarizes destination port distribution.",
            purpose="Report destination port counts for synthetic network traffic.",
            required_fields=frozenset({"dst_endpoint.port"}),
            tool_refs=frozenset({PORT_AGGREGATE}),
            evidence_requirements=frozenset({"query_ref", "result_state", "aggregate_counts"}),
            **common,
        ),
    )


def synthetic_agent(description: str = "Reviews synthetic telemetry coverage.") -> AgentDefinition:
    return new_draft(
        AgentDefinition,
        SYNTHETIC_AUTHOR,
        definition_id=COVERAGE_REVIEWER.definition_id,
        version=COVERAGE_REVIEWER.version,
        owner_id=SYNTHETIC_OWNER,
        description=description,
        role="telemetry_coverage_reviewer",
        purpose="Assess synthetic network telemetry coverage using read-only tools.",
        skill_refs=frozenset({FIELD_PRESENCE, PORT_DISTRIBUTION}),
        tool_refs=frozenset({FIELD_INVENTORY, SAMPLE_READER, PORT_AGGREGATE}),
        tenant_scope=frozenset({SYNTHETIC_TENANT_A}),
        budget=Budget(max_steps=10, max_tool_calls=6, max_rows=500, max_bytes=1024 * 1024),
        approval_required_for=frozenset(
            {SideEffectClass.NOTIFY, SideEffectClass.CONTAIN, SideEffectClass.REMEDIATE}
        ),
        evidence_requirements=frozenset({"decision_id", "query_ref", "result_state"}),
        risk_tier=RiskTier.LOW,
        max_classification=DataClassification.CONFIDENTIAL,
    )


def synthetic_candidates() -> tuple[Definition, ...]:
    """Drafts in dependency order (tools, skills, agent)."""
    return (*synthetic_tools(), *synthetic_skills(), synthetic_agent())


def synthetic_registry() -> AgentRegistry:
    """Registry holding the synthetic set as unapproved drafts."""
    registry = AgentRegistry(synthetic_capabilities())
    for record in synthetic_candidates():
        registry.submit(record)
    return registry
