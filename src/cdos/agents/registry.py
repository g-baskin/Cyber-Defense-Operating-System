"""In-memory append-only registry with draft -> validated -> approved -> retired lifecycle.

Every step appends a new sealed revision; earlier revisions are never modified. Publish-time
validation is deterministic and reads only typed fields, never descriptions or purposes.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import date
from types import MappingProxyType
from typing import cast

from cdos.agents.errors import AgentRegistryError, AgentRegistryErrorCode
from cdos.agents.models import (
    P1_PUBLISHABLE_SIDE_EFFECTS,
    AgentDefinition,
    Definition,
    DefinitionKind,
    DefinitionRef,
    ReviewStatus,
    SkillDefinition,
    ToolDefinition,
    content_digest,
    seal,
)
from cdos.ai_assurance.models import AIUseCase
from cdos.connectors.capabilities import CapabilityRegistry, UnsupportedCapability

E = AgentRegistryErrorCode
_Key = tuple[DefinitionKind, str, str]

_TRANSITIONS: dict[ReviewStatus, frozenset[ReviewStatus]] = {
    ReviewStatus.DRAFT: frozenset({ReviewStatus.VALIDATED}),
    ReviewStatus.VALIDATED: frozenset({ReviewStatus.APPROVED}),
    ReviewStatus.APPROVED: frozenset({ReviewStatus.RETIRED}),
    ReviewStatus.RETIRED: frozenset(),
}


def _label(record: Definition) -> str:
    return f"{record.kind.value}:{record.definition_id}@{record.version} r{record.revision}"


class AgentRegistry:
    """Closed registry; capabilities come only from the supplied ENG-006 capability registry."""

    def __init__(self, capabilities: CapabilityRegistry) -> None:
        self._capabilities = capabilities
        self._revisions: dict[_Key, tuple[Definition, ...]] = {}

    @property
    def capabilities(self) -> CapabilityRegistry:
        return self._capabilities

    # -- storage -------------------------------------------------------------------------------
    @staticmethod
    def _key(kind: DefinitionKind, ref: DefinitionRef) -> _Key:
        return (kind, ref.definition_id, ref.version)

    def _append(self, record: Definition) -> Definition:
        if record.content_digest != content_digest(record):
            raise AgentRegistryError(E.DIGEST_MISMATCH, _label(record))
        key = self._key(record.kind, record.ref)
        chain = self._revisions.get(key, ())
        expected = chain[-1].revision + 1 if chain else 1
        if record.revision != expected:
            raise AgentRegistryError(E.REVISION_CHAIN_BROKEN, _label(record))
        self._revisions[key] = (*chain, record)
        return record

    def history(self, kind: DefinitionKind, ref: DefinitionRef) -> tuple[Definition, ...]:
        return self._revisions.get(self._key(kind, ref), ())

    def snapshot(self) -> MappingProxyType[_Key, tuple[Definition, ...]]:
        return MappingProxyType(dict(self._revisions))

    def latest(self, kind: DefinitionKind, ref: DefinitionRef) -> Definition | None:
        chain = self.history(kind, ref)
        return chain[-1] if chain else None

    def _approved(self, kind: DefinitionKind, ref: DefinitionRef) -> Definition | None:
        record = self.latest(kind, ref)
        if record is None or record.review.status is not ReviewStatus.APPROVED:
            return None
        return record

    def approved_tool(self, ref: DefinitionRef) -> ToolDefinition | None:
        return cast(ToolDefinition | None, self._approved(DefinitionKind.TOOL, ref))

    def approved_skill(self, ref: DefinitionRef) -> SkillDefinition | None:
        return cast(SkillDefinition | None, self._approved(DefinitionKind.SKILL, ref))

    def agent_ids(self) -> frozenset[str]:
        return frozenset(k[1] for k in self._revisions if k[0] is DefinitionKind.AGENT)

    # -- publish-time validation ---------------------------------------------------------------
    def validation_errors(self, record: Definition) -> tuple[AgentRegistryErrorCode, ...]:
        if isinstance(record, ToolDefinition):
            codes = self._tool_errors(record)
        elif isinstance(record, SkillDefinition):
            codes = self._skill_errors(record)
        else:
            codes = self._agent_errors(record)
        return tuple(sorted(set(codes)))

    def _tool_errors(self, tool: ToolDefinition) -> list[AgentRegistryErrorCode]:
        codes: list[AgentRegistryErrorCode] = []
        if tool.side_effect not in P1_PUBLISHABLE_SIDE_EFFECTS:
            codes.append(E.SIDE_EFFECT_NOT_PERMITTED)
        try:
            capability = self._capabilities.get(tool.connector_id)
        except UnsupportedCapability:
            return [*codes, E.UNKNOWN_CAPABILITY]
        if capability.capability_version != tool.capability_version:
            codes.append(E.UNKNOWN_CAPABILITY)
        if tool.operation not in capability.operations:
            codes.append(E.UNSUPPORTED_OPERATION)
        if not tool.readable_fields <= capability.fields:
            codes.append(E.FIELD_NOT_IN_CAPABILITY)
        return codes

    def _readable(self, tools: list[ToolDefinition]) -> tuple[set[str], set[str]]:
        fields: set[str] = set()
        families: set[str] = set()
        for tool in tools:
            try:
                capability = self._capabilities.get(tool.connector_id)
            except UnsupportedCapability:
                continue
            fields |= tool.readable_fields
            families.add(capability.profile_ref.artifact_id)
        return fields, families

    def _skill_errors(self, skill: SkillDefinition) -> list[AgentRegistryErrorCode]:
        codes: list[AgentRegistryErrorCode] = []
        tools = [self.approved_tool(ref) for ref in skill.tool_refs]
        if any(tool is None for tool in tools):
            codes.append(E.UNKNOWN_TOOL)
        fields, families = self._readable([t for t in tools if t is not None])
        if not (skill.required_fields <= fields and skill.required_event_families <= families):
            codes.append(E.REQUIRED_DATA_UNREADABLE)
        return codes

    def _agent_errors(self, agent: AgentDefinition) -> list[AgentRegistryErrorCode]:
        codes: list[AgentRegistryErrorCode] = []
        if any(self.approved_tool(ref) is None for ref in agent.tool_refs):
            codes.append(E.UNKNOWN_TOOL)
        for ref in agent.skill_refs:
            skill = self.approved_skill(ref)
            if skill is None:
                codes.append(E.UNKNOWN_SKILL)
            elif not skill.tool_refs <= agent.tool_refs:
                codes.append(E.SKILL_TOOL_NOT_IN_SCOPE)
        if not agent.budget.within_p1():
            codes.append(E.BUDGET_EXCEEDS_P1)
        return codes

    # -- lifecycle -----------------------------------------------------------------------------
    def submit(self, record: Definition) -> Definition:
        """Register a new revision-1 draft; a published version cannot be redefined."""
        if record.revision != 1 or record.review.status is not ReviewStatus.DRAFT:
            raise AgentRegistryError(E.TRANSITION_DENIED, _label(record))
        if self.history(record.kind, record.ref):
            raise AgentRegistryError(E.DUPLICATE_DEFINITION, _label(record))
        if record.review.validated_by or record.review.reviewer or record.review.decided_on:
            raise AgentRegistryError(E.TRANSITION_DENIED, _label(record))
        return self._append(record)

    def _step(
        self,
        kind: DefinitionKind,
        ref: DefinitionRef,
        status: ReviewStatus,
        actor: str,
        on: date,
        checks: Callable[[Definition], None],
    ) -> Definition:
        record = self.latest(kind, ref)
        if record is None:
            raise AgentRegistryError(E.NOT_FOUND, f"{kind.value}:{ref.definition_id}@{ref.version}")
        if actor in self.agent_ids():
            raise AgentRegistryError(E.AGENT_REVIEWER_DENIED, _label(record))
        if status not in _TRANSITIONS[record.review.status]:
            raise AgentRegistryError(E.TRANSITION_DENIED, _label(record))
        checks(record)
        updates: dict[str, object] = {"status": status, "decided_on": on}
        if status is ReviewStatus.VALIDATED:
            updates["validated_by"] = actor
        else:
            updates["reviewer"] = actor
        following = record.model_copy(
            update={
                "revision": record.revision + 1,
                "supersedes": record.revision,
                "review": record.review.model_copy(update=updates),
            }
        )
        return self._append(seal(following))

    def _require_valid(self, record: Definition) -> None:
        codes = self.validation_errors(record)
        if codes:
            raise AgentRegistryError(codes[0], _label(record), codes)

    def validate(
        self, kind: DefinitionKind, ref: DefinitionRef, actor: str, on: date
    ) -> Definition:
        """Run publish-time validation and record a validated revision."""
        return self._step(kind, ref, ReviewStatus.VALIDATED, actor, on, self._require_valid)

    def approve(
        self, kind: DefinitionKind, ref: DefinitionRef, reviewer: str, on: date
    ) -> Definition:
        """Approve by a human reviewer who is neither author nor owner; validation re-runs."""

        def checks(record: Definition) -> None:
            if reviewer in (record.review.author, record.owner_id):
                raise AgentRegistryError(E.SELF_APPROVAL_DENIED, _label(record))
            self._require_valid(record)

        return self._step(kind, ref, ReviewStatus.APPROVED, reviewer, on, checks)

    def retire(self, kind: DefinitionKind, ref: DefinitionRef, actor: str, on: date) -> Definition:
        """Withdraw from new use. Any non-agent actor may retire (emergency disable)."""
        return self._step(kind, ref, ReviewStatus.RETIRED, actor, on, lambda _: None)

    # -- ENG-029 linkage -----------------------------------------------------------------------
    def unresolved_use_case_references(self, use_case: AIUseCase) -> tuple[str, ...]:
        """Agent/tool IDs on an AI use case with no approved version usable for its tenant.

        An agent resolves only when an approved version's tenant scope includes the use case's
        tenant; tools are tenant-neutral definitions and resolve on any approved version.
        """
        approved: set[tuple[DefinitionKind, str]] = set()
        for key, chain in self._revisions.items():
            latest = chain[-1]
            if latest.review.status is not ReviewStatus.APPROVED:
                continue
            if isinstance(latest, AgentDefinition) and (
                use_case.tenant_id not in latest.tenant_scope
            ):
                continue
            approved.add((key[0], key[1]))
        missing = [
            f"agent:{i}"
            for i in use_case.agent_definition_ids
            if (DefinitionKind.AGENT, i) not in approved
        ] + [
            f"tool:{i}"
            for i in use_case.tool_definition_ids
            if (DefinitionKind.TOOL, i) not in approved
        ]
        return tuple(sorted(missing))
