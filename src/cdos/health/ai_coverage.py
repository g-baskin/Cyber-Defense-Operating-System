"""AI telemetry coverage for identity, model, tool, memory and approval (ENG-031; AI-006, A07).

Expected populations come only from the tenant AI inventory view. Observed counts come only
from accepted, reconciled records. A dimension's denominator is unknown (no percentage) when
the inventory is incomplete or holds unknown/shadow assets of that kind. Telemetry about
assets the inventory does not hold is reported as ``unreconciled``, never silently dropped,
and ``all_expected_observed`` is never true while anything is unknown or unreconciled. This is
observation coverage only: it does not claim adequacy, tested detection or control operation.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from enum import StrEnum
from typing import Final, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from cdos.ai_telemetry.assess import AIRecordReason, AIRecordResult, AIRecordStatus, InventoryGap
from cdos.ai_telemetry.inventory import AIInventoryView
from cdos.health.evaluator import HealthInputError
from cdos.health.models import Ratio

AI_COVERAGE_EVALUATOR: Final = "eng031-ai-coverage-1"
TOOL_GAPS: Final = frozenset(
    {InventoryGap.TOOL_NOT_IN_AGENT_SCOPE, InventoryGap.TOOL_VERSION_NOT_APPROVED}
)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class AIDimension(StrEnum):
    IDENTITY = "identity"
    MODEL = "model"
    TOOL = "tool"
    MEMORY = "memory"
    APPROVAL = "approval"


PopulationReason = Literal["inventory_complete", "inventory_partial", "inventory_has_unknowns"]


class AIDimensionCoverage(_Frozen):
    dimension: AIDimension
    population_known: bool
    population_reason: PopulationReason
    declared: int
    expected: int | None
    observed: Ratio
    observed_ids: tuple[str, ...]
    not_observed_ids: tuple[str, ...]
    unknown_ids: tuple[str, ...]
    unreconciled_ids: tuple[str, ...]
    defects: int
    all_expected_observed: bool


class AICoverage(_Frozen):
    tenant_id: UUID
    evaluator: str = AI_COVERAGE_EVALUATOR
    records_assessed: int
    accepted: int
    quarantined: int
    rejected: int
    dimensions: tuple[AIDimensionCoverage, ...]


def _dimension(
    name: AIDimension,
    view: AIInventoryView,
    expected: Iterable[str],
    observed: Iterable[str],
    unknown: Sequence[str],
    unreconciled: Iterable[str],
    defects: int = 0,
) -> AIDimensionCoverage:
    population = sorted(set(expected))
    seen = sorted(set(observed) & set(population))
    if not view.complete:
        known, reason = False, "inventory_partial"
    elif unknown:
        known, reason = False, "inventory_has_unknowns"
    else:
        known, reason = True, "inventory_complete"
    denominator = len(population) if known else None
    stray = tuple(sorted(set(unreconciled)))
    return AIDimensionCoverage(
        dimension=name,
        population_known=known,
        population_reason=reason,  # type: ignore[arg-type]
        declared=len(population),
        expected=denominator,
        observed=Ratio.of(len(seen), denominator),
        observed_ids=tuple(seen),
        not_observed_ids=tuple(sorted(set(population) - set(seen))),
        unknown_ids=tuple(sorted(unknown)),
        unreconciled_ids=stray,
        defects=defects,
        all_expected_observed=bool(
            known and population and len(seen) == len(population) and not stray and not defects
        ),
    )


def compute_ai_coverage(view: AIInventoryView, results: Sequence[AIRecordResult]) -> AICoverage:
    if any(r.tenant_id != view.tenant_id for r in results):
        raise HealthInputError("AI record result belongs to another tenant")
    accepted = [r.observation for r in results if r.status is AIRecordStatus.ACCEPTED]
    obs = [o for o in accepted if o is not None]
    # Tool and approval credit only for tools reconciled to the acting agent's approved scope
    # and version; out-of-scope or unapproved-version use is surfaced as unreconciled instead.
    credited = [
        r.observation
        for r in results
        if r.status is AIRecordStatus.ACCEPTED
        and r.observation is not None
        and not TOOL_GAPS & set(r.inventory_gaps)
    ]
    stray_tools = {
        (
            o.tool_id
            if InventoryGap.TOOL_NOT_IN_AGENT_SCOPE in r.inventory_gaps
            else f"{o.tool_id}@{o.tool_version or 'unknown'}"
        )
        for r in results
        if r.status is AIRecordStatus.ACCEPTED
        and (o := r.observation) is not None
        and o.tool_id
        and TOOL_GAPS & set(r.inventory_gaps)
    }
    unknown_agents = {
        r.observation.agent_id
        for r in results
        if r.observation is not None
        and (
            AIRecordReason.UNKNOWN_AGENT in r.reasons
            or AIRecordReason.AGENT_VERSION_MISMATCH in r.reasons
        )
    }

    def gap(kind: InventoryGap, attr: str) -> set[str]:
        out: set[str] = set()
        for r in results:
            if r.status is AIRecordStatus.ACCEPTED and r.observation and kind in r.inventory_gaps:
                value = getattr(r.observation, attr)
                if isinstance(value, str):
                    out.add(value)
        return out

    missing_approvals = sum(AIRecordReason.MISSING_APPROVAL_REFERENCE in r.reasons for r in results)
    dimensions = (
        _dimension(
            AIDimension.IDENTITY,
            view,
            view.agents,
            (o.agent_id for o in obs),
            view.unresolved_agents,
            unknown_agents,
        ),
        _dimension(
            AIDimension.MODEL,
            view,
            view.models,
            (o.model for o in obs if o.model),
            view.unknown_models,
            gap(InventoryGap.MODEL_NOT_INVENTORIED, "model"),
        ),
        _dimension(
            AIDimension.TOOL,
            view,
            view.tools,
            (o.tool_id for o in credited if o.tool_id and o.tool_decision),
            view.unresolved_tools,
            stray_tools,
        ),
        _dimension(
            AIDimension.MEMORY,
            view,
            view.memory_stores,
            (o.memory_store for o in obs if o.memory_store and o.memory_access != "none"),
            view.unknown_memory_stores,
            gap(InventoryGap.MEMORY_STORE_NOT_INVENTORIED, "memory_store"),
        ),
        _dimension(
            AIDimension.APPROVAL,
            view,
            view.gated_tools,
            (o.tool_id for o in credited if o.tool_id and o.approval_ref),
            view.unresolved_tools,
            (),
            defects=missing_approvals,
        ),
    )
    return AICoverage(
        tenant_id=view.tenant_id,
        records_assessed=len(results),
        accepted=len(obs),
        quarantined=sum(r.status is AIRecordStatus.QUARANTINED for r in results),
        rejected=sum(r.status is AIRecordStatus.REJECTED for r in results),
        dimensions=dimensions,
    )
