"""Loader for the F14 synthetic AI inventory, agent-control and AI telemetry fixture (ENG-030/031).

Everything here is fictional test data. Approvals of agent/tool definitions and catalog records
happen in memory with fixture reviewer identities; nothing is persisted or executed.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, date, datetime
from functools import cache
from typing import Any
from uuid import UUID

from cdos.agents.models import AgentDefinition, seal
from cdos.agents.registry import AgentRegistry
from cdos.agents.synthetic import (
    SYNTHETIC_TENANT_A,
    SYNTHETIC_TENANT_B,
    synthetic_agent,
    synthetic_candidates,
    synthetic_registry,
)
from cdos.ai_assurance.frameworks import load_candidate_ai_mapping
from cdos.ai_assurance.workspace import AIAssuranceSnapshot, build_snapshot
from cdos.ai_controls.scenarios import ControlEvidence, ControlScenario, evaluate_scenarios
from cdos.ai_telemetry.assess import (
    AI_MAPPING_ID,
    AI_PROFILE_ID,
    AIRecordResult,
    assess_ai_records,
)
from cdos.ai_telemetry.inventory import AIInventoryView, TenantAIInventory, build_inventory_view
from cdos.approvals.models import AutonomyOutcome, AutonomyPolicy, p1_default_policy
from cdos.catalog import Catalog, MappingVersion, load_approved_catalog, promote
from cdos.catalog import seal as catalog_seal

from . import FIXTURES_ROOT

F14_ROOT = FIXTURES_ROOT / "f14"
TENANT_A = UUID(SYNTHETIC_TENANT_A)
TENANT_B = UUID(SYNTHETIC_TENANT_B)
REVIEW_DAY = date(2026, 12, 16)
FIXTURE_VALIDATOR = "fixture-validator"
FIXTURE_REVIEWER = "fixture-reviewer"
CATALOG_REVIEWER = "maintainer:schema-reviewer"


def load(relative: str) -> Any:
    path = (F14_ROOT / relative).resolve()
    if not path.is_relative_to(F14_ROOT.resolve()) or path.is_symlink():
        raise ValueError("fixture path outside F14")
    return json.loads(path.read_text(encoding="utf-8"))


def tenant_b_agent() -> AgentDefinition:
    """Tenant B's own agent: the ENG-033 synthetic agent's tools under a B-scoped identity."""
    base = synthetic_agent("Reviews synthetic AI gateway telemetry coverage.")
    return seal(
        base.model_copy(
            update={
                "definition_id": "ai-gateway-coverage-reviewer",
                "tenant_scope": frozenset({SYNTHETIC_TENANT_B}),
            }
        )
    )


def fixture_registry() -> AgentRegistry:
    registry = synthetic_registry()
    extra = tenant_b_agent()
    registry.submit(extra)
    for record in (*synthetic_candidates(), extra):
        registry.validate(record.kind, record.ref, FIXTURE_VALIDATOR, REVIEW_DAY)
        registry.approve(record.kind, record.ref, FIXTURE_REVIEWER, REVIEW_DAY)
    return registry


def fixture_policies() -> dict[UUID, AutonomyPolicy]:
    """Tenant A requires approval for reads (stricter); tenant B keeps the P1 default."""
    strict = p1_default_policy(TENANT_A).model_copy(
        update={"read": AutonomyOutcome.REQUIRE_APPROVAL}
    )
    return {
        TENANT_A: AutonomyPolicy.model_validate(strict.model_dump()),
        TENANT_B: p1_default_policy(TENANT_B),
    }


def inventories() -> dict[UUID, TenantAIInventory]:
    data = load("inventory-v1.json")
    return {
        UUID(item["tenant_id"]): TenantAIInventory.model_validate(item) for item in data["tenants"]
    }


def views(registry: AgentRegistry | None = None) -> dict[UUID, AIInventoryView]:
    registry = registry or fixture_registry()
    policies = fixture_policies()
    return {
        tenant: build_inventory_view(inventory, registry, policies[tenant])
        for tenant, inventory in inventories().items()
    }


def scenarios() -> tuple[ControlScenario, ...]:
    return tuple(ControlScenario.model_validate(s) for s in load("scenarios-v1.json")["scenarios"])


AI_MAPPING_REVISION = 3
"""Revision 1 is the packaged candidate; r2 repins to the approved profile; r3 approves it."""


@cache
def ai_catalog() -> Catalog:
    """The packaged catalog with the AI candidate profile and mapping approved in memory."""
    _, catalog = load_approved_catalog()
    profile = promote(catalog.get("profile", AI_PROFILE_ID, 1), CATALOG_REVIEWER, REVIEW_DAY)  # type: ignore[type-var]
    catalog = catalog.with_record(profile)
    mapping = catalog.get("mapping", AI_MAPPING_ID, 1)
    if not isinstance(mapping, MappingVersion):  # pragma: no cover
        raise TypeError("mapping")
    repinned = catalog_seal(
        mapping.model_copy(
            update={"revision": 2, "supersedes": 1, "profile_revision": profile.revision}
        )
    )
    return catalog.with_record(repinned).with_record(
        promote(repinned, CATALOG_REVIEWER, REVIEW_DAY)
    )


def records(tenant: str) -> list[Any]:
    return list(load(f"records/tenant-{tenant}-v1.json"))


# -- ENG-032 helpers ------------------------------------------------------------------------

USE_CASES = {
    TENANT_A: UUID("00000000-0000-4000-8000-0000000a0002"),
    TENANT_B: UUID("00000000-0000-4000-8000-0000000b0002"),
}
EVALUATED_AT = datetime(2026, 12, 16, 1, 0, tzinfo=UTC)


def tenant_chain(tenant: UUID) -> tuple[ControlEvidence, ...]:
    """One evaluation run per tenant: only that tenant's scenarios, chained from genesis."""
    registry = fixture_registry()
    own = tuple(s for s in scenarios() if s.tenant_id == tenant)
    return evaluate_scenarios(
        own, registry=registry, policies=fixture_policies(), views=views(registry)
    )


_LETTERS = {TENANT_A: "a", TENANT_B: "b"}


def tenant_results(tenant: UUID) -> tuple[AIRecordResult, ...]:
    """ENG-031 record results for one tenant's synthetic records."""
    registry = fixture_registry()
    view = build_inventory_view(inventories()[tenant], registry, fixture_policies()[tenant])
    return tuple(
        assess_ai_records(
            records(_LETTERS[tenant]),
            view=view,
            catalog=ai_catalog(),
            mapping_revision=AI_MAPPING_REVISION,
        )
    )


def tenant_snapshot(
    tenant: UUID,
    *,
    results: Sequence[AIRecordResult] | None = None,
    allow_candidate: bool = False,
) -> AIAssuranceSnapshot:
    return build_snapshot(
        inventory=inventories()[tenant],
        registry=fixture_registry(),
        autonomy=fixture_policies()[tenant],
        results=tenant_results(tenant) if results is None else results,
        control_evidence=tenant_chain(tenant),
        use_case_id=USE_CASES[tenant],
        mapping=load_candidate_ai_mapping(),
        evaluated_at=EVALUATED_AT,
        allow_candidate=allow_candidate,
    )


def snapshots(*, allow_candidate: bool = False) -> tuple[AIAssuranceSnapshot, ...]:
    return tuple(
        tenant_snapshot(tenant, allow_candidate=allow_candidate) for tenant in (TENANT_A, TENANT_B)
    )
