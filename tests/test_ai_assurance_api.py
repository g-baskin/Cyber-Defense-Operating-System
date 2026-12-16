"""ENG-032 read-only /api/v1/ai assurance views (unit; recording audit appender).

Trace: V17 (pinned framework status, no automatic compliance), V18/A07 (coverage with explicit
unknowns), V16/A01 (tenant inventory), A08 (no conformance status), S01 (cross-tenant equals
missing), S12 (audited reads, role denial). Synthetic F14 data; nothing executes.
"""

from __future__ import annotations

import json
import re
from dataclasses import replace
from typing import Any

import pytest
from harness.ai_fixture import TENANT_A, TENANT_B, snapshots, tenant_results, tenant_snapshot
from test_workspace_api import KNOWLEDGE, code, headers, make, without_request_id

from cdos.ai_assurance.workspace import StaticAIAssuranceStore
from cdos.ai_telemetry.assess import AIRecordStatus

STORE = StaticAIAssuranceStore(snapshots())
SERVICES = replace(KNOWLEDGE, ai_assurance=STORE)
AI_PATHS = (
    "/api/v1/ai/frameworks",
    "/api/v1/ai/inventory",
    "/api/v1/ai/inventory/assets/00000000-0000-4000-8000-0000000a0001",
    "/api/v1/ai/coverage",
    "/api/v1/ai/framework-evidence",
)
ASSET_A = "00000000-0000-4000-8000-0000000a0001"
ASSET_B = "00000000-0000-4000-8000-0000000b0001"
FORBIDDEN_WORDS = re.compile(r"\b(compliant|conformant|certified|score|passed|authorized)\b", re.I)


def get(path: str, key: str = "a.analyst", services: Any = SERVICES) -> Any:
    client, appender = make(services)
    return client.get(path, headers=headers(key)), appender


def test_ai_routes_are_get_only_and_listed() -> None:
    client, _ = make(SERVICES)
    paths = client.app.openapi()["paths"]  # type: ignore[attr-defined]
    ai = {p: set(ops) for p, ops in paths.items() if p.startswith("/api/v1/ai/")}
    assert len(ai) == 5 and all(ops == {"get"} for ops in ai.values())


def test_frameworks_show_pinned_status_and_no_conformance() -> None:
    response, appender = get("/api/v1/ai/frameworks")
    assert response.status_code == 200
    body = response.json()
    assert body["conformance"] == "not_assessed" and "No conformance" in body["statement"]
    statuses = {item["framework_id"]: item for item in body["items"]}
    assert {i["status"] for i in statuses.values()} == {"final", "draft", "community"}
    assert statuses["nist-ai-rmf"]["edition"] == "1.0"
    assert statuses["nist-ai-rmf-2-draft"]["mappable"] is False
    assert statuses["iso-iec-42001"]["handling"] == "link_only"
    assert statuses["iso-iec-42001"]["mappable"] is False
    assert all(i["conformance"] == "not_assessed" for i in statuses.values())
    assert [(r.resource_type, r.phase.value, r.result.value) for r in appender.records] == [
        ("ai_assurance", "decision", "allowed"),
        ("ai_assurance", "outcome", "succeeded"),
    ]


def test_inventory_is_tenant_scoped_and_foreign_asset_reads_as_missing() -> None:
    response, _ = get("/api/v1/ai/inventory")
    body = response.json()
    assert response.status_code == 200 and body["tenant_id"] == str(TENANT_A)
    assert len(body["assets"]) == 6 and body["agents"] == {"telemetry-coverage-reviewer": "1.0.0"}
    assert body["agent_tools"]["telemetry-coverage-reviewer"]["network-sample-reader"] == "1.0.0"
    own, _ = get(f"/api/v1/ai/inventory/assets/{ASSET_A}")
    assert own.status_code == 200 and own.json()["owner_ref"] == "owner:secops-platform"
    foreign, _ = get(f"/api/v1/ai/inventory/assets/{ASSET_B}")
    absent, _ = get("/api/v1/ai/inventory/assets/00000000-0000-4000-8000-0000000a0fff")
    assert foreign.status_code == absent.status_code == 404
    assert without_request_id(foreign) == without_request_id(absent)
    other, _ = get(f"/api/v1/ai/inventory/assets/{ASSET_B}", key="b.analyst")
    assert other.status_code == 200 and other.json()["owner_ref"] == "owner:it-operations"


def test_coverage_keeps_unknown_denominators_explicit() -> None:
    response, _ = get("/api/v1/ai/coverage", key="b.analyst")
    body = response.json()
    assert body["tenant_id"] == str(TENANT_B)
    model = next(d for d in body["dimensions"] if d["dimension"] == "model")
    assert model["population_known"] is False and model["expected"] is None
    assert model["observed"]["percent"] is None
    assert model["population_reason"] == "inventory_has_unknowns"
    assert "Not adequacy" in body["scope_note"]


def test_framework_evidence_states_never_claim_conformance() -> None:
    response, _ = get("/api/v1/ai/framework-evidence")
    body = response.json()
    assert body["conformance"] == "not_assessed"
    assert body["mapping_review_status"] == "candidate" and body["mapping_eligible"] is False
    assert len(body["requirements"]) == 11
    assert {r["evidence_state"] for r in body["requirements"]} == {"not_assessed"}
    assert all(r["conformance"] == "not_assessed" for r in body["requirements"])
    eligible = replace(
        KNOWLEDGE, ai_assurance=StaticAIAssuranceStore(snapshots(allow_candidate=True))
    )
    allowed, _ = get("/api/v1/ai/framework-evidence", services=eligible)
    states = {r["evidence_state"] for r in allowed.json()["requirements"]}
    assert states == {"evidence_present"} and allowed.json()["conformance"] == "not_assessed"
    for payload in (body, allowed.json()):
        values = json.dumps(
            {k: v for k, v in payload.items() if k not in {"statement", "disclaimer"}}
        )
        assert not FORBIDDEN_WORDS.search(values)
        assert not any("score" in key or "compliance_status" in key for key in payload)


@pytest.mark.parametrize("path", AI_PATHS)
@pytest.mark.parametrize("key", ["a.worker", "a.catalog", "a.approver"])
def test_runtime_worker_and_other_roles_are_denied_and_audited(path: str, key: str) -> None:
    response, appender = get(path, key=key)
    assert response.status_code == 403 and code(response) == "authorization_denied"
    assert [(r.resource_type, r.result.value) for r in appender.records] == [
        ("ai_assurance", "denied")
    ]


@pytest.mark.parametrize("path", AI_PATHS[1:])
def test_reads_are_deterministic_and_need_a_configured_store(path: str) -> None:
    first, _ = get(path, key="a.reviewer")
    second, _ = get(path, key="a.reviewer")
    assert first.status_code == 200 and first.json() == second.json()
    unavailable, appender = get(path, services=KNOWLEDGE)
    assert unavailable.status_code == 503 and code(unavailable) == "service_unavailable"
    assert appender.records == []


def test_snapshot_with_any_foreign_tenant_part_is_rejected() -> None:
    snapshot_a, snapshot_b = snapshots()
    for part in ("inventory", "view", "coverage", "linkage", "framework_report"):
        with pytest.raises(ValueError, match="another tenant"):
            replace(snapshot_a, **{part: getattr(snapshot_b, part)})
    with pytest.raises(ValueError, match="another tenant"):
        replace(snapshot_a, tenant_id=snapshot_b.tenant_id)
    nested = snapshot_a.framework_report.model_copy(update={"tenant_id": str(TENANT_B)})
    with pytest.raises(ValueError, match="another tenant"):
        replace(snapshot_a, framework_report=nested)
    assert StaticAIAssuranceStore((snapshot_a, snapshot_b)).get(TENANT_A) == snapshot_a


def test_retransmitted_rejected_records_do_not_duplicate_minimization_evidence() -> None:
    results = tenant_results(TENANT_A)
    rejected = [r for r in results if r.status is AIRecordStatus.REJECTED]
    assert rejected, "fixture must contain a rejected record"
    once = tenant_snapshot(TENANT_A, results=results, allow_candidate=True)
    twice = tenant_snapshot(TENANT_A, results=(*results, *rejected), allow_candidate=True)
    assert twice.framework_report == once.framework_report
    report = once.framework_report
    ids = [i for r in report.results for i in r.evidence_ids] + list(report.unmapped_evidence_ids)
    minimization = {i for i in ids if i.startswith("f14:minimization:")}
    assert minimization == {f"f14:minimization:record:{r.record_id or r.index}" for r in rejected}
