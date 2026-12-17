"""ENG-023g: the database browser harness serves synthetic source health over real RLS.

Trace: ENG-023 (UI-001/V14 data for the Source health view), ENG-014/021 (health assessments),
S01 (tenant isolation, uniform cross-tenant 404), S12 (inert, audited reads). Synthetic only.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
from types import ModuleType
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
URLS = ("CDOS_TEST_DATABASE_URL", "CDOS_AUDIT_DATABASE_URL", "CDOS_DATABASE_ADMIN_URL")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not all(os.environ.get(name) for name in URLS),
        reason="PostgreSQL integration URLs are not configured",
    ),
]


def _harness() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "v14_browser_harness", ROOT / "scripts" / "v14_browser_harness.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def served() -> tuple[TestClient, dict[str, Any]]:
    app, state = _harness()._database_app()
    return TestClient(app), state


def _get(served: tuple[TestClient, dict[str, Any]], who: str, path: str) -> Any:
    client, state = served
    token = state["tokens"].get(who, "cdos-dev-unknown")
    return client.get(path, headers={"Authorization": f"Bearer {token}"})


def test_each_tenant_sees_only_its_own_source_health(
    served: tuple[TestClient, dict[str, Any]],
) -> None:
    sources_a = {
        s["source_id"] for s in _get(served, "a.analyst", "/api/v1/sources").json()["items"]
    }
    health_a = _get(served, "a.analyst", "/api/v1/health/sources").json()
    health_b = _get(served, "b.analyst", "/api/v1/health/sources").json()
    assert {i["source_id"] for i in health_a["items"]} == sources_a
    assert len(health_b["items"]) == 1
    assert not {i["source_id"] for i in health_b["items"]} & sources_a
    assert health_a["withheld_above_clearance"] == 0


def test_partial_telemetry_is_reported_as_partial_not_adequate(
    served: tuple[TestClient, dict[str, Any]],
) -> None:
    items = _get(served, "a.analyst", "/api/v1/health/sources").json()["items"]
    by_state = {i["result_state"]: i for i in items}
    assert set(by_state) == {"complete", "partial"}
    partial = {a["name"]: (a["state"], a["reason"]) for a in by_state["partial"]["axes"]}
    assert by_state["partial"]["partial_reasons"] == ["row_limit"]
    assert partial["accessible"] == ("yes", "query_partial")
    assert partial["adequate"] == ("unknown", "query_partial")
    complete = {a["name"]: a["state"] for a in by_state["complete"]["axes"]}
    assert complete["tested"] == "unknown"  # no test evidence is never shown as tested
    filtered = _get(served, "a.analyst", "/api/v1/health/sources?result_state=partial").json()
    assert [i["source_id"] for i in filtered["items"]] == [by_state["partial"]["source_id"]]


def test_cross_tenant_and_missing_sources_get_the_same_404(
    served: tuple[TestClient, dict[str, Any]],
) -> None:
    foreign = _get(served, "b.analyst", "/api/v1/health/sources").json()["items"][0]["source_id"]
    answers = [
        _get(served, "a.analyst", f"/api/v1/health/sources/{source}")
        for source in (foreign, str(uuid4()))
    ]
    assert [r.status_code for r in answers] == [404, 404]
    bodies = [{k: v for k, v in r.json()["error"].items() if k != "request_id"} for r in answers]
    assert bodies[0] == bodies[1] == {"code": "not_found", "message": "The resource was not found."}


def test_invalid_input_and_unauthenticated_reads_are_refused(
    served: tuple[TestClient, dict[str, Any]],
) -> None:
    bad_filter = _get(served, "a.analyst", "/api/v1/health/sources?result_state=excellent")
    assert (bad_filter.status_code, bad_filter.json()["error"]["code"]) == (422, "invalid_filter")
    bad_id = _get(served, "a.analyst", "/api/v1/health/sources/not-a-uuid")
    assert (bad_id.status_code, bad_id.json()["error"]["code"]) == (422, "invalid_request")
    client, _ = served
    anonymous = client.get("/api/v1/health/sources")
    assert anonymous.status_code == 401
    forged = client.get(
        "/api/v1/health/sources", headers={"Authorization": "Bearer cdos-dev-" + "x" * 43}
    )
    assert (forged.status_code, forged.json()["error"]["code"]) == (401, "identity_invalid")
