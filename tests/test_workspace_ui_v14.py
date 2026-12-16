"""ENG-023C: built workspace served with the read-only API; two-principal V14 checks.

Trace: UI-001 / V14 (partial), S01, S12. Synthetic only. This exercises the exact HTTP calls the
web client makes (paths, bearer header, no cookies) with two development principals in different
tenants. It is not a real-browser run.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from test_workspace_api import (
    EVIDENCE_B,
    JOB_A,
    KNOWLEDGE,
    NOW,
    RecordingAppender,
    headers,
    provider,
)

from cdos.api.app import create_app
from cdos.audit.service import AuditService
from cdos.settings import Settings

ROOT = Path(__file__).resolve().parent.parent
INDEX = (
    '<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'
    '<script type="module" src="/assets/app.js"></script><div id=root></div>'
)


def _client(dist: Path) -> TestClient:
    app = create_app(
        Settings(web_dist_dir=dist),
        identity_provider=provider(),
        audit_service=AuditService(RecordingAppender(), clock=lambda: NOW),
        clock=lambda: NOW,
        workspace=KNOWLEDGE,
    )
    return TestClient(app)


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text(INDEX)
    (dist / "assets" / "app.js").write_text("export {};")
    return _client(dist)


def _body(response: Any) -> dict[str, Any]:
    body = dict(response.json()["error"])
    body.pop("request_id")
    return body


def test_workspace_routes_serve_the_shell_and_api_stays_json(client: TestClient) -> None:
    for path in ("/", "/sources", "/evidence/anything"):
        page = client.get(path)
        assert page.status_code == 200 and page.text == INDEX
        assert page.headers["content-security-policy"].startswith("default-src 'self'")
    assert client.get("/assets/app.js").text == "export {};"
    api = client.get("/api/v1/agents", headers=headers("a.analyst"))
    assert api.status_code == 200 and api.headers["content-type"].startswith("application/json")


def test_two_principals_see_only_their_tenant(client: TestClient) -> None:
    a = client.get("/api/v1/whoami", headers=headers("a.analyst")).json()
    b = client.get("/api/v1/whoami", headers=headers("b.analyst")).json()
    assert a["tenant_id"] != b["tenant_id"]

    # Agents screen: tenant B's list never contains tenant A's agent definition.
    a_agents = client.get("/api/v1/agents?kind=agent", headers=headers("a.analyst")).json()["items"]
    b_agents = client.get("/api/v1/agents?kind=agent", headers=headers("b.analyst")).json()["items"]
    assert a_agents and b_agents == []

    # Jobs screen: tenant B opening tenant A's job ID gets the same not-found as an absent ID.
    assert client.get(f"/api/v1/jobs/{JOB_A}", headers=headers("a.analyst")).status_code == 200
    other = client.get(f"/api/v1/jobs/{JOB_A}", headers=headers("b.analyst"))
    absent = client.get(f"/api/v1/jobs/{uuid4()}", headers=headers("b.analyst"))
    assert other.status_code == absent.status_code == 404
    assert _body(other) == _body(absent)
    assert _body(other)["code"] == "not_found"

    # Evidence screen: tenant A opening tenant B's evidence ID is not found.
    evidence = client.get(f"/api/v1/evidence/{EVIDENCE_B}", headers=headers("a.reviewer"))
    assert evidence.status_code == 404 and _body(evidence)["code"] == "not_found"


def test_forged_tenant_inputs_do_not_change_scope(client: TestClient) -> None:
    forged = {**headers("b.analyst"), "X-Tenant-ID": "00000000-0000-4000-8000-00000000000a"}
    response = client.get("/api/v1/agents?kind=agent", headers=forged)
    assert response.status_code == 200 and response.json()["items"] == []
    # An unlisted tenant parameter is rejected, never honoured.
    smuggled = client.get("/api/v1/agents?kind=agent&tenant_id=a", headers=forged)
    assert smuggled.status_code == 422
    job = client.get(f"/api/v1/jobs/{JOB_A}", headers=forged)
    assert job.status_code == 404


def test_role_without_access_is_withheld_not_not_found(client: TestClient) -> None:
    response = client.get(f"/api/v1/jobs/{JOB_A}", headers=headers("a.catalog"))
    assert (response.status_code, response.json()["error"]["code"]) == (
        403,
        "authorization_denied",
    )


def test_no_cookie_or_session_state_is_set(client: TestClient) -> None:
    for path in ("/", "/api/v1/whoami"):
        response = client.get(path, headers=headers("a.analyst"))
        assert "set-cookie" not in response.headers


@pytest.mark.skipif(
    not (ROOT / "web" / "dist" / "index.html").is_file(), reason="web/dist not built"
)
def test_real_build_is_served_with_its_assets() -> None:
    dist = ROOT / "web" / "dist"
    client = _client(dist)
    index = client.get("/sources")
    assert index.status_code == 200
    assert 'http-equiv="Content-Security-Policy"' in index.text
    assets = [p.name for p in (dist / "assets").iterdir()]
    assert assets
    for name in assets:
        assert client.get(f"/assets/{name}").status_code == 200
