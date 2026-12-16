"""ENG-036b cases API unit tests (no database): transport guards, auth, error mapping.

Trace: AGT-002 API portion, S01, S04, S12. The real CaseService is covered by integration tests.
"""

from __future__ import annotations

import json

import pytest
from test_workspace_api import code, headers, make

from cdos.api.errors import CDOSAPIError
from cdos.api.routes.cases import CASE_ERROR_CODES, MAX_BODY_BYTES, _map
from cdos.cases.service import CaseAuditUnavailable, CaseDenied, CaseUnavailable
from cdos.domain.identity import PrincipalContext

ANY = "60000000-0000-4000-8000-000000000001"
WRITES = (
    ("/api/v1/cases", {"title": "Synthetic case one", "severity": "low"}),
    (f"/api/v1/cases/{ANY}/links", {"kind": "alert", "target_id": ANY}),
    (f"/api/v1/cases/{ANY}/status", {"to_status": "investigating"}),
    (f"/api/v1/cases/{ANY}/owner", {"owner_label": "team-a"}),
    (f"/api/v1/cases/{ANY}/verdicts/{ANY}/review", {"decision": "confirm"}),
    (f"/api/v1/cases/{ANY}/export", {"classification": "internal", "job_id": ANY}),
)
READS = (
    "/api/v1/cases",
    f"/api/v1/cases/{ANY}",
    f"/api/v1/cases/{ANY}/timeline",
    "/api/v1/alerts",
)


@pytest.mark.parametrize(("path", "body"), WRITES)
def test_writes_need_bearer_auth_and_ignore_cookies(path: str, body: dict[str, object]) -> None:
    client, appender = make()
    plain = client.post(path, json=body)
    assert plain.status_code == 401
    client.cookies.set("session", "eng023a-a.admin-development-token-0000000000")
    with_cookie = client.post(path, json=body, cookies={"Authorization": "Bearer x"})
    assert with_cookie.status_code == 401 and code(with_cookie) == "identity_missing"
    assert appender.records == []


@pytest.mark.parametrize(("path", "body"), WRITES)
def test_unconfigured_case_service_fails_closed(path: str, body: dict[str, object]) -> None:
    client, _ = make()
    response = client.post(path, json=body, headers=headers("a.admin"))
    assert response.status_code == 503 and code(response) == "service_unavailable"


@pytest.mark.parametrize("path", READS)
def test_reads_fail_closed_without_case_service(path: str) -> None:
    client, _ = make()
    response = client.get(path, headers=headers("a.analyst"))
    assert response.status_code == 503 and code(response) == "service_unavailable"
    assert client.get(path).status_code == 401


def test_oversize_and_non_json_bodies_are_rejected_before_parsing() -> None:
    client, appender = make()
    big = json.dumps({"title": "x" * (MAX_BODY_BYTES + 10), "severity": "low"})
    response = client.post(
        "/api/v1/cases",
        content=big,
        headers=headers("a.admin") | {"Content-Type": "application/json"},
    )
    assert response.status_code == 413 and code(response) == "request_too_large"
    assert response.headers["cache-control"] == "no-store"
    bad_length = client.post(
        "/api/v1/cases",
        content=b"{}",
        headers=headers("a.admin")
        | {"Content-Type": "application/json", "Content-Length": "999999"},
    )
    assert bad_length.status_code == 413
    form = client.post(
        "/api/v1/cases",
        data={"title": "Synthetic case", "severity": "low"},
        headers=headers("a.admin"),
    )
    assert form.status_code == 415 and code(form) == "unsupported_media_type"
    assert appender.records == []


@pytest.mark.parametrize(
    "body",
    [
        {"title": "Synthetic case one", "severity": "low", "extra": 1},
        {"title": "x", "severity": "low"},
        {"title": "Synthetic case one", "severity": "catastrophic"},
        {"title": "Synthetic case one"},
    ],
)
def test_strict_bodies_reject_extra_and_invalid_fields(body: dict[str, object]) -> None:
    client, _ = make()
    response = client.post("/api/v1/cases", json=body, headers=headers("a.admin"))
    assert response.status_code == 422 and code(response) == "invalid_request"


def test_verdict_body_caps_rationale_and_evidence() -> None:
    client, _ = make()
    citation = {"evidence_id": ANY, "content_digest": "a" * 64}
    base = {"determination": "true_positive", "confidence": "high", "evidence": [citation]}
    for body in (
        base | {"rationale_summary": "x" * 501},
        base | {"rationale_summary": "Synthetic rationale summary text.", "evidence": []},
        base | {"rationale_summary": "Synthetic rationale summary text.", "reasoning": "x"},
        base
        | {"rationale_summary": "Synthetic rationale summary text.", "evidence": [citation] * 21},
    ):
        response = client.post(
            f"/api/v1/cases/{ANY}/verdicts", json=body, headers=headers("a.analyst")
        )
        assert response.status_code == 422, body


def test_question_library_is_listed_and_audited() -> None:
    client, appender = make()
    response = client.get("/api/v1/investigation-questions?limit=2", headers=headers("a.analyst"))
    assert response.status_code == 200
    page = response.json()
    assert len(page["items"]) == 2 and page["next_cursor"]
    rest = client.get(
        f"/api/v1/investigation-questions?cursor={page['next_cursor']}",
        headers=headers("a.analyst"),
    ).json()
    assert len(rest["items"]) == 3
    assert all(item["required_fields"] and item["data_components"] for item in rest["items"])
    assert {r.resource_type for r in appender.records} == {"workspace_knowledge"}


@pytest.mark.parametrize(
    ("error", "status", "expected"),
    [
        (CaseDenied("case_not_found"), 404, "not_found"),
        (CaseDenied("verdict_not_found"), 404, "not_found"),
        (CaseDenied("link_exists"), 409, "link_exists"),
        (CaseDenied("verdict_already_reviewed"), 409, "verdict_already_reviewed"),
        (CaseDenied("evidence_not_verified"), 422, "evidence_not_verified"),
        (CaseDenied("self_review_denied"), 403, "authorization_denied"),
        (CaseDenied("operation_not_allowed"), 403, "authorization_denied"),
        (CaseDenied("agent_not_approved"), 403, "authorization_denied"),
        (CaseAuditUnavailable(), 503, "audit_unavailable"),
        (CaseUnavailable(), 503, "service_unavailable"),
    ],
)
def test_case_errors_map_to_fixed_codes(error: Exception, status: int, expected: str) -> None:
    principal = PrincipalContext.model_construct(request_id="req-1")

    def fail() -> None:
        raise error

    with pytest.raises(CDOSAPIError) as raised:
        _map(principal, fail)
    assert (raised.value.status_code, raised.value.code) == (status, expected)
    assert "req-1" == raised.value.request_id
    assert expected in CASE_ERROR_CODES or expected in {
        "not_found",
        "authorization_denied",
        "audit_unavailable",
        "service_unavailable",
    }
