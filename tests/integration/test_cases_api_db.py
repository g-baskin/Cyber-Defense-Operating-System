"""ENG-036b cases API against PostgreSQL: cross-tenant 404s, role denials, self-review 403,
agent verdicts staying proposed, conflicts and protected audit rows. Synthetic only.

Trace: AGT-002 API portion, TEL-010; S01, S04, S06, S12.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import psycopg
import pytest
from fastapi.testclient import TestClient
from harness import FixedClock, IdentityHarness
from psycopg.rows import dict_row
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from cdos.agents.models import Review, seal
from cdos.agents.registry import AgentRegistry
from cdos.agents.synthetic import (
    COVERAGE_REVIEWER,
    SYNTHETIC_AUTHOR,
    SYNTHETIC_TENANT_B,
    synthetic_agent,
    synthetic_capabilities,
    synthetic_skills,
    synthetic_tools,
)
from cdos.api.app import create_app
from cdos.api.routes import packaged_knowledge
from cdos.audit.persistence import PostgresAuditAppender
from cdos.audit.service import AuditService
from cdos.cases.models import AlertDraft, EvidenceCitation, Severity
from cdos.cases.service import CaseService
from cdos.detection import load_candidate_library
from cdos.evidence.models import Classification, EvidenceDraft, EvidenceKind, RetentionClass
from cdos.evidence.service import EvidenceService
from cdos.jobs.models import parse_job_submission
from cdos.jobs.service import JobService
from cdos.settings import Settings

RUNTIME_URL = os.environ.get("CDOS_TEST_DATABASE_URL")
AUDIT_URL = os.environ.get("CDOS_AUDIT_DATABASE_URL")
ADMIN_URL = os.environ.get("CDOS_DATABASE_ADMIN_URL")
START = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)
END = datetime(2026, 1, 15, 12, 30, tzinfo=UTC)
RATIONALE = "Scan breadth in the cited flow summary matches the alert technique and window."
TRUNCATE = (
    "TRUNCATE case_question_answer, case_verdict_review, case_verdict, case_timeline_event, "
    "case_link, investigation_case, security_alert, finding_status_event, finding, "
    "evidence_record, job_run, audit_event"
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not RUNTIME_URL or not AUDIT_URL or not ADMIN_URL,
        reason="PostgreSQL integration URLs are not configured",
    ),
]


def agent_registry() -> AgentRegistry:
    registry = AgentRegistry(synthetic_capabilities())
    scoped = seal(
        synthetic_agent().model_copy(
            update={
                "tenant_scope": frozenset({SYNTHETIC_TENANT_B}),
                "review": Review(author=SYNTHETIC_AUTHOR),
            }
        )
    )
    records = (*synthetic_tools(), *synthetic_skills(), scoped)
    for record in records:
        registry.submit(record)
    for record in records:
        registry.validate(record.kind, record.ref, "validator-1", START.date())
        registry.approve(record.kind, record.ref, "reviewer-1", START.date())
    return registry


def admin_rows(query: str, *params: Any) -> list[dict[str, Any]]:
    assert ADMIN_URL
    with psycopg.connect(ADMIN_URL, row_factory=dict_row) as connection:
        return list(connection.execute(query, params).fetchall())  # type: ignore[arg-type]


@pytest.fixture
def engines() -> Iterator[tuple[Engine, Engine]]:
    assert RUNTIME_URL and AUDIT_URL and ADMIN_URL
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(TRUNCATE)
    runtime = create_engine(RUNTIME_URL, hide_parameters=True, pool_size=4, max_overflow=0)
    audit = create_engine(AUDIT_URL, hide_parameters=True, pool_size=1, max_overflow=0)
    yield runtime, audit
    runtime.dispose()
    audit.dispose()
    with psycopg.connect(ADMIN_URL, autocommit=True) as connection:
        connection.execute(TRUNCATE)


class World:
    def __init__(self, runtime: Engine, audit_engine: Engine, ids: IdentityHarness) -> None:
        clock: FixedClock = ids.clock
        self.ids = ids
        audit = AuditService(PostgresAuditAppender(audit_engine), clock=clock)
        self.evidence = EvidenceService(runtime, audit=audit, validator=ids.provider, clock=clock)
        self.cases = CaseService(
            runtime,
            validator=ids.provider,
            clock=clock,
            use_cases=load_candidate_library(),
            registry=agent_registry(),
        )
        jobs = JobService(
            runtime, validator=ids.provider, clock=clock, catalog_version="2026.12.15-1"
        )
        app = create_app(
            Settings(),
            identity_provider=ids.provider,
            audit_service=audit,
            clock=clock,
            workspace=replace(packaged_knowledge(), cases=self.cases, case_evidence=self.evidence),
        )
        self.client = TestClient(app)
        self.job: dict[str, UUID] = {}
        self.flows: dict[str, Any] = {}
        for prefix in ("a", "b"):
            submission = parse_job_submission(
                {
                    "job_type": "synthetic_noop",
                    "idempotency_key": f"eng036b-{prefix}",
                    "parameters": {
                        "kind": "synthetic_noop",
                        "query": {
                            "source_id": "source-f05",
                            "operation": "sample",
                            "interval": {"start": START.isoformat(), "end": END.isoformat()},
                            "fields": ["time"],
                            "budget": {"max_rows": 10, "max_bytes": 1024, "deadline_seconds": 5},
                        },
                    },
                }
            )
            self.job[prefix] = jobs.submit(ids.authenticate(f"{prefix}.analyst"), submission).job_id
            self.flows[prefix] = self.evidence.seal(
                ids.authenticate(f"{prefix}.admin"),
                EvidenceDraft(
                    kind=EvidenceKind.QUERY_RESULT_SUMMARY,
                    classification=Classification.INTERNAL,
                    job_id=self.job[prefix],
                    profile_version="network-traffic-1",
                    mapping_version="none",
                    schema_version="none",
                    source_ref="fixture:network:sample-01",
                    window_start=START,
                    window_end=END,
                    retention_class=RetentionClass.EVAL_90D,
                    content={"row_count": 3, "distinct_ports": 40},
                ),
            )

    def h(self, key: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.ids.credential(key)}"}

    def get(self, key: str, path: str) -> Any:
        return self.client.get(path, headers=self.h(key))

    def post(self, key: str, path: str, body: dict[str, Any]) -> Any:
        return self.client.post(path, json=body, headers=self.h(key))

    def citation(self, prefix: str = "a") -> dict[str, str]:
        record = self.flows[prefix]
        return {"evidence_id": str(record.evidence_id), "content_digest": record.content_digest}

    def verdict_body(self, prefix: str = "a", **extra: Any) -> dict[str, Any]:
        return {
            "determination": "true_positive",
            "confidence": "high",
            "rationale_summary": RATIONALE,
            "evidence": [self.citation(prefix)],
        } | extra

    def open_case(self, prefix: str = "a") -> str:
        response = self.post(
            f"{prefix}.admin", "/api/v1/cases", {"title": "Synthetic api case", "severity": "high"}
        )
        assert response.status_code == 201, response.text
        return str(response.json()["case_id"])


@pytest.fixture
def world(engines: tuple[Engine, Engine], identity_harness: IdentityHarness) -> World:
    return World(*engines, identity_harness)


def code(response: Any) -> str:
    return str(response.json()["error"]["code"])


def test_flow_conflicts_self_review_redaction_export_and_audit(world: World) -> None:
    case_id = world.open_case()
    base = f"/api/v1/cases/{case_id}"
    link = {
        "kind": "evidence",
        "target_id": str(world.flows["a"].evidence_id),
        "content_digest": world.flows["a"].content_digest,
    }
    assert world.post("a.admin", f"{base}/links", link).status_code == 201
    again = world.post("a.admin", f"{base}/links", link)
    assert again.status_code == 409 and code(again) == "link_exists"
    bad = world.post("a.admin", f"{base}/links", link | {"content_digest": "0" * 64})
    assert bad.status_code in (409, 422)
    assert (
        world.post("a.admin", f"{base}/owner", {"owner_label": "team-network-a"}).status_code == 200
    )
    assert (
        world.post("a.admin", f"{base}/status", {"to_status": "investigating"}).status_code == 200
    )

    proposed = world.post("a.analyst", f"{base}/verdicts", world.verdict_body())
    assert proposed.status_code == 201 and proposed.json()["state"] == "proposed"
    own = world.post("a.admin", f"{base}/verdicts", world.verdict_body())
    own_id, analyst_id = own.json()["ref_id"], proposed.json()["ref_id"]
    self_review = world.post("a.admin", f"{base}/verdicts/{own_id}/review", {"decision": "confirm"})
    assert self_review.status_code == 403 and code(self_review) == "authorization_denied"
    closed_early = world.post("a.admin", f"{base}/status", {"to_status": "closed"})
    assert closed_early.status_code == 409 and code(closed_early) == "confirmed_verdict_required"
    review = world.post("a.admin", f"{base}/verdicts/{analyst_id}/review", {"decision": "confirm"})
    assert review.status_code == 200 and review.json()["state"] == "confirmed"
    repeat = world.post("a.admin", f"{base}/verdicts/{analyst_id}/review", {"decision": "reject"})
    assert repeat.status_code == 409 and code(repeat) == "verdict_already_reviewed"
    answer = {
        "question_id": "q-net-scan-breadth",
        "question_version": "1.0.0",
        "outcome": "evidence_supported",
        "evidence": [world.citation()],
    }
    assert world.post("a.analyst", f"{base}/answers", answer).status_code == 201
    assert code(world.post("a.analyst", f"{base}/answers", answer)) == "answer_exists"
    assert world.post("a.admin", f"{base}/status", {"to_status": "closed"}).status_code == 200

    shown = world.get("a.admin", base).json()
    hidden = world.get("a.analyst", base).json()
    assert not shown["redacted"] and shown["document"]["case"]["owner_label"] == "team-network-a"
    assert hidden["redacted"] and "team-network-a" not in str(hidden["document"])
    assert world.get("a.reviewer", base).status_code == 200
    first = world.get("a.analyst", f"{base}/timeline?limit=3").json()
    rest = world.get("a.analyst", f"{base}/timeline?cursor={first['next_cursor']}").json()
    sequences = [e["sequence"] for e in first["items"] + rest["items"]]
    assert sequences == list(range(1, len(sequences) + 1)) and len(sequences) >= 9
    assert all(e.get("actor") is None for e in first["items"])  # analyst: actors redacted

    export = world.post(
        "a.admin", f"{base}/export", {"classification": "internal", "job_id": str(world.job["a"])}
    )
    assert export.status_code == 201 and export.json()["redaction_state"] == "redacted"
    reviewer_export = world.post(
        "a.reviewer",
        f"{base}/export",
        {"classification": "internal", "job_id": str(world.job["a"])},
    )
    assert reviewer_export.status_code == 403

    world.cases.create_alert(
        world.ids.authenticate("a.admin"),
        AlertDraft(
            use_case_id="uc-net-service-scan",
            technique_id="T1046",
            severity=Severity.HIGH,
            title="Synthetic service scan alert",
            observed_at=END,
            evidence=(EvidenceCitation(**world.citation()),),
        ),
    )
    alerts = world.get("a.analyst", "/api/v1/alerts").json()["items"]
    assert len(alerts) == 1 and alerts[0]["technique_id"] == "T1046"
    assert world.get("b.analyst", "/api/v1/alerts").json()["items"] == []
    listed = world.get("a.analyst", "/api/v1/cases").json()["items"]
    assert [c["status"] for c in listed] == ["closed"]

    rows = admin_rows(
        "SELECT operation, result, reason FROM audit_event WHERE resource_type = 'case' "
        "AND resource_id = %s",
        UUID(case_id),
    )
    reasons = {(r["operation"], r["result"], r["reason"]) for r in rows}
    assert ("update", "denied", "self_review_denied") in reasons
    assert ("update", "denied", "link_exists") in reasons
    assert ("read", "allowed", "authorized") in reasons
    assert ("assess", "allowed", "authorized") in reasons


def test_cross_tenant_is_404_on_every_case_route(world: World) -> None:
    case_id = world.open_case("a")
    verdict = world.post("a.analyst", f"/api/v1/cases/{case_id}/verdicts", world.verdict_body())
    verdict_id = verdict.json()["ref_id"]
    base = f"/api/v1/cases/{case_id}"
    for path in (base, f"{base}/timeline"):
        response = world.get("b.admin", path)
        assert response.status_code == 404 and code(response) == "not_found", path
    writes = (
        (f"{base}/links", {"kind": "alert", "target_id": case_id}),
        (f"{base}/status", {"to_status": "investigating"}),
        (f"{base}/owner", {"owner_label": "team-b"}),
        (f"{base}/verdicts", world.verdict_body("b")),
        (f"{base}/verdicts/{verdict_id}/review", {"decision": "confirm"}),
        (
            f"{base}/answers",
            {
                "question_id": "q-net-scan-breadth",
                "question_version": "1.0.0",
                "outcome": "unknown_data_unavailable",
            },
        ),
        (f"{base}/export", {"classification": "internal", "job_id": str(world.job["b"])}),
    )
    for path, body in writes:
        response = world.post("b.admin", path, body)
        assert response.status_code == 404 and code(response) == "not_found", path
    missing = world.get("a.admin", "/api/v1/cases/60000000-0000-4000-8000-000000000001")
    assert missing.status_code == 404 and missing.json()["error"]["code"] == "not_found"
    assert world.get("b.admin", "/api/v1/cases").json()["items"] == []
    rows = admin_rows(
        "SELECT reason FROM audit_event WHERE tenant_id = %s AND resource_type = 'case' "
        "AND result = 'denied'",
        UUID("00000000-0000-4000-8000-00000000000b"),
    )
    assert [r["reason"] for r in rows].count("case_not_found") == 9


def test_role_denials(world: World) -> None:
    case_id = world.open_case()
    base = f"/api/v1/cases/{case_id}"
    for key, path, body in (
        ("a.analyst", "/api/v1/cases", {"title": "Synthetic analyst case", "severity": "low"}),
        ("a.analyst", f"{base}/status", {"to_status": "investigating"}),
        ("a.reviewer", f"{base}/verdicts", world.verdict_body()),
        ("a.reviewer", f"{base}/owner", {"owner_label": "team-x"}),
    ):
        response = world.post(key, path, body)
        assert response.status_code == 403 and code(response) == "authorization_denied", (key, path)


def test_agent_verdict_via_api_stays_proposed(world: World) -> None:
    case_id = world.open_case("b")
    base = f"/api/v1/cases/{case_id}"
    no_ref = world.post("b.worker", f"{base}/verdicts", world.verdict_body("b"))
    assert no_ref.status_code == 422 and code(no_ref) == "agent_ref_required"
    agent = {"definition_id": COVERAGE_REVIEWER.definition_id, "version": COVERAGE_REVIEWER.version}
    proposed = world.post("b.worker", f"{base}/verdicts", world.verdict_body("b", agent=agent))
    assert proposed.status_code == 201 and proposed.json()["state"] == "proposed"
    verdict_id = proposed.json()["ref_id"]
    agent_review = world.post(
        "b.worker", f"{base}/verdicts/{verdict_id}/review", {"decision": "confirm"}
    )
    assert agent_review.status_code == 403
    agent_close = world.post("b.worker", f"{base}/status", {"to_status": "closed"})
    assert agent_close.status_code == 403
    document = world.get("b.admin", base).json()["document"]
    assert document["verdicts"][0]["state"] == "proposed"
    assert document["verdicts"][0]["author_kind"] == "agent"
    human = world.post("b.admin", f"{base}/verdicts/{verdict_id}/review", {"decision": "confirm"})
    assert human.status_code == 200 and human.json()["state"] == "confirmed"


def test_oversize_body_is_413_and_not_audited(world: World) -> None:
    before = admin_rows("SELECT count(*) AS n FROM audit_event")[0]["n"]
    response = world.client.post(
        "/api/v1/cases",
        content=b'{"title": "' + b"x" * 20_000 + b'", "severity": "low"}',
        headers=world.h("a.admin") | {"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert admin_rows("SELECT count(*) AS n FROM audit_event")[0]["n"] == before
